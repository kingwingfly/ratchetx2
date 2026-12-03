//! Cohesive runtime state sub-structs owned by [`super::Engine`].
//!
//! Each sub-struct encapsulates a single domain's interior-mutable runtime state with focused
//! helper methods and an explicit `clear_on_teardown` hook invoked synchronously by
//! [`super::Engine::teardown_on_pagehide`]. Keeping fine-grained `RefCell`/`Cell` fields inside
//! each sub-struct preserves exact re-entrancy and borrow lifetimes (especially across Leptos
//! signal writes and async boundaries).

use super::attachments::{ChunkSource, DetachedServerDelete, Fetching, ServerDeleteJob};
use super::contact::{Contact, DisplayedEntry};
use super::streaming::Stream;
use super::{
    AttachmentKey, CHUNKS_DECRYPTED_KEPT, ChunkOf, DecryptedChunk, Sending, StartChatError,
};
use crate::preview;
use crate::state::{
    Body, Delivery, Dialog, MessageRow, MessageView, PendingNewChat, SignInFlow,
    SignInSuccessAction, Ui,
};
use crate::util::monotonic_now_ms;
use crate::vault::HistoryEntry;
use futures_channel::oneshot;
use futures_util::lock::{Mutex, MutexGuard};
use leptos::prelude::*;
use session::PublicKey;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque, hash_map};
use std::rc::{Rc, Weak};

// ---------------------------------------------------------------------------
// 1. UploadRegistry
// ---------------------------------------------------------------------------

/// Cancelled promoted upload whose atomic local rollback transaction failed transiently
/// (`R11-P2-1`): blocks `Engine::flush` from announcing the cancelled pointer and lets `flush`
/// complete the atomic vault rollback + server `DeleteAttachment` once storage recovers.
#[derive(Clone, Default)]
pub(super) struct PendingCancelRollback {
    pub(super) conversation_gen: u64,
    pub(super) waiting_id: Option<[u8; 16]>,
    /// Original waiting outbox/UI card `history_index` before promotion (may differ from the
    /// promoted map key `promoted_idx` when slot reconstruction allocated a new index, `R72-P2-2`).
    pub(super) waiting_history_index: Option<u64>,
    pub(super) pending: crate::vault::PendingUpload,
    pub(super) failed_entry: crate::vault::HistoryEntry,
}

type PendingGoneKey = (PublicKey, u64, [u8; 16]);
type UnclassifiedRedirectKey = (PublicKey, [u8; 16], u64);
type UnclassifiedRedirectTarget = ([u8; 16], bool);

pub(super) type PooledDeleteCreds = HashMap<
    [u8; 16],
    (
        Vec<zeroize::Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>>,
        Vec<zeroize::Zeroizing<[u8; session::attachment::KEY_LENGTH]>>,
    ),
>;

/// Active attachment upload state: local plaintext file handles, in-flight upload task IDs, and
/// cancelled upload IDs.
pub(super) type PendingServerDeletesHandle =
    Rc<RefCell<HashMap<(PublicKey, [u8; 16]), ServerDeleteJob>>>;

pub(super) type InFlightPendingServerDeletesHandle =
    Rc<RefCell<HashMap<(PublicKey, [u8; 16]), PeekedPeerServerDelete>>>;

pub(super) type InFlightDetachedServerDeletesHandle =
    Rc<RefCell<HashMap<[u8; 16], PeekedPeerServerDelete>>>;

pub(super) type ServerCompletedHandle = Rc<RefCell<HashMap<[u8; 16], HashSet<Option<PublicKey>>>>>;

pub(super) type PausedForSignInHandle = Rc<RefCell<Vec<(PublicKey, [u8; 16])>>>;

pub(super) type RefusedDeleteCreds = (
    Vec<zeroize::Zeroizing<[u8; session::attachment::KEY_LENGTH]>>,
    Vec<zeroize::Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>>,
);

pub(super) type RefusedDeleteCredsMap = HashMap<[u8; 16], RefusedDeleteCreds>;

pub(super) type RefusedDeleteCredsHandle = Rc<RefCell<RefusedDeleteCredsMap>>;

#[derive(Clone, Default)]
struct PendingCancelEntry {
    /// True when a shared (non-slot-specific) waiting file was held when queued.
    had_shared_file: bool,
    /// Exact waiting slot indices whose slot-scoped resume file was held when queued (`R72-P2-3`).
    had_file_slots: HashSet<u64>,
    waiting: bool,
    /// True when `waiting` was armed provisionally solely by an unclassified cardless cancel
    /// (`R77-P1-2`); cleared by any confirmed waiting enqueue or classification.
    provisional_waiting: bool,
    waiting_revision: u64,
    /// A cardless cancel awaiting inspection of this peer's upload and outbox.
    unclassified_untyped: bool,
    unclassified_revision: u64,
    /// Number of concurrent cardless `cancel_upload` callers coalesced onto `unclassified_revision`.
    unclassified_waiters: usize,
    /// When `classify_untyped_cancel` transitions an unclassified entry in place, records
    /// `(unclassified_revision, classified_as_non_waiting)` until that classified role settles, so
    /// coalesced siblings can distinguish an in-flight/failed settlement of their own revision
    /// (`R78-P2-1`) from a brand-new unrelated request (`R76-P1-3`).
    classified_from_unclassified: Option<(u64, bool)>,
    /// Number of coalesced callers from `classified_from_unclassified.0` whose futures dropped
    /// after speculative classification (`R79-P2-4`), subtracted from `unclassified_waiters` if
    /// `restore_cancel_state_if_unchanged` rolls back the classification on IDB `Err`.
    classified_released_waiters: usize,
    non_waiting: bool,
    non_waiting_revision: u64,
}

impl PendingCancelEntry {
    fn queue_waiting(&mut self, revision: u64, shared_file: bool, file_slots: &[u64]) {
        self.waiting = true;
        self.provisional_waiting = false;
        self.waiting_revision = revision;
        self.had_shared_file |= shared_file;
        self.had_file_slots.extend(file_slots.iter().copied());
    }
}

/// Snapshot of per-`(peer, id)` cancel state taken before speculative `unclassified_untyped`
/// classification inside `settle_cancelled_upload_locked_with_role` (`R77-P1-1`), allowing
/// exact restoration if IDB settlement returns `Err` before committing.
#[derive(Clone)]
pub(super) struct PendingCancelSnapshot {
    entry: Option<PendingCancelEntry>,
    peer_cancelled: bool,
    provisional_peer_cancelled: bool,
    peer_non_waiting_cancelled: bool,
    post_waiting_revision: Option<u64>,
    post_non_waiting_revision: Option<u64>,
    post_unclassified_revision: Option<u64>,
    post_unclassified_waiters: usize,
}

/// Role and optional waiting-slot index tagging a pending resume file cached across transient
/// `vault.upload` read failures (`R68-P1-6`, `R70-P1-3`): keeps started files isolated from
/// waiting files AND prevents a file picked for a stale waiting card `Waiting(Some(old_widx))`
/// from ever being consumed by a live waiting upload at `other_idx != old_widx`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum PendingResumeRole {
    Started,
    Waiting(Option<u64>),
}

type PendingResumeFileKey = (PublicKey, [u8; 16], PendingResumeRole);

/// Credential + scope snapshot of a pending or in-flight relay delete job (`R49-P2-1`, `R50-P2-2`,
/// `R50-P2-3`, `R68-P2-6`), used by `delete_inner` to pre-resolve fallback keys and durably persist
/// peerless tag-25 rows inside `forget_peer` even while `sync()` Loop 1 is concurrently awaiting
/// RPCs, while preserving permanently refused credentials.
#[derive(Clone)]
pub(super) struct PeekedPeerServerDelete {
    pub(super) id: [u8; 16],
    pub(super) history_index: Option<u64>,
    pub(super) keys: Vec<zeroize::Zeroizing<[u8; session::attachment::KEY_LENGTH]>>,
    pub(super) tokens: Vec<zeroize::Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>>,
    pub(super) rejected_keys: Vec<zeroize::Zeroizing<[u8; session::attachment::KEY_LENGTH]>>,
    pub(super) rejected_tokens: Vec<zeroize::Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>>,
    pub(super) only_if_incomplete: bool,
}

/// Deferred server attachment deletions (and post-confirmation `forget_upload` retries)
/// retained across offline / 5xx relay windows so `Engine::sync()` completes cleanup and
/// never strands relay blobs or IDB checkpoints (`R36-P2-5`, `R49-P3-3`).
type WaitingSlotKey = (PublicKey, Option<u64>, u64, [u8; 16]);
type HeldSlotKey = (PublicKey, Option<u64>, u64);
type StartedCancelKey = (PublicKey, Option<u64>, [u8; 16]);

#[derive(Default)]
pub(super) struct UploadRegistry {
    /// Files of uploads started or resumed on this page, keyed by `(peer, id, key_hash)`, which
    /// can continue without re-selecting the file.
    files: RefCell<HashMap<AttachmentKey, ChunkSource>>,
    /// Uploads currently running or being resumed.
    running: RefCell<HashSet<[u8; 16]>>,
    /// Uploads cancelled, or whose chat was deleted, on this page: running tasks stop before their
    /// next chunk and are never persisted to the vault again.
    cancelled: Rc<RefCell<HashSet<[u8; 16]>>>,
    /// Global non-waiting (started/server-blob) upload cancellations (`R66-P1-2`): makes
    /// `is_cancelled` / `is_cancelled_for_peer` return `true` for every non-waiting upload sharing
    /// `id` across all peers while keeping `is_waiting_cancelled_for_peer` unaffected for
    /// client-local `UPLOAD_STATE_WAITING` placeholders (which allocate a fresh server ID upon
    /// promotion).
    non_waiting_cancelled: RefCell<HashSet<[u8; 16]>>,
    /// Peer-scoped upload cancellations (`R52-P2-4`), used for conditional (`only_if_incomplete`)
    /// chat-deletion cleanups so deleting Peer A immediately aborts Peer A's in-flight upload task
    /// without marking the shared attachment ID globally cancelled and blocking Peer B's
    /// already-completed announcement.
    peer_cancelled: RefCell<HashSet<(PublicKey, [u8; 16])>>,
    /// Subset of `peer_cancelled` armed provisionally by an unclassified cardless cancel so a
    /// second concurrent cardless cancel does not mistake it for a confirmed waiting retry
    /// (`R77-P1-2`).
    provisional_peer_cancelled: RefCell<HashSet<(PublicKey, [u8; 16])>>,
    /// Peer-scoped non-waiting (started/server-blob) upload cancellations (`R67-P2-5`): cancels
    /// started/non-waiting uploads on `(peer, id)` without affecting cross-peer siblings OR
    /// same-peer `UPLOAD_STATE_WAITING` placeholders sharing `id`.
    peer_non_waiting_cancelled: RefCell<HashSet<(PublicKey, [u8; 16])>>,
    /// Promoted uploads cancelled after promotion whose rollback transaction failed transiently.
    pending_cancel_rollbacks: RefCell<HashMap<(PublicKey, u64), PendingCancelRollback>>,
    /// Cancellations requested on this page whose local vault settlement failed transiently
    /// (`R16-P2-9`, `R45-P2-5`, `R68-P1-5`), retried by `Engine::flush` and `Engine::sync` until
    /// committed. Retains whether `(peer, id)` owned an in-memory file before cancellation cleared
    /// caches AND whether the cancellation targets strictly non-waiting uploads so retry never
    /// morphs into waiting cancellation after a started UI card was already removed.
    next_cancel_revision: Cell<u64>,
    pending_cancellations: RefCell<HashMap<(PublicKey, [u8; 16]), PendingCancelEntry>>,
    /// Uploads whose final `PutChunk` succeeded on the server (`R20-P2-4`, `R21-P2-6`, `R21-P2-8`,
    /// `R57-P2-3`), keyed by attachment ID to its set of completing peers, so a subsequent local
    /// chunk-cache or `forget_upload` storage failure never causes `delete_inner` to cancel an
    /// already-complete attachment for the recipient, and Peer B clearing a colliding ID never
    /// wipes Peer A's completion record.
    server_completed: ServerCompletedHandle,
    /// Attachments confirmed deleted/missing on the server whose local `HistoryEntry.gone = true`
    /// save failed transiently (`R20-P2-8`), keyed by `(peer, conversation_gen, id)`. The `bool`
    /// value records whether a confirmed server deletion authorized clearing durable tag 25 once
    /// `note_gone` commits (`R45-P2-10`); passive 404 observations insert `false` and never
    /// authorize clearing tag 25. Retried by `sync()` and excluded from unread requeue until
    /// durably persisted.
    pending_gone: RefCell<HashMap<PendingGoneKey, bool>>,
    /// Monotonic request/completion epochs for `restore_uploads_from_vault()` (`R16-P2-10`,
    /// `R20-P2-7`): incrementing `uploads_restore_epoch` while a restore pass is in flight prevents
    /// the older pass from overwriting a newer `run_upload` cleanup request with `false`.
    uploads_restore_epoch: Cell<u64>,
    uploads_restore_completed: Cell<u64>,
    /// Whether at least one `UPLOAD_STATE_WAITING` upload (or mid-upload `403`-paused started
    /// upload, `R32-P2-4`) was parked for server sign-in and has not yet been retried after a
    /// subsequent origin auth proof (`R28-P2-2`).
    waiting_uploads_wait_sign_in: Cell<bool>,
    /// One-shot flag consumed by `Engine::sync()` / `start_waiting_uploads()` to promote waiting
    /// uploads once cross-tab sign-in is proven by an authenticated RPC (`R28-P2-2`).
    start_waiting_needed: Cell<bool>,
    /// Started uploads paused by a same-origin `403 SignInRequired` on `PutChunk` while their
    /// `ChunkSource` remains in memory, resumed automatically once sign-in succeeds (`R32-P2-4`),
    /// preserved in deterministic FIFO insertion order (`R35-P3-5`). Entries remain present until
    /// claimed by a caller acquiring `start_running` (`R35-P2-3`).
    paused_for_sign_in: PausedForSignInHandle,
    /// Single-flight guard preventing overlapping `resume_paused_for_sign_in_batch` workers on
    /// `wasm32` while markers remain in `paused_for_sign_in` (`R35-P2-3`).
    paused_sign_in_batch_running: Cell<bool>,
    /// Waiting uploads that received a definitive non-403 server refusal on `StartUpload` so an
    /// unrelated transient retry on another upload does not repeat refused RPCs (`R32-P3-5`);
    /// cleared on explicit interactive Resume, cancellation, or chat deletion.
    refused_waiting_uploads: RefCell<HashSet<(PublicKey, [u8; 16])>>,
    /// Freshly selected `ChunkSource` handles retained across transient initial `vault.upload`
    /// read failures in `resume_upload_source_with_mode`, isolated from `files` so unverified
    /// bytes can never be read by `fetch_attachment` or `load_stream_chunk` (`R33-P2-2`), and
    /// tagged by role `(peer, id, is_waiting)` so started and waiting files never cross-contaminate
    /// or leak across non-waiting cancellation/completion (`R68-P1-6`).
    pending_resume_files: RefCell<HashMap<PendingResumeFileKey, ChunkSource>>,
    /// Deferred server attachment deletions (and post-confirmation `forget_upload` retries)
    /// retained across offline / 5xx relay windows so `Engine::sync()` completes cleanup and
    /// never strands relay blobs or IDB checkpoints (`R36-P2-5`, `R49-P3-3`).
    pending_server_deletes: PendingServerDeletesHandle,
    /// Relay-RPC delete snapshots currently drained by `sync()` Loop 1 while awaiting network or
    /// IDB I/O (`R50-P2-2`), kept visible to `peek_peer_pending_server_deletes` and conditional
    /// tag-25 clear guards (`R57-P2-9`) so concurrent `delete_inner` / `forget_peer` / conditional
    /// clears never drop memory-only relay deletes.
    in_flight_pending_server_deletes: InFlightPendingServerDeletesHandle,
    /// Confirmed `DropLocalOnly { clear_scope: All, relay_deleted: true }` `(peer, id)` pairs
    /// currently drained by `sync()` Loop 1 (`R58-P2-2`), kept visible to
    /// `peek_peer_drop_local_confirmed_ids` until each item settles so concurrent `delete_inner`
    /// commits cross-peer `deleted_attachments` tombstones atomically inside `forget_peer`.
    in_flight_drop_local_confirmed_ids: RefCell<HashSet<(PublicKey, [u8; 16])>>,
    /// Peerless, filename-free in-memory relay deletion retries for already-deleted (or
    /// deleted-and-recreated) chats (`R37-P2-6`), keyed strictly by attachment ID so retries
    /// execute outside `Engine::inner` with zero vault/peer touches and wipe on teardown.
    detached_server_deletes: Rc<RefCell<HashMap<[u8; 16], DetachedServerDelete>>>,
    /// Detached delete snapshots currently drained by `sync()` Loop 3 while awaiting network RPCs
    /// (`R58-P2-5`), kept visible to `detached_server_delete_unconditional_ids`,
    /// `detached_server_delete_creds`, and `PeerlessDeleteRuntime` so concurrent conditional
    /// tag-25 clears and `delete_inner` never lose unconditional detached delete intent or creds.
    in_flight_detached_server_deletes: InFlightDetachedServerDeletesHandle,
    /// Per-ID in-flight relay delete guard shared across foreground `finish_server_deletes`,
    /// `run_deleted_peer_server_deletes`, and `Engine::sync()` delete loops so concurrent paths
    /// never issue duplicate RPCs (`R39-P3-2`, `R48-P3-1`).
    active_server_deletes: Rc<RefCell<HashSet<[u8; 16]>>>,
    /// Vault-generation-scoped attachment IDs confirmed deleted (or 404) on the relay during this
    /// unlocked session (`R54-P2-6`, `R54-P2-7`), kept visible to already-drained delete batches
    /// (such as `sync()` Loop 1/2/3, `unlock`, and `restore_uploads_from_vault`) and cleared on
    /// teardown/lock.
    confirmed_deleted_ids: Rc<RefCell<HashSet<[u8; 16]>>>,
    /// Vault-generation-scoped delete credentials permanently refused by a reachable relay with
    /// `ErrorKind::Protocol` (`R68-P2-6`), shared across batches (`sync()`, `cancel_upload`,
    /// `delete_inner`, `restore_uploads_from_vault`) and cleared on teardown/lock so sibling peers
    /// never re-submit refused credentials.
    refused_delete_creds: RefusedDeleteCredsHandle,
    /// Waiting-row-scoped cancellation markers `(peer, history_index, waiting_id) -> active_cancel_count`
    /// set before dropping `Engine::inner` (`R63-P1-3`, `R63-P2-1`, `R64-P1-4`). While
    /// `active_cancel_count > 0` (a cancel task is still in flight), `start_waiting_with_mode`
    /// observes cancellation read-only without prematurely consuming the marker; once the cancel
    /// task exits (`active_cancel_count == 0`), the marker is removed immediately if `!is_running`
    /// or cleaned up by `start_waiting_with_mode`'s exit `scopeguard`.
    cancelled_waiting_slots: RefCell<HashMap<WaitingSlotKey, usize>>,
    /// Generation-qualified held-message slot cancellations `(peer, conv_gen, history_index)`
    /// armed synchronously before awaiting `Engine::inner` (`R77-P1-5`) so a racing promotion
    /// cannot relocate an attachment out from under held-message Cancel.
    cancelled_held_slots: RefCell<HashMap<HeldSlotKey, usize>>,
    /// Generation-qualified started-card cancellations `(peer, conv_gen, id)` armed synchronously
    /// before `lock_upload_card_generation().await` (`R77-P1-9`) so a committing passive 404
    /// erase does not discard the sole delete credentials.
    active_started_cancels: RefCell<HashMap<StartedCancelKey, usize>>,
    /// Coalesced cardless `unclassified_untyped` revisions on a `waiting_id` alias that
    /// `SettleRollback` redirected onto `promoted_id` (`R79-P2-2`), keyed by
    /// `(peer, waiting_id, unclassified_revision) -> (promoted_id, target_non_waiting)` and
    /// cleared once `(peer, promoted_id)` settles the targeted role.
    unclassified_redirects: RefCell<HashMap<UnclassifiedRedirectKey, UnclassifiedRedirectTarget>>,
}

impl UploadRegistry {
    pub(super) fn insert_file(&self, key: AttachmentKey, file: ChunkSource) {
        self.files.borrow_mut().insert(key, file);
    }

    pub(super) fn get_file(&self, key: &AttachmentKey) -> Option<ChunkSource> {
        self.files.borrow().get(key).cloned()
    }

    /// Whether a verified `ChunkSource` is currently cached in `self.files` (excluding unverified
    /// `pending_resume_files` candidates, `R34-P2-3`).
    #[cfg(test)]
    pub(super) fn has_verified_file(&self, peer: &PublicKey, id: &[u8; 16]) -> bool {
        self.files
            .borrow()
            .keys()
            .any(|(p, i, _)| p == peer && i == id)
    }

    /// Whether a verified started-upload `ChunkSource` (excluding waiting-role files keyed by
    /// `attachment_key_hash(&[])` and unverified `pending_resume_files` candidates, `R69-P2-6`) is
    /// currently cached in `self.files`. Used by 0-chunk started-upload first-dispatch guards so a
    /// coexisting waiting placeholder's plaintext file never authorizes transmitting an unstarted
    /// pointer with no started upload source.
    pub(super) fn has_verified_started_file(&self, peer: &PublicKey, id: &[u8; 16]) -> bool {
        let waiting_key_hash = super::attachment_key_hash(&[]);
        self.files
            .borrow()
            .keys()
            .any(|(p, i, kh)| p == peer && i == id && *kh != waiting_key_hash)
    }

    #[cfg(test)]
    pub(super) fn has_file(&self, peer: &PublicKey, id: &[u8; 16]) -> bool {
        self.has_verified_file(peer, id)
            || self
                .pending_resume_files
                .borrow()
                .keys()
                .any(|(p, i, _)| p == peer && i == id)
    }

    /// Whether a file (verified or pending-resume) is currently cached specifically for the
    /// waiting (`is_waiting == true`) or started (`is_waiting == false`) upload role (`R68-P1-6`,
    /// `R68-P2-2`, `R70-P1-3`).
    pub(super) fn has_file_for_role(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
        is_waiting: bool,
    ) -> bool {
        let waiting_key_hash = super::attachment_key_hash(&[]);
        if is_waiting {
            self.files
                .borrow()
                .contains_key(&(*peer, *id, waiting_key_hash))
                || self
                    .pending_resume_files
                    .borrow()
                    .keys()
                    .any(|(p, i, role)| {
                        p == peer && i == id && matches!(role, PendingResumeRole::Waiting(_))
                    })
        } else {
            self.files
                .borrow()
                .keys()
                .any(|(p, i, kh)| p == peer && i == id && *kh != waiting_key_hash)
                || self.pending_resume_files.borrow().contains_key(&(
                    *peer,
                    *id,
                    PendingResumeRole::Started,
                ))
        }
    }

    /// Whether a waiting file (verified or pending-resume matching `history_index` or untyped
    /// `Waiting(None)`) is currently cached for waiting slot `(peer, id, history_index)`
    /// (`R70-P1-3`).
    pub(super) fn has_file_for_waiting_slot(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
        history_index: u64,
    ) -> bool {
        let waiting_key_hash = super::attachment_key_hash(&[]);
        let pr = self.pending_resume_files.borrow();
        self.files
            .borrow()
            .contains_key(&(*peer, *id, waiting_key_hash))
            || pr.contains_key(&(*peer, *id, PendingResumeRole::Waiting(Some(history_index))))
            || pr.contains_key(&(*peer, *id, PendingResumeRole::Waiting(None)))
    }

    pub(super) fn insert_pending_resume_file_for_role(
        &self,
        peer: PublicKey,
        id: [u8; 16],
        role: PendingResumeRole,
        file: ChunkSource,
    ) {
        self.pending_resume_files
            .borrow_mut()
            .insert((peer, id, role), file);
    }

    pub(super) fn insert_pending_resume_file_for_role_if_absent(
        &self,
        peer: PublicKey,
        id: [u8; 16],
        role: PendingResumeRole,
        file: ChunkSource,
    ) {
        self.pending_resume_files
            .borrow_mut()
            .entry((peer, id, role))
            .or_insert(file);
    }

    pub(super) fn insert_pending_resume_file(
        &self,
        peer: PublicKey,
        id: [u8; 16],
        is_waiting: bool,
        file: ChunkSource,
    ) {
        let role = if is_waiting {
            PendingResumeRole::Waiting(None)
        } else {
            PendingResumeRole::Started
        };
        self.insert_pending_resume_file_for_role(peer, id, role, file);
    }

    #[cfg(test)]
    pub(super) fn get_pending_resume_file(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
        is_waiting: bool,
    ) -> Option<ChunkSource> {
        let role = if is_waiting {
            PendingResumeRole::Waiting(None)
        } else {
            PendingResumeRole::Started
        };
        self.pending_resume_files
            .borrow()
            .get(&(*peer, *id, role))
            .cloned()
    }

    /// Read a pending waiting resume file that belongs to `history_index` (exact
    /// `Waiting(Some(history_index))` first, then untyped `Waiting(None)`), NEVER returning a
    /// handle cached for a different waiting slot (`R70-P1-3`).
    pub(super) fn get_waiting_pending_resume_file(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
        history_index: u64,
    ) -> Option<ChunkSource> {
        let pr = self.pending_resume_files.borrow();
        pr.get(&(*peer, *id, PendingResumeRole::Waiting(Some(history_index))))
            .or_else(|| pr.get(&(*peer, *id, PendingResumeRole::Waiting(None))))
            .cloned()
    }

    pub(super) fn take_pending_resume_file_for_role(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
        role: PendingResumeRole,
    ) -> Option<ChunkSource> {
        self.pending_resume_files
            .borrow_mut()
            .remove(&(*peer, *id, role))
    }

    pub(super) fn take_all_waiting_pending_resume_files(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
    ) -> Vec<(Option<u64>, ChunkSource)> {
        let mut pr = self.pending_resume_files.borrow_mut();
        let keys: Vec<(PendingResumeFileKey, Option<u64>)> = pr
            .keys()
            .filter_map(|&k| {
                let (p, i, role) = k;
                if p == *peer && i == *id {
                    match role {
                        PendingResumeRole::Waiting(widx) => Some((k, widx)),
                        PendingResumeRole::Started => None,
                    }
                } else {
                    None
                }
            })
            .collect();
        let mut taken = Vec::with_capacity(keys.len());
        for (k, widx) in keys {
            if let Some(file) = pr.remove(&k) {
                taken.push((widx, file));
            }
        }
        taken
    }

    pub(super) fn take_pending_resume_file(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
        is_waiting: bool,
    ) -> Option<ChunkSource> {
        let role = if is_waiting {
            PendingResumeRole::Waiting(None)
        } else {
            PendingResumeRole::Started
        };
        self.take_pending_resume_file_for_role(peer, id, role)
    }

    pub(super) fn remove_pending_resume_file_for_role(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
        role: PendingResumeRole,
    ) {
        self.pending_resume_files
            .borrow_mut()
            .remove(&(*peer, *id, role));
    }

    pub(super) fn remove_pending_resume_file(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
        is_waiting: bool,
    ) {
        if is_waiting {
            self.pending_resume_files
                .borrow_mut()
                .retain(|(p, i, role), _| {
                    !(p == peer && i == id && matches!(role, PendingResumeRole::Waiting(_)))
                });
        } else {
            self.pending_resume_files.borrow_mut().remove(&(
                *peer,
                *id,
                PendingResumeRole::Started,
            ));
        }
    }

    #[cfg(test)]
    pub(super) fn has_file_for_id(&self, peer: &PublicKey, id: &[u8; 16]) -> bool {
        self.has_file(peer, id)
    }

    pub(super) fn remove_file(&self, key: &(PublicKey, [u8; 16], [u8; 32])) {
        self.files.borrow_mut().remove(key);
    }

    /// Snapshot waiting-role file presence for `(peer, id)` (`R72-P2-3`): returns
    /// `(had_shared_file, had_slot_files)` where `had_shared_file` is true when a shared
    /// `files[(peer, id, hash(&[]))]` or untyped `PendingResumeRole::Waiting(None)` exists, and
    /// `had_slot_files` lists every exact `s` present in `PendingResumeRole::Waiting(Some(s))`.
    pub(super) fn waiting_file_presence(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
    ) -> (bool, Vec<u64>) {
        let waiting_key_hash = super::attachment_key_hash(&[]);
        let mut had_shared = self
            .files
            .borrow()
            .contains_key(&(*peer, *id, waiting_key_hash));
        let mut slots = Vec::new();
        for (p, i, role) in self.pending_resume_files.borrow().keys() {
            if p == peer && i == id {
                match role {
                    PendingResumeRole::Waiting(None) => had_shared = true,
                    PendingResumeRole::Waiting(Some(s)) => slots.push(*s),
                    PendingResumeRole::Started => {}
                }
            }
        }
        (had_shared, slots)
    }

    /// Remove the cached `ChunkSource` at `key` ONLY if it is still the exact same handle
    /// (`R69-P2-8`), so a late streaming read error never evicts a newly chosen replacement file
    /// or touches `pending_resume_files`.
    pub(super) fn remove_file_if_same(
        &self,
        key: &(PublicKey, [u8; 16], [u8; 32]),
        expected: &ChunkSource,
    ) -> bool {
        let mut files = self.files.borrow_mut();
        if files
            .get(key)
            .is_some_and(|current| current.is_same_handle(expected))
        {
            files.remove(key);
            true
        } else {
            false
        }
    }

    pub(super) fn take_file(&self, key: &(PublicKey, [u8; 16], [u8; 32])) -> Option<ChunkSource> {
        self.files.borrow_mut().remove(key)
    }

    pub(super) fn remove_non_waiting_files_for_id(&self, peer: &PublicKey, id: &[u8; 16]) {
        let waiting_key_hash = super::attachment_key_hash(&[]);
        self.files
            .borrow_mut()
            .retain(|(p, i, kh), _| !(p == peer && i == id && *kh != waiting_key_hash));
        self.pending_resume_files
            .borrow_mut()
            .remove(&(*peer, *id, PendingResumeRole::Started));
    }

    pub(super) fn remove_attachment_files(&self, peer: &PublicKey, id: &[u8; 16]) {
        self.files
            .borrow_mut()
            .retain(|(p, i, _), _| !(p == peer && i == id));
        self.pending_resume_files
            .borrow_mut()
            .retain(|(p, i, _), _| !(p == peer && i == id));
        // R35-P3-1: Once no local plaintext file handle remains for `(peer, id)`, it can no longer
        // auto-resume after sign-in; clear any stale `paused_for_sign_in` marker immediately.
        self.paused_for_sign_in
            .borrow_mut()
            .retain(|(p, i)| !(p == peer && i == id));
    }

    pub(super) fn remove_peer_files(&self, peer: &PublicKey) {
        self.files.borrow_mut().retain(|(p, _, _), _| p != peer);
        self.pending_resume_files
            .borrow_mut()
            .retain(|(p, _, _), _| p != peer);
        self.paused_for_sign_in
            .borrow_mut()
            .retain(|(p, _)| p != peer);
    }

    pub(super) fn is_running(&self, id: &[u8; 16]) -> bool {
        self.running.borrow().contains(id)
    }

    #[cfg(test)]
    pub(super) fn snapshot_running(&self) -> HashSet<[u8; 16]> {
        self.running.borrow().clone()
    }

    pub(super) fn start_running(&self, id: [u8; 16]) -> bool {
        self.running.borrow_mut().insert(id)
    }

    pub(super) fn stop_running(&self, id: &[u8; 16]) {
        self.running.borrow_mut().remove(id);
        // R64-P1-4: Once no task is running `id`, reap any zero-refcount waiting-slot cancel
        // markers left behind while a sibling upload for `id` kept `is_running(id)` true.
        self.cancelled_waiting_slots
            .borrow_mut()
            .retain(|(_, _, _, i), count| !(i == id && *count == 0));
    }

    pub(super) fn is_cancelled(&self, id: &[u8; 16]) -> bool {
        self.cancelled.borrow().contains(id)
            || self.non_waiting_cancelled.borrow().contains(id)
            || self.confirmed_deleted_ids.borrow().contains(id)
    }

    pub(super) fn cancelled_handle(&self) -> Rc<RefCell<HashSet<[u8; 16]>>> {
        self.cancelled.clone()
    }

    pub(super) fn server_completed_handle(&self) -> ServerCompletedHandle {
        self.server_completed.clone()
    }

    pub(super) fn paused_for_sign_in_handle(&self) -> PausedForSignInHandle {
        self.paused_for_sign_in.clone()
    }

    pub(super) fn is_cancelled_for_peer(&self, peer: &PublicKey, id: &[u8; 16]) -> bool {
        self.is_cancelled(id)
            || self.peer_cancelled.borrow().contains(&(*peer, *id))
            || self
                .peer_non_waiting_cancelled
                .borrow()
                .contains(&(*peer, *id))
    }

    /// Whether a client-local `UPLOAD_STATE_WAITING` placeholder upload for `(peer, id)` was
    /// explicitly cancelled (`R66-P1-2`). Ignores `confirmed_deleted_ids`, `non_waiting_cancelled`,
    /// and `peer_non_waiting_cancelled` so cancelling or confirming relay deletion of a
    /// server-allocated blob sharing `id` NEVER cancels a surviving waiting upload (which will
    /// allocate a fresh server ID upon promotion).
    pub(super) fn is_waiting_cancelled_for_peer(&self, peer: &PublicKey, id: &[u8; 16]) -> bool {
        self.cancelled.borrow().contains(id) || self.peer_cancelled.borrow().contains(&(*peer, *id))
    }

    #[cfg(test)]
    pub(super) fn is_peer_non_waiting_cancelled(&self, peer: &PublicKey, id: &[u8; 16]) -> bool {
        self.peer_non_waiting_cancelled
            .borrow()
            .contains(&(*peer, *id))
    }

    /// Only an explicit queued non-waiting request authorizes cancellation settlement.
    /// A passive 404 or a confirmed deletion can independently stop an upload runner.
    pub(super) fn has_non_waiting_cancel_for_peer(&self, peer: &PublicKey, id: &[u8; 16]) -> bool {
        self.has_non_waiting_pending_cancel(peer, id)
    }

    pub(super) fn mark_peer_non_waiting_cancelled(&self, peer: PublicKey, id: [u8; 16]) {
        self.peer_non_waiting_cancelled
            .borrow_mut()
            .insert((peer, id));
        self.paused_for_sign_in
            .borrow_mut()
            .retain(|(p, i)| !(p == &peer && i == &id));
        self.pending_resume_files
            .borrow_mut()
            .remove(&(peer, id, PendingResumeRole::Started));
    }

    fn mark_peer_cancelled_preserving_files(&self, peer: PublicKey, id: [u8; 16]) {
        self.peer_cancelled.borrow_mut().insert((peer, id));
        self.provisional_peer_cancelled
            .borrow_mut()
            .remove(&(peer, id));
        self.paused_for_sign_in
            .borrow_mut()
            .retain(|(p, i)| !(p == &peer && i == &id));
        self.refused_waiting_uploads
            .borrow_mut()
            .retain(|(p, i)| !(p == &peer && i == &id));
    }

    fn mark_peer_cancelled_provisional(&self, peer: PublicKey, id: [u8; 16]) {
        if self.peer_cancelled.borrow_mut().insert((peer, id)) {
            self.provisional_peer_cancelled
                .borrow_mut()
                .insert((peer, id));
        }
        self.paused_for_sign_in
            .borrow_mut()
            .retain(|(p, i)| !(p == &peer && i == &id));
    }

    pub(super) fn is_peer_cancelled_provisional_only(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
    ) -> bool {
        self.provisional_peer_cancelled
            .borrow()
            .contains(&(*peer, *id))
    }

    pub(super) fn mark_peer_cancelled(&self, peer: PublicKey, id: [u8; 16]) {
        self.mark_peer_cancelled_preserving_files(peer, id);
        self.pending_resume_files
            .borrow_mut()
            .retain(|(p, i, _), _| !(p == &peer && i == &id));
    }

    pub(super) fn clear_peer_cancelled(&self, peer: &PublicKey, id: &[u8; 16]) {
        self.peer_cancelled.borrow_mut().remove(&(*peer, *id));
        self.provisional_peer_cancelled
            .borrow_mut()
            .remove(&(*peer, *id));
    }

    pub(super) fn begin_waiting_slot_cancel_for_gen(
        &self,
        peer: PublicKey,
        conversation_gen: Option<u64>,
        history_index: u64,
        id: [u8; 16],
    ) {
        let mut map = self.cancelled_waiting_slots.borrow_mut();
        *map.entry((peer, conversation_gen, history_index, id))
            .or_default() += 1;
    }

    pub(super) fn end_waiting_slot_cancel_for_gen(
        &self,
        peer: &PublicKey,
        conversation_gen: Option<u64>,
        history_index: u64,
        id: &[u8; 16],
    ) {
        let key = (*peer, conversation_gen, history_index, *id);
        let mut map = self.cancelled_waiting_slots.borrow_mut();
        if let Some(count) = map.get_mut(&key) {
            *count = count.saturating_sub(1);
            if *count == 0 && !self.is_running(id) {
                map.remove(&key);
            }
        }
    }

    pub(super) fn finish_waiting_starter(&self, peer: &PublicKey, id: &[u8; 16]) {
        self.cancelled_waiting_slots
            .borrow_mut()
            .retain(|(p, _, _, i), count| !(p == peer && i == id && *count == 0));
    }

    pub(super) fn is_waiting_slot_cancelling_for_gen(
        &self,
        peer: &PublicKey,
        conversation_gen: u64,
        history_index: u64,
        id: &[u8; 16],
    ) -> bool {
        let slots = self.cancelled_waiting_slots.borrow();
        slots.contains_key(&(*peer, Some(conversation_gen), history_index, *id))
            || slots.contains_key(&(*peer, None, history_index, *id))
            || self.is_held_slot_cancelling_for_gen(peer, conversation_gen, history_index)
    }

    pub(super) fn begin_held_slot_cancel_for_gen(
        &self,
        peer: PublicKey,
        conversation_gen: Option<u64>,
        history_index: u64,
    ) {
        let mut map = self.cancelled_held_slots.borrow_mut();
        *map.entry((peer, conversation_gen, history_index))
            .or_default() += 1;
    }

    pub(super) fn end_held_slot_cancel_for_gen(
        &self,
        peer: &PublicKey,
        conversation_gen: Option<u64>,
        history_index: u64,
    ) {
        let key = (*peer, conversation_gen, history_index);
        let mut map = self.cancelled_held_slots.borrow_mut();
        if let Some(count) = map.get_mut(&key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&key);
            }
        }
    }

    pub(super) fn is_held_slot_cancelling_for_gen(
        &self,
        peer: &PublicKey,
        conversation_gen: u64,
        history_index: u64,
    ) -> bool {
        let slots = self.cancelled_held_slots.borrow();
        slots.contains_key(&(*peer, Some(conversation_gen), history_index))
            || slots.contains_key(&(*peer, None, history_index))
    }

    pub(super) fn begin_started_cancel_for_gen(
        &self,
        peer: PublicKey,
        conversation_gen: Option<u64>,
        id: [u8; 16],
    ) {
        let mut map = self.active_started_cancels.borrow_mut();
        *map.entry((peer, conversation_gen, id)).or_default() += 1;
    }

    pub(super) fn end_started_cancel_for_gen(
        &self,
        peer: &PublicKey,
        conversation_gen: Option<u64>,
        id: &[u8; 16],
    ) {
        let key = (*peer, conversation_gen, *id);
        let mut map = self.active_started_cancels.borrow_mut();
        if let Some(count) = map.get_mut(&key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&key);
            }
        }
    }

    pub(super) fn has_active_started_cancel_for_id(
        &self,
        id: &[u8; 16],
        matches_peer_gen: impl Fn(&PublicKey, Option<u64>) -> bool,
    ) -> bool {
        self.active_started_cancels
            .borrow()
            .iter()
            .any(|((p, g, i), &count)| count > 0 && i == id && matches_peer_gen(p, *g))
    }

    pub(super) fn is_started_cancelling_for_gen(
        &self,
        peer: &PublicKey,
        conversation_gen: u64,
        id: &[u8; 16],
    ) -> bool {
        let map = self.active_started_cancels.borrow();
        map.get(&(*peer, Some(conversation_gen), *id))
            .copied()
            .unwrap_or(0)
            > 0
            || map.get(&(*peer, None, *id)).copied().unwrap_or(0) > 0
    }

    pub(super) fn active_started_cancels_for_peer(
        &self,
        peer: &PublicKey,
        conversation_gen: Option<u64>,
    ) -> Vec<[u8; 16]> {
        self.active_started_cancels
            .borrow()
            .iter()
            .filter_map(|((p, g, id), &count)| {
                (count > 0
                    && p == peer
                    && (g.is_none() || (conversation_gen.is_some() && *g == conversation_gen)))
                    .then_some(*id)
            })
            .collect()
    }

    pub(super) fn has_any_waiting_slot_cancelling_for_gen(
        &self,
        peer: &PublicKey,
        conversation_gen: u64,
        id: &[u8; 16],
    ) -> bool {
        self.cancelled_waiting_slots
            .borrow()
            .keys()
            .any(|(p, g, _, i)| p == peer && i == id && g.is_none_or(|g| g == conversation_gen))
    }

    #[cfg(test)]
    pub(super) fn begin_waiting_slot_cancel(
        &self,
        peer: PublicKey,
        history_index: u64,
        id: [u8; 16],
    ) {
        self.begin_waiting_slot_cancel_for_gen(peer, None, history_index, id);
    }

    #[cfg(test)]
    pub(super) fn end_waiting_slot_cancel(
        &self,
        peer: &PublicKey,
        history_index: u64,
        id: &[u8; 16],
    ) {
        self.end_waiting_slot_cancel_for_gen(peer, None, history_index, id);
    }

    #[cfg(test)]
    pub(super) fn is_waiting_slot_cancelled(
        &self,
        peer: &PublicKey,
        history_index: u64,
        id: &[u8; 16],
    ) -> bool {
        self.cancelled_waiting_slots
            .borrow()
            .keys()
            .any(|(p, _, idx, i)| p == peer && i == id && *idx == history_index)
    }

    #[cfg(test)]
    pub(super) fn has_any_waiting_slot_cancelled(&self, peer: &PublicKey, id: &[u8; 16]) -> bool {
        self.cancelled_waiting_slots
            .borrow()
            .keys()
            .any(|(p, _, _, i)| p == peer && i == id)
    }

    #[cfg(test)]
    pub(super) fn mark_cancelled(&self, id: [u8; 16]) {
        self.cancelled.borrow_mut().insert(id);
        self.paused_for_sign_in
            .borrow_mut()
            .retain(|(_, i)| i != &id);
        self.refused_waiting_uploads
            .borrow_mut()
            .retain(|(_, i)| i != &id);
        self.pending_resume_files
            .borrow_mut()
            .retain(|(_, i, _), _| i != &id);
    }

    /// Globally cancel every non-waiting (started/server-blob) upload sharing `id` across all
    /// peers without affecting client-local `UPLOAD_STATE_WAITING` placeholders (`R66-P1-2`,
    /// `R68-P1-6`).
    pub(super) fn mark_non_waiting_cancelled(&self, id: [u8; 16]) {
        self.non_waiting_cancelled.borrow_mut().insert(id);
        self.paused_for_sign_in
            .borrow_mut()
            .retain(|(_, i)| i != &id);
        self.pending_resume_files
            .borrow_mut()
            .retain(|(_, i, role), _| !(i == &id && matches!(role, PendingResumeRole::Started)));
    }

    pub(super) fn insert_pending_cancel_rollback(
        &self,
        key: (PublicKey, u64),
        rollback: PendingCancelRollback,
    ) {
        self.pending_cancel_rollbacks
            .borrow_mut()
            .insert(key, rollback);
    }

    pub(super) fn get_pending_cancel_rollback(
        &self,
        peer: &PublicKey,
        history_index: u64,
    ) -> Option<PendingCancelRollback> {
        self.pending_cancel_rollbacks
            .borrow()
            .get(&(*peer, history_index))
            .cloned()
    }

    pub(super) fn remove_pending_cancel_rollback(&self, peer: &PublicKey, history_index: u64) {
        self.pending_cancel_rollbacks
            .borrow_mut()
            .remove(&(*peer, history_index));
    }

    pub(super) fn remove_peer_cancel_rollbacks(&self, peer: &PublicKey) {
        self.pending_cancel_rollbacks
            .borrow_mut()
            .retain(|(p, _), _| p != peer);
    }

    pub(super) fn has_started_cancel_rollback(&self, peer: &PublicKey, id: &[u8; 16]) -> bool {
        self.pending_cancel_rollbacks
            .borrow()
            .iter()
            .any(|((p, _), rollback)| {
                p == peer
                    && rollback.pending.id.as_slice() == id
                    && rollback.pending.has_started_state()
            })
    }

    pub(super) fn pending_cancel_rollbacks_for_peer(
        &self,
        peer: &PublicKey,
    ) -> Vec<PendingCancelRollback> {
        self.pending_cancel_rollbacks
            .borrow()
            .iter()
            .filter(|((p, _), _)| p == peer)
            .map(|(_, rb)| rb.clone())
            .collect()
    }

    pub(super) fn find_pending_cancel_rollback_by_upload_id(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
    ) -> Option<(u64, PendingCancelRollback)> {
        self.find_pending_cancel_rollback_by_upload_id_for_slot(peer, id, None)
    }

    /// Look up a `PendingCancelRollback` matching `(peer, id)`, restricting matches to
    /// `explicit_waiting_idx` (`rb.waiting_history_index.unwrap_or(promoted_idx) == widx`) when a
    /// specific waiting card slot is targeted (`R72-P2-2`).
    pub(super) fn find_pending_cancel_rollback_by_upload_id_for_slot(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
        explicit_waiting_idx: Option<u64>,
    ) -> Option<(u64, PendingCancelRollback)> {
        self.pending_cancel_rollbacks
            .borrow()
            .iter()
            .find(|((p, idx), rb)| {
                p == peer
                    && (rb.waiting_id.as_ref() == Some(id)
                        || rb.pending.id.as_slice() == id.as_slice())
                    && explicit_waiting_idx
                        .is_none_or(|widx| rb.waiting_history_index.unwrap_or(*idx) == widx)
            })
            .map(|((_, idx), rb)| (*idx, rb.clone()))
    }

    fn next_cancel_revision(&self) -> u64 {
        let revision = self.next_cancel_revision.get().wrapping_add(1);
        self.next_cancel_revision.set(revision);
        revision
    }

    pub(super) fn insert_pending_cancel(&self, peer: PublicKey, id: [u8; 16]) {
        self.insert_pending_cancel_with_role(peer, id, false, false);
    }

    pub(super) fn insert_pending_cancel_non_waiting(&self, peer: PublicKey, id: [u8; 16]) {
        self.insert_pending_cancel_with_role(peer, id, false, true);
    }

    pub(super) fn insert_pending_cancel_with_file(
        &self,
        peer: PublicKey,
        id: [u8; 16],
        had_file: bool,
    ) {
        self.insert_pending_cancel_waiting_with_slots(peer, id, had_file, &[]);
    }

    pub(super) fn insert_pending_cancel_with_role(
        &self,
        peer: PublicKey,
        id: [u8; 16],
        had_file: bool,
        non_waiting_only: bool,
    ) {
        self.insert_pending_cancel_with_role_and_slots(peer, id, had_file, &[], non_waiting_only);
    }

    /// Slot-scoped variant of [`Self::insert_pending_cancel_with_role`] (`R72-P2-3`): records
    /// shared waiting file evidence separately from per-slot `PendingResumeRole::Waiting(Some(s))`
    /// indices so one slot's file can never win another slot's tie-break.
    pub(super) fn insert_pending_cancel_with_role_and_slots(
        &self,
        peer: PublicKey,
        id: [u8; 16],
        had_shared_file: bool,
        had_file_slots: &[u64],
        non_waiting_only: bool,
    ) {
        let mut map = self.pending_cancellations.borrow_mut();
        let entry = map.entry((peer, id)).or_default();
        let revision = self.next_cancel_revision();
        entry.non_waiting_revision = revision;
        entry.non_waiting = true;
        if !non_waiting_only {
            entry.queue_waiting(revision, had_shared_file, had_file_slots);
        }
    }

    pub(super) fn insert_pending_cancel_waiting(&self, peer: PublicKey, id: [u8; 16]) {
        self.insert_pending_cancel_waiting_with_slots(peer, id, false, &[]);
    }

    pub(super) fn insert_pending_cancel_waiting_with_slots(
        &self,
        peer: PublicKey,
        id: [u8; 16],
        had_shared_file: bool,
        had_file_slots: &[u64],
    ) {
        let mut map = self.pending_cancellations.borrow_mut();
        let entry = map.entry((peer, id)).or_default();
        entry.queue_waiting(self.next_cancel_revision(), had_shared_file, had_file_slots);
    }

    pub(super) fn insert_unclassified_untyped_cancel(
        &self,
        peer: PublicKey,
        id: [u8; 16],
        shared_file: bool,
        file_slots: &[u64],
    ) {
        self.mark_peer_cancelled_provisional(peer, id);
        let mut map = self.pending_cancellations.borrow_mut();
        let entry = map.entry((peer, id)).or_default();
        if entry.unclassified_untyped {
            entry.unclassified_waiters = entry.unclassified_waiters.saturating_add(1);
            entry.had_shared_file |= shared_file;
            entry.had_file_slots.extend(file_slots.iter().copied());
            return;
        }
        let revision = self.next_cancel_revision();
        if !entry.waiting {
            entry.waiting = true;
            entry.provisional_waiting = true;
            entry.waiting_revision = revision;
        } else if entry.provisional_waiting {
            entry.waiting_revision = revision;
        }
        entry.had_shared_file |= shared_file;
        entry.had_file_slots.extend(file_slots.iter().copied());
        entry.unclassified_revision = revision;
        entry.unclassified_untyped = true;
        entry.unclassified_waiters = 1;
        entry.classified_from_unclassified = None;
        entry.classified_released_waiters = 0;
    }

    /// Release one coalesced caller from an active `unclassified_untyped` entry matching
    /// `expected_rev` (`R77-P1-2`, `R79-P2-4`). Returns `true` when this caller was the last
    /// remaining waiter on `expected_rev` (and therefore owns rolling back the provisional entry).
    pub(super) fn release_unclassified_untyped_waiter(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
        expected_rev: u64,
    ) -> bool {
        let mut map = self.pending_cancellations.borrow_mut();
        let Some(entry) = map.get_mut(&(*peer, *id)) else {
            return false;
        };
        if entry.unclassified_untyped && entry.unclassified_revision == expected_rev {
            entry.unclassified_waiters = entry.unclassified_waiters.saturating_sub(1);
            return entry.unclassified_waiters == 0;
        }
        if entry
            .classified_from_unclassified
            .is_some_and(|(rev, _)| rev == expected_rev)
        {
            entry.classified_released_waiters = entry.classified_released_waiters.saturating_add(1);
        }
        false
    }

    pub(super) fn has_unclassified_untyped_cancel(&self, peer: &PublicKey, id: &[u8; 16]) -> bool {
        self.unclassified_cancel_revision(peer, id).is_some()
    }

    pub(super) fn has_any_unclassified_untyped_cancel(&self, id: &[u8; 16]) -> bool {
        self.pending_cancellations
            .borrow()
            .iter()
            .any(|((_, i), e)| i == id && e.unclassified_untyped)
    }

    pub(super) fn unclassified_cancel_revision(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
    ) -> Option<u64> {
        self.pending_cancellations
            .borrow()
            .get(&(*peer, *id))
            .filter(|e| e.unclassified_untyped)
            .map(|e| e.unclassified_revision)
    }

    pub(super) fn classify_untyped_cancel(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
        non_waiting: bool,
    ) {
        if let Some(entry) = self
            .pending_cancellations
            .borrow_mut()
            .get_mut(&(*peer, *id))
            && entry.unclassified_untyped
        {
            let rev = entry.unclassified_revision;
            entry.unclassified_untyped = false;
            entry.unclassified_revision = 0;
            entry.unclassified_waiters = 0;
            entry.classified_from_unclassified = Some((rev, non_waiting));
            entry.classified_released_waiters = 0;
            if non_waiting {
                if !entry.non_waiting {
                    entry.non_waiting = true;
                    entry.non_waiting_revision = self.next_cancel_revision();
                }
            } else if entry.waiting {
                entry.provisional_waiting = false;
                self.provisional_peer_cancelled
                    .borrow_mut()
                    .remove(&(*peer, *id));
            }
        }
    }

    pub(super) fn clear_unclassified_untyped_keep_confirmed(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
    ) {
        let mut map = self.pending_cancellations.borrow_mut();
        if let Some(entry) = map.get_mut(&(*peer, *id)) {
            entry.unclassified_untyped = false;
            entry.unclassified_revision = 0;
            entry.unclassified_waiters = 0;
            entry.classified_released_waiters = 0;
            if !entry.waiting && !entry.non_waiting {
                map.remove(&(*peer, *id));
            }
        }
        drop(map);
        if self
            .provisional_peer_cancelled
            .borrow_mut()
            .remove(&(*peer, *id))
        {
            self.peer_cancelled.borrow_mut().remove(&(*peer, *id));
        }
    }

    pub(super) fn record_unclassified_redirect(
        &self,
        peer: PublicKey,
        alias_id: [u8; 16],
        rev: u64,
        target_id: [u8; 16],
        target_non_waiting: bool,
    ) {
        self.unclassified_redirects
            .borrow_mut()
            .insert((peer, alias_id, rev), (target_id, target_non_waiting));
    }

    pub(super) fn unclassified_redirect(
        &self,
        peer: &PublicKey,
        alias_id: &[u8; 16],
        rev: u64,
    ) -> Option<([u8; 16], bool)> {
        self.unclassified_redirects
            .borrow()
            .get(&(*peer, *alias_id, rev))
            .copied()
    }

    pub(super) fn classified_from_unclassified_revision(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
    ) -> Option<u64> {
        self.pending_cancellations
            .borrow()
            .get(&(*peer, *id))
            .and_then(|e| e.classified_from_unclassified.map(|(rev, _)| rev))
    }

    pub(super) fn unclassified_cancel_waiters(&self, peer: &PublicKey, id: &[u8; 16]) -> usize {
        self.pending_cancellations
            .borrow()
            .get(&(*peer, *id))
            .filter(|e| e.unclassified_untyped)
            .map_or(0, |e| e.unclassified_waiters)
    }

    pub(super) fn snapshot_cancel_state(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
    ) -> PendingCancelSnapshot {
        PendingCancelSnapshot {
            entry: self
                .pending_cancellations
                .borrow()
                .get(&(*peer, *id))
                .cloned(),
            peer_cancelled: self.peer_cancelled.borrow().contains(&(*peer, *id)),
            provisional_peer_cancelled: self
                .provisional_peer_cancelled
                .borrow()
                .contains(&(*peer, *id)),
            peer_non_waiting_cancelled: self
                .peer_non_waiting_cancelled
                .borrow()
                .contains(&(*peer, *id)),
            post_waiting_revision: None,
            post_non_waiting_revision: None,
            post_unclassified_revision: None,
            post_unclassified_waiters: 0,
        }
    }

    pub(super) fn mark_snapshot_post_classification(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
        snapshot: &mut PendingCancelSnapshot,
    ) {
        snapshot.post_waiting_revision = self.waiting_cancel_revision(peer, id);
        snapshot.post_non_waiting_revision = self.non_waiting_cancel_revision(peer, id);
        snapshot.post_unclassified_revision = self.unclassified_cancel_revision(peer, id);
        snapshot.post_unclassified_waiters = self.unclassified_cancel_waiters(peer, id);
    }

    pub(super) fn restore_cancel_state_if_unchanged(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
        snapshot: PendingCancelSnapshot,
    ) {
        if self.waiting_cancel_revision(peer, id) != snapshot.post_waiting_revision
            || self.non_waiting_cancel_revision(peer, id) != snapshot.post_non_waiting_revision
            || self.unclassified_cancel_revision(peer, id) != snapshot.post_unclassified_revision
            || self.unclassified_cancel_waiters(peer, id) != snapshot.post_unclassified_waiters
        {
            return;
        }
        let mut map = self.pending_cancellations.borrow_mut();
        let snapshot_rev = snapshot
            .entry
            .as_ref()
            .filter(|e| e.unclassified_untyped)
            .map(|e| e.unclassified_revision);
        let released = map
            .get(&(*peer, *id))
            .filter(|e| {
                e.classified_from_unclassified
                    .is_some_and(|(rev, _)| Some(rev) == snapshot_rev)
            })
            .map_or(0, |e| e.classified_released_waiters);
        match snapshot.entry {
            Some(mut entry) => {
                if entry.unclassified_untyped && released > 0 {
                    entry.unclassified_waiters =
                        entry.unclassified_waiters.saturating_sub(released);
                }
                map.insert((*peer, *id), entry);
            }
            None => {
                map.remove(&(*peer, *id));
            }
        }
        drop(map);
        if snapshot.peer_cancelled {
            self.peer_cancelled.borrow_mut().insert((*peer, *id));
        } else {
            self.peer_cancelled.borrow_mut().remove(&(*peer, *id));
        }
        if snapshot.provisional_peer_cancelled {
            self.provisional_peer_cancelled
                .borrow_mut()
                .insert((*peer, *id));
        } else {
            self.provisional_peer_cancelled
                .borrow_mut()
                .remove(&(*peer, *id));
        }
        if snapshot.peer_non_waiting_cancelled {
            self.peer_non_waiting_cancelled
                .borrow_mut()
                .insert((*peer, *id));
        } else {
            self.peer_non_waiting_cancelled
                .borrow_mut()
                .remove(&(*peer, *id));
        }
    }

    pub(super) fn waiting_cancel_revision(&self, peer: &PublicKey, id: &[u8; 16]) -> Option<u64> {
        self.pending_cancellations
            .borrow()
            .get(&(*peer, *id))
            .filter(|e| e.waiting)
            .map(|e| e.waiting_revision)
    }

    pub(super) fn non_waiting_cancel_revision(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
    ) -> Option<u64> {
        self.pending_cancellations
            .borrow()
            .get(&(*peer, *id))
            .filter(|e| e.non_waiting)
            .map(|e| e.non_waiting_revision)
    }

    pub(super) fn downgrade_pending_cancel_to_waiting_only(&self, peer: &PublicKey, id: &[u8; 16]) {
        if let Some(entry) = self
            .pending_cancellations
            .borrow_mut()
            .get_mut(&(*peer, *id))
            && entry.waiting
        {
            entry.non_waiting = false;
        }
    }

    pub(super) fn downgrade_pending_cancel_to_non_waiting_only(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
    ) {
        self.classify_untyped_cancel(peer, id, true);
        self.remove_waiting_pending_cancel(peer, id);
    }

    pub(super) fn is_pending_cancel_waiting_only(&self, peer: &PublicKey, id: &[u8; 16]) -> bool {
        self.pending_cancellations
            .borrow()
            .get(&(*peer, *id))
            .is_some_and(|e| e.waiting && !e.non_waiting && !e.unclassified_untyped)
    }

    pub(super) fn is_pending_cancel_non_waiting_only(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
    ) -> bool {
        self.pending_cancellations
            .borrow()
            .get(&(*peer, *id))
            .is_some_and(|e| e.non_waiting && !e.waiting)
    }

    /// Whether ANY non-waiting pending cancellation exists for `(peer, id)` — either
    /// `non_waiting_only` or combined waiting + non-waiting (`R72-P2-5`).
    pub(super) fn has_non_waiting_pending_cancel(&self, peer: &PublicKey, id: &[u8; 16]) -> bool {
        self.pending_cancellations
            .borrow()
            .get(&(*peer, *id))
            .is_some_and(|e| e.non_waiting)
    }

    pub(super) fn has_any_non_waiting_pending_cancel(&self, id: &[u8; 16]) -> bool {
        self.pending_cancellations
            .borrow()
            .iter()
            .any(|((_, i), e)| i == id && e.non_waiting)
    }

    pub(super) fn has_waiting_pending_cancel(&self, peer: &PublicKey, id: &[u8; 16]) -> bool {
        self.pending_cancellations
            .borrow()
            .get(&(*peer, *id))
            .is_some_and(|e| e.waiting)
    }

    pub(super) fn has_confirmed_waiting_pending_cancel(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
    ) -> bool {
        self.pending_cancellations
            .borrow()
            .get(&(*peer, *id))
            .is_some_and(|e| e.waiting && !e.provisional_waiting)
    }

    pub(super) fn is_provisional_waiting_pending_cancel(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
    ) -> bool {
        self.pending_cancellations
            .borrow()
            .get(&(*peer, *id))
            .is_some_and(|e| e.waiting && e.provisional_waiting)
    }

    #[cfg(test)]
    pub(super) fn pending_cancel_had_file(&self, peer: &PublicKey, id: &[u8; 16]) -> bool {
        self.pending_cancellations
            .borrow()
            .get(&(*peer, *id))
            .is_some_and(|e| e.had_shared_file || !e.had_file_slots.is_empty())
    }

    #[cfg(test)]
    pub(super) fn has_file_or_pending_cancel_file(&self, peer: &PublicKey, id: &[u8; 16]) -> bool {
        self.has_file_for_id(peer, id) || self.pending_cancel_had_file(peer, id)
    }

    /// Waiting-role-scoped variant of `has_file_or_pending_cancel_file` (`R69-P2-7`) used for
    /// legacy empty-ID waiting-slot tie-breaking so a started upload's file or non-waiting pending
    /// cancel never boosts a competing waiting placeholder sharing `id`.
    #[cfg(test)]
    pub(super) fn has_waiting_file_or_pending_cancel_file(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
    ) -> bool {
        self.has_file_for_role(peer, id, true)
            || self
                .pending_cancellations
                .borrow()
                .get(&(*peer, *id))
                .is_some_and(|e| e.waiting && (e.had_shared_file || !e.had_file_slots.is_empty()))
    }

    /// Slot-scoped variant of `has_waiting_file_or_pending_cancel_file` (`R71-P2-3`, `R72-P2-3`):
    /// counts ONLY a live waiting `File`, an untyped `PendingResumeRole::Waiting(None)`, an
    /// exact-slot `PendingResumeRole::Waiting(Some(history_index))`, or waiting-role pending
    /// cancel file evidence for shared or exact `history_index`, so a file picked for stale slot 7
    /// can never outrank slot 8's legitimate owner.
    pub(super) fn has_waiting_file_or_pending_cancel_file_for_slot(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
        history_index: u64,
    ) -> bool {
        self.has_file_for_waiting_slot(peer, id, history_index)
            || self
                .pending_cancellations
                .borrow()
                .get(&(*peer, *id))
                .is_some_and(|e| {
                    e.waiting && (e.had_shared_file || e.had_file_slots.contains(&history_index))
                })
    }

    #[cfg(test)]
    pub(super) fn remove_pending_cancel(&self, peer: &PublicKey, id: &[u8; 16]) {
        self.pending_cancellations
            .borrow_mut()
            .remove(&(*peer, *id));
        self.unclassified_redirects
            .borrow_mut()
            .retain(|(p, _, _), (target_id, _)| !(p == peer && target_id == id));
    }

    pub(super) fn remove_waiting_pending_cancel(&self, peer: &PublicKey, id: &[u8; 16]) {
        let mut map = self.pending_cancellations.borrow_mut();
        if let Some(entry) = map.get_mut(&(*peer, *id)) {
            entry.waiting = false;
            entry.provisional_waiting = false;
            entry.unclassified_untyped = false;
            entry.unclassified_revision = 0;
            entry.unclassified_waiters = 0;
            if matches!(entry.classified_from_unclassified, Some((_, false))) {
                entry.classified_from_unclassified = None;
                entry.classified_released_waiters = 0;
            }
            entry.had_shared_file = false;
            entry.had_file_slots.clear();
            if !entry.non_waiting {
                map.remove(&(*peer, *id));
            }
        }
        drop(map);
        self.unclassified_redirects
            .borrow_mut()
            .retain(|(p, _, _), (target_id, is_nw)| !(p == peer && target_id == id && !*is_nw));
    }

    pub(super) fn remove_non_waiting_pending_cancel(&self, peer: &PublicKey, id: &[u8; 16]) {
        let mut map = self.pending_cancellations.borrow_mut();
        if let Some(entry) = map.get_mut(&(*peer, *id)) {
            entry.non_waiting = false;
            if matches!(entry.classified_from_unclassified, Some((_, true))) {
                entry.classified_from_unclassified = None;
                entry.classified_released_waiters = 0;
            }
            if !entry.waiting {
                entry.unclassified_untyped = false;
                entry.unclassified_revision = 0;
                entry.unclassified_waiters = 0;
                map.remove(&(*peer, *id));
            }
        }
        drop(map);
        self.unclassified_redirects
            .borrow_mut()
            .retain(|(p, _, _), (target_id, is_nw)| !(p == peer && target_id == id && *is_nw));
    }

    pub(super) fn has_pending_cancel(&self, peer: &PublicKey, id: &[u8; 16]) -> bool {
        self.pending_cancellations
            .borrow()
            .contains_key(&(*peer, *id))
    }

    pub(super) fn remove_peer_pending_cancels(&self, peer: &PublicKey) {
        self.pending_cancellations
            .borrow_mut()
            .retain(|(p, _), _| p != peer);
        self.unclassified_redirects
            .borrow_mut()
            .retain(|(p, _, _), _| p != peer);
    }

    pub(super) fn pending_cancels_for_peer(&self, peer: &PublicKey) -> Vec<[u8; 16]> {
        self.pending_cancellations
            .borrow()
            .keys()
            .filter_map(|(p, id)| (p == peer).then_some(*id))
            .collect()
    }

    pub(super) fn pending_cancels(&self) -> Vec<(PublicKey, [u8; 16])> {
        self.pending_cancellations
            .borrow()
            .keys()
            .copied()
            .collect()
    }

    pub(super) fn mark_server_completed(&self, peer: PublicKey, id: [u8; 16]) {
        self.server_completed
            .borrow_mut()
            .entry(id)
            .or_default()
            .insert(Some(peer));
    }

    /// Record peerless global completion for `id` (`R79-P2-1`) so `is_server_completed(&id)` stays
    /// `true` for surviving cross-peer siblings or conditional tag-25 deletes without pinning a
    /// retired dead peer in `is_server_completed_for_peer`.
    pub(super) fn mark_server_completed_peerless(&self, id: [u8; 16]) {
        self.server_completed
            .borrow_mut()
            .entry(id)
            .or_default()
            .insert(None);
    }

    pub(super) fn is_server_completed(&self, id: &[u8; 16]) -> bool {
        self.server_completed
            .borrow()
            .get(id)
            .is_some_and(|peers| !peers.is_empty())
    }

    pub(super) fn is_server_completed_for_peer(&self, peer: &PublicKey, id: &[u8; 16]) -> bool {
        self.server_completed
            .borrow()
            .get(id)
            .is_some_and(|peers| peers.contains(&Some(*peer)))
    }

    pub(super) fn has_peerless_server_completed(&self, id: &[u8; 16]) -> bool {
        self.server_completed
            .borrow()
            .get(id)
            .is_some_and(|peers| peers.contains(&None))
    }

    pub(super) fn has_detached_server_delete(&self, id: &[u8; 16]) -> bool {
        self.detached_server_deletes.borrow().contains_key(id)
    }

    pub(super) fn has_conditional_detached_server_delete(&self, id: &[u8; 16]) -> bool {
        self.detached_server_deletes
            .borrow()
            .get(id)
            .is_some_and(|j| j.kind.is_conditional())
            || self
                .in_flight_detached_server_deletes
                .borrow()
                .get(id)
                .is_some_and(|j| j.only_if_incomplete)
    }

    pub(super) fn clear_server_completed(&self, id: &[u8; 16]) {
        self.server_completed.borrow_mut().remove(id);
    }

    pub(super) fn clear_server_completed_for_peer(&self, peer: &PublicKey, id: &[u8; 16]) {
        let mut map = self.server_completed.borrow_mut();
        if let Some(peers) = map.get_mut(id) {
            peers.remove(&Some(*peer));
            if peers.is_empty() {
                map.remove(id);
            }
        }
    }

    pub(super) fn clear_peerless_server_completed(&self, id: &[u8; 16]) {
        let mut map = self.server_completed.borrow_mut();
        if let Some(peers) = map.get_mut(id) {
            peers.remove(&None);
            if peers.is_empty() {
                map.remove(id);
            }
        }
    }

    /// Retain only peers matching `keep` (and optional peerless `None` when `keep_peerless`) in
    /// `server_completed[id]`, removing the key once empty (`R56-P2-4`, `R73-P2-2`, `R79-P2-1`).
    pub(super) fn retain_server_completed_peers(
        &self,
        id: &[u8; 16],
        keep_peerless: bool,
        mut keep: impl FnMut(&PublicKey) -> bool,
    ) {
        let mut map = self.server_completed.borrow_mut();
        if let Some(peers) = map.get_mut(id) {
            peers.retain(|entry| match entry {
                Some(p) => keep(p),
                None => keep_peerless,
            });
            if peers.is_empty() {
                map.remove(id);
            }
        }
    }

    pub(super) fn server_completed_for_peer(&self, peer: &PublicKey) -> Vec<[u8; 16]> {
        self.server_completed
            .borrow()
            .iter()
            .filter_map(|(id, peers)| peers.contains(&Some(*peer)).then_some(*id))
            .collect()
    }

    pub(super) fn insert_pending_gone(
        &self,
        peer: PublicKey,
        conv_gen: u64,
        id: [u8; 16],
        clear_durable: bool,
    ) {
        let mut map = self.pending_gone.borrow_mut();
        let entry = map.entry((peer, conv_gen, id)).or_insert(false);
        *entry |= clear_durable;
    }

    pub(super) fn remove_pending_gone(&self, peer: &PublicKey, conv_gen: u64, id: &[u8; 16]) {
        self.pending_gone
            .borrow_mut()
            .remove(&(*peer, conv_gen, *id));
    }

    pub(super) fn remove_peer_pending_gone(&self, peer: &PublicKey) {
        self.pending_gone
            .borrow_mut()
            .retain(|(p, _, _), _| p != peer);
    }

    pub(super) fn pending_gone(&self) -> Vec<(PublicKey, u64, [u8; 16], bool)> {
        self.pending_gone
            .borrow()
            .iter()
            .map(|(&(p, g, id), &clear)| (p, g, id, clear))
            .collect()
    }

    pub(super) fn pending_gone_ids_for_peer(
        &self,
        peer: &PublicKey,
        conv_gen: u64,
    ) -> HashSet<[u8; 16]> {
        self.pending_gone
            .borrow()
            .keys()
            .filter_map(|(p, g, id)| (p == peer && *g == conv_gen).then_some(*id))
            .collect()
    }

    pub(super) fn set_restore_needed(&self, needed: bool) {
        if needed {
            let next = self.uploads_restore_epoch.get().wrapping_add(1);
            self.uploads_restore_epoch.set(next);
            if next == self.uploads_restore_completed.get() {
                self.uploads_restore_epoch.set(next.wrapping_add(1));
            }
        } else {
            self.uploads_restore_completed
                .set(self.uploads_restore_epoch.get());
        }
    }

    pub(super) fn restore_epoch(&self) -> u64 {
        self.uploads_restore_epoch.get()
    }

    pub(super) fn finish_restore(&self, started_epoch: u64, incomplete: bool) {
        if incomplete {
            self.set_restore_needed(true);
        } else if self.uploads_restore_epoch.get() == started_epoch {
            self.uploads_restore_completed.set(started_epoch);
        }
    }

    pub(super) fn restore_needed(&self) -> bool {
        self.uploads_restore_completed.get() != self.uploads_restore_epoch.get()
    }

    pub(super) fn waiting_uploads_wait_sign_in(&self) -> bool {
        self.waiting_uploads_wait_sign_in.get()
    }

    pub(super) fn set_waiting_uploads_wait_sign_in(&self, waits: bool) -> bool {
        self.waiting_uploads_wait_sign_in.replace(waits)
    }

    pub(super) fn mark_start_waiting_needed(&self) {
        self.start_waiting_needed.set(true);
    }

    pub(super) fn start_waiting_needed(&self) -> bool {
        self.start_waiting_needed.get()
    }

    pub(super) fn take_start_waiting_needed(&self) -> bool {
        self.start_waiting_needed.replace(false)
    }

    pub(super) fn mark_paused_for_sign_in(&self, peer: PublicKey, id: [u8; 16]) {
        if !self.is_cancelled_for_peer(&peer, &id) {
            let mut list = self.paused_for_sign_in.borrow_mut();
            if !list.contains(&(peer, id)) {
                list.push((peer, id));
            }
        }
    }

    pub(super) fn clear_paused_for_sign_in(&self, peer: &PublicKey, id: &[u8; 16]) -> bool {
        let mut list = self.paused_for_sign_in.borrow_mut();
        if let Some(pos) = list.iter().position(|(p, i)| p == peer && i == id) {
            list.remove(pos);
            true
        } else {
            false
        }
    }

    pub(super) fn is_paused_for_sign_in(&self, peer: &PublicKey, id: &[u8; 16]) -> bool {
        self.paused_for_sign_in.borrow().contains(&(*peer, *id))
    }

    pub(super) fn has_paused_for_sign_in(&self) -> bool {
        !self.paused_for_sign_in.borrow().is_empty()
    }

    /// Snapshot currently sign-in-paused uploads in deterministic insertion order without
    /// draining them, so each entry stays owned until a caller actually acquires `start_running`
    /// (`R35-P2-3`, `R35-P3-5`).
    pub(super) fn snapshot_paused_for_sign_in(&self) -> Vec<(PublicKey, [u8; 16])> {
        self.paused_for_sign_in.borrow().clone()
    }

    pub(super) fn try_begin_paused_sign_in_batch(&self) -> bool {
        !self.paused_sign_in_batch_running.replace(true)
    }

    pub(super) fn end_paused_sign_in_batch(&self) {
        self.paused_sign_in_batch_running.set(false);
    }

    pub(super) fn mark_waiting_refused(&self, peer: PublicKey, id: [u8; 16]) {
        self.refused_waiting_uploads.borrow_mut().insert((peer, id));
    }

    pub(super) fn is_waiting_refused(&self, peer: &PublicKey, id: &[u8; 16]) -> bool {
        self.refused_waiting_uploads
            .borrow()
            .contains(&(*peer, *id))
    }

    pub(super) fn clear_waiting_refused(&self, peer: &PublicKey, id: &[u8; 16]) {
        self.refused_waiting_uploads
            .borrow_mut()
            .remove(&(*peer, *id));
    }

    pub(super) fn clear_peer_upload_tracking(&self, peer: &PublicKey) {
        self.paused_for_sign_in
            .borrow_mut()
            .retain(|(p, _)| p != peer);
        self.refused_waiting_uploads
            .borrow_mut()
            .retain(|(p, _)| p != peer);
        self.cancelled_waiting_slots
            .borrow_mut()
            .retain(|(p, _, _, _), _| p != peer);
        self.cancelled_held_slots
            .borrow_mut()
            .retain(|(p, _, _), _| p != peer);
        self.active_started_cancels
            .borrow_mut()
            .retain(|(p, _, _), _| p != peer);
        self.provisional_peer_cancelled
            .borrow_mut()
            .retain(|(p, _)| p != peer);
    }

    pub(super) fn has_pending_server_delete(&self, peer: &PublicKey, id: &[u8; 16]) -> bool {
        self.pending_server_deletes
            .borrow()
            .contains_key(&(*peer, *id))
    }

    /// Take an active unconditional relay-delete job (`CancelUpload` / `CancelUploadToken` /
    /// `DeleteCompleted`) queued for `(peer, id)` so `drain_pending_cancel_locked` executes it
    /// before `cancel_upload` returns `Ok` (`R81-P1-1`).
    pub(super) fn take_unconditional_pending_server_delete(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
    ) -> Option<ServerDeleteJob> {
        let mut map = self.pending_server_deletes.borrow_mut();
        let should_take = map.get(&(*peer, *id)).is_some_and(|job| {
            !job.kind.is_conditional()
                && !matches!(
                    job.kind,
                    super::attachments::ServerDeleteKind::ForgetOnly
                        | super::attachments::ServerDeleteKind::DropLocalOnly { .. }
                        | super::attachments::ServerDeleteKind::RecheckPendingCredentials { .. }
                )
        });
        if should_take {
            map.remove(&(*peer, *id))
        } else {
            None
        }
    }

    pub(super) fn has_pending_drop_local_only(&self, peer: &PublicKey, id: &[u8; 16]) -> bool {
        self.pending_server_deletes
            .borrow()
            .get(&(*peer, *id))
            .is_some_and(|job| {
                matches!(
                    job.kind,
                    super::attachments::ServerDeleteKind::DropLocalOnly { .. }
                )
            })
    }

    pub(super) fn insert_pending_server_delete(&self, peer: PublicKey, mut job: ServerDeleteJob) {
        if self.confirmed_deleted_ids.borrow().contains(&job.id) {
            upgrade_job_for_confirmed_deleted(&mut job);
        }
        insert_pending_server_delete_into(&self.pending_server_deletes, peer, job);
    }

    pub(super) fn confirmed_deleted_ids_handle(&self) -> Rc<RefCell<HashSet<[u8; 16]>>> {
        self.confirmed_deleted_ids.clone()
    }

    pub(super) fn is_confirmed_deleted(&self, id: &[u8; 16]) -> bool {
        self.confirmed_deleted_ids.borrow().contains(id)
    }

    pub(super) fn confirmed_deleted_ids_snapshot(&self) -> HashSet<[u8; 16]> {
        self.confirmed_deleted_ids.borrow().clone()
    }

    /// Record a confirmed relay deletion (200/404) for `id` in this vault generation (`R54-P2-6`,
    /// `R54-P2-7`, `R66-P1-2`): record `id` in `confirmed_deleted_ids` (making non-waiting
    /// `is_cancelled(&id)` return `true` while keeping `is_waiting_cancelled_for_peer` unaffected
    /// for local `UPLOAD_STATE_WAITING` placeholders), clear `server_completed`, and upgrade every
    /// queued same-ID job in `pending_server_deletes`.
    pub(super) fn record_confirmed_deleted(&self, id: [u8; 16]) {
        self.confirmed_deleted_ids.borrow_mut().insert(id);
        self.paused_for_sign_in
            .borrow_mut()
            .retain(|(_, i)| i != &id);
        self.pending_resume_files
            .borrow_mut()
            .retain(|(_, i, role), _| !(i == &id && matches!(role, PendingResumeRole::Started)));
        self.clear_server_completed(&id);
        self.upgrade_pending_server_deletes_for_confirmed_deleted(&id);
    }

    pub(super) fn refused_delete_creds_handle(&self) -> RefusedDeleteCredsHandle {
        self.refused_delete_creds.clone()
    }

    pub(super) fn record_refused_delete_creds(
        &self,
        id: [u8; 16],
        keys: &[zeroize::Zeroizing<[u8; session::attachment::KEY_LENGTH]>],
        tokens: &[zeroize::Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>],
    ) {
        record_refused_delete_creds_in(&self.refused_delete_creds, id, keys, tokens);
    }

    pub(super) fn snapshot_refused_delete_creds(&self) -> RefusedDeleteCredsMap {
        self.refused_delete_creds.borrow().clone()
    }

    /// Read the currently recorded permanently `Protocol`-refused delete credentials for `id`
    /// (`R69-P2-2`), enabling O(1) per-ID live refreshes inside delete loops and foreground paths.
    pub(super) fn refused_delete_creds_for_id(&self, id: &[u8; 16]) -> RefusedDeleteCreds {
        self.refused_delete_creds
            .borrow()
            .get(id)
            .cloned()
            .unwrap_or_default()
    }

    /// Whether ANY runtime upload, cancellation, rollback, server-delete, detached-delete,
    /// confirmed-delete, refused-credential, or file state references `id` across ALL peers
    /// (`R69-P1-2`). When `exclude_waiting_owner` is `Some((peer, waiting_id))`, ignores ONLY
    /// `(peer, waiting_id)`'s own unstarted waiting-only runtime state so `start_waiting_with_mode`
    /// can safely decide whether a colliding `new_id == waiting` relay allocation is unowned by
    /// any relay-backed/deleted/cross-peer state before cancelling it.
    pub(super) fn has_any_active_or_queued_id(
        &self,
        id: &[u8; 16],
        exclude_waiting_owner: Option<(&PublicKey, &[u8; 16])>,
    ) -> bool {
        let is_excl =
            |p: &PublicKey| exclude_waiting_owner.is_some_and(|(ep, eid)| p == ep && id == eid);
        let waiting_key_hash = super::attachment_key_hash(&[]);
        self.cancelled.borrow().contains(id)
            || self.non_waiting_cancelled.borrow().contains(id)
            || self.confirmed_deleted_ids.borrow().contains(id)
            || self.active_server_deletes.borrow().contains(id)
            || self.is_server_completed(id)
            || self.refused_delete_creds.borrow().contains_key(id)
            || self.detached_server_deletes.borrow().contains_key(id)
            || self
                .in_flight_detached_server_deletes
                .borrow()
                .contains_key(id)
            || self.peer_cancelled.borrow().iter().any(|(_, i)| i == id)
            || self
                .peer_non_waiting_cancelled
                .borrow()
                .iter()
                .any(|(_, i)| i == id)
            || self
                .pending_cancellations
                .borrow()
                .iter()
                .any(|((p, i), e)| i == id && (!is_excl(p) || e.non_waiting))
            || self.pending_cancel_rollbacks.borrow().values().any(|rb| {
                rb.pending.id.as_slice() == id.as_slice() || rb.waiting_id.as_ref() == Some(id)
            })
            || self
                .pending_server_deletes
                .borrow()
                .keys()
                .any(|(_, i)| i == id)
            || self
                .in_flight_pending_server_deletes
                .borrow()
                .keys()
                .any(|(_, i)| i == id)
            || self
                .in_flight_drop_local_confirmed_ids
                .borrow()
                .iter()
                .any(|(_, i)| i == id)
            || self.pending_gone.borrow().keys().any(|(_, _, i)| i == id)
            || self
                .paused_for_sign_in
                .borrow()
                .iter()
                .any(|(_, i)| i == id)
            || self
                .refused_waiting_uploads
                .borrow()
                .iter()
                .any(|(p, i)| i == id && !is_excl(p))
            || self
                .files
                .borrow()
                .keys()
                .any(|(p, i, kh)| i == id && !(is_excl(p) && *kh == waiting_key_hash))
            || self
                .pending_resume_files
                .borrow()
                .keys()
                .any(|(p, i, role)| {
                    i == id && !(is_excl(p) && matches!(role, PendingResumeRole::Waiting(_)))
                })
            || self
                .cancelled_waiting_slots
                .borrow()
                .keys()
                .any(|(p, _, _, i)| i == id && !is_excl(p))
            || self
                .active_started_cancels
                .borrow()
                .keys()
                .any(|(_, _, i)| i == id)
    }

    /// Upgrade an already-queued `(peer, id)` job in `pending_server_deletes` once another loop in
    /// the same `sync()` pass confirms `deleted_on_server` for `id` (`R51-P3-4`), so a queued
    /// conditional `DropLocalOnly { ConditionalOnly, needs_note_gone: false, relay_deleted: false }`
    /// or relay-RPC retry is promoted to `DropLocalOnly { All, needs_note_gone: is_live_or_iso,
    /// relay_deleted: true }` before `sync()` discards its `ServerDeleteBatchReport`.
    pub(super) fn upgrade_pending_server_delete_for_confirmed_deleted(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
        is_live_or_iso: bool,
    ) -> bool {
        let mut map = self.pending_server_deletes.borrow_mut();
        let Some(job) = map.get_mut(&(*peer, *id)) else {
            return false;
        };
        match &mut job.kind {
            super::attachments::ServerDeleteKind::DropLocalOnly {
                clear_scope,
                needs_note_gone,
                relay_deleted,
                passive_404,
            } => {
                if !*relay_deleted && is_live_or_iso {
                    *needs_note_gone = true;
                }
                *clear_scope = super::attachments::DurableClearScope::All;
                *relay_deleted = true;
                *passive_404 = false;
            }
            _ => {
                job.kind = super::attachments::ServerDeleteKind::DropLocalOnly {
                    clear_scope: super::attachments::DurableClearScope::All,
                    needs_note_gone: is_live_or_iso,
                    relay_deleted: true,
                    passive_404: false,
                };
            }
        }
        true
    }

    /// Upgrade EVERY queued job in `pending_server_deletes` whose ID was confirmed deleted on the
    /// relay (`R51-P3-4`, `R52-P2-6`, `R53-P2-14`), including rowless/orphan jobs that have no
    /// durable tag-25 row, deriving `is_live_or_iso` directly from `job.target`.
    pub(super) fn upgrade_pending_server_deletes_for_confirmed_deleted(&self, id: &[u8; 16]) {
        upgrade_pending_server_deletes_in(&self.pending_server_deletes, id);
    }

    /// Batch version of [`Self::upgrade_pending_server_deletes_for_confirmed_deleted`].
    pub(super) fn upgrade_all_pending_server_deletes_for_confirmed_deleted(
        &self,
        confirmed_deleted_ids: &HashSet<[u8; 16]>,
    ) {
        if confirmed_deleted_ids.is_empty() {
            return;
        }
        for id in confirmed_deleted_ids {
            upgrade_pending_server_deletes_in(&self.pending_server_deletes, id);
        }
    }

    pub(super) fn pending_server_deletes_handle(&self) -> PendingServerDeletesHandle {
        self.pending_server_deletes.clone()
    }

    pub(super) fn in_flight_pending_server_deletes_handle(
        &self,
    ) -> InFlightPendingServerDeletesHandle {
        self.in_flight_pending_server_deletes.clone()
    }

    pub(super) fn in_flight_detached_server_deletes_handle(
        &self,
    ) -> InFlightDetachedServerDeletesHandle {
        self.in_flight_detached_server_deletes.clone()
    }

    /// Return attachment IDs of queued OR Loop-1 in-flight `DropLocalOnly { clear_scope: All,
    /// relay_deleted: true }` jobs for `peer` (`R57-P2-8`, `R58-P2-2`), so `delete_inner` commits
    /// cross-peer `deleted_attachments` tombstones atomically inside `forget_peer` instead of
    /// relying solely on a volatile retry.
    pub(super) fn peek_peer_drop_local_confirmed_ids(&self, peer: &PublicKey) -> Vec<[u8; 16]> {
        let mut out: HashSet<[u8; 16]> = self
            .pending_server_deletes
            .borrow()
            .iter()
            .filter_map(|((p, _), job)| {
                (p == peer
                    && matches!(
                        job.kind,
                        super::attachments::ServerDeleteKind::DropLocalOnly {
                            clear_scope: super::attachments::DurableClearScope::All,
                            relay_deleted: true,
                            ..
                        }
                    ))
                .then_some(job.id)
            })
            .collect();
        for (p, id) in self.in_flight_drop_local_confirmed_ids.borrow().iter() {
            if p == peer {
                out.insert(*id);
            }
        }
        // R59-P2-5 + R60-P2-2: Also include any queued or Loop-1 in-flight authorized delete owned
        // by `peer` whose ID has already been confirmed deleted so concurrent `delete_inner` writes
        // surviving peers' tombstones atomically and skips restaging stale peerless deletes.
        let confirmed = self.confirmed_deleted_ids.borrow();
        for ((p, id), job) in self.pending_server_deletes.borrow().iter() {
            if p == peer
                && confirmed.contains(id)
                && !matches!(
                    job.kind,
                    super::attachments::ServerDeleteKind::ForgetOnly
                        | super::attachments::ServerDeleteKind::RecheckPendingCredentials { .. }
                        | super::attachments::ServerDeleteKind::DropLocalOnly {
                            clear_scope: super::attachments::DurableClearScope::None,
                            ..
                        }
                )
            {
                out.insert(*id);
            }
        }
        for (p, id) in self.in_flight_pending_server_deletes.borrow().keys() {
            if p == peer && confirmed.contains(id) {
                out.insert(*id);
            }
        }
        out.into_iter().collect()
    }

    /// Promote a Loop-1 in-flight job for `(peer, id)` to confirmed-deleted local-only tracking
    /// (`R59-P2-5`), removing its stale relay-RPC snapshot so concurrent `delete_inner` sees it in
    /// `peek_peer_drop_local_confirmed_ids` and never restages it as a fresh peerless delete.
    pub(super) fn mark_in_flight_drop_local_confirmed(&self, peer: PublicKey, id: [u8; 16]) {
        self.in_flight_pending_server_deletes
            .borrow_mut()
            .remove(&(peer, id));
        self.in_flight_drop_local_confirmed_ids
            .borrow_mut()
            .insert((peer, id));
    }

    /// Snapshot credentials, `history_index`, and conditional flag of every relay-RPC
    /// `pending_server_deletes` AND currently drained Loop-1 `in_flight_pending_server_deletes`
    /// job for `peer` WITHOUT removing them (so `delete_inner` can pre-resolve fallback keys and
    /// persist them atomically into peerless tag-25 rows inside `forget_peer` while preserving
    /// them on `forget_peer` rollback, `R49-P2-1`, `R50-P2-2`, `R50-P2-3`).
    pub(super) fn peek_peer_pending_server_deletes(
        &self,
        peer: &PublicKey,
    ) -> Vec<PeekedPeerServerDelete> {
        let mut by_id: HashMap<[u8; 16], PeekedPeerServerDelete> = HashMap::new();
        let mut merge_entry = |entry: PeekedPeerServerDelete| {
            if let Some(existing) = by_id.get_mut(&entry.id) {
                existing.history_index = existing.history_index.or(entry.history_index);
                existing.only_if_incomplete &= entry.only_if_incomplete;
                for k in entry.keys {
                    super::attachments::push_unique_delete_key(&mut existing.keys, k);
                }
                for tok in entry.tokens {
                    super::attachments::push_unique_upload_token(&mut existing.tokens, tok);
                }
                for rk in entry.rejected_keys {
                    super::attachments::push_unique_delete_key(&mut existing.rejected_keys, rk);
                }
                for rt in entry.rejected_tokens {
                    super::attachments::push_unique_upload_token(&mut existing.rejected_tokens, rt);
                }
            } else {
                by_id.insert(entry.id, entry);
            }
        };
        for ((p, _), job) in self.pending_server_deletes.borrow().iter() {
            if p == peer
                && let Some(snap) = extract_peeked_server_delete(job)
            {
                merge_entry(snap);
            }
        }
        for ((p, _), snap) in self.in_flight_pending_server_deletes.borrow().iter() {
            if p == peer {
                merge_entry(snap.clone());
            }
        }
        by_id.into_values().collect()
    }

    pub(super) fn take_pending_server_deletes(&self) -> Vec<(PublicKey, ServerDeleteJob)> {
        self.pending_server_deletes
            .borrow_mut()
            .drain()
            .map(|((peer, _), job)| (peer, job))
            .collect()
    }

    /// Record every relay-RPC job (and confirmed `DropLocalOnly { clear_scope: All, relay_deleted:
    /// true }` job, `R58-P2-2`) in `batch` into in-flight tracking (`R50-P2-2`, `R55-P2-12`) so
    /// concurrent `delete_inner` observes post-normalization unconditional intent, pooled sibling
    /// credentials, and confirmed local-only cleanup IDs while Loop 1 awaits earlier RPCs.
    pub(super) fn record_in_flight_pending_server_deletes(
        &self,
        batch: &[(PublicKey, ServerDeleteJob)],
    ) {
        let mut in_flight = self.in_flight_pending_server_deletes.borrow_mut();
        let mut in_flight_drop_local = self.in_flight_drop_local_confirmed_ids.borrow_mut();
        for (peer, job) in batch {
            if matches!(
                job.kind,
                super::attachments::ServerDeleteKind::DropLocalOnly {
                    clear_scope: super::attachments::DurableClearScope::All,
                    relay_deleted: true,
                    ..
                }
            ) {
                in_flight_drop_local.insert((*peer, job.id));
            }
            if let Some(snap) = extract_peeked_server_delete(job) {
                if let Some(existing) = in_flight.get_mut(&(*peer, snap.id)) {
                    existing.history_index = existing.history_index.or(snap.history_index);
                    existing.only_if_incomplete &= snap.only_if_incomplete;
                    for k in snap.keys {
                        super::attachments::push_unique_delete_key(&mut existing.keys, k);
                    }
                    for tok in snap.tokens {
                        super::attachments::push_unique_upload_token(&mut existing.tokens, tok);
                    }
                    for rk in snap.rejected_keys {
                        super::attachments::push_unique_delete_key(&mut existing.rejected_keys, rk);
                    }
                    for rt in snap.rejected_tokens {
                        super::attachments::push_unique_upload_token(
                            &mut existing.rejected_tokens,
                            rt,
                        );
                    }
                } else {
                    in_flight.insert((*peer, snap.id), snap);
                }
            }
        }
    }

    /// Drain `pending_server_deletes` while recording every relay-RPC job in
    /// `in_flight_pending_server_deletes` until processed (`R50-P2-2`).
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn take_pending_server_deletes_tracked(&self) -> Vec<(PublicKey, ServerDeleteJob)> {
        let drained = self.take_pending_server_deletes();
        self.record_in_flight_pending_server_deletes(&drained);
        drained
    }

    /// Normalize a batch of `ServerDeleteJob`s against durable tag 25 and any queued
    /// `detached_server_deletes` (`R55-P2-12`, `R64-P1-3`) so Loop 1 / restore inherits detached
    /// unconditional intent and credentials AND upgrades conditional detached deletes in place
    /// BEFORE any relay RPC or local pruning executes.
    pub(super) fn peek_peer_rejected_delete_creds(
        &self,
        peer: &PublicKey,
    ) -> RefusedDeleteCredsMap {
        let mut out = RefusedDeleteCredsMap::new();
        for ((p, _), job) in self.pending_server_deletes.borrow().iter() {
            if p != peer {
                continue;
            }
            let (rkeys, rtoks) = out.entry(job.id).or_default();
            for k in &job.pre_rejected_keys {
                super::attachments::push_unique_delete_key(rkeys, k.clone());
            }
            for tok in &job.pre_rejected_upload_tokens {
                super::attachments::push_unique_upload_token(rtoks, tok.clone());
            }
            if let super::attachments::ServerDeleteKind::RecheckPendingCredentials {
                rejected_keys,
                rejected_upload_tokens,
                ..
            } = &job.kind
            {
                for k in rejected_keys {
                    super::attachments::push_unique_delete_key(rkeys, k.clone());
                }
                for tok in rejected_upload_tokens {
                    super::attachments::push_unique_upload_token(rtoks, tok.clone());
                }
            }
        }
        for ((p, _), snap) in self.in_flight_pending_server_deletes.borrow().iter() {
            if p != peer {
                continue;
            }
            if !snap.rejected_keys.is_empty() || !snap.rejected_tokens.is_empty() {
                let (rkeys, rtoks) = out.entry(snap.id).or_default();
                for k in &snap.rejected_keys {
                    super::attachments::push_unique_delete_key(rkeys, k.clone());
                }
                for tok in &snap.rejected_tokens {
                    super::attachments::push_unique_upload_token(rtoks, tok.clone());
                }
            }
        }
        out.retain(|_, (ks, ts)| !ks.is_empty() || !ts.is_empty());
        out
    }

    pub(super) fn normalize_server_delete_jobs_with_detached(
        &self,
        durable_unconditional_ids: &HashSet<[u8; 16]>,
        jobs: &mut [&mut ServerDeleteJob],
    ) -> HashSet<[u8; 16]> {
        let mut detached = self.detached_server_deletes.borrow_mut();
        let in_flight_detached = self.in_flight_detached_server_deletes.borrow();
        let refused_creds = self.refused_delete_creds.borrow();
        super::normalize_server_delete_jobs_with_detached(
            durable_unconditional_ids,
            jobs,
            Some(&mut detached),
            Some(&in_flight_detached),
            Some(&refused_creds),
        )
    }

    pub(super) fn pending_server_delete_unconditional_ids(&self) -> HashSet<[u8; 16]> {
        self.pending_server_deletes
            .borrow()
            .values()
            .filter(|job| job.kind.has_unconditional_delete_intent())
            .map(|job| job.id)
            .collect()
    }

    pub(super) fn detached_server_delete_unconditional_ids(&self) -> HashSet<[u8; 16]> {
        let mut out: HashSet<[u8; 16]> = self
            .detached_server_deletes
            .borrow()
            .iter()
            .filter(|(_, job)| !job.kind.is_conditional())
            .map(|(id, _)| *id)
            .collect();
        for (id, snap) in self.in_flight_detached_server_deletes.borrow().iter() {
            if !snap.only_if_incomplete {
                out.insert(*id);
            }
        }
        out
    }

    pub(super) fn in_flight_pending_server_delete_unconditional_ids(&self) -> HashSet<[u8; 16]> {
        self.in_flight_pending_server_deletes
            .borrow()
            .values()
            .filter(|snap| !snap.only_if_incomplete)
            .map(|snap| snap.id)
            .collect()
    }

    pub(super) fn record_in_flight_detached_server_deletes(&self, batch: &[DetachedServerDelete]) {
        let mut in_flight = self.in_flight_detached_server_deletes.borrow_mut();
        for job in batch {
            let snap = extract_peeked_detached_server_delete(job);
            if let Some(existing) = in_flight.get_mut(&snap.id) {
                existing.only_if_incomplete &= snap.only_if_incomplete;
                for k in snap.keys {
                    super::attachments::push_unique_delete_key(&mut existing.keys, k);
                }
                for tok in snap.tokens {
                    super::attachments::push_unique_upload_token(&mut existing.tokens, tok);
                }
                for rk in snap.rejected_keys {
                    super::attachments::push_unique_delete_key(&mut existing.rejected_keys, rk);
                }
                for rt in snap.rejected_tokens {
                    super::attachments::push_unique_upload_token(&mut existing.rejected_tokens, rt);
                }
            } else {
                in_flight.insert(snap.id, snap);
            }
        }
    }

    pub(super) fn finish_in_flight_detached_server_delete(&self, id: &[u8; 16]) {
        self.in_flight_detached_server_deletes
            .borrow_mut()
            .remove(id);
    }

    pub(super) fn clear_in_flight_detached_server_deletes(&self) {
        self.in_flight_detached_server_deletes.borrow_mut().clear();
    }

    pub(super) fn detached_server_delete_creds(&self) -> PooledDeleteCreds {
        let mut out = PooledDeleteCreds::new();
        for (id, job) in self.detached_server_deletes.borrow().iter() {
            let (tokens, keys) = out.entry(*id).or_default();
            match &job.kind {
                super::attachments::DetachedServerDeleteKind::CancelUpload(upload)
                | super::attachments::DetachedServerDeleteKind::CancelUploadIfIncomplete(upload) => {
                    super::attachments::push_unique_upload_token(
                        tokens,
                        zeroize::Zeroizing::new(*upload.token()),
                    );
                    super::attachments::push_unique_delete_key(
                        keys,
                        zeroize::Zeroizing::new(*upload.key()),
                    );
                }
                super::attachments::DetachedServerDeleteKind::CancelUploadToken(upload)
                | super::attachments::DetachedServerDeleteKind::CancelUploadTokenIfIncomplete(
                    upload,
                ) => {
                    super::attachments::push_unique_upload_token(
                        tokens,
                        zeroize::Zeroizing::new(*upload.token()),
                    );
                }
                super::attachments::DetachedServerDeleteKind::DeleteCompleted(key)
                | super::attachments::DetachedServerDeleteKind::DeleteCompletedIfIncomplete(key) => {
                    super::attachments::push_unique_delete_key(keys, key.clone());
                }
                super::attachments::DetachedServerDeleteKind::HarvestRecheck { .. } => {}
            }
            for tok in &job.fallback_upload_tokens {
                super::attachments::push_unique_upload_token(tokens, tok.clone());
            }
            for key in &job.fallback_delete_keys {
                super::attachments::push_unique_delete_key(keys, key.clone());
            }
        }
        for (id, snap) in self.in_flight_detached_server_deletes.borrow().iter() {
            let (tokens, keys) = out.entry(*id).or_default();
            for tok in &snap.tokens {
                super::attachments::push_unique_upload_token(tokens, tok.clone());
            }
            for key in &snap.keys {
                super::attachments::push_unique_delete_key(keys, key.clone());
            }
        }
        out
    }

    pub(super) fn finish_in_flight_pending_server_delete(&self, peer: &PublicKey, id: &[u8; 16]) {
        self.in_flight_pending_server_deletes
            .borrow_mut()
            .remove(&(*peer, *id));
        self.in_flight_drop_local_confirmed_ids
            .borrow_mut()
            .remove(&(*peer, *id));
    }

    pub(super) fn clear_in_flight_pending_server_deletes(&self) {
        self.in_flight_pending_server_deletes.borrow_mut().clear();
        self.in_flight_drop_local_confirmed_ids.borrow_mut().clear();
    }

    pub(super) fn take_peer_pending_server_deletes(
        &self,
        peer: &PublicKey,
    ) -> Vec<ServerDeleteJob> {
        let mut map = self.pending_server_deletes.borrow_mut();
        let keys: Vec<(PublicKey, [u8; 16])> =
            map.keys().filter(|(p, _)| p == peer).copied().collect();
        keys.into_iter().filter_map(|k| map.remove(&k)).collect()
    }

    pub(super) fn remove_peer_pending_server_deletes(&self, peer: &PublicKey) {
        self.pending_server_deletes
            .borrow_mut()
            .retain(|(p, _), _| p != peer);
    }

    pub(super) fn detached_server_deletes_handle(
        &self,
    ) -> Rc<RefCell<HashMap<[u8; 16], DetachedServerDelete>>> {
        self.detached_server_deletes.clone()
    }

    pub(super) fn active_server_deletes_handle(&self) -> Rc<RefCell<HashSet<[u8; 16]>>> {
        self.active_server_deletes.clone()
    }

    pub(super) fn insert_detached_server_delete(&self, job: DetachedServerDelete) {
        insert_detached_server_delete_into(&self.detached_server_deletes, job);
    }

    pub(super) fn take_detached_server_deletes(&self) -> Vec<DetachedServerDelete> {
        self.detached_server_deletes
            .borrow_mut()
            .drain()
            .map(|(_, job)| job)
            .collect()
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn pending_server_delete_peers(&self) -> Vec<PublicKey> {
        self.pending_server_deletes
            .borrow()
            .keys()
            .map(|(p, _)| *p)
            .collect()
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn detached_server_delete_count(&self) -> usize {
        self.detached_server_deletes.borrow().len()
    }

    pub(super) fn try_begin_server_delete(&self, id: [u8; 16]) -> bool {
        self.active_server_deletes.borrow_mut().insert(id)
    }

    pub(super) fn end_server_delete(&self, id: &[u8; 16]) {
        self.active_server_deletes.borrow_mut().remove(id);
    }

    pub(super) fn is_server_delete_active(&self, id: &[u8; 16]) -> bool {
        self.active_server_deletes.borrow().contains(id)
    }

    pub(super) fn clear_on_teardown(&self) {
        self.files.borrow_mut().clear();
        self.running.borrow_mut().clear();
        self.cancelled.borrow_mut().clear();
        self.non_waiting_cancelled.borrow_mut().clear();
        self.peer_cancelled.borrow_mut().clear();
        self.provisional_peer_cancelled.borrow_mut().clear();
        self.peer_non_waiting_cancelled.borrow_mut().clear();
        self.pending_cancel_rollbacks.borrow_mut().clear();
        self.pending_cancellations.borrow_mut().clear();
        self.server_completed.borrow_mut().clear();
        self.pending_gone.borrow_mut().clear();
        self.uploads_restore_epoch.set(0);
        self.uploads_restore_completed.set(0);
        self.waiting_uploads_wait_sign_in.set(false);
        self.start_waiting_needed.set(false);
        self.paused_for_sign_in.borrow_mut().clear();
        self.paused_sign_in_batch_running.set(false);
        self.refused_waiting_uploads.borrow_mut().clear();
        self.pending_resume_files.borrow_mut().clear();
        self.pending_server_deletes.borrow_mut().clear();
        self.in_flight_pending_server_deletes.borrow_mut().clear();
        self.in_flight_drop_local_confirmed_ids.borrow_mut().clear();
        self.detached_server_deletes.borrow_mut().clear();
        self.in_flight_detached_server_deletes.borrow_mut().clear();
        self.active_server_deletes.borrow_mut().clear();
        self.confirmed_deleted_ids.borrow_mut().clear();
        self.refused_delete_creds.borrow_mut().clear();
        self.cancelled_waiting_slots.borrow_mut().clear();
        self.cancelled_held_slots.borrow_mut().clear();
        self.active_started_cancels.borrow_mut().clear();
        self.unclassified_redirects.borrow_mut().clear();
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn file_peers(&self) -> Vec<PublicKey> {
        self.files.borrow().keys().map(|(p, _, _)| *p).collect()
    }
}

fn extract_peeked_server_delete(job: &ServerDeleteJob) -> Option<PeekedPeerServerDelete> {
    use super::attachments::ServerDeleteKind;
    let mut keys = Vec::new();
    let mut tokens = Vec::new();
    let mut rejected_keys = job.pre_rejected_keys.clone();
    let mut rejected_tokens = job.pre_rejected_upload_tokens.clone();
    let only_if_incomplete = match &job.kind {
        ServerDeleteKind::CancelUpload(u) => {
            super::attachments::push_unique_upload_token(
                &mut tokens,
                zeroize::Zeroizing::new(*u.token()),
            );
            super::attachments::push_unique_delete_key(
                &mut keys,
                zeroize::Zeroizing::new(*u.key()),
            );
            false
        }
        ServerDeleteKind::CancelUploadToken(u) => {
            super::attachments::push_unique_upload_token(
                &mut tokens,
                zeroize::Zeroizing::new(*u.token()),
            );
            false
        }
        ServerDeleteKind::CancelUploadTokenIfIncomplete(u) => {
            super::attachments::push_unique_upload_token(
                &mut tokens,
                zeroize::Zeroizing::new(*u.token()),
            );
            true
        }
        ServerDeleteKind::DeleteCompleted(k) => {
            super::attachments::push_unique_delete_key(&mut keys, k.clone());
            false
        }
        ServerDeleteKind::DeleteCompletedIfIncomplete(k) => {
            super::attachments::push_unique_delete_key(&mut keys, k.clone());
            true
        }
        ServerDeleteKind::RecheckPendingCredentials {
            only_if_incomplete: false,
            rejected_keys: rk,
            rejected_upload_tokens: rt,
        } => {
            for k in rk {
                super::attachments::push_unique_delete_key(&mut rejected_keys, k.clone());
            }
            for tok in rt {
                super::attachments::push_unique_upload_token(&mut rejected_tokens, tok.clone());
            }
            // R63-P1-1 + R68-P2-6: Expose unconditional `RecheckPendingCredentials` intent AND
            // permanently refused credentials to `delete_inner`, Loop-1 in-flight tracking, and
            // `has_in_memory_unconditional_delete` even when no untried credentials exist yet.
            return Some(PeekedPeerServerDelete {
                id: job.id,
                history_index: job.history_index,
                keys: Vec::new(),
                tokens: Vec::new(),
                rejected_keys,
                rejected_tokens,
                only_if_incomplete: false,
            });
        }
        ServerDeleteKind::ForgetOnly
        | ServerDeleteKind::RecheckPendingCredentials {
            only_if_incomplete: true,
            ..
        }
        | ServerDeleteKind::DropLocalOnly { .. } => return None,
    };
    for k in &job.fallback_delete_keys {
        super::attachments::push_unique_delete_key(&mut keys, k.clone());
    }
    for tok in &job.fallback_upload_tokens {
        super::attachments::push_unique_upload_token(&mut tokens, tok.clone());
    }
    if keys.is_empty() && tokens.is_empty() {
        return None;
    }
    Some(PeekedPeerServerDelete {
        id: job.id,
        history_index: job.history_index,
        keys,
        tokens,
        rejected_keys,
        rejected_tokens,
        only_if_incomplete,
    })
}

fn extract_peeked_detached_server_delete(job: &DetachedServerDelete) -> PeekedPeerServerDelete {
    use super::attachments::DetachedServerDeleteKind;
    let mut keys = Vec::new();
    let mut tokens = Vec::new();
    let only_if_incomplete = match &job.kind {
        DetachedServerDeleteKind::CancelUpload(u) => {
            super::attachments::push_unique_upload_token(
                &mut tokens,
                zeroize::Zeroizing::new(*u.token()),
            );
            super::attachments::push_unique_delete_key(
                &mut keys,
                zeroize::Zeroizing::new(*u.key()),
            );
            false
        }
        DetachedServerDeleteKind::CancelUploadIfIncomplete(u) => {
            super::attachments::push_unique_upload_token(
                &mut tokens,
                zeroize::Zeroizing::new(*u.token()),
            );
            super::attachments::push_unique_delete_key(
                &mut keys,
                zeroize::Zeroizing::new(*u.key()),
            );
            true
        }
        DetachedServerDeleteKind::CancelUploadToken(u) => {
            super::attachments::push_unique_upload_token(
                &mut tokens,
                zeroize::Zeroizing::new(*u.token()),
            );
            false
        }
        DetachedServerDeleteKind::CancelUploadTokenIfIncomplete(u) => {
            super::attachments::push_unique_upload_token(
                &mut tokens,
                zeroize::Zeroizing::new(*u.token()),
            );
            true
        }
        DetachedServerDeleteKind::DeleteCompleted(k) => {
            super::attachments::push_unique_delete_key(&mut keys, k.clone());
            false
        }
        DetachedServerDeleteKind::DeleteCompletedIfIncomplete(k) => {
            super::attachments::push_unique_delete_key(&mut keys, k.clone());
            true
        }
        DetachedServerDeleteKind::HarvestRecheck { only_if_incomplete } => *only_if_incomplete,
    };
    for k in &job.fallback_delete_keys {
        super::attachments::push_unique_delete_key(&mut keys, k.clone());
    }
    for tok in &job.fallback_upload_tokens {
        super::attachments::push_unique_upload_token(&mut tokens, tok.clone());
    }
    PeekedPeerServerDelete {
        id: job.id,
        history_index: None,
        keys,
        tokens,
        rejected_keys: job.pre_rejected_keys.clone(),
        rejected_tokens: job.pre_rejected_upload_tokens.clone(),
        only_if_incomplete,
    }
}

pub(super) fn upgrade_job_for_confirmed_deleted(job: &mut ServerDeleteJob) {
    let is_live_or_iso = matches!(
        job.target,
        super::attachments::DeleteJobTarget::LiveContact(_)
            | super::attachments::DeleteJobTarget::IsolatedContact(_)
    );
    match &mut job.kind {
        super::attachments::ServerDeleteKind::DropLocalOnly {
            clear_scope,
            needs_note_gone,
            relay_deleted,
            passive_404,
        } => {
            if !*relay_deleted && is_live_or_iso {
                *needs_note_gone = true;
            }
            *clear_scope = super::attachments::DurableClearScope::All;
            *relay_deleted = true;
            *passive_404 = false;
        }
        _ => {
            job.kind = super::attachments::ServerDeleteKind::DropLocalOnly {
                clear_scope: super::attachments::DurableClearScope::All,
                needs_note_gone: is_live_or_iso,
                relay_deleted: true,
                passive_404: false,
            };
        }
    }
}

pub(super) fn upgrade_pending_server_deletes_in(
    map_cell: &RefCell<HashMap<(PublicKey, [u8; 16]), ServerDeleteJob>>,
    target_id: &[u8; 16],
) {
    let mut map = map_cell.borrow_mut();
    for ((_, id), job) in map.iter_mut() {
        if id != target_id {
            continue;
        }
        upgrade_job_for_confirmed_deleted(job);
    }
}

pub(super) fn record_confirmed_deleted_in(
    confirmed_deleted_ids: &RefCell<HashSet<[u8; 16]>>,
    _cancelled: &RefCell<HashSet<[u8; 16]>>,
    paused_for_sign_in: &RefCell<Vec<(PublicKey, [u8; 16])>>,
    server_completed: &RefCell<HashMap<[u8; 16], HashSet<Option<PublicKey>>>>,
    pending_server_deletes: &RefCell<HashMap<(PublicKey, [u8; 16]), ServerDeleteJob>>,
    id: [u8; 16],
) {
    confirmed_deleted_ids.borrow_mut().insert(id);
    paused_for_sign_in.borrow_mut().retain(|(_, i)| i != &id);
    server_completed.borrow_mut().remove(&id);
    upgrade_pending_server_deletes_in(pending_server_deletes, &id);
}

pub(super) fn record_refused_delete_creds_in(
    refused_delete_creds: &RefusedDeleteCredsHandle,
    id: [u8; 16],
    keys: &[zeroize::Zeroizing<[u8; session::attachment::KEY_LENGTH]>],
    tokens: &[zeroize::Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>],
) {
    if keys.is_empty() && tokens.is_empty() {
        return;
    }
    let mut map = refused_delete_creds.borrow_mut();
    let (rk, rt) = map.entry(id).or_default();
    for k in keys {
        super::attachments::push_unique_delete_key(rk, k.clone());
    }
    for tok in tokens {
        super::attachments::push_unique_upload_token(rt, tok.clone());
    }
}

pub(super) fn insert_pending_server_delete_into(
    map_cell: &RefCell<HashMap<(PublicKey, [u8; 16]), ServerDeleteJob>>,
    peer: PublicKey,
    mut job: ServerDeleteJob,
) {
    use super::attachments::{DeleteJobTarget, ServerDeleteKind};
    fn kind_rank(kind: &ServerDeleteKind) -> u8 {
        match kind {
            ServerDeleteKind::CancelUpload(_)
            | ServerDeleteKind::CancelUploadToken(_)
            | ServerDeleteKind::DeleteCompleted(_) => 5,
            ServerDeleteKind::CancelUploadTokenIfIncomplete(_)
            | ServerDeleteKind::DeleteCompletedIfIncomplete(_) => 4,
            // R63-P1-1: Confirmed full relay-deleted `DropLocalOnly` (`relay_deleted: true,
            // clear_scope: All`) outranks `RecheckPendingCredentials`, while non-relay-deleted or
            // narrower `DropLocalOnly` retries rank BELOW `RecheckPendingCredentials` so they never
            // erase untried credentials.
            ServerDeleteKind::DropLocalOnly {
                relay_deleted: true,
                clear_scope: super::attachments::DurableClearScope::All,
                ..
            } => 3,
            ServerDeleteKind::RecheckPendingCredentials { .. } => 2,
            ServerDeleteKind::DropLocalOnly { .. } => 1,
            ServerDeleteKind::ForgetOnly => 0,
        }
    }
    fn absorb_kind_credentials(
        kind: ServerDeleteKind,
        fallback_keys: &mut Vec<zeroize::Zeroizing<[u8; session::attachment::KEY_LENGTH]>>,
        fallback_tokens: &mut Vec<zeroize::Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>>,
    ) {
        match kind {
            ServerDeleteKind::CancelUpload(u) => {
                super::attachments::push_unique_upload_token(
                    fallback_tokens,
                    zeroize::Zeroizing::new(*u.token()),
                );
                super::attachments::push_unique_delete_key(
                    fallback_keys,
                    zeroize::Zeroizing::new(*u.key()),
                );
            }
            ServerDeleteKind::CancelUploadToken(u)
            | ServerDeleteKind::CancelUploadTokenIfIncomplete(u) => {
                super::attachments::push_unique_upload_token(
                    fallback_tokens,
                    zeroize::Zeroizing::new(*u.token()),
                );
            }
            ServerDeleteKind::DeleteCompleted(k)
            | ServerDeleteKind::DeleteCompletedIfIncomplete(k) => {
                super::attachments::push_unique_delete_key(fallback_keys, k);
            }
            ServerDeleteKind::DropLocalOnly { .. }
            | ServerDeleteKind::RecheckPendingCredentials { .. }
            | ServerDeleteKind::ForgetOnly => {}
        }
    }
    // R44-P2-12 + R49-P2-1 + R49-P3-3: Merge credentials, `forget_after_delete`, `history_index`,
    // and deletion intent when an entry for `(peer, job.id)` already exists so racing tasks never
    // clobber fallback keys/tokens or downgrade an unconditional delete or unconditional clear.
    let mut map = map_cell.borrow_mut();
    if let Some(prev) = map.remove(&(peer, job.id)) {
        job.forget_after_delete |= prev.forget_after_delete;
        job.history_index = job.history_index.or(prev.history_index);
        if matches!(job.target, DeleteJobTarget::Orphan)
            && !matches!(prev.target, DeleteJobTarget::Orphan)
        {
            job.target = prev.target;
        }
        for k in prev.fallback_delete_keys {
            super::attachments::push_unique_delete_key(&mut job.fallback_delete_keys, k);
        }
        for tok in prev.fallback_upload_tokens {
            super::attachments::push_unique_upload_token(&mut job.fallback_upload_tokens, tok);
        }
        let any_unconditional = prev.kind.has_unconditional_delete_intent()
            || job.kind.has_unconditional_delete_intent();
        // R64-P2-6 + R65-P2-4: Collect permanently `Protocol`-refused credentials from any
        // `RecheckPendingCredentials` OR `pre_rejected_*` side BEFORE rank merging so a higher-rank
        // runnable job merged over a recheck strips already-refused keys/tokens and retains them in
        // `pre_rejected_*` (or reverts to `RecheckPendingCredentials` if none survive).
        let mut recheck_rejected_keys: Vec<
            zeroize::Zeroizing<[u8; session::attachment::KEY_LENGTH]>,
        > = Vec::new();
        let mut recheck_rejected_tokens: Vec<
            zeroize::Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>,
        > = Vec::new();
        for keys in [&prev.pre_rejected_keys, &job.pre_rejected_keys] {
            for k in keys {
                super::attachments::push_unique_delete_key(&mut recheck_rejected_keys, k.clone());
            }
        }
        for toks in [
            &prev.pre_rejected_upload_tokens,
            &job.pre_rejected_upload_tokens,
        ] {
            for tok in toks {
                super::attachments::push_unique_upload_token(
                    &mut recheck_rejected_tokens,
                    tok.clone(),
                );
            }
        }
        for kind in [&prev.kind, &job.kind] {
            if let ServerDeleteKind::RecheckPendingCredentials {
                rejected_keys,
                rejected_upload_tokens,
                ..
            } = kind
            {
                for k in rejected_keys {
                    super::attachments::push_unique_delete_key(
                        &mut recheck_rejected_keys,
                        k.clone(),
                    );
                }
                for tok in rejected_upload_tokens {
                    super::attachments::push_unique_upload_token(
                        &mut recheck_rejected_tokens,
                        tok.clone(),
                    );
                }
            }
        }
        let prev_rank = kind_rank(&prev.kind);
        let job_rank = kind_rank(&job.kind);
        if prev_rank > job_rank {
            let downgraded = std::mem::replace(&mut job.kind, prev.kind);
            absorb_kind_credentials(
                downgraded,
                &mut job.fallback_delete_keys,
                &mut job.fallback_upload_tokens,
            );
        } else {
            if let (
                ServerDeleteKind::DropLocalOnly {
                    clear_scope: prev_clear,
                    needs_note_gone: prev_gone,
                    relay_deleted: prev_deleted,
                    passive_404: prev_passive,
                },
                ServerDeleteKind::DropLocalOnly {
                    clear_scope,
                    needs_note_gone,
                    relay_deleted,
                    passive_404,
                },
            ) = (&prev.kind, &mut job.kind)
            {
                // R50-P2-1 + R57-P2-12: Monotonically merge `DurableClearScope`
                // (`None < ConditionalOnly < All`) so a passive `None` retry merged with
                // `ConditionalOnly` never escalates to `All`, keeping `passive_404` set only while
                // `clear_scope == None`.
                *clear_scope = (*clear_scope).max(*prev_clear);
                *needs_note_gone |= *prev_gone;
                *relay_deleted |= *prev_deleted;
                *passive_404 = (*passive_404 || *prev_passive)
                    && *clear_scope == super::attachments::DurableClearScope::None;
            } else if let (
                ServerDeleteKind::RecheckPendingCredentials {
                    only_if_incomplete: prev_cond,
                    rejected_keys: prev_keys,
                    rejected_upload_tokens: prev_tokens,
                },
                ServerDeleteKind::RecheckPendingCredentials {
                    only_if_incomplete,
                    rejected_keys,
                    rejected_upload_tokens,
                },
            ) = (&prev.kind, &mut job.kind)
            {
                *only_if_incomplete &= *prev_cond;
                for k in prev_keys {
                    super::attachments::push_unique_delete_key(rejected_keys, k.clone());
                }
                for tok in prev_tokens {
                    super::attachments::push_unique_upload_token(
                        rejected_upload_tokens,
                        tok.clone(),
                    );
                }
            }
            absorb_kind_credentials(
                prev.kind,
                &mut job.fallback_delete_keys,
                &mut job.fallback_upload_tokens,
            );
        }
        // R63-P1-1: Preserve unconditional delete intent independently of job rank so merging a
        // conditional rank-4 job with an unconditional `RecheckPendingCredentials` always upgrades
        // the resulting job to unconditional.
        if any_unconditional {
            job.kind.upgrade_to_unconditional();
        }
        if !job.kind.is_local_only()
            && (!recheck_rejected_keys.is_empty() || !recheck_rejected_tokens.is_empty())
        {
            if !super::attachments::trim_server_delete_job_against_rejected_lists(
                &mut job,
                &recheck_rejected_keys,
                &recheck_rejected_tokens,
            ) {
                job.fallback_delete_keys.clear();
                job.fallback_upload_tokens.clear();
                job.pre_rejected_keys.clear();
                job.pre_rejected_upload_tokens.clear();
                job.kind = ServerDeleteKind::RecheckPendingCredentials {
                    only_if_incomplete: !any_unconditional,
                    rejected_keys: recheck_rejected_keys,
                    rejected_upload_tokens: recheck_rejected_tokens,
                };
            } else {
                job.pre_rejected_keys = recheck_rejected_keys;
                job.pre_rejected_upload_tokens = recheck_rejected_tokens;
            }
        } else if let ServerDeleteKind::RecheckPendingCredentials {
            rejected_keys,
            rejected_upload_tokens,
            ..
        } = &mut job.kind
        {
            for k in recheck_rejected_keys {
                super::attachments::push_unique_delete_key(rejected_keys, k);
            }
            for tok in recheck_rejected_tokens {
                super::attachments::push_unique_upload_token(rejected_upload_tokens, tok);
            }
            job.pre_rejected_keys.clear();
            job.pre_rejected_upload_tokens.clear();
        } else if job.kind.is_local_only() {
            job.pre_rejected_keys.clear();
            job.pre_rejected_upload_tokens.clear();
        }
    }
    map.insert((peer, job.id), job);
}

pub(super) fn insert_detached_server_delete_into(
    map: &RefCell<HashMap<[u8; 16], DetachedServerDelete>>,
    mut job: DetachedServerDelete,
) {
    use super::attachments::DetachedServerDeleteKind;
    // R38-P3-2 + R43-P2-11 + R44-P2-12 + R66-P2-7: Never silently drop detached deletes above an
    // arbitrary cap; merge distinct fallback keys, upload tokens, deletion intent (unconditional
    // delete always takes precedence over conditional `*IfIncomplete` in either insertion order),
    // and permanently `Protocol`-refused `pre_rejected_*` lists so merging never resurrects
    // already-refused credentials.
    let mut borrowed = map.borrow_mut();
    let mut rejected_keys = std::mem::take(&mut job.pre_rejected_keys);
    let mut rejected_tokens = std::mem::take(&mut job.pre_rejected_upload_tokens);
    let mut any_unconditional = !job.kind.is_conditional();
    if let Some(prev) = borrowed.remove(&job.id) {
        let prev_unconditional = !prev.kind.is_conditional();
        any_unconditional |= prev_unconditional;
        if prev_unconditional {
            job.kind = match job.kind {
                DetachedServerDeleteKind::CancelUploadIfIncomplete(u) => {
                    DetachedServerDeleteKind::CancelUpload(u)
                }
                DetachedServerDeleteKind::CancelUploadTokenIfIncomplete(u) => {
                    DetachedServerDeleteKind::CancelUploadToken(u)
                }
                DetachedServerDeleteKind::DeleteCompletedIfIncomplete(k) => {
                    DetachedServerDeleteKind::DeleteCompleted(k)
                }
                DetachedServerDeleteKind::HarvestRecheck { .. } => {
                    DetachedServerDeleteKind::HarvestRecheck {
                        only_if_incomplete: false,
                    }
                }
                other => other,
            };
        }
        for k in prev.pre_rejected_keys {
            super::attachments::push_unique_delete_key(&mut rejected_keys, k);
        }
        for tok in prev.pre_rejected_upload_tokens {
            super::attachments::push_unique_upload_token(&mut rejected_tokens, tok);
        }
        for k in prev.fallback_delete_keys {
            super::attachments::push_unique_delete_key(&mut job.fallback_delete_keys, k);
        }
        for tok in prev.fallback_upload_tokens {
            super::attachments::push_unique_upload_token(&mut job.fallback_upload_tokens, tok);
        }
        match prev.kind {
            DetachedServerDeleteKind::CancelUpload(u)
            | DetachedServerDeleteKind::CancelUploadIfIncomplete(u) => {
                super::attachments::push_unique_upload_token(
                    &mut job.fallback_upload_tokens,
                    zeroize::Zeroizing::new(*u.token()),
                );
                super::attachments::push_unique_delete_key(
                    &mut job.fallback_delete_keys,
                    zeroize::Zeroizing::new(*u.key()),
                );
            }
            DetachedServerDeleteKind::CancelUploadToken(u)
            | DetachedServerDeleteKind::CancelUploadTokenIfIncomplete(u) => {
                super::attachments::push_unique_upload_token(
                    &mut job.fallback_upload_tokens,
                    zeroize::Zeroizing::new(*u.token()),
                );
            }
            DetachedServerDeleteKind::DeleteCompleted(k)
            | DetachedServerDeleteKind::DeleteCompletedIfIncomplete(k) => {
                super::attachments::push_unique_delete_key(&mut job.fallback_delete_keys, k);
            }
            DetachedServerDeleteKind::HarvestRecheck { .. } => {}
        }
    }
    if (!rejected_keys.is_empty()
        || !rejected_tokens.is_empty()
        || matches!(job.kind, DetachedServerDeleteKind::HarvestRecheck { .. }))
        && !super::attachments::trim_detached_server_delete_past_rejected(
            &mut job,
            &rejected_keys,
            &rejected_tokens,
        )
    {
        // R68-P1-3: Never drop a detached delete when merged `pre_rejected_*` exhausts its
        // current in-memory credentials — demote to `HarvestRecheck` preserving unconditional
        // intent and merged refusals so Loop 3 harvests any remaining vault credentials or prunes
        // durable peerless tag-25 rows without repeating refused RPCs.
        job.fallback_delete_keys.clear();
        job.fallback_upload_tokens.clear();
        job.kind = DetachedServerDeleteKind::HarvestRecheck {
            only_if_incomplete: !any_unconditional,
        };
    }
    job.pre_rejected_keys = rejected_keys;
    job.pre_rejected_upload_tokens = rejected_tokens;
    borrowed.insert(job.id, job);
}

// ---------------------------------------------------------------------------
// 2. MediaStreams
// ---------------------------------------------------------------------------

/// Validated complete attachment key `(peer, conversation_gen, id, key_hash, size)`
/// (`R35-P2-6`, `R36-P2-9`).
type ValidatedAttachmentSize = (PublicKey, u64, [u8; 16], [u8; 32], u64);

/// Key identifying a deferred peer attachment download receipt `(peer, index, clock, conv_gen)`.
type PendingDownloadReceiptKey = (PublicKey, u64, u64, u64);

/// Stored retry metadata for a deferred peer attachment download receipt (`R37-P3-3`, `R38-P3-3`).
#[derive(Clone)]
struct PendingDownloadReceiptValue {
    verify_fetching: Option<Rc<Fetching>>,
    allow_missing_row_fallback: bool,
}

/// Snapshot entry for retrying a deferred download receipt in `Engine::sync()`.
pub(super) type PendingDownloadReceipt = (PublicKey, u64, u64, u64, Option<Rc<Fetching>>, bool);

/// Active service-worker media streams, bounded LRU plaintext chunk cache (zeroized on eviction or
/// drop), and single-flight chunk download waiters.
#[derive(Default)]
pub(super) struct MediaStreams {
    /// Attachments playing as they are fetched, keyed by their `/media/<token>` URL token.
    streams: RefCell<HashMap<String, Stream>>,
    /// Recently decrypted stream chunks, keyed by `(peer, conversation_gen, outgoing, id,
    /// key_hash, size, index)`, oldest first; shared only across streams with matching peer,
    /// conversation incarnation, direction (isolating local outgoing `ChunkSource` previews from
    /// incoming streams), attachment ID, key, and validated declared size; zeroized on drop
    /// (`R35-P2-6`, `R36-P2-9`, `R37-P3-2`).
    decrypted: RefCell<VecDeque<(ChunkOf, DecryptedChunk)>>,
    /// Chunks currently being fetched by a stream, with waiters notified once loading finishes.
    loading: RefCell<HashMap<ChunkOf, Vec<oneshot::Sender<()>>>>,
    /// Attachments whose complete kept chunk set has already been cryptographically verified
    /// against `(peer, conversation_gen, id, key_hash, size)` (`R35-P2-6`, `R36-P2-7`,
    /// `R36-P2-9`), avoiding repeated full-chunk decryption on every range request.
    validated_complete_sizes: RefCell<HashSet<ValidatedAttachmentSize>>,
    /// Peer download receipts whose persistence or `all_kept` verification failed transiently,
    /// keyed by `(peer, index, clock, conv_gen)` (`R35-P3-3`, `R37-P3-3`, `R38-P3-3`).
    pending_download_receipts:
        RefCell<HashMap<PendingDownloadReceiptKey, PendingDownloadReceiptValue>>,
}

impl MediaStreams {
    pub(super) fn insert_stream(&self, token: String, stream: Stream) {
        self.streams.borrow_mut().insert(token, stream);
    }

    pub(super) fn remove_stream(&self, token: &str) {
        self.streams.borrow_mut().remove(token);
    }

    pub(super) fn contains_stream(&self, token: &str) -> bool {
        self.streams.borrow().contains_key(token)
    }

    pub(super) fn stream_size(&self, token: &str) -> Option<u64> {
        self.streams
            .borrow()
            .get(token)
            .map(|stream| stream.fetching.size)
    }

    pub(super) fn stream_mime(&self, token: &str) -> Option<String> {
        self.streams
            .borrow()
            .get(token)
            .map(|stream| stream.mime.clone())
    }

    pub(super) fn stream_fetching_and_clock(&self, token: &str) -> Option<(Rc<Fetching>, u64)> {
        self.streams
            .borrow()
            .get(token)
            .map(|stream| (stream.fetching.clone(), stream.clock))
    }

    /// Update the stream's served MIME type from chunk 0's magic bytes (strictly `video/*` or
    /// `audio/*`, as streams are served from the page's origin).
    pub(super) fn sniff_stream_mime(&self, token: &str, fetching: &Fetching, chunk: &[u8]) {
        if let Some(stream) = self.streams.borrow_mut().get_mut(token)
            && let Some(mime) = preview::media_mime(&fetching.name, &stream.mime, chunk)
                .filter(|mime| mime.starts_with("video/") || mime.starts_with("audio/"))
        {
            stream.mime = mime.to_string();
        }
    }

    /// Look up `chunk_of` in the decrypted LRU cache, promoting it to most-recently-used on hit.
    pub(super) fn get_decrypted(&self, chunk_of: &ChunkOf) -> Option<DecryptedChunk> {
        let mut decrypted = self.decrypted.borrow_mut();
        let at = decrypted.iter().position(|(of, _)| of == chunk_of)?;
        let kept = decrypted.remove(at)?;
        let chunk = kept.1.clone();
        decrypted.push_back(kept);
        Some(chunk)
    }

    /// Cache a newly decrypted chunk, evicting the oldest entry if the cache exceeds
    /// [`CHUNKS_DECRYPTED_KEPT`].
    pub(super) fn cache_decrypted(&self, chunk_of: ChunkOf, chunk: DecryptedChunk) {
        let mut decrypted = self.decrypted.borrow_mut();
        decrypted.push_back((chunk_of, chunk));
        if decrypted.len() > CHUNKS_DECRYPTED_KEPT {
            decrypted.pop_front();
        }
    }

    /// Claim single-flight ownership for loading `chunk_of` (returning `None`), or attach a waiter
    /// to an in-flight load (returning `Some(receiver)`).
    pub(super) fn begin_or_wait_loading(&self, chunk_of: ChunkOf) -> Option<oneshot::Receiver<()>> {
        match self.loading.borrow_mut().entry(chunk_of) {
            hash_map::Entry::Occupied(mut waiters) => {
                let (done, waiting) = oneshot::channel();
                waiters.get_mut().push(done);
                Some(waiting)
            }
            hash_map::Entry::Vacant(vacant) => {
                vacant.insert(vec![]);
                None
            }
        }
    }

    /// Finish a single-flight chunk load and wake all waiters by dropping their oneshot senders.
    pub(super) fn finish_loading(&self, chunk_of: &ChunkOf) {
        self.loading.borrow_mut().remove(chunk_of);
    }

    pub(super) fn is_complete_size_validated(
        &self,
        peer: &PublicKey,
        conv_gen: u64,
        id: &[u8; 16],
        key_hash: &[u8; 32],
        size: u64,
    ) -> bool {
        self.validated_complete_sizes
            .borrow()
            .contains(&(*peer, conv_gen, *id, *key_hash, size))
    }

    pub(super) fn mark_complete_size_validated(
        &self,
        peer: PublicKey,
        conv_gen: u64,
        id: [u8; 16],
        key_hash: [u8; 32],
        size: u64,
    ) {
        self.validated_complete_sizes
            .borrow_mut()
            .insert((peer, conv_gen, id, key_hash, size));
    }

    pub(super) fn record_pending_download_receipt(
        &self,
        peer: PublicKey,
        index: u64,
        clock: u64,
        conv_gen: u64,
        allow_missing_row_fallback: bool,
    ) {
        let mut map = self.pending_download_receipts.borrow_mut();
        let allow = allow_missing_row_fallback
            || map
                .get(&(peer, index, clock, conv_gen))
                .is_some_and(|v| v.allow_missing_row_fallback);
        map.insert(
            (peer, index, clock, conv_gen),
            PendingDownloadReceiptValue {
                verify_fetching: None,
                allow_missing_row_fallback: allow,
            },
        );
    }

    pub(super) fn record_pending_download_receipt_unverified(
        &self,
        peer: PublicKey,
        index: u64,
        clock: u64,
        conv_gen: u64,
        fetching: Rc<Fetching>,
        allow_missing_row_fallback: bool,
    ) {
        let mut map = self.pending_download_receipts.borrow_mut();
        map.entry((peer, index, clock, conv_gen))
            .and_modify(|existing| {
                existing.allow_missing_row_fallback |= allow_missing_row_fallback;
            })
            .or_insert(PendingDownloadReceiptValue {
                verify_fetching: Some(fetching),
                allow_missing_row_fallback,
            });
    }

    pub(super) fn has_pending_download_receipt_with_fallback(
        &self,
        peer: &PublicKey,
        index: u64,
        clock: u64,
        conv_gen: u64,
    ) -> bool {
        self.pending_download_receipts
            .borrow()
            .get(&(*peer, index, clock, conv_gen))
            .is_some_and(|v| v.allow_missing_row_fallback)
    }

    pub(super) fn pending_download_receipts(&self) -> Vec<PendingDownloadReceipt> {
        self.pending_download_receipts
            .borrow()
            .iter()
            .map(|(&(peer, index, clock, conv_gen), val)| {
                (
                    peer,
                    index,
                    clock,
                    conv_gen,
                    val.verify_fetching.clone(),
                    val.allow_missing_row_fallback,
                )
            })
            .collect()
    }

    pub(super) fn clear_pending_download_receipt(
        &self,
        peer: &PublicKey,
        index: u64,
        clock: u64,
        conv_gen: u64,
    ) {
        self.pending_download_receipts
            .borrow_mut()
            .remove(&(*peer, index, clock, conv_gen));
    }

    pub(super) fn remove_attachment_chunks(&self, peer: &PublicKey, id: &[u8; 16]) {
        self.decrypted
            .borrow_mut()
            .retain(|((p, _, _, i, _, _, _), _)| !(p == peer && i == id));
        self.validated_complete_sizes
            .borrow_mut()
            .retain(|(p, _, i, _, _)| !(p == peer && i == id));
    }

    pub(super) fn remove_peer(&self, peer: &PublicKey) {
        self.decrypted
            .borrow_mut()
            .retain(|((p, _, _, _, _, _, _), _)| p != peer);
        self.validated_complete_sizes
            .borrow_mut()
            .retain(|(p, _, _, _, _)| p != peer);
        self.pending_download_receipts
            .borrow_mut()
            .retain(|(p, _, _, _), _| p != peer);
        self.streams
            .borrow_mut()
            .retain(|_, stream| stream.fetching.peer != *peer);
    }

    pub(super) fn clear_on_teardown(&self) {
        self.streams.borrow_mut().clear();
        self.decrypted.borrow_mut().clear();
        self.loading.borrow_mut().clear();
        self.validated_complete_sizes.borrow_mut().clear();
        self.pending_download_receipts.borrow_mut().clear();
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn clear_decrypted_cache(&self) {
        self.decrypted.borrow_mut().clear();
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn stream_fetching(&self, token: &str) -> Option<Rc<Fetching>> {
        self.streams
            .borrow()
            .get(token)
            .map(|stream| stream.fetching.clone())
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn decrypted_peers(&self) -> Vec<PublicKey> {
        self.decrypted
            .borrow()
            .iter()
            .map(|((p, _, _, _, _, _, _), _)| *p)
            .collect()
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn stream_peers(&self) -> Vec<PublicKey> {
        self.streams
            .borrow()
            .values()
            .map(|stream| stream.fetching.peer)
            .collect()
    }
}

// ---------------------------------------------------------------------------
// 3. SendQueue
// ---------------------------------------------------------------------------

/// RAII handle to a per-peer outbox flush mutex stored as a [`Weak`] entry in [`SendQueue`].
///
/// Guarantees that the caller's [`Rc<Mutex<()>>`] is dropped *before* pruning the map entry so
/// `strong_count() == 0` holds strictly once the last active or queued flush for `peer` exits,
/// preserving PR 29.3's delete+recreate serialization invariant.
pub(super) struct PeerFlushLock<'a> {
    queue: &'a SendQueue,
    peer: PublicKey,
    lock: Option<Rc<Mutex<()>>>,
}

impl PeerFlushLock<'_> {
    pub(super) async fn lock(&self) -> MutexGuard<'_, ()> {
        self.lock
            .as_ref()
            .expect("PeerFlushLock held until Drop")
            .lock()
            .await
    }
}

impl Drop for PeerFlushLock<'_> {
    fn drop(&mut self) {
        // Release our `Rc<Mutex<()>>` BEFORE checking `strong_count() == 0` so the entry is pruned
        // immediately when this was the last holder, while concurrent waiters keep it alive.
        drop(self.lock.take());
        self.queue.prune_peer_flush_lock(&self.peer);
    }
}

/// Outbox send queue, sync wake flag, per-peer sign-in holds, approval backoff, and per-peer
/// `Weak<Mutex<()>>` flush serialization locks.
#[derive(Default)]
pub(super) struct SendQueue {
    /// Queued outgoing messages/files awaiting ordered transmission.
    sending: RefCell<VecDeque<Sending>>,
    /// Whether a drain task is currently consuming `sending`.
    draining: Cell<bool>,
    /// Sync now, e.g. after sending, as a reply may follow.
    wake: Cell<bool>,
    /// Chats whose next message waits for this browser to sign in to the server.
    waits_sign_in: RefCell<HashSet<PublicKey>>,
    /// Per-peer exponential backoff after `WriteTokenRejected` while awaiting peer approval:
    /// maps `peer -> (next_try_monotonic_ms, current_delay_ms)`.
    approval_backoff: RefCell<HashMap<PublicKey, (u64, u64)>>,
    /// Per-peer exponential backoff for empty-outbox `CONFIRMED`-greeting manifest SPK-rotation
    /// probes so polling stays bounded without delaying outbound `flush()` when the user writes.
    confirmed_probe_backoff: RefCell<HashMap<PublicKey, (u64, u64)>>,
    /// Per-peer serialization mutexes for outbox flushes (`ClaimBundle`, `RegisterWriteToken`,
    /// `SendInitialV2`, `PushV2`, `push_events`), stored as `Weak` handles so an in-flight flush's
    /// mutex remains uniquely shared across concurrent delete+recreate cycles and is pruned cleanly
    /// once the last holder drops.
    peer_flush_locks: RefCell<HashMap<PublicKey, Weak<Mutex<()>>>>,
}

impl SendQueue {
    /// Push `item` onto the FIFO send queue and return `true` if the caller must spawn a drain
    /// task (transitions `draining` from `false` -> `true`).
    pub(super) fn enqueue(&self, item: Sending) -> bool {
        self.sending.borrow_mut().push_back(item);
        !self.draining.replace(true)
    }

    pub(super) fn pop_front(&self) -> Option<Sending> {
        self.sending.borrow_mut().pop_front()
    }

    pub(super) fn finish_draining(&self) {
        self.draining.set(false);
    }

    pub(super) fn purge_peer_sending(&self, peer: &PublicKey) {
        self.sending
            .borrow_mut()
            .retain(|item| item.peer() != *peer);
    }

    pub(super) fn request_wake(&self) {
        self.wake.set(true);
    }

    pub(super) fn take_wake(&self) -> bool {
        self.wake.replace(false)
    }

    pub(super) fn waits_for_sign_in(&self, peer: &PublicKey) -> bool {
        self.waits_sign_in.borrow().contains(peer)
    }

    pub(super) fn mark_waits_sign_in(&self, peer: PublicKey) {
        self.waits_sign_in.borrow_mut().insert(peer);
    }

    pub(super) fn clear_peer_sign_in_wait(&self, peer: &PublicKey) {
        self.waits_sign_in.borrow_mut().remove(peer);
    }

    pub(super) fn has_any_sign_in_wait(&self) -> bool {
        !self.waits_sign_in.borrow().is_empty()
    }

    pub(super) fn clear_all_sign_in_waits(&self) -> bool {
        let mut set = self.waits_sign_in.borrow_mut();
        let had_any = !set.is_empty();
        set.clear();
        had_any
    }

    /// Return an RAII handle to the per-peer serialization mutex for `peer`'s outbox flush,
    /// upgrading any live `Weak` entry so concurrent delete+recreate cycles strictly serialize
    /// behind an in-flight flush. Always acquired BEFORE `Engine::lock_inner()`.
    pub(super) fn peer_flush_lock(&self, peer: &PublicKey) -> PeerFlushLock<'_> {
        let mut map = self.peer_flush_locks.borrow_mut();
        let lock = if let Some(existing) = map.get(peer).and_then(Weak::upgrade) {
            existing
        } else {
            let lock = Rc::new(Mutex::new(()));
            map.insert(*peer, Rc::downgrade(&lock));
            lock
        };
        PeerFlushLock {
            queue: self,
            peer: *peer,
            lock: Some(lock),
        }
    }

    /// Remove `peer`'s entry from `peer_flush_locks` only once no active or queued flush holds an
    /// `Rc` to that mutex (`strong_count() == 0`).
    pub(super) fn prune_peer_flush_lock(&self, peer: &PublicKey) {
        let mut map = self.peer_flush_locks.borrow_mut();
        if map.get(peer).is_some_and(|weak| weak.strong_count() == 0) {
            map.remove(peer);
        }
    }

    pub(super) fn clear_approval_backoff(&self, peer: &PublicKey) {
        self.approval_backoff.borrow_mut().remove(peer);
        self.confirmed_probe_backoff.borrow_mut().remove(peer);
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn clear_approval_backoff_only(&self, peer: &PublicKey) {
        self.approval_backoff.borrow_mut().remove(peer);
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn clear_confirmed_probe_backoff(&self, peer: &PublicKey) {
        self.confirmed_probe_backoff.borrow_mut().remove(peer);
    }

    pub(super) fn clear_all_approval_backoffs(&self) {
        self.approval_backoff.borrow_mut().clear();
        self.confirmed_probe_backoff.borrow_mut().clear();
    }

    pub(super) fn has_approval_backoff(&self, peer: &PublicKey) -> bool {
        self.approval_backoff.borrow().contains_key(peer)
    }

    pub(super) fn is_approval_backed_off(&self, peer: &PublicKey) -> bool {
        self.approval_backoff
            .borrow()
            .get(peer)
            .is_some_and(|&(next_try, _)| monotonic_now_ms() < next_try)
    }

    /// Record or advance per-peer approval backoff (`15s -> 30s -> 60s -> 5m`).
    pub(super) fn record_approval_backoff(&self, peer: &PublicKey) -> u64 {
        let mut map = self.approval_backoff.borrow_mut();
        let delay = match map.get(peer).map(|&(_, prev)| prev) {
            None => 15_000,
            Some(15_000) => 30_000,
            Some(30_000) => 60_000,
            Some(_) => 300_000,
        };
        map.insert(*peer, (monotonic_now_ms().saturating_add(delay), delay));
        delay
    }

    pub(super) fn is_confirmed_probe_backed_off(&self, peer: &PublicKey) -> bool {
        self.confirmed_probe_backoff
            .borrow()
            .get(peer)
            .is_some_and(|&(next_try, _)| monotonic_now_ms() < next_try)
    }

    /// Record or advance per-peer backoff for empty-outbox `CONFIRMED` greeting SPK-rotation
    /// probes (`15s -> 30s -> 60s -> 5m`) independently of `approval_backoff`.
    pub(super) fn record_confirmed_probe_backoff(&self, peer: &PublicKey) -> u64 {
        let mut map = self.confirmed_probe_backoff.borrow_mut();
        let delay = match map.get(peer).map(|&(_, prev)| prev) {
            None => 15_000,
            Some(15_000) => 30_000,
            Some(30_000) => 60_000,
            Some(_) => 300_000,
        };
        map.insert(*peer, (monotonic_now_ms().saturating_add(delay), delay));
        delay
    }

    pub(super) fn clear_on_teardown(&self) {
        self.wake.set(false);
        self.sending.borrow_mut().clear();
        self.waits_sign_in.borrow_mut().clear();
        self.approval_backoff.borrow_mut().clear();
        self.confirmed_probe_backoff.borrow_mut().clear();
        self.peer_flush_locks.borrow_mut().clear();
    }

    #[cfg(test)]
    pub(super) fn push_sending(&self, item: Sending) {
        self.sending.borrow_mut().push_back(item);
    }

    #[cfg(test)]
    pub(super) fn sending_peers(&self) -> Vec<PublicKey> {
        self.sending.borrow().iter().map(Sending::peer).collect()
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn peer_flush_lock_strong_count(&self, peer: &PublicKey) -> Option<usize> {
        self.peer_flush_locks
            .borrow()
            .get(peer)
            .map(Weak::strong_count)
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn has_peer_flush_lock(&self, peer: &PublicKey) -> bool {
        self.peer_flush_locks.borrow().contains_key(peer)
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn peer_flush_locks_is_empty(&self) -> bool {
        self.peer_flush_locks.borrow().is_empty()
    }
}

// ---------------------------------------------------------------------------
// 4. StartupFlow
// ---------------------------------------------------------------------------

/// RAII guard for single-unlock / single-create re-entrancy protection in [`StartupFlow`].
pub(super) struct UnlockGuard<'a> {
    startup: &'a StartupFlow,
}

impl Drop for UnlockGuard<'_> {
    fn drop(&mut self) {
        self.startup.unlocking.set(false);
    }
}

/// Startup, authentication, `NewChat`/`SignIn` submission cancellation, prekey publish-wait flags,
/// and clock-skew warning state.
#[derive(Default)]
pub(super) struct StartupFlow {
    /// Single-unlock / single-create re-entrancy guard preventing overlapping unlocks or
    /// duplicate sync/notification/service-worker loops.
    unlocking: Cell<bool>,
    /// Whether this page can sign in to the unlocked vault's server (same origin).
    can_sign_in_here: Cell<bool>,
    /// Coordinates sign-in dialogs with invitation / `NewChat` drafts so signing in or dismissing
    /// never discards a parsed invitation or user edits.
    sign_in_flow: RefCell<SignInFlow>,
    /// Actionable feedback (e.g. classical fallback prompt or error) to display when `NewChat`
    /// reopens after an automatic post-sign-in `start_chat` attempt needs user attention.
    new_chat_feedback: RefCell<Option<StartChatError>>,
    /// Submission ID of a `start_chat` call currently awaiting network RPCs, together with whether
    /// the chat has already been persisted (`greeting_only == true`), used to suppress late
    /// transport 403 sign-in prompts for discarded submissions and prevent greeting-only 403s from
    /// re-attaching an auto-start draft.
    in_flight_start_chat: Cell<Option<(u64, bool)>>,
    /// Startup submission IDs with active async tasks, reference-counted so overlapping `NewChat`
    /// and `SignInDialog` tasks sharing an ID keep cancellation live until the last task finishes.
    live_submissions: RefCell<HashMap<u64, usize>>,
    /// Live startup submission IDs cancelled by browser Back or native dialog dismissal.
    cancelled_submissions: RefCell<HashSet<u64>>,
    /// Whether publishing prekeys was refused for sign-in: waits for sign-in rather than retrying
    /// every sync round.
    publish_waits_sign_in: Cell<bool>,
    /// Whether pushing queued deletion farewells was refused for sign-in: waits for sign-in rather
    /// than hitting `403 SignInRequired` on every background `sync()` round (`R25-P3-2`).
    farewells_wait_sign_in: Cell<bool>,
    /// Whether publishing prekeys was definitively refused for the current settings with no
    /// rollback snapshot: background publishing pauses until the user adjusts settings or retries.
    publish_waits_settings: Cell<bool>,
    /// Whether a clock-skew warning has already been surfaced during the current drift episode.
    clock_skew_warned: Cell<bool>,
    /// Verified signed `PQ-OFF` manifest `(seq, digest)` observed during a New Chat attempt for
    /// `peer` (`R20-P2-2`), retained monotonically across the `"Allow classical"` consent dialog
    /// so the follow-up `ClaimBundle` rejects rolled-back or equivocating manifests.
    pending_new_chat_off_pins: RefCell<HashMap<PublicKey, (u64, [u8; 32])>>,
    /// Monotonic epoch bumped whenever same-origin sign-in succeeds or an authenticated same-origin
    /// RPC proves the session cookie (`R35-P2-9`), preventing stale pre-sign-in `403` responses
    /// from re-latching sign-in waits or re-opening `Dialog::SignIn`.
    origin_auth_epoch: Cell<u64>,
    /// One-shot waiters notified immediately when `origin_auth_epoch` advances (`R35-P3-2`),
    /// allowing paused-upload batches to launch remaining uploads on the first authenticated
    /// `PushV2` during pre-upload outbox flush.
    auth_probe_waiters: RefCell<Vec<oneshot::Sender<()>>>,
}

impl StartupFlow {
    /// Acquire the single-unlock / single-create guard, returning `None` if already opening.
    pub(super) fn try_begin_unlock(&self) -> Option<UnlockGuard<'_>> {
        if self.unlocking.replace(true) {
            None
        } else {
            Some(UnlockGuard { startup: self })
        }
    }

    pub(super) fn can_sign_in_here(&self) -> bool {
        self.can_sign_in_here.get()
    }

    pub(super) fn set_can_sign_in_here(&self, value: bool) {
        self.can_sign_in_here.set(value);
    }

    pub(super) fn publish_waits_settings(&self) -> bool {
        self.publish_waits_settings.get()
    }

    pub(super) fn publish_waits_sign_in(&self) -> bool {
        self.publish_waits_sign_in.get()
    }

    pub(super) fn set_publish_waits_sign_in(&self, waits: bool) -> bool {
        self.publish_waits_sign_in.replace(waits)
    }

    pub(super) fn farewells_wait_sign_in(&self) -> bool {
        self.farewells_wait_sign_in.get()
    }

    pub(super) fn set_farewells_wait_sign_in(&self, waits: bool) -> bool {
        self.farewells_wait_sign_in.replace(waits)
    }

    pub(super) fn reset_declined(&self) {
        self.sign_in_flow.borrow_mut().reset_declined();
    }

    pub(super) fn set_publish_waits_settings(&self, waits: bool) {
        self.publish_waits_settings.set(waits);
    }

    pub(super) fn is_publish_paused(&self) -> bool {
        self.publish_waits_sign_in.get() || self.publish_waits_settings.get()
    }

    pub(super) fn on_publish_succeeded(&self) {
        self.publish_waits_sign_in.set(false);
        self.publish_waits_settings.set(false);
    }

    /// Mark that a clock-skew warning is being shown, returning `true` only on the first call of
    /// the current drift episode.
    pub(super) fn mark_clock_skew_warned(&self) -> bool {
        !self.clock_skew_warned.replace(true)
    }

    pub(super) fn clear_clock_skew_warned(&self) {
        self.clock_skew_warned.set(false);
    }

    pub(super) fn origin_auth_epoch(&self) -> u64 {
        self.origin_auth_epoch.get()
    }

    pub(super) fn bump_origin_auth_epoch(&self) -> u64 {
        let next = self.origin_auth_epoch.get().wrapping_add(1);
        self.origin_auth_epoch.set(next);
        for tx in self.auth_probe_waiters.borrow_mut().drain(..) {
            let _ = tx.send(());
        }
        next
    }

    pub(super) fn wait_origin_auth_proven(&self) -> oneshot::Receiver<()> {
        let (tx, rx) = oneshot::channel();
        // R36-P3-5: Prune dropped receivers before appending so repeated local failures before an
        // auth proof never grow `auth_probe_waiters` unboundedly.
        let mut waiters = self.auth_probe_waiters.borrow_mut();
        waiters.retain(|sender| !sender.is_canceled());
        waiters.push(tx);
        rx
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn auth_probe_waiter_count(&self) -> usize {
        self.auth_probe_waiters.borrow().len()
    }

    pub(super) fn on_resume_after_sign_in(&self) {
        self.sign_in_flow.borrow_mut().reset_declined();
        self.publish_waits_sign_in.set(false);
        self.farewells_wait_sign_in.set(false);
        self.bump_origin_auth_epoch();
    }

    pub(super) fn on_ask_sign_in(&self, current_dialog: Option<&Dialog>) -> Option<Dialog> {
        // R25-P2-3: When a persisted `start_chat` / existing-contact acceptance flush hits
        // `SignInRequired` while `Dialog::NewChat` is still mounted, route directly through
        // `on_chat_created_greeting_needs_sign_in` instead of letting `SignInFlow::on_ask_sign_in`
        // mint a fresh orphan `pending_new_chat` ID from `active_new_chat`.
        if let Some((id, true)) = self.in_flight_start_chat.get()
            && !self.is_submission_cancelled(id)
        {
            return self.can_sign_in_here.get().then(|| {
                self.sign_in_flow
                    .borrow_mut()
                    .on_chat_created_greeting_needs_sign_in(id)
            });
        }
        self.sign_in_flow.borrow_mut().on_ask_sign_in(
            current_dialog,
            self.can_sign_in_here.get(),
            false,
        )
    }

    /// Background sign-in prompt (`R24-P1-1`, `R24-P2-4`, `R25-P2-2`): honors `declined_sign_in`
    /// ("Not now" / Escape) and skips whenever an unrelated active (non-cancelled) `start_chat`
    /// submission is currently in flight so background sync/publish/refill/farewell/auto-upgrade
    /// 403s never hijack or cancel it.
    pub(super) fn on_ask_sign_in_background(
        &self,
        current_dialog: Option<&Dialog>,
    ) -> Option<Dialog> {
        if self
            .in_flight_start_chat
            .get()
            .is_some_and(|(id, _)| !self.is_submission_cancelled(id))
        {
            return None;
        }
        self.sign_in_flow.borrow_mut().on_ask_sign_in(
            current_dialog,
            self.can_sign_in_here.get(),
            true,
        )
    }

    pub(super) fn on_refused_for_sign_in(&self, current_dialog: Option<&Dialog>) -> Option<Dialog> {
        if let Some((id, greeting_only)) = self.in_flight_start_chat.get() {
            if self.is_submission_cancelled(id) {
                return None;
            }
            if greeting_only {
                return self.can_sign_in_here.get().then(|| {
                    self.sign_in_flow
                        .borrow_mut()
                        .on_chat_created_greeting_needs_sign_in(id)
                });
            }
        }
        self.sign_in_flow.borrow_mut().on_ask_sign_in(
            current_dialog,
            self.can_sign_in_here.get(),
            true,
        )
    }

    fn mark_submission_cancelled(&self, submission_id: u64) {
        if self.live_submissions.borrow().contains_key(&submission_id) {
            self.cancelled_submissions
                .borrow_mut()
                .insert(submission_id);
        }
    }

    pub(super) fn decline_background_prompts(&self) {
        self.sign_in_flow.borrow_mut().decline_background_prompts();
    }

    pub(super) fn dismiss_sign_in(&self) -> Option<Dialog> {
        let (cancelled_id, restored) = self.sign_in_flow.borrow_mut().on_dismiss_sign_in();
        if let Some(id) = cancelled_id {
            self.mark_submission_cancelled(id);
        }
        restored
    }

    pub(super) fn new_chat_mounted(
        &self,
        key: String,
        name: String,
        server: Option<String>,
        pq_pinned: bool,
    ) {
        self.sign_in_flow
            .borrow_mut()
            .on_new_chat_mounted(key, name, server, pq_pinned);
    }

    pub(super) fn new_chat_edited(
        &self,
        key: String,
        name: String,
        server: Option<String>,
        pq_pinned: bool,
    ) {
        self.sign_in_flow
            .borrow_mut()
            .on_new_chat_edited(key, name, server, pq_pinned);
    }

    pub(super) fn new_chat_unmounted(&self) {
        self.sign_in_flow.borrow_mut().on_new_chat_unmounted();
    }

    pub(super) fn begin_new_chat_submit(&self, draft: PendingNewChat) -> u64 {
        let id = self.sign_in_flow.borrow_mut().begin_new_chat_submit(draft);
        *self.live_submissions.borrow_mut().entry(id).or_insert(0) += 1;
        id
    }

    pub(super) fn begin_sign_in_auto_start(&self, submission_id: u64) {
        *self
            .live_submissions
            .borrow_mut()
            .entry(submission_id)
            .or_insert(0) += 1;
    }

    pub(super) fn finish_submission(&self, submission_id: u64) {
        let mut live = self.live_submissions.borrow_mut();
        if let Some(count) = live.get_mut(&submission_id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                live.remove(&submission_id);
                self.cancelled_submissions
                    .borrow_mut()
                    .remove(&submission_id);
            }
        } else {
            self.cancelled_submissions
                .borrow_mut()
                .remove(&submission_id);
        }
        self.sign_in_flow
            .borrow_mut()
            .end_new_chat_submit(submission_id);
    }

    pub(super) fn cancel_submission(&self, submission_id: u64) {
        self.mark_submission_cancelled(submission_id);
        self.sign_in_flow
            .borrow_mut()
            .cancel_submission(submission_id);
    }

    pub(super) fn cancel_active_submissions(&self) {
        let cancelled = self.sign_in_flow.borrow_mut().cancel_active_submissions();
        for id in cancelled {
            self.mark_submission_cancelled(id);
        }
        if let Some((id, _)) = self.in_flight_start_chat.get() {
            self.mark_submission_cancelled(id);
        }
    }

    pub(super) fn is_submission_cancelled(&self, submission_id: u64) -> bool {
        self.cancelled_submissions.borrow().contains(&submission_id)
    }

    pub(super) fn clear_pending_new_chat(&self, submission_id: u64) {
        self.sign_in_flow
            .borrow_mut()
            .cancel_submission(submission_id);
    }

    pub(super) fn end_new_chat_submit(&self, submission_id: u64) {
        self.sign_in_flow
            .borrow_mut()
            .end_new_chat_submit(submission_id);
    }

    pub(super) fn on_chat_created_greeting_needs_sign_in(&self, submission_id: u64) -> Dialog {
        self.sign_in_flow
            .borrow_mut()
            .on_chat_created_greeting_needs_sign_in(submission_id)
    }

    pub(super) fn require_sign_in_for_new_chat(
        &self,
        submission_id: u64,
        draft: PendingNewChat,
    ) -> Dialog {
        self.sign_in_flow
            .borrow_mut()
            .on_start_chat_sign_in_required(submission_id, draft)
    }

    pub(super) fn pending_new_chat_hint(&self) -> Option<(bool, bool)> {
        self.sign_in_flow.borrow().pending_new_chat_hint()
    }

    pub(super) fn pending_auto_start_id(&self) -> Option<u64> {
        self.sign_in_flow.borrow().pending_auto_start_id()
    }

    pub(super) fn complete_sign_in_flow(&self) -> SignInSuccessAction {
        self.sign_in_flow.borrow_mut().on_sign_in_succeeded()
    }

    pub(super) fn finish_auto_start_chat(
        &self,
        submission_id: u64,
        err: Option<StartChatError>,
    ) -> (bool, Option<Dialog>) {
        let (succeeded, still_needs_sign_in) = match &err {
            None => (true, false),
            Some(StartChatError::SignInRequired) => (false, true),
            Some(_) => (false, false),
        };
        let (close_sign_in, reopened) = self.sign_in_flow.borrow_mut().on_auto_start_finished(
            submission_id,
            succeeded,
            still_needs_sign_in,
        );
        if !close_sign_in && reopened.is_some() {
            *self.new_chat_feedback.borrow_mut() = err;
        }
        (close_sign_in, reopened)
    }

    pub(super) fn take_new_chat_feedback(&self) -> Option<StartChatError> {
        self.new_chat_feedback.borrow_mut().take()
    }

    pub(super) fn on_unlock_with_invitation(
        &self,
        dialog: Dialog,
        can_sign_in_here: bool,
        signed_in: Option<bool>,
    ) -> Dialog {
        self.sign_in_flow.borrow_mut().on_unlock_with_invitation(
            dialog,
            can_sign_in_here,
            signed_in,
        )
    }

    pub(super) fn set_in_flight_start_chat(&self, submission_id: u64, greeting_only: bool) {
        self.in_flight_start_chat
            .set(Some((submission_id, greeting_only)));
    }

    pub(super) fn clear_in_flight_start_chat(&self, submission_id: u64) {
        if self
            .in_flight_start_chat
            .get()
            .is_some_and(|(id, _)| id == submission_id)
        {
            self.in_flight_start_chat.set(None);
        }
    }

    /// Record a verified signed `PQ-OFF` manifest `(seq, digest)` observed during New Chat
    /// (`R20-P2-2`). Rejects rollbacks (`seq < prev`) or equivocation (`seq == prev && digest !=
    /// prev`) with `Err(())` without mutating stored state.
    pub(super) fn record_new_chat_signed_pq_off(
        &self,
        peer: PublicKey,
        seq: u64,
        digest: [u8; 32],
    ) -> Result<(), ()> {
        if seq == 0 {
            return Err(());
        }
        let mut pins = self.pending_new_chat_off_pins.borrow_mut();
        if let Some(&(prev_seq, prev_digest)) = pins.get(&peer)
            && (seq < prev_seq || (seq == prev_seq && digest != prev_digest))
        {
            return Err(());
        }
        pins.insert(peer, (seq, digest));
        Ok(())
    }

    pub(super) fn new_chat_signed_pq_off(&self, peer: &PublicKey) -> Option<(u64, [u8; 32])> {
        self.pending_new_chat_off_pins.borrow().get(peer).copied()
    }

    pub(super) fn clear_new_chat_signed_pq_off(&self, peer: &PublicKey) {
        self.pending_new_chat_off_pins.borrow_mut().remove(peer);
    }

    pub(super) fn clear_on_teardown(&self) {
        self.unlocking.set(false);
        self.publish_waits_sign_in.set(false);
        self.farewells_wait_sign_in.set(false);
        self.publish_waits_settings.set(false);
        self.clock_skew_warned.set(false);
        *self.new_chat_feedback.borrow_mut() = None;
        self.pending_new_chat_off_pins.borrow_mut().clear();
        self.auth_probe_waiters.borrow_mut().clear();
        self.cancel_active_submissions();
        // R25-P2-2: Drop any stale `in_flight_start_chat` from a locked/torn-down vault generation
        // so it cannot suppress `on_ask_sign_in_background` after a new vault unlocks.
        self.in_flight_start_chat.set(None);
    }
}

// ---------------------------------------------------------------------------
// 5. OpenChatState
// ---------------------------------------------------------------------------

/// Per-row reactive signal handles owned by the currently rendered chat.
#[derive(Debug, Clone, Copy)]
/// Reactive signals owned by one rendered chat row (`R53-P3-1` tracks `body_discriminant` so
/// replacing a row's `Body` variant cleanly remounts the view instead of sending e.g. `Body::Text`
/// into a `Body::Remote` component).
pub(super) struct RowSignals {
    place: u64,
    body_discriminant: std::mem::Discriminant<Body>,
    delivery: Option<RwSignal<Delivery>>,
    remote_body: Option<RwSignal<Body>>,
}

impl RowSignals {
    fn from_row(row: &MessageRow) -> Self {
        Self {
            place: row.place,
            body_discriminant: std::mem::discriminant(&row.body),
            delivery: row.delivery_signal,
            remote_body: row.remote_body_signal,
        }
    }

    pub(super) fn dispose(self) {
        if let Some(signal) = self.delivery {
            signal.dispose();
        }
        if let Some(signal) = self.remote_body {
            signal.dispose();
        }
    }
}

/// Index map of rendered message rows for the active chat.
#[derive(Default)]
struct DisplayedRows {
    peer: Option<PublicKey>,
    rows: HashMap<u64, RowSignals>,
}

/// Tracks what is currently displayed in `ui.messages` for an open chat so read acknowledgments
/// are idempotent by history index and older history pages remain reachable.
#[derive(Debug, Clone)]
pub(super) struct DisplayedHistory {
    pub(super) peer: PublicKey,
    /// Whether the latest history window load (`load_history` / `show_history`) succeeded.
    pub(super) history_loaded: bool,
    /// Oldest history index boundary loaded so far (`0` means the start of history is reached).
    pub(super) loaded_start: u64,
    /// Displayed entries whose unread/receipt state has not yet been acknowledged on screen.
    pub(super) pending_entries: Vec<DisplayedEntry>,
}

/// Tracks the latest requested chat open/close generation and target peer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct OpenTracker {
    generation: u64,
    target: Option<PublicKey>,
    /// If the previous target generation was invalidated by deleting that peer (rather than by a
    /// newer navigation), record that generation so its queued `Engine::open` returns
    /// [`super::OpenOutcome::Ignored`] and reconciles browser history instead of leaving the list
    /// on a deleted chat entry.
    deleted_generation: Option<u64>,
}

impl OpenTracker {
    pub(super) fn begin_open(&mut self, peer: PublicKey) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        self.target = Some(peer);
        self.deleted_generation = None;
        self.generation
    }

    pub(super) fn close(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.target = None;
        self.deleted_generation = None;
    }

    pub(super) fn is_current(&self, generation: u64) -> bool {
        self.generation == generation
    }

    pub(super) fn was_deleted(&self, generation: u64) -> bool {
        self.deleted_generation == Some(generation)
    }

    pub(super) fn is_settled_on(&self, displayed: Option<PublicKey>, peer: PublicKey) -> bool {
        displayed == Some(peer) && self.target == Some(peer)
    }

    pub(super) fn invalidate_peer(&mut self, peer: PublicKey) {
        if self.target == Some(peer) {
            let invalidated = self.generation;
            self.generation = self.generation.wrapping_add(1);
            self.target = None;
            self.deleted_generation = Some(invalidated);
        }
    }
}

/// Currently displayed chat tracking: open/close generation tracker, displayed history window for
/// idempotent read receipts, per-row reactive signals, and monotonic deleted-peer sequence counter.
#[derive(Default)]
pub(super) struct OpenChatState {
    /// Monotonic generation and target peer (`None` for chat list) for [`super::Engine::open`],
    /// [`super::Engine::close_chat`], and open-chat deletion.
    open_tracker: Cell<OpenTracker>,
    /// Exact set of history entries currently rendered on screen for the open chat.
    displayed_history: RefCell<Option<DisplayedHistory>>,
    /// Per-row reactive signals for the currently displayed chat, enabling O(1) delivery and
    /// remote-attachment updates without scanning `ui.messages` per row.
    displayed_rows: RefCell<DisplayedRows>,
    /// Monotonic counter tagging `Ui::deleted_peer` notifications.
    deleted_peer_seq: Cell<u64>,
}

impl OpenChatState {
    pub(super) fn tracker(&self) -> OpenTracker {
        self.open_tracker.get()
    }

    pub(super) fn begin_open(&self, peer: PublicKey) -> u64 {
        let mut tracker = self.open_tracker.get();
        let generation = tracker.begin_open(peer);
        self.open_tracker.set(tracker);
        generation
    }

    pub(super) fn cancel_pending_open(&self) {
        let mut tracker = self.open_tracker.get();
        tracker.close();
        self.open_tracker.set(tracker);
    }

    pub(super) fn is_settled_on(&self, displayed_open: Option<PublicKey>, peer: PublicKey) -> bool {
        self.open_tracker.get().is_settled_on(displayed_open, peer)
            && self.is_history_loaded_for(peer)
    }

    pub(super) fn is_history_loaded_for(&self, peer: PublicKey) -> bool {
        self.displayed_history
            .borrow()
            .as_ref()
            .is_some_and(|d| d.peer == peer && d.history_loaded)
    }

    pub(super) fn loaded_start_for(&self, peer: PublicKey) -> Option<u64> {
        self.displayed_history
            .borrow()
            .as_ref()
            .filter(|d| d.peer == peer && d.history_loaded)
            .map(|d| d.loaded_start)
    }

    pub(super) fn set_displayed_history(&self, history: DisplayedHistory) {
        *self.displayed_history.borrow_mut() = Some(history);
    }

    pub(super) fn extend_earlier_history(
        &self,
        peer: PublicKey,
        loaded_start: u64,
        entries: Vec<DisplayedEntry>,
    ) {
        if let Some(displayed) = self
            .displayed_history
            .borrow_mut()
            .as_mut()
            .filter(|d| d.peer == peer)
        {
            displayed.loaded_start = loaded_start;
            displayed.pending_entries.extend(entries);
        }
    }

    pub(super) fn record_displayed_entries(&self, peer: &PublicKey, entries: &[DisplayedEntry]) {
        if entries.is_empty() {
            return;
        }
        let mut slot = self.displayed_history.borrow_mut();
        let displayed = match slot.as_mut().filter(|d| d.peer == *peer) {
            Some(d) => d,
            None => slot.insert(DisplayedHistory {
                peer: *peer,
                history_loaded: false,
                loaded_start: 0,
                pending_entries: Vec::new(),
            }),
        };
        displayed.pending_entries.extend_from_slice(entries);
    }

    pub(super) fn take_pending_entries(&self, peer: &PublicKey) -> Option<Vec<DisplayedEntry>> {
        let mut slot = self.displayed_history.borrow_mut();
        let displayed = slot.as_mut().filter(|d| d.peer == *peer)?;
        Some(std::mem::take(&mut displayed.pending_entries))
    }

    /// Clear `ui.messages` FIRST, then dispose every per-row reactive signal owned by the previous
    /// chat so mounted Leptos views never observe disposed signals.
    pub(super) fn clear_displayed_messages(&self, ui: &Ui) {
        let _ = ui.messages.try_set(vec![]);
        let old = {
            let mut displayed = self.displayed_rows.borrow_mut();
            displayed.peer = None;
            std::mem::take(&mut displayed.rows)
        };
        for signals in old.into_values() {
            signals.dispose();
        }
    }

    /// Replace the displayed message list for `peer`, reusing existing per-row reactive signals on
    /// same-peer refreshes and disposing removed/old signals after updating `ui.messages`.
    pub(super) fn set_displayed_messages(
        &self,
        ui: &Ui,
        peer: PublicKey,
        views: Vec<MessageView>,
        open_peer: bool,
    ) {
        let mut displayed = self.displayed_rows.borrow_mut();
        let same_peer = displayed.peer == Some(peer);
        let mut old_rows = std::mem::take(&mut displayed.rows);
        let mut next_rows = HashMap::with_capacity(views.len());
        let mut rows = Vec::with_capacity(views.len());
        let mut disposed_mismatch = Vec::new();
        for view in views {
            let view_discriminant = std::mem::discriminant(&view.body);
            if same_peer && let Some(existing) = old_rows.remove(&view.index) {
                if existing.body_discriminant == view_discriminant {
                    if let Some(sig) = existing.delivery
                        && sig.get_untracked() != view.delivery
                    {
                        sig.set(view.delivery);
                    }
                    if let Some(sig) = existing.remote_body
                        && sig.with_untracked(|current| *current != view.body)
                    {
                        sig.set(view.body.clone());
                    }
                    let row = MessageRow {
                        index: view.index,
                        place: view.place,
                        outgoing: view.outgoing,
                        at: view.at,
                        body: view.body,
                        delivery: view.delivery,
                        delivery_signal: existing.delivery,
                        remote_body_signal: existing.remote_body,
                    };
                    next_rows.insert(
                        row.index,
                        RowSignals {
                            place: row.place,
                            body_discriminant: view_discriminant,
                            delivery: existing.delivery,
                            remote_body: existing.remote_body,
                        },
                    );
                    rows.push(row);
                } else {
                    disposed_mismatch.push(existing);
                    let row = MessageRow::from_view(view);
                    next_rows.insert(row.index, RowSignals::from_row(&row));
                    rows.push(row);
                }
            } else {
                let row = MessageRow::from_view(view);
                next_rows.insert(row.index, RowSignals::from_row(&row));
                rows.push(row);
            }
        }
        displayed.peer = Some(peer);
        displayed.rows = next_rows;
        drop(displayed);

        ui.messages.set(rows);
        if open_peer {
            ui.open.set(Some(peer));
        }
        for signals in old_rows.into_values().chain(disposed_mismatch) {
            signals.dispose();
        }
    }

    /// Register rows for an earlier history page without overwriting rows already displayed for
    /// `peer`, returning the newly created rows to merge into `ui.messages`.
    pub(super) fn register_earlier_rows(
        &self,
        peer: PublicKey,
        views: Vec<MessageView>,
    ) -> Vec<MessageRow> {
        let mut displayed = self.displayed_rows.borrow_mut();
        if displayed.peer != Some(peer) {
            displayed.peer = Some(peer);
            let old = std::mem::take(&mut displayed.rows);
            for signals in old.into_values() {
                signals.dispose();
            }
        }
        views
            .into_iter()
            .filter_map(|view| {
                if displayed.rows.contains_key(&view.index) {
                    None
                } else {
                    let row = MessageRow::from_view(view);
                    displayed.rows.insert(row.index, RowSignals::from_row(&row));
                    Some(row)
                }
            })
            .collect()
    }

    /// Upsert newly arrived/sent rows for `peer`, updating existing per-row signals in place and
    /// returning newly inserted rows to merge into `ui.messages`.
    pub(super) fn upsert_new_rows(
        &self,
        peer: PublicKey,
        views: Vec<MessageView>,
    ) -> Vec<MessageRow> {
        let mut displayed = self.displayed_rows.borrow_mut();
        if displayed.peer != Some(peer) {
            displayed.peer = Some(peer);
            let old = std::mem::take(&mut displayed.rows);
            for signals in old.into_values() {
                signals.dispose();
            }
        }
        views
            .into_iter()
            .filter_map(|view| {
                if let Some(existing) = displayed.rows.get_mut(&view.index) {
                    if let Some(sig) = existing.delivery
                        && sig.get_untracked() != view.delivery
                    {
                        sig.set(view.delivery);
                    }
                    if let Some(sig) = existing.remote_body
                        && sig.with_untracked(|current| *current != view.body)
                    {
                        sig.set(view.body);
                    }
                    None
                } else {
                    let row = MessageRow::from_view(view);
                    displayed.rows.insert(row.index, RowSignals::from_row(&row));
                    Some(row)
                }
            })
            .collect()
    }

    /// Whether `index` is currently rendered in the active chat for `peer`.
    pub(super) fn has_displayed_row(&self, peer: &PublicKey, index: u64) -> bool {
        let displayed = self.displayed_rows.borrow();
        displayed.peer == Some(*peer) && displayed.rows.contains_key(&index)
    }

    /// Apply delivery, remote-body, body-variant replacement (`R53-P3-1`), and `place` updates for
    /// `entries` in `peer`'s active chat, returning `(place_updates, replaced_rows, old_signals)`.
    pub(super) fn apply_row_changes(
        &self,
        peer: &PublicKey,
        contact: Option<&Contact>,
        entries: &[(u64, HistoryEntry)],
        server_now: u64,
    ) -> (Vec<(u64, u64)>, Vec<MessageRow>, Vec<RowSignals>) {
        let mut place_updates = Vec::new();
        let mut replaced_rows = Vec::new();
        let mut disposed_signals = Vec::new();
        let mut displayed = self.displayed_rows.borrow_mut();
        if displayed.peer != Some(*peer) {
            return (place_updates, replaced_rows, disposed_signals);
        }
        for (index, entry) in entries {
            let Some(signals) = displayed.rows.get_mut(index) else {
                continue;
            };
            if let Some(contact) = contact {
                let view = contact.message_at(*index, entry.clone(), server_now);
                let next_discriminant = std::mem::discriminant(&view.body);
                if next_discriminant != signals.body_discriminant {
                    let delivery_signal = if view.outgoing {
                        if let Some(sig) = signals.delivery {
                            if sig.get_untracked() != view.delivery {
                                sig.set(view.delivery);
                            }
                            Some(sig)
                        } else {
                            Some(RwSignal::new(view.delivery))
                        }
                    } else {
                        None
                    };
                    let remote_body_signal = matches!(view.body, Body::Remote(_))
                        .then(|| RwSignal::new(view.body.clone()));
                    let row = MessageRow {
                        index: view.index,
                        place: view.place,
                        outgoing: view.outgoing,
                        at: view.at,
                        body: view.body,
                        delivery: view.delivery,
                        delivery_signal,
                        remote_body_signal,
                    };
                    let old = std::mem::replace(signals, RowSignals::from_row(&row));
                    // Dispose only signals that were NOT reused on `row`.
                    disposed_signals.push(RowSignals {
                        place: old.place,
                        body_discriminant: old.body_discriminant,
                        delivery: if delivery_signal.is_some() {
                            None
                        } else {
                            old.delivery
                        },
                        remote_body: old.remote_body,
                    });
                    replaced_rows.push(row);
                    continue;
                }
                if entry.outgoing
                    && let Some(sig) = signals.delivery
                {
                    let next_delivery = view.delivery;
                    if sig.get_untracked() != next_delivery {
                        sig.set(next_delivery);
                    }
                }
                if let Some(sig) = signals.remote_body
                    && sig.with_untracked(|current| *current != view.body)
                {
                    sig.set(view.body);
                }
            } else if entry.outgoing
                && let Some(sig) = signals.delivery
            {
                let next_delivery = entry.delivery();
                if sig.get_untracked() != next_delivery {
                    sig.set(next_delivery);
                }
            }
            if signals.place != entry.place {
                signals.place = entry.place;
                place_updates.push((*index, entry.place));
            }
        }
        (place_updates, replaced_rows, disposed_signals)
    }

    pub(super) fn close(&self, ui: &Ui) {
        self.cancel_pending_open();
        *self.displayed_history.borrow_mut() = None;
        ui.has_older_messages.set(false);
        ui.open.set(None);
        self.clear_displayed_messages(ui);
    }

    /// Invalidate open-chat state for a deleted `peer` (preserving queued opens targeting another
    /// peer) and emit a monotonic `Ui::deleted_peer` notification.
    pub(super) fn on_peer_deleted(&self, peer: PublicKey, ui: &Ui) {
        let mut tracker = self.open_tracker.get();
        tracker.invalidate_peer(peer);
        self.open_tracker.set(tracker);
        if self
            .displayed_history
            .borrow()
            .as_ref()
            .is_some_and(|d| d.peer == peer)
        {
            *self.displayed_history.borrow_mut() = None;
        }
        if ui.open.get_untracked() == Some(peer) {
            ui.has_older_messages.set(false);
            ui.open.set(None);
            self.clear_displayed_messages(ui);
        }
        let seq = self.deleted_peer_seq.get().wrapping_add(1).max(1);
        self.deleted_peer_seq.set(seq);
        ui.deleted_peer.set(Some((seq, peer)));
    }

    pub(super) fn clear_on_teardown(&self, ui: &Ui) {
        *self.displayed_history.borrow_mut() = None;
        self.cancel_pending_open();
        self.clear_displayed_messages(ui);
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::content::Kind;
    use zeroize::Zeroizing;

    #[test]
    fn upload_registry_tracks_files_running_cancelled_and_teardown() {
        let reg = UploadRegistry::default();
        let peer_a = [0x11u8; 32];
        let peer_b = [0x22u8; 32];
        let id_a = [0xAAu8; 16];
        let id_b = [0xBBu8; 16];
        let hash = [0xCCu8; 32];

        reg.insert_file(
            (peer_a, id_a, hash),
            ChunkSource::from_bytes("a.bin", "application/octet-stream", vec![1, 2]),
        );
        reg.insert_file(
            (peer_b, id_b, hash),
            ChunkSource::from_bytes("b.bin", "application/octet-stream", vec![3, 4]),
        );
        assert!(reg.has_file(&peer_a, &id_a));
        assert!(reg.get_file(&(peer_a, id_a, hash)).is_some());

        assert!(reg.start_running(id_a));
        assert!(
            !reg.start_running(id_a),
            "duplicate start must return false"
        );
        assert!(reg.is_running(&id_a));
        assert!(reg.snapshot_running().contains(&id_a));
        reg.stop_running(&id_a);
        assert!(!reg.is_running(&id_a));

        reg.mark_cancelled(id_a);
        assert!(reg.is_cancelled(&id_a));
        assert!(!reg.is_cancelled(&id_b));

        reg.remove_peer_files(&peer_a);
        assert!(!reg.has_file(&peer_a, &id_a));
        assert!(reg.has_file(&peer_b, &id_b));

        reg.start_running(id_b);
        reg.clear_on_teardown();
        assert!(!reg.has_file(&peer_b, &id_b));
        assert!(!reg.is_running(&id_b));
        assert!(!reg.is_cancelled(&id_a));
    }

    #[test]
    fn media_streams_lru_eviction_single_flight_waiters_and_teardown() {
        let media = MediaStreams::default();
        let peer = [0x33u8; 32];
        let id = [0x44u8; 16];
        let hash = [0x55u8; 32];

        // Fill LRU cache up to CHUNKS_DECRYPTED_KEPT, touch index 0 so index 1 becomes oldest.
        for idx in 0..CHUNKS_DECRYPTED_KEPT as u32 {
            media.cache_decrypted(
                (peer, 1, false, id, hash, 1024, idx),
                Rc::new(Zeroizing::new(vec![idx as u8])),
            );
        }
        assert_eq!(
            media
                .get_decrypted(&(peer, 1, false, id, hash, 1024, 0))
                .map(|c| c.as_slice().to_vec()),
            Some(vec![0])
        );
        // Inserting one more chunk evicts index 1 (not index 0, which was promoted to MRU).
        media.cache_decrypted(
            (peer, 1, false, id, hash, 1024, CHUNKS_DECRYPTED_KEPT as u32),
            Rc::new(Zeroizing::new(vec![99])),
        );
        assert!(
            media
                .get_decrypted(&(peer, 1, false, id, hash, 1024, 0))
                .is_some()
        );
        assert!(
            media
                .get_decrypted(&(peer, 1, false, id, hash, 1024, 1))
                .is_none()
        );

        // Single-flight loading: first caller owns load, second waits and wakes on finish_loading.
        let key = (peer, 1, false, id, hash, 1024, 7);
        assert!(media.begin_or_wait_loading(key).is_none());
        let mut waiter = media
            .begin_or_wait_loading(key)
            .expect("second caller waits");
        assert!(waiter.try_recv().ok().flatten().is_none());
        media.finish_loading(&key);
        assert!(
            waiter.try_recv().is_err(),
            "dropping senders must wake waiter"
        );

        // Teardown clears cache and wakes any inflight waiters.
        let key2 = (peer, 1, false, id, hash, 1024, 8);
        assert!(media.begin_or_wait_loading(key2).is_none());
        let mut waiter2 = media.begin_or_wait_loading(key2).expect("waiter");
        media.clear_on_teardown();
        assert!(
            media
                .get_decrypted(&(peer, 1, false, id, hash, 1024, 0))
                .is_none()
        );
        assert!(waiter2.try_recv().is_err());
    }

    #[test]
    fn send_queue_weak_flush_lock_raii_pruning_backoff_and_teardown() {
        let queue = SendQueue::default();
        let peer_a = [0xAAu8; 32];
        let peer_b = [0xBBu8; 32];

        // RAII Weak flush lock upgrades across overlapping holders and prunes only once all drop.
        {
            let lock1 = queue.peer_flush_lock(&peer_a);
            assert_eq!(queue.peer_flush_lock_strong_count(&peer_a), Some(1));
            queue.prune_peer_flush_lock(&peer_a);
            assert_eq!(
                queue.peer_flush_lock_strong_count(&peer_a),
                Some(1),
                "prune must not remove a live Weak entry"
            );
            {
                let lock2 = queue.peer_flush_lock(&peer_a);
                assert_eq!(queue.peer_flush_lock_strong_count(&peer_a), Some(2));
                drop(lock2);
            }
            assert_eq!(queue.peer_flush_lock_strong_count(&peer_a), Some(1));
            drop(lock1);
        }
        assert!(
            !queue.has_peer_flush_lock(&peer_a),
            "dropping final PeerFlushLock must auto-prune the Weak entry"
        );

        // Exponential approval backoff ladder: 15s -> 30s -> 60s -> 300s -> 300s.
        assert!(!queue.is_approval_backed_off(&peer_a));
        assert_eq!(queue.record_approval_backoff(&peer_a), 15_000);
        assert!(queue.is_approval_backed_off(&peer_a));
        assert_eq!(queue.record_approval_backoff(&peer_a), 30_000);
        assert_eq!(queue.record_approval_backoff(&peer_a), 60_000);
        assert_eq!(queue.record_approval_backoff(&peer_a), 300_000);
        assert_eq!(queue.record_approval_backoff(&peer_a), 300_000);
        queue.clear_approval_backoff(&peer_a);
        assert!(!queue.is_approval_backed_off(&peer_a));

        // FIFO enqueue / draining / wake / teardown.
        assert!(queue.enqueue(Sending::Content(peer_a, Kind::Text("1".into()))));
        assert!(!queue.enqueue(Sending::Content(peer_b, Kind::Text("2".into()))));
        queue.request_wake();
        assert!(queue.take_wake());
        assert!(!queue.take_wake());
        queue.mark_waits_sign_in(peer_a);
        assert!(queue.waits_for_sign_in(&peer_a));
        let _held = queue.peer_flush_lock(&peer_b);
        queue.request_wake();
        queue.record_approval_backoff(&peer_b);

        queue.clear_on_teardown();
        assert!(queue.pop_front().is_none());
        assert!(!queue.take_wake());
        assert!(!queue.waits_for_sign_in(&peer_a));
        assert!(!queue.is_approval_backed_off(&peer_b));
        assert!(queue.peer_flush_locks_is_empty());
        queue.finish_draining();
    }

    #[test]
    fn startup_flow_unlock_guard_refcounted_submissions_publish_pause_and_teardown() {
        let startup = StartupFlow::default();

        // Single-unlock RAII guard prevents overlapping unlocks and releases on drop.
        {
            let _guard = startup.try_begin_unlock().expect("first unlock acquires");
            assert!(startup.try_begin_unlock().is_none());
        }
        assert!(startup.try_begin_unlock().is_some());

        // Publish-wait pause flags and clock-skew dedup.
        assert!(!startup.is_publish_paused());
        startup.set_publish_waits_sign_in(true);
        assert!(startup.is_publish_paused());
        startup.set_publish_waits_settings(true);
        startup.on_publish_succeeded();
        assert!(!startup.is_publish_paused());

        assert!(startup.mark_clock_skew_warned());
        assert!(!startup.mark_clock_skew_warned());
        startup.clear_clock_skew_warned();
        assert!(startup.mark_clock_skew_warned());

        // Ref-counted live submissions keep cancellation active until the last task finishes.
        let draft = PendingNewChat {
            key: "peer".into(),
            name: "Peer".into(),
            server: None,
            pq_pinned: false,
            allow_classical: false,
            auto_start: true,
        };
        let id = startup.begin_new_chat_submit(draft);
        startup.begin_sign_in_auto_start(id);
        startup.set_in_flight_start_chat(id, false);
        startup.set_publish_waits_settings(true);
        startup.clear_on_teardown();

        assert!(
            startup.is_submission_cancelled(id),
            "teardown must cancel active startup submissions"
        );
        assert!(!startup.is_publish_paused());
        assert!(startup.mark_clock_skew_warned());
        // First task finishes -> second overlapping task still observes cancellation.
        startup.finish_submission(id);
        assert!(startup.is_submission_cancelled(id));
        // Second task finishes -> tombstone is pruned cleanly.
        startup.finish_submission(id);
        assert!(!startup.is_submission_cancelled(id));
    }

    #[test]
    fn open_chat_state_tracks_navigation_delete_signals_and_teardown() {
        let ui = Ui::new();
        let open_chat = OpenChatState::default();
        let peer_a = [0x11u8; 32];
        let peer_b = [0x22u8; 32];

        let gen_a = open_chat.begin_open(peer_a);
        assert!(open_chat.tracker().is_current(gen_a));
        open_chat.set_displayed_history(DisplayedHistory {
            peer: peer_a,
            history_loaded: true,
            loaded_start: 10,
            pending_entries: vec![],
        });
        assert_eq!(open_chat.loaded_start_for(peer_a), Some(10));

        let view = MessageView {
            index: 0,
            place: 1,
            outgoing: true,
            at: 100,
            body: Body::Text("hello".into()),
            delivery: Delivery::Pending,
        };
        open_chat.set_displayed_messages(&ui, peer_a, vec![view], true);
        assert!(open_chat.is_settled_on(ui.open.get_untracked(), peer_a));

        // Deleting peer_b does NOT invalidate peer_a's open tracker or history, but bumps seq.
        open_chat.on_peer_deleted(peer_b, &ui);
        assert!(open_chat.tracker().is_current(gen_a));
        assert!(open_chat.is_settled_on(ui.open.get_untracked(), peer_a));
        assert_eq!(ui.deleted_peer.get_untracked(), Some((1, peer_b)));

        // Deleting peer_a invalidates gen_a, clears ui.open/messages, and bumps seq monotonically.
        open_chat.on_peer_deleted(peer_a, &ui);
        assert!(open_chat.tracker().was_deleted(gen_a));
        assert!(!open_chat.is_history_loaded_for(peer_a));
        assert_eq!(ui.open.get_untracked(), None);
        assert!(ui.messages.with_untracked(Vec::is_empty));
        assert_eq!(ui.deleted_peer.get_untracked(), Some((2, peer_a)));

        // Teardown invalidates any queued open and scrubs displayed history & rows.
        let gen_b = open_chat.begin_open(peer_b);
        open_chat.set_displayed_history(DisplayedHistory {
            peer: peer_b,
            history_loaded: true,
            loaded_start: 0,
            pending_entries: vec![],
        });
        open_chat.clear_on_teardown(&ui);
        assert!(!open_chat.tracker().is_current(gen_b));
        assert!(!open_chat.is_history_loaded_for(peer_b));
        assert!(ui.messages.with_untracked(Vec::is_empty));
    }
}
