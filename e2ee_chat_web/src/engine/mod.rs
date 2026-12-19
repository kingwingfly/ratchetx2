//! The client: the vault, the identity and the sessions, and what the page asks of them.
//!
//! The engine keeps the state; the page only shows the [`Ui`] signals that the engine updates.
//! One lock orders everything that changes the state, so that the sync loop and the page take
//! turns, and every change is saved before it shows.

mod attachments;
mod call;
mod contact;
mod handshake;
mod outbox;
mod runtime;
mod settings;
mod streaming;
mod sync;
#[cfg(test)]
mod tests;

use crate::call::manager::CallManager;
use crate::content::{Kind, MAX_VOICE_WAVEFORM_BYTES};
use crate::glue::LockStatus;
use crate::kdf_worker::KdfCancelToken;
use crate::notify::CloseHandle;
use crate::signer::{RootCell, SignerError};
use crate::state::{
    Body, ContactView, Delivery, Dialog, FailedDraft, Link, Me, MessageView, MessagesChangeKind,
    PendingNewChat, Phase, SignIn, SignInSuccessAction, Ui, UnavailableReason,
    is_chat_pane_unobscured, merge_ordered_rows, order, order_rows,
};
use crate::transport::{Connect, Fetch};
use crate::util::{describe, now, root_pk_from_invite, root_pk_to_url, short, size_u64, sleep};
use crate::vault::{
    AppState, CarriedDeferredTimestamp, ContactState, DeferredEnvelope, DeferredInitial,
    DeferredRecord, GuardedAppState, HistoryEntry, HistoryRecoveryPage, LoadedUpload,
    OutgoingRecord, PendingRevoke, PendingUpload, UploadMutation, Vault, VaultPresence,
};
use crate::{glue, transport};
use attachments::{ChunkSource, upload::VoiceNoteMeta};
use contact::{
    Contact, DisplayedEntry, FarewellMode, restore_contacts, stored_contacts_with_preserved,
};
use futures_util::future::{Either, select};
use futures_util::lock::Mutex;
use handshake::encrypt_session_farewells;
use leptos::prelude::*;
use leptos::task::spawn_local;
use pq_identity::{AccountId, RootPublicKey};
#[cfg(test)]
use runtime::OpenTracker;
use runtime::{
    DisplayedHistory, MediaStreams, OpenChatState, SendQueue, StartupFlow, UploadRegistry,
};
use session::attachment::CHUNK_SIZE;
use session::protocol::attachment::DEFAULT_MAX_CHUNKS;
use session::{
    Client, ClientState, ErrorKind, PendingGrant, PrekeyId, Session, SessionState,
    normalize_audience, proto,
};
use sha2::{Digest, Sha256};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use zeroize::Zeroizing;

/// Why an attachment's upload has not started.
const WAITS_SIGN_IN: &str = "waits for you to sign in to the server";
/// Why what takes a sign-in never goes from a page that is not the server's own, which cannot
/// sign in to it.
const NOT_SIGNED_IN_HERE: &str =
    "the server keeps it only for those signed in to it, and only its own page can sign in";
/// Plain-English message surfaced when the local device clock disagrees with the server clock
/// beyond [`session::DEFAULT_MAX_TRUSTED_DRIFT_MS`].
pub(super) const CLOCK_SKEW_MESSAGE: &str = "Your device clock appears to be out of sync with the \
     server by more than 24 hours. Correct your system time and try again.";
/// ML-KEM-1024 one-time prekeys in each v3 initial/rotating publish or OPK batch refill.
const ONE_TIME_PREKEYS: usize = 20;
/// Maximum OPKs per RFC 9162 Merkle batch (`MAX_OPK_BATCH_SIZE = 64`).
const SERVER_MAX_ONE_TIME_PREKEYS: usize = pq_identity::MAX_OPK_BATCH_SIZE;
/// Replenish one-time prekeys (without rotating SPK) once this many are used...
const REFILL_USED: u32 = 10;
/// ... and rotate the signed prekey once it is this old, in milliseconds.
const REPUBLISH_AGE: u64 = 7 * 24 * 60 * 60 * 1000;
/// Cooldown between manual operational key rotations (5 seconds).
pub(super) const MANUAL_CERT_ROTATION_COOLDOWN_MS: u64 = 5_000;
/// Maximum permitted total length of an invitation link or URL fragment.
pub const MAX_INVITE_URL_LEN: usize = 512;
/// Structured error returned by [`Engine::create`] and [`Engine::unlock`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultOpenError {
    /// Key derivation or off-thread signing was cancelled explicitly by the user or aborted on `pagehide`.
    Cancelled,
    /// Creation or unlock failed for a user-visible reason.
    Failed(String),
}

impl From<SignerError> for VaultOpenError {
    fn from(error: SignerError) -> Self {
        match error {
            SignerError::Cancelled => Self::Cancelled,
            other => Self::Failed(other.to_string()),
        }
    }
}

/// Structured error returned by [`Engine::start_chat`] so the UI can offer actionable prompts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartChatError {
    /// The server requires sign-in on this page's origin before fetching prekeys / starting a chat.
    SignInRequired,
    /// The peer's operational signing certificate was compromise-revoked.
    CertRevoked,
    /// Certificate rollback or equivocation was detected for this peer.
    CertEquivocation,
    DowngradeDetected,
    PeerCertExpired,
    PeerManifestExpired,
    /// The user dismissed or backed out of the startup form before the chat was created.
    Cancelled,
    Other(String),
}
/// Maximum milliseconds to wait for a proactive `/auth` check when unlocking via an invitation link.
const AUTH_CHECK_TIMEOUT: i32 = 1_500;
/// Maximum UTF-8 byte length for an outgoing text message (32 KiB; fits well under the 64 KiB
/// `PushV3` inline envelope cap alongside pure-PQC ratchet headers and optional carried initial).
pub const MAX_TEXT_BYTES: usize = 32 << 10;
/// Attachments up to this many bytes that are images, videos or audio show in the chat, fetched
/// as they are about to show; larger ones show as files, fetched once opened.
pub const MEDIA_INLINE_MAX: u64 = 8 << 20;
/// The largest file to send: as many chunks as the server takes, unless it says otherwise.
pub const MAX_FILE_SIZE: usize = DEFAULT_MAX_CHUNKS as usize * CHUNK_SIZE;
pub use crate::util::{NAME_MAX, sanitize_shared_name};

/// `name`, trimmed, unless it is longer than [`NAME_MAX`].
fn checked_name(name: &str) -> Result<String, String> {
    let name = name.trim();
    if name.chars().count() > NAME_MAX {
        return Err(format!("A name has at most {NAME_MAX} characters."));
    }
    Ok(name.to_string())
}
/// Milliseconds between asking for a chunk not uploaded yet, doubling up to the second...
const POLL_CHUNK_MIN: i32 = 500;
const POLL_CHUNK_MAX: i32 = 4_000;
/// ... until none came for this long, as the sender may have stopped.
const STALLED: i32 = 60_000;
/// Milliseconds before uploading a chunk again while the server cannot be reached, doubling up
/// to the second.
const RETRY_MIN: i32 = 1_000;
const RETRY_MAX: i32 = 30_000;
/// The history entries shown when a chat opens, without their files, which load when shown;
/// and read at a time to list a chat's files.
const HISTORY_SHOWN: u64 = 500;
/// Milliseconds between syncs: right after something happened, at most while idle, and while
/// the user is away, when the client has no notifications. Workers bill per request, so idle
/// pages back off, and pages left alone all but stop: the Worker and its Durable Objects then scale to
/// nothing.
const POLL_FAST: i32 = 3_000;
const POLL_SLOW: i32 = 30_000;
const POLL_AWAY: i32 = 30 * 60_000;
const POLL_STEP: i32 = 250;
/// The user is away once the page has been hidden this long, or out of focus this long, in
/// milliseconds: a glance at another tab or window keeps the notifications.
const HIDDEN_GRACE: u64 = 30_000;
const UNFOCUSED_GRACE: u64 = 5 * 60_000;
/// Milliseconds between checks of whether the user is away, while subscribed or waiting to.
const AWAY_CHECK: i32 = 1_000;
/// Milliseconds between syncs while notifications come, which only catch what they missed.
const POLL_LIVE: i32 = 300_000;
/// Milliseconds before subscribing again after the socket closed, doubling up to the second.
const RESUBSCRIBE_MIN: i32 = 1_000;
const RESUBSCRIBE_MAX: i32 = 60_000;
/// Decrypted chunks the streams keep, all of them together, as a player asks for one more than
/// once, e.g. as it seeks: beyond, the oldest go, so that however many players show, as in a file
/// browser of videos, they hold little plaintext.
const CHUNKS_DECRYPTED_KEPT: usize = 4;
/// Most clocks a chat keeps in each list of messages waiting for an event, either way: beyond,
/// the oldest are dropped, so that a chat left alone cannot grow the state, which each save
/// writes whole.
const EVENTS_KEPT: usize = 1_000;

/// Tri-state destructive expiry classification driven strictly by trustworthy server time
/// (`Round 8e H3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::engine) enum TrustedExpiry {
    /// Trustworthy server time confirms the TTL has elapsed (`expires > 0 && expires <= server_now`).
    Expired,
    /// Non-expiring (`expires == 0`) or trustworthy server time confirms the TTL is still live.
    Live,
    /// No recent trustworthy server clock sample exists; destructive expiry cleanup must wait.
    Unknown,
}

pub struct Engine<V = Vault> {
    /// Lets callbacks and background uploads hold the engine only while they run.
    handle: std::rc::Weak<Self>,
    ui: Ui,
    inner: Rc<Mutex<Option<Inner<V>>>>,
    root: Rc<RootCell>,
    /// Serializes unified `mailbox.v3` fetch/ack passes without holding `self.inner` across RTTs.
    mailbox_lock: Mutex<()>,
    /// Serializes `handshake.v3` inbox `list`/`process`/`ack` pagination without holding
    /// `self.inner` across network RTTs (preventing concurrent resurrection of deleted requests).
    inbox_lock: Mutex<()>,
    /// Serializes full prekey/manifest publishes without holding `self.inner` across network RTTs.
    publish_lock: Mutex<()>,
    /// Single-flight lock coalescing silent 50-day background cert renewal, `< 31 days` runway
    /// forced renewal, and manual operational key rotation/revocation. Strictly below
    /// `peer_flush_lock (R1)` and strictly above `publish_lock (R2)` / `inbox_lock (R3)` /
    /// `Engine::inner (R5)`. Never acquires `peer_flush_lock`.
    cert_rotation_lock: Mutex<()>,
    /// Whether an operational signing key rotation/revocation is currently executing off-thread.
    cert_rotating: Cell<bool>,
    /// Monotonic ms timestamp of the last manual operational key rotation click (rate-limiting).
    last_manual_cert_rotation_ms: Cell<u64>,
    /// Serializes `RevokeWriteTokenV3` and `RegisterWriteTokenV3` RPCs across `sync()` and
    /// interactive flows (e.g. `accept_for_gen` and `finish_existing_contact_start_chat`) so a
    /// delayed revoke or concurrent sync can never duplicate or reorder a grant registration for
    /// the same peer slot. Strictly below `peer_flush_lock` and strictly above `Engine::inner`;
    /// always dropped before calling `rotate_operational_key_for_reason`, and disjoint from
    /// `publish_lock`, `inbox_lock`, and `mailbox_lock`.
    grant_sync_lock: Mutex<()>,
    /// Monotonic identity generator for [`HistoryAttachmentIdBuilder`] instances (`DR-7`) so
    /// delayed or cancelled workers from an aborted builder can never corrupt a replacement builder.
    next_attachment_index_builder_id: Cell<u64>,
    /// Builder IDs whose in-flight paged attachment-ID scan future was dropped while
    /// `Engine::inner` was contended, telling only the matching builder to reset cleanly (`DR-7`).
    aborted_attachment_index_builders: RefCell<HashSet<u64>>,
    /// Serializes appearance theme Vault saves outside `self.inner` so rapid Settings clicks
    /// coalesce onto the latest selection without racing or losing updates.
    theme_save_lock: Mutex<()>,
    /// Monotonic counter bumped on each staged theme preference update.
    theme_save_seq: Cell<u64>,
    /// Latest staged `(vault_gen, seq, pref)` awaiting Vault persistence.
    theme_desired: Cell<Option<(u64, u64, crate::theme::ThemePreference)>>,
    /// Whether `take_initial_messages_with_replayed` has cleanly drained the relay inbox (`has_more
    /// == false` with zero unacked deferred items and empty `pending_inbox_acks`) since the latest
    /// unlock or inbox list start. Conservative `false` until proven clean so manual/mandatory
    /// publishes preserve `oldest_evictable_signed_prekey` instead of destroying a key needed by a
    /// `listed = 1` greeting.
    inbox_drained_clean: Cell<bool>,
    /// Monotonic vault lifecycle generation bumped on every create/unlock and synchronously inside
    /// [`Engine::teardown_on_pagehide`] so any in-flight async continuation aborts cleanly without
    /// mutating IndexedDB or repopulating `Ui` signals.
    vault_generation: Rc<Cell<u64>>,
    /// Set synchronously inside [`Engine::teardown_on_pagehide`]: if `self.inner` was held by an
    /// in-flight async task during `pagehide`, [`InnerGuard::drop`] immediately takes and drops
    /// `Inner` as soon as that task exits the mutex.
    shutting_down: Rc<Cell<bool>>,
    /// Synchronous close handle for the active notification WebSocket, invoked directly on
    /// `pagehide` without awaiting `self.inner`.
    ws_close: RefCell<Option<CloseHandle>>,
    /// Monotonic timestamp (ms) since the page has been hidden or out of focus, if it is.
    away_since: Cell<Option<u64>>,
    /// Active attachment uploads, local file sources, and cancellation state.
    uploads: Rc<UploadRegistry>,
    /// Active service-worker media streams, decrypted chunk LRU cache, and inflight chunk waiters.
    media: MediaStreams,
    /// Outbox FIFO queue, sync wake flag, sign-in holds, approval backoff, and per-peer flush locks.
    queue: SendQueue,
    /// Vault unlock guard, sign-in / `NewChat` submission flow, publish-wait flags, and clock skew.
    startup: StartupFlow,
    /// Open-chat navigation tracker, displayed history window, per-row signals, and delete counter.
    open_chat: OpenChatState,
    /// Active/ringing 1:1 Pure-PQC WebRTC call runtime state and incoming signaling queue.
    call: Rc<CallManager>,
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) scheduled_mark_read_peer: Cell<Option<AccountId>>,
}

/// Loaded history page returned by [`Engine::load_history_window`] together with its read-tracking
/// entries.
struct LoadedHistoryPage {
    messages: Vec<MessageView>,
    loaded_start: u64,
    has_unavailable: bool,
    entries: Vec<DisplayedEntry>,
}

/// Whether the browser tab is currently visible (always `true` in native tests).
#[cfg(target_arch = "wasm32")]
pub(super) fn is_page_visible() -> bool {
    !document().hidden()
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn is_page_visible() -> bool {
    true
}

/// Result of [`Engine::load_history`], distinguishing a missing contact from a vault load failure.
enum LoadedHistory {
    Missing,
    Loaded(LoadedHistoryPage),
    Failed(String),
}

/// Result of [`Engine::open`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenOutcome {
    /// The requested chat (or chat list) is now active on screen.
    Opened,
    /// A newer [`Engine::open`] or chat deletion superseded this call before it completed.
    Superseded,
    /// The request could not be opened (vault locked, own identity key, or unknown contact).
    Ignored,
}

/// SHA-256 digest of an attachment key, binding plaintext/file caches without storing raw keys as map keys.
pub(crate) fn attachment_key_hash(key: &[u8]) -> [u8; 32] {
    Sha256::digest(key).into()
}

/// Cache key binding a stream chunk to its exact
/// `(peer, conversation_gen, outgoing, source_rev, attachment_id, key_hash, size, chunk_index)`
/// (`R35-P2-6`, `R36-P2-9`, `R37-P3-2`, `P2-17`).
///
/// `source_rev` is `0` for server/vault-authenticated chunks and the monotonic local preview
/// revision for sender-local file chunks so replacing a resume source file never collides with
/// previously cached unsealed suffix chunks.
pub(crate) type ChunkOf = (AccountId, u64, bool, u64, [u8; 16], [u8; 32], u64, u32);

/// Shared decrypted stream chunk buffer, zeroized on drop when the last reference clears.
pub type DecryptedChunk = Rc<Zeroizing<Vec<u8>>>;

/// Failure returned by [`Engine::send_voice_note`] and [`Engine::send_voice_note_tracked`],
/// handing back the recorded audio file and waveform so non-tracked callers can retain the
/// recording in preview instead of losing it (`DR-14`).
pub struct VoiceSendError {
    pub message: String,
    #[allow(dead_code)]
    pub file: web_sys::File,
    #[allow(dead_code)]
    pub waveform: Vec<u8>,
}

/// Immutable destination snapshot captured when a user starts an attachment drag or opens the
/// native file picker so mid-gesture navigation, conversation recreation, or vault lock/reopen
/// can never misdirect files to another chat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttachmentTarget {
    pub peer: AccountId,
    pub conversation_gen: u64,
    pub vault_gen: u64,
}

/// Correlation metadata for a text submission so local validation or IndexedDB persistence
/// failures restore the text safely without overwriting anything typed afterward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundDraftMeta {
    pub id: u64,
    pub conversation_gen: u64,
    pub text: String,
}

/// Labels for an outbound shared-contact card so success/failure notifications reflect durable
/// local outbox acceptance rather than mere in-memory queue admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundShareMeta {
    pub subject_label: String,
    pub recipient_label: String,
}

/// Boxed payload for [`Sending::ContentTracked`] to keep the `Sending` queue enum compact.
#[derive(Debug, PartialEq)]
pub struct TrackedContent {
    pub peer: AccountId,
    pub conversation_gen: u64,
    pub content: Kind,
    pub draft: Option<OutboundDraftMeta>,
    pub share: Option<OutboundShareMeta>,
}

/// What was sent, waiting its turn to go: a message, or a file, which is read, or starts
/// uploading, first.
#[derive(Debug, PartialEq)]
pub enum Sending {
    #[cfg(all(test, not(target_arch = "wasm32")))]
    Content(AccountId, Kind),
    ContentTracked(Box<TrackedContent>),
    FileForGen {
        target: AttachmentTarget,
        file: web_sys::File,
    },
    #[allow(dead_code)] // Consumed by Phase 2b voice-message UI.
    VoiceNote {
        peer: AccountId,
        expected_conversation_gen: Option<u64>,
        submission_id: Option<u64>,
        file: web_sys::File,
        duration_ms: u32,
        waveform: Vec<u8>,
    },
}

impl Sending {
    pub(super) fn peer(&self) -> AccountId {
        match self {
            #[cfg(all(test, not(target_arch = "wasm32")))]
            Self::Content(peer, _) => *peer,
            Self::ContentTracked(tracked) => tracked.peer,
            Self::VoiceNote { peer, .. } => *peer,
            Self::FileForGen { target, .. } => target.peer,
        }
    }
}

/// RAII mutex guard over `Engine::inner` that automatically wipes `Inner` on exit if synchronous
/// `pagehide` teardown fired while this guard was held across an `.await`.
pub(super) struct InnerGuard<'a, V> {
    engine: &'a Engine<V>,
    guard: futures_util::lock::MutexGuard<'a, Option<Inner<V>>>,
}

impl<V> std::ops::Deref for InnerGuard<'_, V> {
    type Target = Option<Inner<V>>;
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl<V> std::ops::DerefMut for InnerGuard<'_, V> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl<V> Drop for InnerGuard<'_, V> {
    fn drop(&mut self) {
        if self.engine.shutting_down.get() {
            let _ = self.guard.take();
        }
    }
}

/// Outbox head currently in flight in `Engine::flush`'s lock-free `PushV2` RPC (or already
/// accepted by the relay and awaiting local `commit_outbox_item` persistence), protecting it
/// from concurrent `requeue_sealed` unsealing until its local commit settles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct InFlightPush {
    pub(super) conversation_gen: u64,
    pub(super) history_index: u64,
    pub(super) clock: u64,
    pub(super) session_id: Option<[u8; 32]>,
    pub(super) relayed: bool,
}

/// The unlocked client.
pub(super) struct Inner<V = Vault> {
    vault: Rc<V>,
    /// Monotonic `glue::lock_generation()` captured when this `Inner` was constructed so any
    /// persistence attempt that outlives `pagehide` fails closed even before touching `V`.
    lock_generation: u64,
    /// The server's address.
    server: String,
    /// Canonical expected server audience derived from `server` via `expected_audience_from_url`.
    audience: String,
    /// Last known server-stored ML-KEM-1024 OPK count (baseline at last publish or refill
    /// response, before subtracting `state.used_one_time_prekeys`).
    last_server_opks: Option<u32>,
    /// Exact OPK IDs currently believed queued on the relay in FIFO order (`Some` after a full
    /// publish; `None` after reload, publish reconciliation, or pool desync).
    relay_opk_queue: Option<std::collections::VecDeque<PrekeyId>>,
    /// Exact OPK IDs already popped from the relay FIFO queue whose greetings have not yet been
    /// accepted locally.
    relay_claimed_opks: HashSet<PrekeyId>,
    /// OPK IDs accepted locally since the latest publish/refill baseline.
    accepted_opks_since_baseline: HashSet<PrekeyId>,
    /// Whether an SPK-only fallback greeting requested a bounded OPK refill probe.
    opk_fallback_probe_pending: bool,
    /// Unix ms timestamp before which SPK-only greetings will not trigger another refill probe.
    opk_fallback_probe_cooldown_until: u64,
    /// What is saved besides the client and contacts, which are kept below.
    state: AppState,
    /// Encrypted inbox initials retained in the separate `deferred` vault sidecar record.
    deferred_initials: Vec<DeferredInitial>,
    /// Earliest timestamps (Unix ms) at which deferred carried initials referencing an SPK
    /// were retained, bounding signed-prekey preservation across rotations.
    carried_deferred_timestamps: Vec<CarriedDeferredTimestamp>,
    /// Raw mailbox envelopes buffered for stalled/rekeying peers so the unified
    /// mailbox cursor advances immediately for all active peers.
    deferred_envelopes: Vec<DeferredEnvelope>,
    client: Client<Connect>,
    contacts: Vec<Contact>,
    /// Rejected contact records from vault unlock preserved intact across subsequent snapshots so
    /// unrelated saves never permanently delete recoverable contact metadata.
    preserved_invalid_contacts: Vec<ContactState>,
    /// A non-rollbackable state change still needs a successful transaction.
    unsaved_state: bool,
    /// Inbox IDs to commit with their deferred ciphertext before they become eligible for ack.
    deferred_acks_after_save: Vec<u64>,
    /// A later transaction committed that change. Refresh contact and identity views on sync.
    contacts_dirty_late: bool,
    /// History records that a save failed to write after what they record could not be undone:
    /// initial messages, which the server deleted once taken, and the greeting of a chat started.
    /// Each save writes them too, until one succeeds, so that the history has no gap.
    /// RAII-zeroized on drop (`Round 8e L3`).
    unsaved: crate::vault::ZeroizingHistoryRecords,
    /// Requeued outbox records that a save failed to write after an accepted replacement session
    /// reset `outbox[*].sealed = false` in memory. Each save writes them before any caller
    /// `outgoing` updates until one succeeds so `seal_next` never reads stale empty-content
    /// sealed outbox records from IndexedDB.
    unsaved_outbox: Vec<(AccountId, u64, Option<OutgoingRecord>)>,
    /// The chats whose records left unsaved a save wrote, which then show them.
    saved_late: Vec<AccountId>,
    /// Per-peer outbox head currently in flight in `PushV3`, deferred from `requeue_sealed`
    /// unsealing until the push result commits or fails.
    in_flight_push: HashMap<AccountId, InFlightPush>,
    /// Vault-session-wide attachment-ID index across all live contacts' history
    /// entries and unsealed legacy outbox records (`R69-P1-2`, `R69-P2-9`, `R70-P3-2`). Populated
    /// lazily once per unlocked session in bounded lock-free pages and updated incrementally on
    /// every committed `save_with` / `promote_upload_with` / `forget_peer` with a global refcount
    /// map so relay-assigned upload-ID collision lookups run in true `O(1)`.
    history_attachment_ids: Option<HistoryAttachmentIdIndex>,
    /// Resumable paged builder for [`Self::history_attachment_ids`], releasing `Engine::inner`
    /// between history pages while reconciling concurrent commits and deletions.
    history_attachment_ids_builder: Option<HistoryAttachmentIdBuilder>,
    /// Peerless relay-delete rows awaiting durable staging into `state.pending_attachment_deletes`
    /// after a transient storage error or hard-cap saturation (`P2-12`). Kept outside
    /// `state.pending_attachment_deletes` so `drain_pending_deletes` never drains uncommitted
    /// rows before their staging transaction commits.
    pub(super) pending_unsaved_peerless_deletes: Vec<crate::vault::PendingAttachmentDelete>,
}

/// One bounded lock-free work unit for building [`Inner::history_attachment_ids`].
#[derive(Clone, PartialEq, Eq)]
enum AttachmentIndexScanUnit {
    HistoryPage {
        peer: AccountId,
        conv_gen: u64,
        is_preserved: bool,
        start: u64,
        end: u64,
    },
    LegacyOutboxBatch {
        peer: AccountId,
        conv_gen: u64,
        is_preserved: bool,
        indices: Vec<u64>,
    },
}

impl AttachmentIndexScanUnit {
    fn peer(&self) -> AccountId {
        match self {
            Self::HistoryPage { peer, .. } | Self::LegacyOutboxBatch { peer, .. } => *peer,
        }
    }

    fn invalidation_key(&self) -> (AccountId, u64, bool) {
        match self {
            Self::HistoryPage {
                peer,
                conv_gen,
                is_preserved,
                ..
            }
            | Self::LegacyOutboxBatch {
                peer,
                conv_gen,
                is_preserved,
                ..
            } => (*peer, *conv_gen, *is_preserved),
        }
    }
}

/// Resumable incremental scan state for [`Inner::history_attachment_ids`].
struct HistoryAttachmentIdBuilder {
    /// Unique monotonic generation identifying this builder instance (`DR-7`).
    id: u64,
    index: HistoryAttachmentIdIndex,
    /// Pending history pages and legacy unsealed outbox batches across live and preserved contacts.
    pending: std::collections::VecDeque<AttachmentIndexScanUnit>,
    /// Number of scan futures currently executing outside `Engine::inner`.
    active_chunks: usize,
    /// `(peer, conversation_gen, is_preserved)` identities deleted while the scan was in progress.
    invalidated_peers: HashSet<(AccountId, u64, bool)>,
    /// Slots updated by committed vault writes while the incremental scan was in progress (`P3-5`),
    /// preventing older in-flight scan pages from overwriting newer post-commit deltas.
    committed_slots: HashSet<(AccountId, u64, AttachmentIdSource)>,
}

fn attachment_id_from_history_entry(entry: &HistoryEntry) -> Option<[u8; 16]> {
    let Kind::Attachment(ptr) = entry.content.as_ref()?.kind.as_ref()? else {
        return None;
    };
    <[u8; 16]>::try_from(ptr.id.as_slice()).ok()
}

fn attachment_id_from_outgoing_record(rec: &OutgoingRecord) -> Option<[u8; 16]> {
    if rec.content.is_empty() {
        return None;
    }
    let kind = crate::vault::ZeroizingKind::from_bytes(&rec.content);
    let Kind::Attachment(ptr) = kind.as_ref().and_then(|k| k.as_ref())? else {
        return None;
    };
    <[u8; 16]>::try_from(ptr.id.as_slice()).ok()
}

/// Record store contributing an attachment-ID reference at `(peer, index)` (`P3-5`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum AttachmentIdSource {
    History,
    Outgoing,
}

type PeerAttachmentSlots = HashMap<[u8; 16], HashSet<(u64, AttachmentIdSource)>>;

/// Companion per-peer, reverse-slot, and global-refcount index of persisted attachment IDs
/// (`R70-P3-2`, `P3-5`) so collision probes are `O(1)` regardless of contact count while record
/// replacements, outgoing removals, and `forget_peer` apply exact removal/replacement deltas.
#[derive(Default)]
pub(super) struct HistoryAttachmentIdIndex {
    by_peer: HashMap<AccountId, PeerAttachmentSlots>,
    by_slot: HashMap<(AccountId, u64, AttachmentIdSource), [u8; 16]>,
    counts: HashMap<[u8; 16], usize>,
}

impl HistoryAttachmentIdIndex {
    fn set_slot(
        &mut self,
        peer: AccountId,
        index: u64,
        source: AttachmentIdSource,
        new_id: Option<[u8; 16]>,
    ) {
        let slot = (peer, index, source);
        if let Some(&old_id) = self.by_slot.get(&slot) {
            if Some(old_id) == new_id {
                return;
            }
            self.by_slot.remove(&slot);
            if let Some(peer_map) = self.by_peer.get_mut(&peer) {
                let mut remove_id = false;
                if let Some(slots) = peer_map.get_mut(&old_id) {
                    slots.remove(&(index, source));
                    remove_id = slots.is_empty();
                }
                if remove_id {
                    peer_map.remove(&old_id);
                    if let std::collections::hash_map::Entry::Occupied(mut entry) =
                        self.counts.entry(old_id)
                    {
                        let count = entry.get_mut();
                        *count = count.saturating_sub(1);
                        if *count == 0 {
                            entry.remove();
                        }
                    }
                }
                if peer_map.is_empty() {
                    self.by_peer.remove(&peer);
                }
            }
        }
        if let Some(id) = new_id {
            self.by_slot.insert(slot, id);
            let peer_map = self.by_peer.entry(peer).or_default();
            let inserted_id = !peer_map.contains_key(&id);
            peer_map.entry(id).or_default().insert((index, source));
            if inserted_id {
                *self.counts.entry(id).or_insert(0) += 1;
            }
        }
    }

    fn remove_peer(&mut self, peer: &AccountId) {
        if let Some(ids) = self.by_peer.remove(peer) {
            for (id, slots) in ids {
                for (index, source) in slots {
                    self.by_slot.remove(&(*peer, index, source));
                }
                if let std::collections::hash_map::Entry::Occupied(mut entry) =
                    self.counts.entry(id)
                {
                    let count = entry.get_mut();
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        entry.remove();
                    }
                }
            }
        }
    }

    pub(super) fn contains(&self, id: &[u8; 16]) -> bool {
        self.counts.contains_key(id)
    }

    pub(super) fn entries_with_id(&self, id: &[u8; 16]) -> Vec<(AccountId, Vec<u64>)> {
        if !self.counts.contains_key(id) {
            return Vec::new();
        }
        self.by_peer
            .iter()
            .filter_map(|(peer, ids)| {
                ids.get(id).map(|slots| {
                    let mut list: Vec<u64> = slots.iter().map(|&(idx, _)| idx).collect();
                    list.sort_unstable();
                    list.dedup();
                    (*peer, list)
                })
            })
            .collect()
    }
}

/// Which server RPC surface produced a protocol error, controlling whether `Unimplemented`
/// should trip the global `Ui::update_required` banner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ProtocolRpcScope {
    /// Required core `handshake.v3` / `mailbox.v3` RPCs.
    CoreV3,
    /// Optional `attachment.v1` upload/download/delete RPCs.
    #[cfg_attr(not(test), allow(dead_code))]
    Attachment,
}

/// Whether `error` on an RPC in `scope` should trip the global `Ui::update_required` banner
/// (and slow foreground polling to `POLL_LIVE`).
///
/// The core v3 handler must report a confirmed Connect `Unimplemented` server refusal.
pub(super) fn should_require_update_for_rpc(
    scope: ProtocolRpcScope,
    error: &session::Error,
) -> bool {
    scope == ProtocolRpcScope::CoreV3
        && error.is_server_refusal()
        && error.is_connect_error()
        && error.kind() == ErrorKind::Unimplemented
}

impl Engine<Vault> {
    pub fn new(ui: Ui) -> Rc<Self> {
        Self::empty(ui)
    }
}

#[cfg(test)]
#[allow(dead_code)]
impl<V: VaultStore> Engine<V> {
    /// Construct an already-unlocked engine backed by `inner` for deterministic async tests.
    pub(super) fn with_inner(
        ui: Ui,
        inner: Inner<V>,
        root: &pq_identity::RootSecretKey,
    ) -> Rc<Self> {
        let engine = Self::empty(ui);
        let generation = engine.bump_vault_generation();
        engine.root.handle(generation).install_test_key(root);
        engine
            .startup
            .set_can_sign_in_here(same_server(&inner.server, &origin()));
        engine.refresh_me(&inner);
        engine.refresh_contacts(&inner);
        engine.ui.relay_only.set(inner.state.relay_only);
        engine.ui.allow_direct_p2p.set(inner.state.allow_direct_p2p);
        engine.ui.theme.set(inner.state.theme_preference());
        engine.ui.phase.set(Phase::Unlocked);
        *engine.inner.try_lock().expect("fresh engine mutex") = Some(inner);
        engine
    }
}

impl<V: VaultStore> Engine<V> {
    fn empty(ui: Ui) -> Rc<Self> {
        let engine = Rc::new_cyclic(|handle| Self {
            handle: handle.clone(),
            ui,
            inner: Rc::new(Mutex::new(None)),
            root: Rc::new(RootCell::default()),
            mailbox_lock: Mutex::new(()),
            inbox_lock: Mutex::new(()),
            publish_lock: Mutex::new(()),
            cert_rotation_lock: Mutex::new(()),
            cert_rotating: Cell::new(false),
            last_manual_cert_rotation_ms: Cell::new(0),
            grant_sync_lock: Mutex::new(()),
            next_attachment_index_builder_id: Cell::new(1),
            aborted_attachment_index_builders: RefCell::new(HashSet::new()),
            theme_save_lock: Mutex::new(()),
            theme_save_seq: Cell::new(0),
            theme_desired: Cell::new(None),
            inbox_drained_clean: Cell::new(false),
            vault_generation: Rc::new(Cell::new(0)),
            shutting_down: Rc::new(Cell::new(false)),
            ws_close: RefCell::new(None),
            away_since: Cell::new(None),
            uploads: Rc::new(UploadRegistry::default()),
            media: MediaStreams::default(),
            queue: SendQueue::default(),
            startup: StartupFlow::default(),
            open_chat: OpenChatState::default(),
            call: Rc::new(CallManager::default()),
            #[cfg(all(test, not(target_arch = "wasm32")))]
            scheduled_mark_read_peer: Cell::new(None),
        });
        // Register synchronous `pagehide` teardown BEFORE releasing the exclusive Web Lock.
        let weak = engine.handle.clone();
        glue::on_pagehide(move || {
            if let Some(engine) = weak.upgrade() {
                engine.teardown_on_pagehide();
            }
        });
        // Whatever the server refuses for the sign-in, the user is asked to sign in.
        let weak = engine.handle.clone();
        transport::on_sign_in_required(move |server, started_epoch| {
            if let Some(engine) = weak.upgrade() {
                engine.refused_for_sign_in(server, started_epoch);
            }
        });
        let weak = engine.handle.clone();
        transport::on_clock_skew(move |offset_ms| {
            if let Some(engine) = weak.upgrade() {
                engine.warn_clock_skew(offset_ms);
            }
        });
        let weak = engine.handle.clone();
        crate::theme::on_reset(move || {
            if let Some(engine) = weak.upgrade() {
                engine.reset_theme_ui();
            }
        });
        engine
    }

    /// Validate that no vault is currently installed BEFORE advancing `vault_generation` so a
    /// rejected duplicate `create()` or `unlock()` call never kills the live vault's background
    /// sync or notification listener tasks (`R45-P2-14`).
    async fn begin_open_generation(&self) -> Result<u64, VaultOpenError> {
        if self.lock_inner().await.is_some() {
            return Err(VaultOpenError::Failed(
                "The vault is already unlocked.".to_string(),
            ));
        }
        let vgen = self.bump_vault_generation();
        if !self.is_live(vgen) {
            return Err(VaultOpenError::Cancelled);
        }
        Ok(vgen)
    }

    pub(super) fn bump_vault_generation(&self) -> u64 {
        let next = self.vault_generation.get().wrapping_add(1).max(1);
        self.vault_generation.set(next);
        self.root.reset(next);
        self.inbox_drained_clean.set(false);
        self.theme_desired.set(None);
        next
    }

    /// Reset reactive theme UI state and DOM to default (called when the vault is destroyed/reset).
    pub(crate) fn reset_theme_ui(&self) {
        let default = crate::theme::ThemePreference::default();
        self.theme_desired.set(None);
        let _ = self.ui.theme.try_set(default);
        let os_dark = self
            .ui
            .os_dark
            .try_get_untracked()
            .unwrap_or_else(crate::theme::os_prefers_dark);
        crate::theme::apply_preference(default, os_dark);
    }

    pub(super) fn vault_gen(&self) -> u64 {
        self.vault_generation.get()
    }

    /// Whether synchronous `pagehide` / manual-lock teardown has started.
    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.get()
    }

    /// Whether the engine is still accepting new UI/caller work (neither shutting down nor
    /// revoked after exclusive Web Lock release) (`Round 8e M7`).
    pub(super) fn is_accepting_work(&self) -> bool {
        !self.shutting_down.get() && !crate::glue::lock_released()
    }

    /// Whether `vgen` still matches the active vault lifecycle generation and `pagehide` has not
    /// revoked this page.
    pub(super) fn is_live(&self, vgen: u64) -> bool {
        self.is_accepting_work() && self.vault_generation.get() == vgen
    }

    /// Acquire `self.inner` through [`InnerGuard`], clearing `Inner` immediately if teardown has
    /// started (and on drop if teardown fires while this guard is held across an `.await`).
    pub(super) async fn lock_inner(&self) -> InnerGuard<'_, V> {
        let mut guard = self.inner.lock().await;
        if self.shutting_down.get() || crate::glue::lock_released() {
            let _ = guard.take();
        }
        InnerGuard {
            engine: self,
            guard,
        }
    }

    /// Synchronously revoke the active vault generation and scrub all sensitive in-memory,
    /// worker, WebSocket, media-port, blob-URL, DOM, and title state. Invoked directly inside
    /// `glue.rs`'s `teardown_and_release_lock()` BEFORE releasing the exclusive Web Lock (and
    /// before manual vault lock reloads). Strictly idempotent (`Round 8f L7`).
    pub fn teardown_on_pagehide(&self) {
        if self.shutting_down.replace(true) {
            return;
        }
        // 1. Bump the Engine vault generation synchronously before anything else. When called
        //    outside `glue::teardown_and_release_lock()` (e.g. unit tests), also bump glue lock
        //    generation and close any media ports without duplicating work on the pagehide path.
        let via_glue = crate::glue::lock_released();
        self.bump_vault_generation();
        if !via_glue {
            crate::glue::bump_lock_generation();
        }

        // 2. Synchronously tear down active/ringing calls, voice recording, and off-thread crypto workers.
        self.call.teardown_on_pagehide(&self.ui);
        crate::voice::cancel_active();
        crate::kdf_worker::cancel_active();
        crate::signer::cancel_active();
        self.cert_rotating.set(false);
        self.last_manual_cert_rotation_ms.set(0);
        self.aborted_attachment_index_builders.borrow_mut().clear();

        // 3. Synchronously close the live notification WebSocket without awaiting `self.inner`.
        if let Some(handle) = self.ws_close.borrow_mut().take() {
            handle.close();
        }

        // 4. Close service-worker media ports only if not already closed by `glue::teardown_and_release_lock()`.
        if !via_glue {
            crate::glue::close_all_media_ports();
        }

        // 5. Synchronously cancel pending previews and revoke all live `blob:` URLs.
        crate::app::cancel_pending_previews();
        crate::app::revoke_all_blob_urls();

        // 6. Synchronously terminate all live preview workers and reject pending calls.
        crate::workers::terminate_all();

        // 7. Clear transient engine sub-struct caches and invalidate in-flight navigation/submissions.
        self.uploads.clear_on_teardown();
        self.media.clear_on_teardown();
        self.queue.clear_on_teardown();
        self.startup.clear_on_teardown();

        // 8. Synchronously clear displayed messages, scrub ALL sensitive `Ui` signals, and reset
        //    `document.title` to generic `"E2EE Chat"` (no unread counts or peer names).
        self.open_chat.clear_on_teardown(&self.ui);
        let _ = self.ui.me.try_set(None);
        let _ = self.ui.cert_rotating.try_set(false);
        self.ui.clear_contacts();
        let _ = self.ui.open.try_set(None);
        let _ = self.ui.has_older_messages.try_set(false);
        let _ = self.ui.deleted_peer.try_set(None);
        self.ui.clear_uploads();
        self.ui.clear_volatile_session_state();
        let _ = self.ui.held.try_set(HashSet::new());
        let _ = self.ui.gone.try_set(HashSet::new());
        let _ = self.ui.dialog.try_set(None);
        let _ = self.ui.viewer.try_set(None);
        let _ = self.ui.opening.try_set(None);
        let _ = self.ui.streaming.try_set(None);
        let _ = self.ui.log.try_set(vec![]);
        let _ = self.ui.notice.try_set(None);
        let _ = self.ui.update_required.try_set(None);
        let _ = self.ui.live.try_set(false);
        let _ = self.ui.syncing.try_set(false);
        let _ = self.ui.away.try_set(false);
        let _ = self.ui.link.try_set(Link::Connecting);
        let _ = self.ui.phase.try_set(Phase::Locked);
        #[cfg(target_arch = "wasm32")]
        if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
            doc.set_title("E2EE Chat");
        }
        crate::glue::clear_app_badge();

        // 9. Take and drop `Inner` synchronously if uncontended; if held across an `.await`,
        //    `InnerGuard::drop` takes/drops `Inner` immediately on lock exit while `is_live(vgen)`
        //    and `ensure_vault_lock_owned()` prevent any post-`pagehide` IDB or `Ui` writes.
        if let Some(mut guard) = self.inner.try_lock() {
            let _ = guard.take();
        }
    }

    pub(super) fn clear_approval_backoff(&self, peer: &AccountId) {
        self.queue.clear_approval_backoff(peer);
    }

    /// Log and notify the user once per drift episode when the device clock disagrees with the
    /// server beyond [`session::DEFAULT_MAX_TRUSTED_DRIFT_MS`].
    pub(super) fn warn_clock_skew(&self, offset_ms: i64) {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return;
        }
        if self.startup.mark_clock_skew_warned() {
            let hours = offset_ms.unsigned_abs() / (60 * 60 * 1000);
            self.ui.log(format!(
                "device clock drift exceeds trusted limit ({hours}h): {CLOCK_SKEW_MESSAGE}"
            ));
            self.ui.notify(CLOCK_SKEW_MESSAGE);
        }
    }

    /// Surface a persistent upgrade/refresh banner when the server rejects this client's protocol
    /// (e.g. a confirmed `ErrorKind::Unimplemented` server refusal on core v2 RPCs).
    pub(super) fn require_update(&self, reason: impl Into<String>) {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return;
        }
        let message = normalize_update_reason(&reason.into());
        let already_shown = self.ui.update_required.with_untracked(Option::is_some);
        if !already_shown {
            self.ui.log(format!("update required: {message}"));
            self.ui.notify(message.clone());
        }
        self.ui.update_required.set(Some(message));
    }

    /// If `error` is a confirmed `ErrorKind::Unimplemented` server refusal on a core v3
    /// procedure (`handshake.v3` / `mailbox.v3`), prompt the user to refresh/upgrade the page.
    /// Attachment errors (`ProtocolRpcScope::Attachment`) never trigger the global update banner.
    pub(super) fn check_protocol_error(&self, scope: ProtocolRpcScope, error: &session::Error) {
        if should_require_update_for_rpc(scope, error) {
            self.require_update(describe(error));
        }
    }

    /// Current monotonic vault session generation (bumped on lock, reset, and `pagehide`).
    pub fn current_vault_gen(&self) -> u64 {
        self.vault_gen()
    }

    /// Current monotonic open-chat generation (bumped on open, close, and active-peer deletion).
    pub fn current_open_gen(&self) -> u64 {
        self.open_chat.tracker().displayed_generation()
    }

    /// Enable or disable per-message viewport-visibility tracking (`IntersectionObserver` in the
    /// browser; disabled in headless host tests unless explicitly toggled).
    pub fn set_viewport_read_tracking(&self, active: bool) {
        self.open_chat.set_viewport_read_tracking(active);
    }

    /// Clear tracked visible message indices when `<Messages>` unmounts without disabling
    /// browser viewport-visibility gating (`P1 #1`).
    pub fn clear_visible_message_indices_for_gen(&self, peer: AccountId, open_gen: u64) {
        self.open_chat
            .clear_visible_indices_for(peer, Some(open_gen));
    }

    /// Record `[data-index]` rows entering or leaving `.messages` viewport for `(peer, open_gen)`,
    /// returning `true` if any pending unread entry is now eligible for acknowledgement.
    pub fn update_visible_message_indices_for_gen(
        &self,
        peer: AccountId,
        open_gen: u64,
        added: &[u64],
        removed: &[u64],
    ) -> bool {
        self.open_chat
            .update_visible_indices(peer, Some(open_gen), added, removed)
    }

    /// Test helper updating visible message indices for `peer` regardless of open generation.
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub fn update_visible_message_indices(
        &self,
        peer: AccountId,
        added: &[u64],
        removed: &[u64],
    ) -> bool {
        self.open_chat
            .update_visible_indices(peer, None, added, removed)
    }

    /// Whether the currently open chat pane is unobscured (visible tab, unlocked, no modal/viewer/
    /// expanded call overlay).
    pub fn is_open_chat_unobscured(&self) -> bool {
        self.is_open_chat_visible()
    }

    /// Reconcile unread messages for the currently open chat once its pane becomes unobscured.
    pub fn notify_open_chat_revealed(&self) {
        self.schedule_mark_open_chat_read();
    }

    /// Send `what` once everything sent before it went: messages go in the order they were
    /// sent, as the ratchet numbers them in the order it encrypts them. Sending each at once
    /// would not keep that order, as a file waits to be read, an attachment for its upload to
    /// start, and each waits for the lock, all of which let what was sent later go first.
    ///
    /// Returns `Err((what, reason))` without consuming `what` when the bounded send queue is
    /// saturated so callers can preserve drafts, recordings, or partial multi-file selections
    /// (`DR-14`).
    pub fn queue(self: &Rc<Self>, what: Sending) -> Result<(), (Box<Sending>, &'static str)> {
        if !self.is_accepting_work() {
            return Err((Box::new(what), "Vault is locked or shutting down."));
        }
        match self.queue.enqueue(what) {
            Ok(true) => {
                let engine = self.clone();
                spawn_local(async move { engine.drain().await });
                Ok(())
            }
            Ok(false) => Ok(()),
            Err(rejected) => Err(rejected),
        }
    }

    /// Send what was sent, a message at a time, until none is left.
    async fn drain(self: Rc<Self>) {
        let vgen = self.vault_gen();
        let _guard = scopeguard::guard((), |()| self.queue.finish_draining());
        loop {
            if !self.is_live(vgen) {
                break;
            }
            let Some(next) = self.queue.pop_front() else {
                break;
            };
            match next {
                #[cfg(all(test, not(target_arch = "wasm32")))]
                Sending::Content(peer, content) => {
                    let sent = self.send(peer, content).await;
                    if !self.is_live(vgen) {
                        break;
                    }
                    if let Err(e) = sent {
                        self.ui.notify(e);
                    }
                }
                Sending::ContentTracked(tracked) => {
                    let TrackedContent {
                        peer,
                        conversation_gen,
                        content,
                        draft,
                        share,
                    } = *tracked;
                    let had_draft = draft.is_some();
                    let sent = self
                        .send_returning_index_for_gen(peer, Some(conversation_gen), content)
                        .await;
                    if !self.is_live(vgen) {
                        break;
                    }
                    if had_draft {
                        self.ui.release_draft_recovery_slots(1);
                    }
                    match sent {
                        Ok(_) => {
                            if let Some(meta) = share {
                                self.ui.notify(format!(
                                    "Shared {} with {}.",
                                    meta.subject_label, meta.recipient_label
                                ));
                            }
                        }
                        Err(err) => {
                            if let Some(meta) = draft {
                                if self
                                    .ui
                                    .contact(&peer)
                                    .is_some_and(|c| c.conversation_gen == meta.conversation_gen)
                                {
                                    self.ui.push_failed_draft(FailedDraft {
                                        id: meta.id,
                                        peer,
                                        conversation_gen: meta.conversation_gen,
                                        text: meta.text,
                                        error: err.clone(),
                                    });
                                }
                                self.ui.notify(err);
                            } else if let Some(meta) = share {
                                self.ui.notify(format!(
                                    "Could not share {} with {}: {err}",
                                    meta.subject_label, meta.recipient_label
                                ));
                            } else {
                                self.ui.notify(err);
                            }
                        }
                    }
                }
                Sending::FileForGen { target, file } => {
                    let sent = if target.vault_gen != vgen {
                        Err("The vault session changed before the file could be attached.".into())
                    } else {
                        self.send_file_with_voice_for_gen(
                            target.peer,
                            Some(target.conversation_gen),
                            file,
                            None,
                        )
                        .await
                    };
                    if !self.is_live(vgen) {
                        break;
                    }
                    if let Err(e) = sent {
                        self.ui.notify(e);
                    }
                }
                Sending::VoiceNote {
                    peer,
                    expected_conversation_gen,
                    submission_id,
                    file,
                    duration_ms,
                    waveform,
                } => {
                    let sent = self
                        .send_file_with_voice_for_gen(
                            peer,
                            expected_conversation_gen,
                            file,
                            Some(VoiceNoteMeta {
                                duration_ms,
                                waveform,
                            }),
                        )
                        .await;
                    let waiter =
                        submission_id.and_then(|id| self.queue.take_voice_commit_waiter(id));
                    if !self.is_live(vgen) {
                        drop(waiter);
                        break;
                    }
                    if let Some(tx) = waiter {
                        if let Err(Err(e)) = tx.send(sent) {
                            self.ui.notify(e);
                        }
                    } else if let Err(e) = sent {
                        self.ui.notify(e);
                    }
                }
            }
        }
    }

    async fn send_file_with_voice_for_gen(
        self: &Rc<Self>,
        peer: AccountId,
        expected_conversation_gen: Option<u64>,
        file: web_sys::File,
        voice: Option<VoiceNoteMeta>,
    ) -> Result<(), String> {
        let name = crate::util::sanitize_filename(&file.name());
        let bytes = file.size() as u64;
        if bytes > MAX_FILE_SIZE as u64 {
            return Err(format!(
                "{name} is {}; files go up to {}.",
                size_u64(bytes),
                size_u64(MAX_FILE_SIZE as u64)
            ));
        }
        self.send_attachment_with_voice_for_gen(
            peer,
            expected_conversation_gen,
            ChunkSource::File(file),
            voice,
        )
        .await
    }

    /// Queue a recorded voice message for FIFO delivery to `peer` over the existing encrypted
    /// chunked attachment pipeline (`AttachmentPointer.{voice_note, duration_ms, waveform}`).
    #[allow(dead_code)] // Consumed by Phase 2b voice-message UI.
    pub fn send_voice_note(
        &self,
        peer: AccountId,
        file: web_sys::File,
        duration_ms: u32,
        waveform: Vec<u8>,
    ) -> Result<(), VoiceSendError> {
        self.send_voice_note_tracked(peer, None, file, duration_ms, waveform)
            .map(|_| ())
    }

    /// Queue a conversation-scoped recorded voice message and return a one-shot receiver that
    /// resolves once the local IndexedDB upload transaction commits (`Ok(())`) or fails before
    /// commit (`Err(message)`), allowing the composer to preserve and restore the recording on
    /// pre-commit storage failure and announce delivery only after local persistence succeeds.
    pub fn send_voice_note_tracked(
        &self,
        peer: AccountId,
        expected_conversation_gen: Option<u64>,
        file: web_sys::File,
        duration_ms: u32,
        waveform: Vec<u8>,
    ) -> Result<futures_channel::oneshot::Receiver<Result<(), String>>, VoiceSendError> {
        if waveform.len() > MAX_VOICE_WAVEFORM_BYTES {
            return Err(VoiceSendError {
                message: format!(
                    "Voice waveform exceeds maximum of {MAX_VOICE_WAVEFORM_BYTES} samples."
                ),
                file,
                waveform,
            });
        }
        let bytes = file.size() as u64;
        if bytes > MAX_FILE_SIZE as u64 {
            return Err(VoiceSendError {
                message: format!(
                    "{} is {}; files go up to {}.",
                    crate::util::sanitize_filename(&file.name()),
                    size_u64(bytes),
                    size_u64(MAX_FILE_SIZE as u64)
                ),
                file,
                waveform,
            });
        }
        let Some(engine) = self.handle.upgrade() else {
            return Err(VoiceSendError {
                message: "engine unavailable".to_string(),
                file,
                waveform,
            });
        };
        if !engine.is_accepting_work() {
            return Err(VoiceSendError {
                message: "Vault is locked or shutting down.".to_string(),
                file,
                waveform,
            });
        }
        let (submission_id, rx) = engine.queue.register_voice_commit_waiter();
        match engine.queue(Sending::VoiceNote {
            peer,
            expected_conversation_gen,
            submission_id: Some(submission_id),
            file,
            duration_ms,
            waveform,
        }) {
            Ok(()) => Ok(rx),
            Err((rejected, msg)) => {
                let _ = engine.queue.take_voice_commit_waiter(submission_id);
                match *rejected {
                    Sending::VoiceNote { file, waveform, .. } => Err(VoiceSendError {
                        message: msg.to_string(),
                        file,
                        waveform,
                    }),
                    _ => unreachable!("queue returns the exact rejected Sending variant"),
                }
            }
        }
    }

    /// The signals it keeps up to date.
    pub fn ui(&self) -> Ui {
        self.ui
    }

    /// Query `/auth` without side effects, rejecting malformed responses or expired claims so
    /// callers preserve unknown authentication state instead of misclassifying errors as signed-out.
    pub(super) async fn check_signed_in(&self) -> Result<Option<SignIn>, String> {
        let server = self.server().await?;
        let resp = transport::call(&server, "GET", "/auth", None).await?;
        if resp.status != 200 {
            return Err(format!("the server answered {}", resp.status));
        }
        if let session::protocol::connect::ObservedHeader::Observed(ref ct) = resp.content_type
            && !ct
                .as_deref()
                .is_some_and(session::protocol::connect::is_json_content_type)
        {
            return Err("the server returned an unexpected authentication response".to_string());
        }
        let server_now = transport::clock(&server).now();
        SignIn::parse_json(&resp.body, server_now).map_err(|e| e.to_string())
    }

    /// Resume held peers, pending prekey publishing, and waiting uploads after observing a valid
    /// server sign-in (either via [`sign_in`](Self::sign_in) or an external sign-in discovered by
    /// [`signed_in`](Self::signed_in)), guarded strictly against any intervening `sign_out()`.
    async fn resume_after_sign_in(&self, vgen: u64, expected_sign_out_gen: u64) -> bool {
        if !self
            .on_origin_auth_proven_async_with_wake(vgen, expected_sign_out_gen, true)
            .await
        {
            return false;
        }
        if !self.is_live(vgen) || self.startup.sign_out_gen() != expected_sign_out_gen {
            return false;
        }
        self.wake();
        true
    }

    /// Who this browser is signed in to the server as, if anyone, which storing files there
    /// takes. If an external sign-in is observed (e.g. on another of the server's pages), resumes
    /// held peers, prekey publishing, and waiting uploads unless a sign-out superseded this probe.
    pub async fn signed_in(self: &Rc<Self>) -> Result<Option<SignIn>, String> {
        let vgen = self.vault_gen();
        let sign_out_gen = self.startup.sign_out_gen();
        let signed_in = self.check_signed_in().await?;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        if self.startup.sign_out_gen() != sign_out_gen {
            return Ok(None);
        }
        if signed_in.is_some() {
            if !self.resume_after_sign_in(vgen, sign_out_gen).await {
                if !self.is_live(vgen) {
                    return Err("locked".into());
                }
                return Ok(None);
            }
            let engine = self.clone();
            spawn_local(async move {
                if engine.is_live(vgen) && engine.startup.sign_out_gen() == sign_out_gen {
                    engine.start_waiting_uploads().await;
                }
            });
        }
        Ok(signed_in)
    }

    /// Sign in to the server with its `password`: what waited for it goes then.
    pub async fn sign_in(self: &Rc<Self>, password: &str) -> Result<SignIn, String> {
        let vgen = self.vault_gen();
        let server = self.server().await?;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        // Its cookie is the server's, which only the server's own page keeps and sends; another
        // origin's calls to it cannot even read its answer.
        if !same_server(&server, &origin()) {
            return Err(
                "This page signs in only to its own server: sign in on the server's own page."
                    .to_string(),
            );
        }
        let sign_out_gen = self.startup.sign_out_gen();
        let resp = transport::call(&server, "POST", "/auth/password", Some(password)).await?;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        if self.startup.sign_out_gen() != sign_out_gen {
            return Err("Signed out.".to_string());
        }
        match resp.status {
            200 => {}
            403 => return Err("Wrong password.".to_string()),
            429 => {
                if let Some(ms) = resp.retry_after_ms.filter(|&ms| ms >= 1_000) {
                    let secs = ms.div_ceil(1_000);
                    return Err(format!(
                        "Too many sign-in attempts. Wait {secs} seconds and try again."
                    ));
                }
                return Err("Too many sign-in attempts. Wait a minute and try again.".to_string());
            }
            503 if is_unconfigured_auth_503(&resp) => {
                return Err("This server takes no sign-ins: it has no password set.".to_string());
            }
            503 => {
                return Err(
                    "The server is temporarily unavailable. Try again in a moment.".to_string(),
                );
            }
            status => return Err(format!("The server answered {status}.")),
        }
        // Unless the browser refused the cookie, e.g. as it blocks the server's cookies.
        let signed_in = self.check_signed_in().await?.ok_or(
            "This browser kept no sign-in for the server: it may block the server's cookies.",
        )?;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        if !self.resume_after_sign_in(vgen, sign_out_gen).await {
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            return Err("Signed out.".to_string());
        }
        self.start_waiting_uploads().await;
        if self.is_live(vgen) && self.startup.sign_out_gen() == sign_out_gen {
            self.ui
                .set_server_sign_in_state(Ok(Some(signed_in.clone())));
            self.wake();
        }
        Ok(signed_in)
    }

    /// Sign out of the server: synchronously closes any active authenticated notification socket,
    /// clears live status, invalidates outstanding auth observations, and suspends notification
    /// subscriptions until signed in again.
    pub async fn sign_out(&self) -> Result<(), String> {
        let vgen = self.vault_gen();
        let server = self.server().await?;
        let resp = transport::call(&server, "POST", "/auth/sign-out", None).await?;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        match resp.status {
            200 => {
                if let Some(handle) = self.ws_close.borrow_mut().take() {
                    handle.close();
                }
                self.ui.live.set(false);
                self.ui.set_server_sign_in_state(Ok(None));
                self.startup.on_signed_out();
                Ok(())
            }
            status => Err(format!("The server answered {status}.")),
        }
    }

    /// Present `dialog` only if `ui.dialog` does not already hold an equal dialog, avoiding
    /// unmounting and rebuilding an active `SignInDialog` (which would cancel its live submission
    /// and history reservation).
    pub(super) fn show_dialog_if_changed(&self, dialog: Dialog) {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return;
        }
        if self
            .ui
            .dialog
            .with_untracked(|current| current.as_ref() != Some(&dialog))
        {
            self.ui.dialog.set(Some(dialog));
        }
    }

    /// Ask the user to sign in to the server, as what was sent waits for it. If `NewChat` is
    /// currently open, preserves its invitation/draft so it can resume seamlessly after sign-in.
    fn ask_sign_in(&self) {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return;
        }
        let next = self
            .ui
            .dialog
            .with_untracked(|current| self.startup.on_ask_sign_in(current.as_ref()));
        if let Some(dialog) = next {
            self.show_dialog_if_changed(dialog);
        }
    }

    /// Ask the user to sign in from a background/automatic task (sync, publish, refill, farewell,
    /// greeting retry, auto-upgrade, or background chunk upload): respects `declined_sign_in`
    /// ("Not now"/Escape) and never cancels or hijacks an unrelated active `start_chat`
    /// submission (`R24-P1-1`, `R24-P2-4`).
    pub(super) fn ask_sign_in_background(&self) {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return;
        }
        let next = self
            .ui
            .dialog
            .with_untracked(|current| self.startup.on_ask_sign_in_background(current.as_ref()));
        if let Some(dialog) = next {
            self.show_dialog_if_changed(dialog);
        }
    }

    /// Route a sign-in prompt to either interactive [`Self::ask_sign_in`] or background-respecting
    /// [`Self::ask_sign_in_background`].
    pub(super) fn ask_sign_in_for(&self, background: bool) {
        if background {
            self.ask_sign_in_background();
        } else {
            self.ask_sign_in();
        }
    }

    /// The server definitively refused a Connect call as `SignInRequired` for `server` under
    /// `started_auth_epoch`: ask to sign in unless the epoch is stale, the server is cross-origin,
    /// the user declined prompts, or the in-flight startup submission was cancelled.
    fn refused_for_sign_in(&self, server: &str, started_auth_epoch: u64) {
        if self.shutting_down.get()
            || crate::glue::lock_released()
            || !same_server(server, &origin())
            || started_auth_epoch != self.startup.transport_auth_epoch()
        {
            return;
        }
        let next = self
            .ui
            .dialog
            .with_untracked(|current| self.startup.on_refused_for_sign_in(current.as_ref()));
        if let Some(dialog) = next {
            self.show_dialog_if_changed(dialog);
        }
    }

    /// Suppress subsequent background sign-in prompts without restoring any cancelled draft
    /// (called when browser Back or an OS close dismisses `Dialog::SignIn`).
    pub fn decline_sign_in_prompts(&self) {
        self.startup.decline_background_prompts();
    }

    /// The user dismissed `SignInDialog` ("Not now" or Escape): suppress background sign-in
    /// prompts, mark any live auto-start submission cancelled, restore any preserved `NewChat` /
    /// invitation draft, and return `true` if a dialog was restored (so a native `<dialog>` cancel
    /// event keeps the modal open).
    pub fn dismiss_sign_in(&self) -> bool {
        match self.startup.dismiss_sign_in() {
            Some(restored) => {
                self.ui.dialog.set(Some(restored));
                true
            }
            None => {
                self.close_dialog_if_sign_in();
                false
            }
        }
    }

    /// Record the currently mounted `NewChat` dialog's fields so a background sign-in prompt
    /// preserves any invitation or edits.
    pub fn new_chat_mounted(&self, key: String, name: String, server: Option<String>) {
        self.startup.new_chat_mounted(key, name, server);
    }

    /// Update the live `NewChat` draft as the user edits key or name.
    pub fn new_chat_edited(&self, key: String, name: String, server: Option<String>) {
        self.startup.new_chat_edited(key, name, server);
    }

    /// Clear the live `NewChat` draft tracker when `NewChat` unmounts.
    pub fn new_chat_unmounted(&self) {
        self.startup.new_chat_unmounted();
    }

    /// Mark that `NewChat` has an in-flight `start_chat` submission, returning its unique ID.
    pub fn begin_new_chat_submit(&self, draft: PendingNewChat) -> u64 {
        self.startup.begin_new_chat_submit(draft)
    }

    /// Register a live `SignInDialog` auto-start task for `submission_id` so dismissal cancels it
    /// without retaining tombstones for idle dialogs.
    pub fn begin_sign_in_auto_start(&self, submission_id: u64) {
        self.startup.begin_sign_in_auto_start(submission_id);
    }

    /// Decrement the active task count for `submission_id` once its async task finishes, clearing
    /// its cancellation tombstone only once all overlapping tasks sharing `submission_id` end.
    pub fn finish_submission(&self, submission_id: u64) {
        self.startup.finish_submission(submission_id);
    }

    /// Mark a specific startup submission cancelled (e.g. on dialog unmount) so late network
    /// responses cannot reopen Sign In, send a greeting, or clobber a newer draft.
    pub fn cancel_startup_submission(&self, submission_id: u64) {
        self.startup.cancel_submission(submission_id);
    }

    /// Cancel whichever in-flight `NewChat` or auto-start `SignIn` submission is currently active
    /// (called synchronously on browser Back or native dialog cancel/close).
    pub fn cancel_active_startup_submission(&self) {
        self.startup.cancel_active_submissions();
    }

    /// Whether `submission_id` was cancelled by user Back or native dialog dismissal.
    pub fn is_submission_cancelled(&self, submission_id: u64) -> bool {
        self.startup.is_submission_cancelled(submission_id)
    }

    /// Clear any preserved `pending_new_chat` draft belonging to `submission_id` once `NewChat`
    /// has already succeeded (e.g. if a concurrent background 403 opened `SignInDialog` with this
    /// draft before `start_chat` acquired the engine mutex), without marking `submission_id`
    /// cancelled or closing `SignInDialog`.
    pub fn clear_pending_new_chat(&self, submission_id: u64) {
        self.startup.clear_pending_new_chat(submission_id);
    }

    /// Preserve a submitted `NewChat` draft (with `auto_start: true`) and immediately present
    /// `SignInDialog` cleanly when `start_chat` hits `SignInRequired`.
    pub fn require_sign_in_for_new_chat(&self, submission_id: u64, draft: PendingNewChat) {
        let dialog = self
            .startup
            .require_sign_in_for_new_chat(submission_id, draft);
        self.show_dialog_if_changed(dialog);
    }

    /// Hint for `SignInDialog` when a `NewChat` / invitation draft is waiting:
    /// `Some((auto_start, has_key))`.
    pub fn pending_new_chat_hint(&self) -> Option<(bool, bool)> {
        self.startup.pending_new_chat_hint()
    }

    /// Submission ID of a pending `auto_start: true` chat waiting behind `SignInDialog`, if any.
    pub fn pending_auto_start_id(&self) -> Option<u64> {
        self.startup.pending_auto_start_id()
    }

    /// Close the dialog only if `NewChat` is still the active dialog (avoiding clobbering
    /// `SignInDialog` if sending the greeting hit `SignInRequired` right after persisting).
    pub fn close_dialog_if_new_chat(&self) {
        if self
            .ui
            .dialog
            .with_untracked(|dialog| matches!(dialog, Some(Dialog::NewChat { .. })))
        {
            self.ui.dialog.set(None);
        }
    }

    /// Close the dialog only if `SignIn` is still the active dialog.
    pub fn close_dialog_if_sign_in(&self) {
        if self
            .ui
            .dialog
            .with_untracked(|dialog| matches!(dialog, Some(Dialog::SignIn)))
        {
            self.ui.dialog.set(None);
        }
    }

    /// Determine what `SignInDialog` should do right after `Engine::sign_in` succeeds.
    pub fn complete_sign_in_flow(&self) -> SignInSuccessAction {
        self.startup.complete_sign_in_flow()
    }

    /// Complete a successful automatic post-sign-in `start_chat` attempt scoped strictly to
    /// `submission_id`: closes `SignInDialog` if it owns the flow and returns any queued PWA
    /// invitation to open AFTER committing the history reservation via
    /// [`open_queued_invitation_if_idle`](Self::open_queued_invitation_if_idle).
    pub fn complete_auto_start_chat_succeeded(&self, submission_id: u64) -> Option<Dialog> {
        let (close_sign_in, queued) = self.startup.finish_auto_start_chat(submission_id, None);
        if close_sign_in || queued.is_some() {
            self.close_dialog_if_sign_in();
        }
        queued
    }

    /// Complete a successful direct `NewChat` submission scoped strictly to `submission_id`:
    /// closes `NewChat` (preserving `SignInDialog` if Phase 5 hit secondary `SignInRequired`) and
    /// returns any queued PWA invitation to open AFTER committing the history reservation via
    /// [`open_queued_invitation_if_idle`](Self::open_queued_invitation_if_idle).
    pub fn complete_new_chat_submit_succeeded(&self, submission_id: u64) -> Option<Dialog> {
        let queued = self.ui.dialog.with_untracked(|current| {
            self.startup
                .complete_new_chat_submit_succeeded(submission_id, current.as_ref())
        });
        self.close_dialog_if_new_chat();
        queued
    }

    /// Open a queued PWA invitation drained after a submission finished and committed its history
    /// reservation, unless another modal dialog (such as `Dialog::SignIn`) is already open.
    pub fn open_queued_invitation_if_idle(&self, queued: Option<Dialog>) {
        if let Some(dialog) = queued
            && self.ui.dialog.with_untracked(Option::is_none)
        {
            self.show_dialog_if_changed(dialog);
        }
    }

    /// Complete an automatic post-sign-in `start_chat` attempt scoped strictly to `submission_id`,
    /// closing `SignInDialog` on success or reopening `NewChat` prefilled with `err` when user
    /// attention is required.
    pub fn finish_auto_start_chat(&self, submission_id: u64, err: Option<StartChatError>) {
        let (close_sign_in, reopened) = self.startup.finish_auto_start_chat(submission_id, err);
        if close_sign_in {
            self.close_dialog_if_sign_in();
        } else if let Some(dialog) = reopened {
            self.ui.dialog.set(Some(dialog));
        }
    }

    /// Take any deferred feedback queued for a newly mounted `NewChat` dialog.
    pub fn take_new_chat_feedback(&self) -> Option<StartChatError> {
        self.startup.take_new_chat_feedback()
    }

    /// The server's address.
    async fn server(&self) -> Result<String, String> {
        let guard = self.lock_inner().await;
        Ok(guard.as_ref().ok_or("locked")?.server.clone())
    }
}

impl Engine<Vault> {
    /// Find out whether to create or unlock the vault.
    pub async fn start(&self) {
        glue::register_media_worker();
        // Two tabs on one vault would fork the sessions' ratchets. If another tab holds the lock,
        // display `Elsewhere` immediately while waiting ONLY when this tab is visible and focused,
        // so refreshing or locking a foreground tab never hands the vault to a background waiter.
        let mut lock = crate::glue::take_lock("e2ee-chat").await;
        if lock == LockStatus::HeldElsewhere
            && !crate::glue::lock_released()
            && !self.shutting_down.get()
        {
            self.ui.phase.set(Phase::Elsewhere);
            lock = crate::glue::wait_for_lock_when_active("e2ee-chat").await;
        }
        if crate::glue::lock_released() || self.shutting_down.get() {
            return;
        }
        match lock {
            LockStatus::Acquired => {}
            LockStatus::HeldElsewhere => {
                self.ui.phase.set(Phase::Elsewhere);
                return;
            }
            LockStatus::Unavailable {
                insecure_context: true,
            } => {
                self.ui.phase.set(Phase::Unavailable(
                    UnavailableReason::InsecureContext,
                    "This page requires a secure context (HTTPS or localhost) for the Web Locks \
                     API, which prevents concurrent tabs from corrupting your vault."
                        .to_string(),
                ));
                return;
            }
            LockStatus::Unavailable {
                insecure_context: false,
            } => {
                self.ui.phase.set(Phase::Unavailable(
                    UnavailableReason::LocksUnavailable,
                    "This browser does not provide the Web Locks API, so the vault cannot be \
                     opened safely without risking concurrent tab corruption."
                        .to_string(),
                ));
                return;
            }
        }
        if crate::glue::lock_released() || self.shutting_down.get() {
            return;
        }
        match Vault::inspect().await {
            Ok(_) if crate::glue::lock_released() || self.shutting_down.get() => {}
            Ok(VaultPresence::Compatible) => self.ui.phase.set(Phase::Locked),
            Ok(VaultPresence::None) => self.ui.phase.set(Phase::Create),
            Ok(VaultPresence::IncompatibleVersion(version)) => {
                self.ui.phase.set(Phase::IncompatibleVault(version));
            }
            // Offering to create one could replace a vault that is there.
            Err(crate::vault::Error::Corrupt(msg))
                if !crate::glue::lock_released() && !self.shutting_down.get() =>
            {
                self.ui
                    .phase
                    .set(Phase::Unavailable(UnavailableReason::CorruptVault, msg));
            }
            Err(e) if !crate::glue::lock_released() && !self.shutting_down.get() => {
                self.ui.phase.set(Phase::Unavailable(
                    UnavailableReason::StorageUnavailable,
                    describe(&e),
                ));
            }
            Err(_) => {}
        }
    }

    /// Create a vault with a new Pure-PQC v3 identity, under `passphrase`, replacing any other.
    pub async fn create(
        self: &Rc<Self>,
        name: String,
        passphrase: Zeroizing<String>,
        server: String,
        cancel: KdfCancelToken,
    ) -> Result<(), VaultOpenError> {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return Err(VaultOpenError::Cancelled);
        }
        let Some(_unlock_guard) = self.startup.try_begin_unlock() else {
            return Err(VaultOpenError::Failed(
                "The vault is already being opened.".to_string(),
            ));
        };
        let vgen = self.begin_open_generation().await?;
        let root = scopeguard::guard(self.root.handle(vgen), |root| root.clear());
        let checked = checked_name(&name).map_err(VaultOpenError::Failed)?;
        let raw_server = server.trim();
        let current_origin = origin();
        let (server, address) = if raw_server.is_empty() {
            let canonical =
                crate::util::validate_relay_url(&current_origin).map_err(VaultOpenError::Failed)?;
            (String::new(), canonical)
        } else {
            let canonical =
                crate::util::validate_relay_url(raw_server).map_err(VaultOpenError::Failed)?;
            // The page's own server is saved as empty, so the vault follows the page.
            let stored = if same_server(&canonical, &current_origin) {
                String::new()
            } else {
                canonical.clone()
            };
            (stored, canonical)
        };
        let audience = normalize_audience(&address).map_err(|_| {
            VaultOpenError::Failed(
                "Enter a valid https:// (or http://localhost) server address.".to_string(),
            )
        })?;

        // Off-thread SLH-DSA-SHA2-256f root keygen + initial cert_seq=1 signing via `slh_signer`
        // (strictly serialized against `vault_kdf` so the two heavy workers never overlap).
        let root_pk = crate::signer::slh_keygen_async(&root, Some(&cancel)).await?;
        if !self.is_live(vgen) || cancel.is_cancelled() {
            return Err(VaultOpenError::Cancelled);
        }
        let clock = transport::clock(&address);
        let prepared_cert = session::prepare_initial_cert(root_pk, clock.now())
            .map_err(|e| VaultOpenError::Failed(describe(&e)))?;
        let sig = crate::signer::slh_sign_cert_async(
            &root,
            prepared_cert.cert_body_bytes(),
            Some(&cancel),
        )
        .await
        .map_err(|e| match e {
            crate::signer::SignerError::Cancelled => VaultOpenError::Cancelled,
            other => VaultOpenError::Failed(other.to_string()),
        })?;
        if !self.is_live(vgen) || cancel.is_cancelled() {
            return Err(VaultOpenError::Cancelled);
        }
        let signed = prepared_cert
            .finish_with_signature(sig)
            .map_err(|e| VaultOpenError::Failed(describe(&e)))?;
        let (active_op_key, active_ik_kem_key, active_cert) = signed.into_parts();
        let mut peer_slot_key = Zeroizing::new([0u8; pq_identity::PEER_SLOT_KEY_LENGTH]);
        getrandom::fill(peer_slot_key.as_mut_slice())
            .map_err(|e| VaultOpenError::Failed(format!("random number generator failed: {e}")))?;
        let client = Client::from_initial_cert(
            Fetch::client(&address),
            active_op_key,
            active_ik_kem_key,
            active_cert,
            peer_slot_key,
            clock,
        )
        .map_err(|e| VaultOpenError::Failed(describe(&e)))?;

        let mut state = GuardedAppState::new(AppState {
            client: Some(client.state().into()),
            server,
            name: checked,
            next_conversation_gen: 1,
            ..AppState::default()
        });
        let vault = Vault::create(passphrase.as_bytes(), &mut state, &root, &cancel)
            .await
            .map_err(|e| match e {
                crate::vault::Error::Cancelled => VaultOpenError::Cancelled,
                other => VaultOpenError::Failed(describe(&other)),
            })?;
        drop(passphrase);
        state.client.take();
        if !self.is_live(vgen) {
            return Err(VaultOpenError::Cancelled);
        }
        if cancel.is_cancelled() {
            // The IndexedDB transaction already committed before cancellation took effect:
            // close the handle and switch the UI to the committed vault's actual state (`Locked`)
            // rather than leaving the user on the Create form.
            drop(vault);
            self.ui.phase.set(Phase::Locked);
            return Err(VaultOpenError::Cancelled);
        }
        if !self
            .unlocked(
                vgen,
                Inner::new(
                    Rc::new(vault),
                    address,
                    audience,
                    state.into_inner(),
                    client,
                    vec![],
                    DeferredRecord::default(),
                ),
                Some(&cancel),
            )
            .await
        {
            return Err(VaultOpenError::Cancelled);
        }
        scopeguard::ScopeGuard::into_inner(root);
        Ok(())
    }

    /// Unlock the vault and validate its encoded identity root in the signer worker.
    pub async fn unlock(
        self: &Rc<Self>,
        passphrase: Zeroizing<String>,
        cancel: KdfCancelToken,
    ) -> Result<(), VaultOpenError> {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return Err(VaultOpenError::Cancelled);
        }
        let Some(_unlock_guard) = self.startup.try_begin_unlock() else {
            return Err(VaultOpenError::Failed(
                "The vault is already being opened.".to_string(),
            ));
        };
        let vgen = self.begin_open_generation().await?;
        let root = scopeguard::guard(self.root.handle(vgen), |root| root.clear());
        let (vault, state, mut deferred, migrated) =
            Vault::unlock(passphrase.as_bytes(), &root, &cancel)
                .await
                .map_err(|e| match e {
                    crate::vault::Error::Cancelled => VaultOpenError::Cancelled,
                    other => VaultOpenError::Failed(describe(&other)),
                })?;
        let mut state = GuardedAppState::new(state);
        drop(passphrase);
        if !self.is_live(vgen) || cancel.is_cancelled() {
            return Err(VaultOpenError::Cancelled);
        }
        let raw_address = address(&state.server);
        let address = crate::util::RelayOrigin::parse(&raw_address)
            .map_err(|_| {
                VaultOpenError::Failed(
                    "the server address saved in the vault is invalid".to_string(),
                )
            })?
            .to_string();
        let audience = normalize_audience(&address).map_err(|_| {
            VaultOpenError::Failed("the server address saved in the vault is invalid".to_string())
        })?;
        let client = state
            .client
            .take()
            .ok_or_else(|| VaultOpenError::Failed("the vault has no identity".to_string()))?;
        let client_state =
            ClientState::try_from(&client).map_err(|e| VaultOpenError::Failed(describe(&e)))?;
        let client = Client::restore(Fetch::client(&address), client_state)
            .with_clock(transport::clock(&address));
        crate::signer::slh_validate_root_async(&root, client.root_pk(), Some(&cancel)).await?;
        if !self.is_live(vgen) || cancel.is_cancelled() {
            return Err(VaultOpenError::Cancelled);
        }
        if migrated {
            state.client = Some(client.state().into());
            vault
                .save(&state, &deferred, &[], &[])
                .await
                .map_err(|e| VaultOpenError::Failed(describe(&e)))?;
            state.client.take();
            if !self.is_live(vgen) || cancel.is_cancelled() {
                return Err(VaultOpenError::Cancelled);
            }
        }
        let (mut contacts, preserved_invalid, warnings) = restore_contacts(
            std::mem::take(&mut state.contacts),
            &client.root_pk(),
            &address,
        );
        // Round 8h P2-1 + DR #1: Use monotonic-anchored trustworthy server time (0 when offline or
        // unsynchronized) for destructive expiry pruning and timestamp backfilling of locally
        // buffered deferred envelopes & initials so a fast device clock jump can never discard
        // already-ACKed mail.
        let trusted_now_ms = trusted_server_now_for_server(&address, client.clock());
        let pruned = handshake::prune_invalid_inbox_acks(&mut state.pending_inbox_acks);
        let (pruned_deferred, modified_deferred) =
            handshake::sanitize_deferred_initials(&mut deferred.entries, trusted_now_ms);
        let mut normalized_carried = false;
        for contact in &mut contacts {
            normalized_carried |=
                handshake::normalize_carried_queue(&mut contact.state.pending_carried_initials);
        }
        let pruned_carried_ts = handshake::prune_carried_timestamps_for_contacts(
            &mut deferred.carried_timestamps,
            contacts
                .iter()
                .map(|c| &c.state)
                .chain(preserved_invalid.iter()),
        );
        let backfilled_carried_ts = handshake::backfill_carried_timestamps_for_contacts(
            &mut deferred.carried_timestamps,
            contacts
                .iter()
                .map(|c| &c.state)
                .chain(preserved_invalid.iter()),
            trusted_now_ms,
        );
        let (pruned_envelopes, modified_envelopes) = sync::prune_deferred_envelopes(
            &mut deferred.envelopes,
            &mut contacts,
            &preserved_invalid,
            trusted_now_ms,
        );
        let mut inner = Inner::new(
            Rc::new(vault),
            address,
            audience,
            state.into_inner(),
            client,
            contacts,
            deferred,
        );
        inner.preserved_invalid_contacts = preserved_invalid;
        if pruned > 0
            || pruned_deferred > 0
            || modified_deferred
            || normalized_carried
            || pruned_carried_ts > 0
            || backfilled_carried_ts
            || pruned_envelopes > 0
            || modified_envelopes
        {
            inner.unsaved_state = true;
        }
        let cleaned_provisional = inner.cleanup_abandoned_provisional_contacts().await;
        if !self.is_live(vgen) || cancel.is_cancelled() {
            return Err(VaultOpenError::Cancelled);
        }
        if !self.unlocked(vgen, inner, Some(&cancel)).await {
            return Err(VaultOpenError::Cancelled);
        }
        if !self.is_live(vgen) {
            return Err(VaultOpenError::Cancelled);
        }
        if !cleaned_provisional.is_empty() {
            self.ui.log(format!(
                "Cleaned up {} unfinished provisional chat(s) from a previous interrupted session.",
                cleaned_provisional.len()
            ));
        }
        if pruned > 0 {
            self.ui.log(format!(
                "Removed {pruned} invalid or duplicate inbox acknowledgement ID(s) from the vault."
            ));
        }
        if pruned_deferred > 0 {
            self.ui.log(format!(
                "Removed {pruned_deferred} invalid, duplicate, or excess deferred initial message(s) from the vault."
            ));
        }
        let warning_count = warnings.len();
        for warning in warnings {
            self.ui.log(warning);
        }
        if warning_count > 0 {
            self.ui.notify(format!(
                "Vault unlocked. Skipped {warning_count} corrupt contact record(s)."
            ));
        }
        scopeguard::ScopeGuard::into_inner(root);
        Ok(())
    }

    async fn abort_cancelled_unlock(&self, vgen: u64) {
        {
            let mut slot = self.lock_inner().await;
            let _ = slot.take();
        }
        if !self.is_live(vgen) {
            return;
        }
        self.ui.me.set(None);
        self.ui.clear_contacts();
        self.ui.clear_uploads();
        self.ui.clear_volatile_session_state();
        self.ui.held.set(HashSet::new());
        self.ui.dialog.set(None);
        self.ui.phase.set(Phase::Locked);
    }

    async fn unlocked(
        self: &Rc<Self>,
        vgen: u64,
        inner: Inner,
        cancel: Option<&KdfCancelToken>,
    ) -> bool {
        let cancelled = || cancel.is_some_and(KdfCancelToken::is_cancelled);
        if !self.is_live(vgen) {
            return false;
        }
        if cancelled() {
            drop(inner);
            self.abort_cancelled_unlock(vgen).await;
            return false;
        }
        let can_sign_in_here = same_server(&inner.server, &origin());
        self.startup.set_can_sign_in_here(can_sign_in_here);
        self.refresh_me(&inner);
        self.refresh_contacts(&inner);
        self.ui.relay_only.set(inner.state.relay_only);
        self.ui.allow_direct_p2p.set(inner.state.allow_direct_p2p);
        let theme = inner.state.theme_preference();
        if !self.is_live(vgen) {
            return false;
        }
        if cancelled() {
            drop(inner);
            self.abort_cancelled_unlock(vgen).await;
            return false;
        }
        let ui_for_anchor = self.ui;
        inner.vault.set_anchor_status_hook(move |degraded, detail| {
            if degraded {
                let suffix = detail.map(|d| format!(" ({d})")).unwrap_or_default();
                let msg = format!(
                    "Warning: rollback-anchor protection is degraded{suffix}; vault data was saved, but localStorage could not record the new anchor."
                );
                ui_for_anchor.log(msg.clone());
                ui_for_anchor.notify(msg);
            } else {
                ui_for_anchor.log(
                    "Rollback-anchor protection recovered after updating browser localStorage.",
                );
            }
        });
        let anchor_degraded = inner.vault.is_anchor_degraded();
        {
            let mut slot = self.lock_inner().await;
            if !self.is_live(vgen) || slot.is_some() {
                return false;
            }
            if cancelled() {
                drop(slot);
                drop(inner);
                self.abort_cancelled_unlock(vgen).await;
                return false;
            }
            *slot = Some(inner);
        }
        if anchor_degraded {
            let msg = "Warning: browser localStorage rejected the rollback anchor; rollback protection is degraded until storage frees up.";
            self.ui.log(msg);
            self.ui.notify(msg);
        }
        let mut invitation_resolved = false;
        for _ in 0..4 {
            let lgen = self.startup.launch_gen();
            let Some(dialog) = invitation() else {
                invitation_resolved = true;
                break;
            };
            // Proactively check `/auth` (bounded by a short timeout so offline unlock never hangs)
            // so first-time invitees see SignInDialog directly without flashing NewChat or losing
            // the invitation link. Defer clearing the URL hash until we confirm unlock isn't
            // cancelled and no newer PWA launch superseded this invitation while awaiting `/auth`.
            let signed_in = if can_sign_in_here {
                match select(
                    Box::pin(self.signed_in()),
                    Box::pin(sleep(AUTH_CHECK_TIMEOUT)),
                )
                .await
                {
                    Either::Left((Ok(Some(_)), _)) => Some(true),
                    Either::Left((Ok(None), _)) => Some(false),
                    Either::Left((Err(_), _)) | Either::Right(_) => None,
                }
            } else {
                None
            };
            if !self.is_live(vgen) {
                return false;
            }
            if cancelled() {
                self.abort_cancelled_unlock(vgen).await;
                return false;
            }
            if !self.startup.is_current_launch(lgen) {
                continue;
            }
            forget_invitation();
            let initial =
                self.startup
                    .on_unlock_with_invitation(dialog, can_sign_in_here, signed_in);
            self.ui.dialog.set(Some(initial));
            invitation_resolved = true;
            break;
        }
        if !invitation_resolved && let Some(dialog) = invitation() {
            forget_invitation();
            let initial = self
                .startup
                .on_unlock_with_invitation(dialog, can_sign_in_here, None);
            self.ui.dialog.set(Some(initial));
        }
        if !self.is_live(vgen) {
            return false;
        }
        if cancelled() {
            self.abort_cancelled_unlock(vgen).await;
            return false;
        }
        self.ui.theme.set(theme);
        crate::theme::write_stored_preference(theme);
        crate::theme::apply_preference(theme, self.ui.os_dark.get_untracked());
        self.ui.phase.set(Phase::Unlocked);
        self.ui.log("vault unlocked");
        self.restore_uploads_from_vault().await;
        if !self.is_live(vgen) {
            return false;
        }
        self.clone().run(vgen);
        self.clone().listen(vgen);
        self.kick_pending_deletes(true).await;
        let engine = self.clone();
        glue::serve_media(move |request| {
            let engine = engine.clone();
            spawn_local(async move { engine.serve_media(request, vgen).await });
        });
        true
    }

    /// Handle a PWA `window.launchQueue` target URL delivered by `launch_handler: focus-existing`.
    ///
    /// Plain relaunches without a `#chat=...` fragment are no-ops (focusing the existing window
    /// without disturbing the vault). Same-origin `#chat=...` invitation links open `NewChat` (or
    /// queue behind `SignIn` if needed) when unlocked, or stage the fragment in the address bar
    /// while locked so unlock/creation picks it up automatically.
    pub async fn handle_launch_url(self: &Rc<Self>, target_url: &str) {
        if crate::glue::lock_released() || self.shutting_down.get() {
            return;
        }
        let Some(hash) = crate::glue::extract_same_origin_invitation_hash(&origin(), target_url)
        else {
            return;
        };
        let Some(dialog) = parse_invitation_hash(&hash) else {
            return;
        };
        // Advance `launch_gen` for EVERY accepted launch (including while locked) so an in-flight
        // unlock awaiting `/auth` detects that its captured invitation hash was superseded.
        let lgen = self.startup.next_launch_gen();
        if self.ui.phase.get_untracked() != Phase::Unlocked {
            set_invitation_hash(&hash);
            return;
        }
        if self.cert_rotating.get() {
            self.ui
                .notify("Finish key rotation before opening an invitation link.");
            return;
        }
        let vgen = self.vault_gen();
        let queue_immediately = self.startup.has_active_submission()
            || self
                .ui
                .dialog
                .with_untracked(|current| matches!(current, Some(Dialog::SignIn)));
        if queue_immediately {
            let _ = self.ui.dialog.with_untracked(|current| {
                self.startup
                    .on_launch_invitation(dialog, true, Some(false), current.as_ref())
            });
            self.ui
                .notify("Invitation queued; it will open after the current flow finishes.");
            return;
        }
        let can_sign_in_here = self.ui.me.with_untracked(|me| {
            me.as_ref()
                .is_some_and(|m| same_server(&m.server, &origin()))
        });
        let signed_in = if can_sign_in_here {
            match select(
                Box::pin(self.signed_in()),
                Box::pin(sleep(AUTH_CHECK_TIMEOUT)),
            )
            .await
            {
                Either::Left((Ok(Some(_)), _)) => Some(true),
                Either::Left((Ok(None), _)) => Some(false),
                Either::Left((Err(_), _)) | Either::Right(_) => None,
            }
        } else {
            None
        };
        if !self.is_live(vgen)
            || !self.startup.is_current_launch(lgen)
            || self.ui.phase.get_untracked() != Phase::Unlocked
            || self.cert_rotating.get()
        {
            return;
        }
        let next = self.ui.dialog.with_untracked(|current| {
            self.startup
                .on_launch_invitation(dialog, can_sign_in_here, signed_in, current.as_ref())
        });
        if let Some(next) = next {
            self.show_dialog_if_changed(next);
        } else {
            self.ui
                .notify("Invitation queued; it will open after the current flow finishes.");
        }
    }
}

impl<V: VaultStore> Engine<V> {
    /// Save `content` for `peer`, then push it, encrypted as its turn comes. What the user sends
    /// goes through [`Engine::queue`], to go in order.
    #[cfg(all(test, not(target_arch = "wasm32")))]
    async fn send(&self, peer: AccountId, content: Kind) -> Result<(), String> {
        self.send_returning_index(peer, content).await.map(drop)
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    async fn send_returning_index(&self, peer: AccountId, content: Kind) -> Result<u64, String> {
        self.send_returning_index_for_gen(peer, None, content).await
    }

    async fn send_returning_index_for_gen(
        &self,
        peer: AccountId,
        expected_conversation_gen: Option<u64>,
        content: Kind,
    ) -> Result<u64, String> {
        let vgen = self.vault_gen();
        let index = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_mut().ok_or("locked")?;
            if let Some(expected_gen) = expected_conversation_gen {
                let actual = inner.contact(&peer).map(|c| c.state.conversation_gen);
                if actual != Some(expected_gen) {
                    return Err("That chat changed before the message could be sent.".into());
                }
            }
            let view = inner.add(&peer, content, false).await?;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let index = view.index;
            self.show_new(inner, &peer, vec![view]);
            self.refresh_contacts(inner);
            index
        };
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        // Saved durably to IndexedDB: on wasm32, coalesce interactive flushes per peer so a stalled
        // `PushV3` never blocks `Engine::drain` or spawns unbounded detached flush futures.
        #[cfg(target_arch = "wasm32")]
        {
            self.schedule_interactive_peer_flush(vgen, peer);
            Ok(index)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            if let Err(e) = self.flush(&peer).await
                && self.is_live(vgen)
            {
                self.ui.link.set(Link::Offline(e));
            }
            if self.is_live(vgen) {
                self.wake();
            }
            Ok(index)
        }
    }

    /// Whether `peer` is currently displayed on screen with its history loaded and no conflicting
    /// queued navigation.
    pub fn is_settled_on(&self, peer: AccountId) -> bool {
        self.open_chat
            .is_settled_on(self.ui.open.get_untracked(), peer)
    }

    /// Invalidate any queued [`Engine::open`] synchronously (e.g. when the user clicks in-app
    /// Close while browser `history.back()` is settling) without clearing `ui.open` prematurely,
    /// so an in-flight history load cannot open and mark a chat read after the user chose to leave.
    pub fn cancel_pending_open(&self) {
        self.open_chat.cancel_pending_open();
    }

    /// Replace the displayed message list for `peer`, reusing existing per-row reactive signals
    /// when refreshing the same chat (so `<For>` children stay wired to live signals) and
    /// disposing removed/old signals cleanly.
    fn set_displayed_messages(&self, peer: AccountId, views: Vec<MessageView>, open_peer: bool) {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return;
        }
        self.open_chat
            .set_displayed_messages(&self.ui, peer, views, open_peer);
    }

    /// Return to the chat list immediately without waiting for `inner` (which a stalled network
    /// sync or flush may hold), invalidating any in-flight [`Engine::open`] so it cannot reopen
    /// the closed chat or write stale history messages.
    pub fn close_chat(&self) {
        self.open_chat.close(&self.ui);
    }

    fn is_history_loaded_for(&self, peer: AccountId) -> bool {
        self.open_chat.is_history_loaded_for(peer)
    }

    /// Record entries just appended to `ui.messages` for `peer` so later visibility return
    /// (`mark_read`) or quarantine clearance reconciles them idempotently by history index.
    fn record_displayed_entries(&self, peer: &AccountId, entries: &[DisplayedEntry]) {
        self.open_chat.record_displayed_entries(peer, entries);
    }

    /// Whether the currently open chat pane is visible to the user (browser tab visible, unlocked,
    /// and not obscured by a modal dialog, media viewer, or expanded `ActiveCallOverlay`).
    pub(super) fn is_open_chat_visible(&self) -> bool {
        let unlocked = self
            .ui
            .phase
            .try_with_untracked(|p| *p == Phase::Unlocked)
            .unwrap_or(false);
        let has_dialog = self
            .ui
            .dialog
            .try_with_untracked(Option::is_some)
            .unwrap_or(false);
        let has_viewer = self
            .ui
            .viewer
            .try_with_untracked(Option::is_some)
            .unwrap_or(false);
        let has_opening = self
            .ui
            .opening
            .try_with_untracked(Option::is_some)
            .unwrap_or(false);
        let has_streaming = self
            .ui
            .streaming
            .try_with_untracked(Option::is_some)
            .unwrap_or(false);
        let call_expanded = self
            .ui
            .call
            .try_with_untracked(|c| c.as_ref().is_some_and(|c| !c.minimized))
            .unwrap_or(false);
        is_chat_pane_unobscured(
            is_page_visible(),
            unlocked,
            has_dialog,
            has_viewer,
            has_opening,
            has_streaming,
            call_expanded,
        )
    }

    /// Reconcile unread messages for the currently open chat when a full-viewport call overlay is
    /// minimized or torn down and reveals the chat behind it.
    pub(super) fn schedule_mark_open_chat_read(&self) {
        if !self.is_open_chat_visible() {
            return;
        }
        let Some(open_peer) = self.ui.open.try_get_untracked().flatten() else {
            return;
        };
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return;
        }
        #[cfg(any(target_arch = "wasm32", not(test)))]
        if let Some(engine) = self.handle.upgrade() {
            spawn_local(async move {
                if engine.is_live(vgen) {
                    engine.mark_read(open_peer).await;
                }
            });
        }
        #[cfg(all(test, not(target_arch = "wasm32")))]
        self.scheduled_mark_read_peer.set(Some(open_peer));
    }

    /// Acknowledge newly appended displayed entries immediately when visible and unquarantined, or
    /// retain them in `displayed_history` so `mark_read` / quarantine clearance reconciles them.
    async fn acknowledge_appended_displayed(
        &self,
        vgen: u64,
        inner: &mut Inner<impl VaultStore>,
        peer: &AccountId,
        entries: &[DisplayedEntry],
    ) {
        if !self.is_live(vgen) || self.ui.open.get_untracked() != Some(*peer) || entries.is_empty()
        {
            return;
        }
        let can_ack_now = self.is_open_chat_visible()
            && !self.open_chat.is_viewport_read_tracking()
            && inner.contacts.iter().any(|c| c.peer == *peer);
        if can_ack_now {
            if inner
                .contact(peer)
                .is_some_and(|contact| contact.acknowledge_entries(entries))
                && let Err(e) = inner.save_state().await
                && self.is_live(vgen)
            {
                self.ui.notify(describe(&e));
            }
        } else {
            self.record_displayed_entries(peer, entries);
        }
    }

    /// Acknowledge only the entries currently tracked as displayed on screen for `peer`, returning
    /// `true` if unread count, `acked_ranges`, or pending read receipts changed.
    fn acknowledge_displayed_window(
        &self,
        inner: &mut Inner<impl VaultStore>,
        peer: &AccountId,
    ) -> bool {
        if self.ui.open.get_untracked() != Some(*peer) || !self.is_open_chat_visible() {
            return false;
        }
        let Some(contact) = inner.contact(peer) else {
            return false;
        };
        let Some((entries, has_unavailable)) = self.open_chat.take_pending_entries(peer) else {
            return false;
        };
        contact.acknowledge_entries_with_unavailable(&entries, has_unavailable)
    }

    /// Show the chat with `peer`, or the chat list.
    pub async fn open(&self, peer: Option<AccountId>) -> OpenOutcome {
        let Some(peer) = peer else {
            self.close_chat();
            return OpenOutcome::Opened;
        };
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return OpenOutcome::Ignored;
        }
        let generation = self.open_chat.begin_open(peer);
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            self.open_chat.abort_open(generation);
            return OpenOutcome::Ignored;
        }
        let current = self.open_chat.tracker();
        if current.was_deleted(generation) {
            return OpenOutcome::Ignored;
        }
        if !current.is_current(generation) {
            return OpenOutcome::Superseded;
        }
        let Some(inner) = guard.as_mut() else {
            self.open_chat.abort_open(generation);
            return OpenOutcome::Ignored;
        };
        // Self-peer guard: never open a chat with one's own account ID.
        if peer == inner.client.account_id() {
            self.open_chat.abort_open(generation);
            return OpenOutcome::Ignored;
        }
        let loaded = match self.load_history(inner, &peer).await {
            LoadedHistory::Missing => {
                self.open_chat.abort_open(generation);
                return OpenOutcome::Ignored;
            }
            LoadedHistory::Loaded(page) => Some(page),
            LoadedHistory::Failed(e) => {
                if !self.is_live(vgen) {
                    self.open_chat.abort_open(generation);
                    return OpenOutcome::Ignored;
                }
                self.ui.notify(e);
                None
            }
        };
        if !self.is_live(vgen) {
            self.open_chat.abort_open(generation);
            return OpenOutcome::Ignored;
        }
        let current = self.open_chat.tracker();
        if current.was_deleted(generation) {
            return OpenOutcome::Ignored;
        }
        if !current.is_current(generation) {
            return OpenOutcome::Superseded;
        }
        if inner.contact(&peer).is_none() {
            self.open_chat.abort_open(generation);
            return OpenOutcome::Ignored;
        }
        let (messages, has_older) = match loaded {
            Some(page) => {
                let has_older = page.loaded_start > 0;
                self.open_chat.set_displayed_history(DisplayedHistory {
                    peer,
                    history_loaded: true,
                    loaded_start: page.loaded_start,
                    has_unavailable: page.has_unavailable,
                    pending_entries: page.entries,
                });
                (page.messages, has_older)
            }
            None => {
                self.open_chat.set_displayed_history(DisplayedHistory {
                    peer,
                    history_loaded: false,
                    loaded_start: 0,
                    has_unavailable: false,
                    pending_entries: Vec::new(),
                });
                (vec![], false)
            }
        };
        self.ui.has_older_messages.set(has_older);
        self.set_displayed_messages(peer, messages, true);
        // Do not mark quarantined messages as read, or acknowledge messages if history failed to
        // load or the tab became hidden before display (`visibilitychange` calls `mark_read` on return).
        let read = self.acknowledge_displayed_window(inner, &peer);
        if read && let Err(e) = inner.save_state().await {
            if !self.is_live(vgen) {
                return OpenOutcome::Ignored;
            }
            self.ui.notify(describe(&e));
        }
        if !self.is_live(vgen) {
            return OpenOutcome::Ignored;
        }
        self.refresh_contacts(inner);
        drop(guard);
        // The peer learns what was read (`R25-P2-1`: passive chat open flushes in background mode
        // so it honors `declined_sign_in` and `in_flight_start_chat`).
        if read
            && let Err(e) = self.flush_background(&peer).await
            && self.is_live(vgen)
        {
            self.ui.link.set(Link::Offline(e));
        }
        if !self.is_live(vgen) {
            return OpenOutcome::Ignored;
        }
        let current = self.open_chat.tracker();
        if current.was_deleted(generation) {
            OpenOutcome::Ignored
        } else if !current.is_current(generation) {
            OpenOutcome::Superseded
        } else {
            OpenOutcome::Opened
        }
    }

    /// Load up to `limit` entries immediately before `before` for `peer`, ordered for display,
    /// without touching `ui.messages`.
    async fn load_history_window(
        &self,
        inner: &mut Inner<V>,
        peer: &AccountId,
        before: u64,
        limit: u64,
    ) -> LoadedHistory {
        if inner.contacts.iter().all(|contact| contact.peer != *peer) {
            return LoadedHistory::Missing;
        }
        let loaded_start = before.saturating_sub(limit);
        let history = match inner.vault.history_for_recovery(peer, before, limit).await {
            Ok(page) => {
                if let Some(reason) = page.first_corrupt_reason {
                    self.ui.log(format!(
                        "History page [{loaded_start}..{before}) for {} contained {} corrupt record(s) ({reason}); recovered {} intact message(s).",
                        short(peer),
                        page.corrupt_indices.len(),
                        page.entries.len(),
                    ));
                }
                Ok((page.entries, page.corrupt_indices))
            }
            Err(e) => Err(e),
        };
        let server_now = inner.client.clock().now();
        let Some(contact) = inner.contact(peer) else {
            return LoadedHistory::Missing;
        };
        match history {
            Ok((history, corrupt_indices)) => {
                let expected_count =
                    usize::try_from(before.saturating_sub(loaded_start)).unwrap_or(usize::MAX);
                let mut has_unavailable = !corrupt_indices.is_empty();
                let mut entries = Vec::with_capacity(history.len());
                let mut messages = Vec::with_capacity(history.len());
                if history.len() == expected_count && corrupt_indices.is_empty() {
                    for (index, entry) in history {
                        let (counts_unread, clock) = handshake::entry_read_tracking(&entry);
                        entries.push(DisplayedEntry {
                            index,
                            counts_unread,
                            clock,
                        });
                        messages.push(contact.message_at(index, entry, server_now));
                    }
                } else {
                    has_unavailable = true;
                    let corrupt_set: HashSet<u64> = corrupt_indices.into_iter().collect();
                    let first_nonzero_place = history
                        .iter()
                        .find_map(|(_, e)| (e.place > 0).then_some(e.place))
                        .unwrap_or(1);
                    let mut intact: std::collections::BTreeMap<u64, HistoryEntry> =
                        history.into_iter().collect();
                    let mut last_place = 0u64;
                    for index in loaded_start..before {
                        if let Some(entry) = intact.remove(&index) {
                            if entry.place > 0 {
                                last_place = entry.place;
                            }
                            let (counts_unread, clock) = handshake::entry_read_tracking(&entry);
                            entries.push(DisplayedEntry {
                                index,
                                counts_unread,
                                clock,
                            });
                            messages.push(contact.message_at(index, entry, server_now));
                        } else {
                            let placeholder_place = if last_place > 0 {
                                last_place
                            } else {
                                first_nonzero_place.saturating_sub(1).max(1)
                            };
                            entries.push(DisplayedEntry {
                                index,
                                counts_unread: false,
                                clock: None,
                            });
                            messages.push(MessageView {
                                index,
                                place: placeholder_place,
                                outgoing: false,
                                at: 0,
                                body: Body::Unavailable {
                                    corrupt: corrupt_set.contains(&index),
                                },
                                delivery: Delivery::Received,
                            });
                        }
                    }
                }
                order(&mut messages, &inner.client.account_id(), peer);
                LoadedHistory::Loaded(LoadedHistoryPage {
                    messages,
                    loaded_start,
                    has_unavailable,
                    entries,
                })
            }
            Err(e) => LoadedHistory::Failed(describe(&e)),
        }
    }

    /// Load the last [`HISTORY_SHOWN`] entries of the history of the chat with `peer`, ordered for
    /// display, without touching `ui.messages`.
    async fn load_history(&self, inner: &mut Inner<V>, peer: &AccountId) -> LoadedHistory {
        let Some(history_len) = inner
            .contacts
            .iter()
            .find(|contact| contact.peer == *peer)
            .map(|contact| contact.state.history_len)
        else {
            return LoadedHistory::Missing;
        };
        self.load_history_window(inner, peer, history_len, HISTORY_SHOWN)
            .await
    }

    /// Refresh the history of the chat with `peer` if it is still the open chat when the read
    /// completes, preserving any earlier pages the user already loaded (`loaded_start`) instead of
    /// collapsing back to the tail [`HISTORY_SHOWN`] window. Returns `true` only when history
    /// loaded successfully and was applied to the still-open chat.
    async fn show_history(&self, inner: &mut Inner<V>, peer: &AccountId) -> bool {
        let Some(history_len) = inner
            .contacts
            .iter()
            .find(|contact| contact.peer == *peer)
            .map(|contact| contact.state.history_len)
        else {
            return false;
        };
        let existing_start = self.open_chat.loaded_start_for(*peer);
        let limit = match existing_start {
            Some(start) => history_len.saturating_sub(start).max(HISTORY_SHOWN),
            None => HISTORY_SHOWN,
        };
        let vgen = self.vault_gen();
        match self
            .load_history_window(inner, peer, history_len, limit)
            .await
        {
            LoadedHistory::Loaded(page)
                if self.is_live(vgen) && self.ui.open.get_untracked() == Some(*peer) =>
            {
                let has_older = page.loaded_start > 0;
                self.open_chat.set_displayed_history(DisplayedHistory {
                    peer: *peer,
                    history_loaded: true,
                    loaded_start: page.loaded_start,
                    has_unavailable: page.has_unavailable,
                    pending_entries: page.entries,
                });
                self.ui.has_older_messages.set(has_older);
                self.set_displayed_messages(*peer, page.messages, false);
                true
            }
            LoadedHistory::Failed(e) if self.is_live(vgen) => {
                self.ui.notify(e);
                false
            }
            LoadedHistory::Failed(_) | LoadedHistory::Missing | LoadedHistory::Loaded(_) => false,
        }
    }

    /// Load the preceding page of up to [`HISTORY_SHOWN`] older messages for the currently open
    /// chat so unread messages before the tail page are reachable and acknowledged once displayed.
    /// Returns `Ok(true)` when at least one older row was prepended to `ui.messages`.
    pub async fn load_earlier(&self, peer: AccountId) -> Result<bool, String> {
        let vgen = self.vault_gen();
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) || self.ui.open.get_untracked() != Some(peer) {
            return Ok(false);
        }
        let Some(inner) = guard.as_mut() else {
            return Err("locked".into());
        };
        let before = match self.open_chat.loaded_start_for(peer) {
            Some(start) if start > 0 => start,
            _ => {
                self.ui.has_older_messages.set(false);
                return Ok(false);
            }
        };
        let page = match self
            .load_history_window(inner, &peer, before, HISTORY_SHOWN)
            .await
        {
            LoadedHistory::Loaded(page) => page,
            LoadedHistory::Missing => return Ok(false),
            LoadedHistory::Failed(e) => return Err(e),
        };
        if !self.is_live(vgen) || self.ui.open.get_untracked() != Some(peer) {
            return Ok(false);
        }
        if self.open_chat.loaded_start_for(peer) != Some(before) {
            return Ok(false);
        }
        let has_older = page.loaded_start > 0;
        let me = inner.client.account_id();
        let added_rows = self.open_chat.register_earlier_rows(peer, page.messages);
        let prepended = !added_rows.is_empty();
        if prepended {
            self.ui.messages.update(|messages| {
                merge_ordered_rows(messages, added_rows, &me, &peer);
            });
            self.ui.record_messages_change(MessagesChangeKind::Prepend);
        }
        self.open_chat.extend_earlier_history(
            peer,
            page.loaded_start,
            page.has_unavailable,
            page.entries,
        );
        self.ui.has_older_messages.set(has_older);
        let read = self.acknowledge_displayed_window(inner, &peer);
        if read && let Err(e) = inner.save_state().await {
            if !self.is_live(vgen) {
                return Ok(false);
            }
            self.ui.notify(describe(&e));
        }
        if !self.is_live(vgen) {
            return Ok(false);
        }
        self.refresh_contacts(inner);
        drop(guard);
        // Schedule receipt delivery asynchronously via the sync loop so local history paging never
        // blocks on a slow or stalled relay.
        if read && self.is_live(vgen) {
            self.wake();
        }
        Ok(prepended)
    }

    /// Reload the currently open chat's history when needed (e.g. after a prior history-load
    /// failure, `saved_late` / staged `unsaved` entries, or `force_reload`), then acknowledge
    /// whatever entries are displayed on a visible, non-quarantined screen and persist state.
    /// Returns `true` if unread/receipt state changed.
    async fn reconcile_open_chat_read(
        &self,
        inner: &mut Inner<V>,
        peer: &AccountId,
        force_reload: bool,
    ) -> bool {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) || self.ui.open.get_untracked() != Some(*peer) {
            return false;
        }
        if !force_reload && !self.is_open_chat_visible() {
            return false;
        }
        let needs_reload = force_reload
            || !self.is_history_loaded_for(*peer)
            || inner.saved_late.contains(peer)
            || inner.unsaved.iter().any(|(p, _, _)| p == peer);
        if needs_reload {
            if self.show_history(inner, peer).await {
                inner.saved_late.retain(|saved| saved != peer);
            } else if force_reload
                && self.is_live(vgen)
                && self.ui.open.get_untracked() == Some(*peer)
                && inner.contact(peer).is_some()
            {
                inner.saved_late.push(*peer);
                return false;
            }
        }
        if !self.is_live(vgen)
            || self.ui.open.get_untracked() != Some(*peer)
            || !self.is_open_chat_visible()
        {
            return false;
        }
        if !self.acknowledge_displayed_window(inner, peer) {
            return false;
        }
        if let Err(e) = inner.save_state().await
            && self.is_live(vgen)
        {
            self.ui.notify(describe(&e));
        }
        self.is_live(vgen)
    }

    /// Count the displayed messages of the chat with `peer` as read, e.g. back on the page with
    /// the chat open: if full history is not yet displayed (e.g. after a history-load failure or
    /// pending `saved_late` / staged `unsaved` entries), reload history first and acknowledge only
    /// what is actually displayed.
    pub async fn mark_read(&self, peer: AccountId) {
        let vgen = self.vault_gen();
        let mut guard = self.lock_inner().await;
        // Re-check after acquiring the mutex: `close_chat`, `pagehide`, or an expanded call
        // overlay can hide the open chat while a prior `receive` held `inner`.
        if !self.is_live(vgen)
            || self.ui.open.get_untracked() != Some(peer)
            || !self.is_open_chat_visible()
        {
            return;
        }
        let Some(inner) = guard.as_mut() else {
            return;
        };
        if !self.reconcile_open_chat_read(inner, &peer, false).await || !self.is_live(vgen) {
            return;
        }
        self.refresh_contacts(inner);
        drop(guard);
        // R25-P2-1: `mark_read` fires passively on `visibilitychange`; flush in background mode so
        // it honors `declined_sign_in` and `in_flight_start_chat`.
        if let Err(e) = self.flush_background(&peer).await
            && self.is_live(vgen)
        {
            self.ui.link.set(Link::Offline(e));
        }
    }

    /// Accept the request of `peer` (host tests only; production callers must pin
    /// `conversation_gen` via [`Self::accept_for_gen`]).
    #[cfg(all(test, not(target_arch = "wasm32")))]
    #[allow(dead_code)]
    pub async fn accept(&self, peer: AccountId, name: String) -> Result<(), String> {
        self.accept_inner(peer, name, None).await
    }

    /// Accept the request of `peer`, naming the peer `name`, registering the peer's write token
    /// grant, replaying any buffered envelopes, and sending `Events { accepted: true }` to wake
    /// the peer immediately, pinned to `expected_conversation_gen`.
    pub async fn accept_for_gen(
        &self,
        peer: AccountId,
        name: String,
        expected_conversation_gen: u64,
    ) -> Result<(), String> {
        self.accept_inner(peer, name, Some(expected_conversation_gen))
            .await
    }

    async fn accept_inner(
        &self,
        peer: AccountId,
        name: String,
        expected_gen: Option<u64>,
    ) -> Result<(), String> {
        let vgen = self.vault_gen();
        // R10-P1-2: Serialize request acceptance behind `peer_flush_lock(&peer)` (Rank 1, acquired
        // strictly BEFORE `self.inner` and dropped BEFORE `upgrade_to_pq_auto` / `flush(&peer)`)
        // so cancelling a `start_chat` for `peer` and immediately accepting the request never
        // interleaves a stale revoke after the fresh accept grant.
        let peer_lock = self.queue.peer_flush_lock(&peer);
        let peer_guard = peer_lock.lock().await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_mut().ok_or("locked")?;
            inner
                .with_contact_tx(&peer, async |inner| {
                    let (token_hash, earlier_tokens) = {
                        let contact = inner
                            .contact(&peer)
                            .ok_or_else(|| "no such chat".to_string())?;
                        if expected_gen.is_some_and(|want| contact.state.conversation_gen != want) {
                            return Err("chat changed; please retry.".to_string());
                        }
                        contact.accept_request(&name)?;
                        contact.state.events.get_or_insert_default().accepted = true;
                        let active = contact.session.active_inbound_token_hash();
                        let earlier: Vec<[u8; 64]> = contact
                            .session
                            .earlier_inbound_token_hashes()
                            .filter(|h| Some(*h) != active)
                            .collect();
                        (active, earlier)
                    };
                    if let Some(token_hash) = token_hash {
                        inner.stage_write_token_grant(&peer, token_hash, true)?;
                    }
                    for earlier_hash in earlier_tokens {
                        inner.stage_write_token_grant(&peer, earlier_hash, false)?;
                    }
                    inner.save(&[]).await.map_err(|e| describe(&e))
                })
                .await?;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            self.refresh_contacts(inner);
        }
        // Register write token outside `self.inner` BEFORE pushing `Events { accepted: true }` so
        // the peer's follow-up messages are immediately accepted on our DO without stalling UI.
        let grant_res = self.flush_pending_grants_for_peer(&peer).await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let replay_grants = self
            .replay_deferred_envelopes_for_peer(vgen, Some(&peer))
            .await;
        for gp in replay_grants {
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let _ = self.flush_pending_grants_for_peer(&gp).await;
        }
        drop(peer_guard);
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        // Only push `Events { accepted: true }` once write-token registration succeeded; otherwise
        // keep `accepted = true` staged so the next sync registers the grant first, then wakes peer.
        match grant_res {
            Ok(()) => {
                let _ = self.flush(&peer).await;
            }
            Err(e) => {
                self.ui.log(format!(
                    "accepted chat with {}; write-token registration will retry before notifying peer: {e}",
                    short(&peer)
                ));
            }
        }
        if self.is_live(vgen) {
            self.wake();
        }
        Ok(())
    }

    pub async fn rename_for_gen(
        &self,
        peer: AccountId,
        name: String,
        expected_conversation_gen: u64,
    ) -> Result<(), String> {
        self.change_contact_checked(peer, Some(expected_conversation_gen), |contact| {
            contact.state.name = name.trim().to_string();
        })
        .await
    }

    async fn change_contact_checked(
        &self,
        peer: AccountId,
        expected_gen: Option<u64>,
        change: impl FnOnce(&mut Contact),
    ) -> Result<(), String> {
        let vgen = self.vault_gen();
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let inner = guard.as_mut().ok_or("locked")?;
        inner
            .with_contact_tx(&peer, async |inner| {
                let contact = inner
                    .contact(&peer)
                    .ok_or_else(|| "no such chat".to_string())?;
                if expected_gen.is_some_and(|want| contact.state.conversation_gen != want) {
                    return Err("chat changed; please retry.".to_string());
                }
                change(contact);
                inner.save(&[]).await.map_err(|e| describe(&e))
            })
            .await?;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        self.refresh_contacts(inner);
        Ok(())
    }

    /// Purge in-flight queued sends and viewer attachment opening state for a deleted `peer`.
    pub(super) fn purge_peer_transient_state(&self, peer: &AccountId) {
        let purged_drafts = self.queue.purge_peer_sending(peer);
        if purged_drafts > 0 {
            self.ui.release_draft_recovery_slots(purged_drafts);
        }
        self.media.cancel_peer_openings(peer);
        if self
            .ui
            .opening
            .with_untracked(|opening| opening.as_ref().is_some_and(|o| o.peer == *peer))
        {
            self.ui.opening.set(None);
        }
    }

    /// Cancel all in-flight viewer attachment downloads immediately (`P2-16`).
    pub fn cancel_open_downloads(&self) {
        self.media.cancel_all_openings();
    }

    /// Delete the chat with `peer` (host tests only; production UI callers must pin
    /// `conversation_gen` via [`Self::delete_for_gen`]).
    #[cfg(all(test, not(target_arch = "wasm32")))]
    #[allow(dead_code)]
    pub async fn delete(&self, peer: AccountId) -> Result<(), String> {
        Box::pin(self.delete_inner(peer, None)).await
    }

    /// Delete the chat with `peer` and its history, pinned to `expected_conversation_gen`.
    pub async fn delete_for_gen(
        &self,
        peer: AccountId,
        expected_conversation_gen: u64,
    ) -> Result<(), String> {
        Box::pin(self.delete_inner(peer, Some(expected_conversation_gen))).await
    }

    async fn delete_inner(&self, peer: AccountId, expected_gen: Option<u64>) -> Result<(), String> {
        let vgen = self.vault_gen();
        if !crate::glue::owns_lock() || !self.is_live(vgen) {
            return Err("page is closing; tab lock released".into());
        }
        let has_pending_deletes =
            {
                let mut guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    return Err("locked".into());
                }
                let inner = guard.as_mut().ok_or("locked")?;
                if let Some(want_gen) = expected_gen {
                    let current_gen = inner
                        .contacts
                        .iter()
                        .find(|c| c.peer == peer)
                        .map(|c| c.state.conversation_gen);
                    if current_gen != Some(want_gen) {
                        return Err("chat changed; please retry.".to_string());
                    }
                }
                // Validate `min_grant_version` BEFORE mutating contact clock/events/farewells so a
                // grant-exhaustion or failed `forget_peer` never mutates state or burns a grant version.
                let peer_slot_id = inner.client.peer_slot_id(&peer);
                let min_grant_version = inner
                    .client
                    .peek_grant_version()
                    .map_err(|e| describe(&e))?;

                // Snapshot contact before encrypting deletion farewells.
                let snapshot = inner.contact(&peer).map(|contact| contact.snapshot());
                let (peer_conv_gen, peer_outbox, peer_deleted_attachments) = inner
                    .contacts
                    .iter()
                    .find(|c| c.peer == peer)
                    .map(|c| {
                        (
                            Some(c.state.conversation_gen),
                            c.state.outbox.clone(),
                            c.state.deleted_attachments.clone(),
                        )
                    })
                    .unwrap_or((None, Vec::new(), Vec::new()));

                let mut farewell = vec![];
                if let Some(contact) = inner.contact(&peer)
                    && !contact.state.request
                {
                    let mode = contact.farewell_mode();
                    if mode != FarewellMode::Normal {
                        farewell.extend(contact.state.fallback_farewells.clone());
                    }
                    if mode != FarewellMode::Suppress {
                        contact.state.clock = contact.state.clock.saturating_add(1);
                        let clock = contact.state.clock;
                        let sealed_events = contact.state.sealed_events.take();
                        let events = contact.state.events.take();
                        farewell.extend(encrypt_session_farewells(
                            &mut contact.session,
                            clock,
                            sealed_events,
                            events,
                            mode,
                        ));
                    }
                }

                let mut state = inner.app_state();
                if let Some(client) = state.client.as_mut() {
                    client.next_grant_version = client
                        .next_grant_version
                        .max(min_grant_version.saturating_add(1));
                    // Discard any persisted pending inbound handshakes for `peer` atomically in
                    // the deletion transaction so a late Flight 3 cannot resurrect a chat request.
                    client
                        .pending_inbound_handshakes
                        .retain(|p| p.sender_account_id.as_slice() != peer.as_bytes());
                }
                if let Some(existing) = state
                    .pending_revokes
                    .iter_mut()
                    .find(|r| r.peer_slot_id.as_slice() == peer_slot_id.as_slice())
                {
                    existing.min_grant_version = existing.min_grant_version.max(min_grant_version);
                } else {
                    state.pending_revokes.push(PendingRevoke {
                        peer_slot_id: peer_slot_id.to_vec(),
                        min_grant_version,
                    });
                }
                if let Some(contact) = inner.contact(&peer) {
                    state.next_session_seq = state
                        .next_session_seq
                        .max(contact.session.next_session_seq());
                }

                // Stage peerless durable relay deletes for any active `Uploading` uploads and
                // already-completed undispatched outbox attachments of `peer`, and detach existing
                // peer-scoped pending deletes so ZERO deleted peer identity stays persisted after
                // `forget_peer`.
                if let Err(e) = self
                    .stage_peerless_deletes_for_chat_delete(
                        inner,
                        &peer,
                        peer_conv_gen,
                        &peer_outbox,
                        &peer_deleted_attachments,
                        &mut state.pending_attachment_deletes,
                    )
                    .await
                {
                    if let Some(snapshot) = snapshot {
                        let _ = inner.roll_back(&peer, snapshot);
                    }
                    return Err(e);
                }
                if !self.is_live(vgen) {
                    if let Some(snapshot) = snapshot {
                        let _ = inner.roll_back(&peer, snapshot);
                    }
                    return Err("locked".into());
                }

                state.remove_contact(&peer);
                state.farewells.extend(farewell);
                let deferred = inner.deferred_record_without_peer(&peer);
                if let Err(e) = inner.forget_peer(&peer, state, deferred).await {
                    if let Some(snapshot) = snapshot {
                        inner.roll_back(&peer, snapshot)?;
                    }
                    return Err(describe(&e));
                }
                let _ = inner.client.allocate_grant_version();
                let _ = inner.client.discard_inbound_challenges_for_peer(&peer);
                if !self.is_live(vgen) {
                    return Err("locked".into());
                }

                self.queue.clear_approval_backoff(&peer);
                self.queue.clear_carried_backoff(&peer);
                self.queue.prune_peer_flush_lock(&peer);
                self.call.teardown_peer(&peer, &self.ui);
                self.schedule_mark_open_chat_read();
                self.queue.notify_all_outbox_indices_for_peer(&peer);
                self.uploads.clear_peer(&peer);
                self.reconcile_waiting_sign_in_latch(inner);
                self.media.remove_peer(&peer);
                self.purge_peer_transient_state(&peer);
                if self.ui.streaming.with_untracked(|streamed| {
                    streamed.as_ref().is_some_and(|s| s.remote.peer == peer)
                }) {
                    self.ui.streaming.set(None);
                }
                self.ui.remove_uploads_for_peer(&peer);
                self.ui.clear_drafts_for_peer(&peer);
                self.ui.held.update(|held| held.retain(|(p, _)| *p != peer));
                self.ui.gone.update(|gone| gone.retain(|(p, _)| *p != peer));
                self.queue.clear_peer_sign_in_wait(&peer);
                self.startup.set_farewells_wait_sign_in(false);
                self.wake();
                self.open_chat.on_peer_deleted(peer, &self.ui);
                self.refresh_contacts(inner);
                !inner.state.pending_attachment_deletes.is_empty()
            };
        if has_pending_deletes && self.is_live(vgen) {
            self.kick_pending_deletes(true).await;
        }
        Ok(())
    }

    /// Go by `name` in the greetings of new chats.
    pub async fn set_name(&self, name: String) -> Result<(), String> {
        let name = checked_name(&name)?;
        let vgen = self.vault_gen();
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let inner = guard.as_mut().ok_or("locked")?;
        let prev_name = std::mem::replace(&mut inner.state.name, name);
        if let Err(e) = inner.save(&[]).await {
            inner.state.name = prev_name;
            return Err(describe(&e));
        }
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        self.refresh_me(inner);
        Ok(())
    }
}

/// All vault persistence operations used by [`Engine`] and [`Inner`], using typed
/// `(AccountId, u64, ...)` record keys so underlying storage schemes (v2 string keys, v3 opaque
/// HMAC keys, or native `MemoryVault`) require zero engine signature changes.
pub(crate) trait VaultStore: 'static {
    /// Whether this vault handle was invalidated by an interrupted write and requires reload.
    fn is_invalidated(&self) -> bool {
        false
    }
    async fn entry(
        &self,
        peer: &AccountId,
        index: u64,
    ) -> crate::vault::Result<Option<HistoryEntry>>;
    async fn content(
        &self,
        peer: &AccountId,
        index: u64,
        entry: &HistoryEntry,
    ) -> crate::vault::Result<Option<Kind>>;
    async fn save<'a>(
        &self,
        state: &AppState,
        deferred: &DeferredRecord,
        entries: impl IntoIterator<Item = &'a (AccountId, u64, HistoryEntry)>,
        outgoing: impl IntoIterator<Item = &'a (AccountId, u64, Option<OutgoingRecord>)>,
    ) -> crate::vault::Result<()>;
    async fn history(
        &self,
        peer: &AccountId,
        history_len: u64,
        limit: u64,
    ) -> crate::vault::Result<Vec<(u64, HistoryEntry)>>;
    async fn history_for_recovery(
        &self,
        peer: &AccountId,
        history_len: u64,
        limit: u64,
    ) -> crate::vault::Result<HistoryRecoveryPage> {
        match self.history(peer, history_len, limit).await {
            Ok(entries) => Ok(HistoryRecoveryPage {
                entries,
                corrupt_indices: Vec::new(),
                first_corrupt_reason: None,
            }),
            Err(crate::vault::Error::Corrupt(reason)) => {
                let start = history_len.saturating_sub(limit);
                let mut entries = Vec::new();
                let mut corrupt_indices = Vec::new();
                for idx in start..history_len {
                    match self.entry(peer, idx).await {
                        Ok(Some(entry)) => entries.push((idx, entry)),
                        Ok(None) => {}
                        Err(crate::vault::Error::Corrupt(_)) => corrupt_indices.push(idx),
                        Err(e) => return Err(e),
                    }
                }
                Ok(HistoryRecoveryPage {
                    entries,
                    corrupt_indices,
                    first_corrupt_reason: Some(reason),
                })
            }
            Err(e) => Err(e),
        }
    }
    async fn file(&self, peer: &AccountId, index: u64) -> crate::vault::Result<Vec<u8>>;
    async fn outgoing(&self, peer: &AccountId, index: u64) -> crate::vault::Result<OutgoingRecord>;
    async fn put_chunk(
        &self,
        peer: &AccountId,
        id: &[u8],
        index: u32,
        chunk: &[u8],
    ) -> crate::vault::Result<()>;
    async fn chunk(
        &self,
        peer: &AccountId,
        id: &[u8],
        index: u32,
    ) -> crate::vault::Result<Option<Vec<u8>>>;
    async fn chunks_kept(&self, peer: &AccountId, id: &[u8]) -> crate::vault::Result<u32>;
    fn has_kept_chunks_for_id(&self, id: &[u8; 16]) -> bool;
    async fn save_upload(
        &self,
        peer: &AccountId,
        upload: &PendingUpload,
    ) -> crate::vault::Result<()>;
    async fn put_chunk_and_write_upload(
        &self,
        peer: &AccountId,
        id: &[u8],
        index: u32,
        chunk: &[u8],
        attempt_id: &[u8],
        upload: Option<&PendingUpload>,
    ) -> crate::vault::Result<()>;
    async fn commit_upload_tx<'a>(
        &self,
        state: &AppState,
        deferred: &DeferredRecord,
        upload: UploadMutation<'_>,
        entries: impl IntoIterator<Item = &'a (AccountId, u64, HistoryEntry)>,
        outgoing: impl IntoIterator<Item = &'a (AccountId, u64, Option<OutgoingRecord>)>,
    ) -> crate::vault::Result<()>;
    async fn forget_upload(&self, peer: &AccountId, id: &[u8]) -> crate::vault::Result<()>;
    async fn upload(
        &self,
        peer: &AccountId,
        id: &[u8],
    ) -> crate::vault::Result<Option<PendingUpload>>;
    async fn has_upload_source(
        &self,
        peer: &AccountId,
        attempt_id: &[u8],
    ) -> crate::vault::Result<bool> {
        let _ = (peer, attempt_id);
        Ok(false)
    }
    async fn upload_source(
        &self,
        peer: &AccountId,
        attempt_id: &[u8],
        conversation_gen: u64,
    ) -> crate::vault::Result<Option<Zeroizing<Vec<u8>>>> {
        let _ = (peer, attempt_id, conversation_gen);
        Ok(None)
    }
    async fn uploads(
        &self,
        peer: Option<&AccountId>,
    ) -> crate::vault::Result<Vec<(AccountId, PendingUpload)>>;
    async fn load_uploads_for_checkpoints(
        &self,
        peer: Option<&AccountId>,
    ) -> crate::vault::Result<Vec<(AccountId, crate::vault::UploadCheckpoint, LoadedUpload)>> {
        let checkpoints = self.tracked_upload_checkpoints(peer);
        let mut out = Vec::with_capacity(checkpoints.len());
        for cp in checkpoints {
            let Ok(p) = AccountId::from_slice(cp.peer.as_slice()) else {
                continue;
            };
            let outcome = match self.upload(&p, &cp.attempt_id).await {
                Ok(Some(upload)) => LoadedUpload::Intact(Box::new(upload)),
                Ok(None) | Err(crate::vault::Error::Corrupt(_)) => LoadedUpload::MissingOrCorrupt,
                Err(e) => return Err(e),
            };
            out.push((p, cp, outcome));
        }
        Ok(out)
    }
    fn tracked_upload_checkpoints(
        &self,
        peer: Option<&AccountId>,
    ) -> Vec<crate::vault::UploadCheckpoint>;
    fn tracked_upload_checkpoint(
        &self,
        peer: &AccountId,
        attempt_id: &[u8; 16],
    ) -> Option<crate::vault::UploadCheckpoint> {
        self.tracked_upload_checkpoints(Some(peer))
            .into_iter()
            .find(|cp| cp.attempt_id.as_slice() == attempt_id.as_slice())
    }
    fn history_upper_bound(&self, peer: &AccountId) -> Option<u64> {
        let _ = peer;
        None
    }
    async fn forget<'a>(
        &self,
        state: &AppState,
        deferred: &DeferredRecord,
        peer: &AccountId,
        entries: impl IntoIterator<Item = &'a (AccountId, u64, HistoryEntry)>,
        outgoing: impl IntoIterator<Item = &'a (AccountId, u64, Option<OutgoingRecord>)>,
    ) -> crate::vault::Result<()>;
}

impl VaultStore for Vault {
    fn is_invalidated(&self) -> bool {
        Vault::is_invalidated(self)
    }
    async fn entry(
        &self,
        peer: &AccountId,
        index: u64,
    ) -> crate::vault::Result<Option<HistoryEntry>> {
        Vault::entry(self, peer, index).await
    }
    async fn content(
        &self,
        peer: &AccountId,
        index: u64,
        entry: &HistoryEntry,
    ) -> crate::vault::Result<Option<Kind>> {
        Vault::content(self, peer, index, entry).await
    }
    async fn save<'a>(
        &self,
        state: &AppState,
        deferred: &DeferredRecord,
        entries: impl IntoIterator<Item = &'a (AccountId, u64, HistoryEntry)>,
        outgoing: impl IntoIterator<Item = &'a (AccountId, u64, Option<OutgoingRecord>)>,
    ) -> crate::vault::Result<()> {
        Vault::save(self, state, deferred, entries, outgoing).await
    }
    async fn history(
        &self,
        peer: &AccountId,
        history_len: u64,
        limit: u64,
    ) -> crate::vault::Result<Vec<(u64, HistoryEntry)>> {
        Vault::history(self, peer, history_len, limit).await
    }
    async fn history_for_recovery(
        &self,
        peer: &AccountId,
        history_len: u64,
        limit: u64,
    ) -> crate::vault::Result<HistoryRecoveryPage> {
        Vault::history_for_recovery(self, peer, history_len, limit).await
    }
    async fn file(&self, peer: &AccountId, index: u64) -> crate::vault::Result<Vec<u8>> {
        Vault::file(self, peer, index).await
    }
    async fn outgoing(&self, peer: &AccountId, index: u64) -> crate::vault::Result<OutgoingRecord> {
        Vault::outgoing(self, peer, index).await
    }
    async fn put_chunk(
        &self,
        peer: &AccountId,
        id: &[u8],
        index: u32,
        chunk: &[u8],
    ) -> crate::vault::Result<()> {
        Vault::put_chunk(self, peer, id, index, chunk).await
    }
    async fn chunk(
        &self,
        peer: &AccountId,
        id: &[u8],
        index: u32,
    ) -> crate::vault::Result<Option<Vec<u8>>> {
        Vault::chunk(self, peer, id, index).await
    }
    async fn chunks_kept(&self, peer: &AccountId, id: &[u8]) -> crate::vault::Result<u32> {
        Vault::chunks_kept(self, peer, id).await
    }
    fn has_kept_chunks_for_id(&self, id: &[u8; 16]) -> bool {
        Vault::has_kept_chunks_for_id(self, id)
    }
    async fn save_upload(
        &self,
        peer: &AccountId,
        upload: &PendingUpload,
    ) -> crate::vault::Result<()> {
        Vault::save_upload(self, peer, upload).await
    }
    async fn put_chunk_and_write_upload(
        &self,
        peer: &AccountId,
        id: &[u8],
        index: u32,
        chunk: &[u8],
        attempt_id: &[u8],
        upload: Option<&PendingUpload>,
    ) -> crate::vault::Result<()> {
        Vault::put_chunk_and_write_upload(self, peer, id, index, chunk, attempt_id, upload).await
    }
    async fn commit_upload_tx<'a>(
        &self,
        state: &AppState,
        deferred: &DeferredRecord,
        upload: UploadMutation<'_>,
        entries: impl IntoIterator<Item = &'a (AccountId, u64, HistoryEntry)>,
        outgoing: impl IntoIterator<Item = &'a (AccountId, u64, Option<OutgoingRecord>)>,
    ) -> crate::vault::Result<()> {
        Vault::commit_upload_tx(self, state, deferred, upload, entries, outgoing).await
    }
    async fn forget_upload(&self, peer: &AccountId, id: &[u8]) -> crate::vault::Result<()> {
        Vault::forget_upload(self, peer, id).await
    }
    async fn upload(
        &self,
        peer: &AccountId,
        id: &[u8],
    ) -> crate::vault::Result<Option<PendingUpload>> {
        Vault::upload(self, peer, id).await
    }
    async fn has_upload_source(
        &self,
        peer: &AccountId,
        attempt_id: &[u8],
    ) -> crate::vault::Result<bool> {
        Vault::has_upload_source(self, peer, attempt_id).await
    }
    async fn upload_source(
        &self,
        peer: &AccountId,
        attempt_id: &[u8],
        conversation_gen: u64,
    ) -> crate::vault::Result<Option<Zeroizing<Vec<u8>>>> {
        Vault::upload_source(self, peer, attempt_id, conversation_gen).await
    }
    async fn uploads(
        &self,
        peer: Option<&AccountId>,
    ) -> crate::vault::Result<Vec<(AccountId, PendingUpload)>> {
        Vault::uploads(self, peer).await
    }
    async fn load_uploads_for_checkpoints(
        &self,
        peer: Option<&AccountId>,
    ) -> crate::vault::Result<Vec<(AccountId, crate::vault::UploadCheckpoint, LoadedUpload)>> {
        Vault::load_uploads_for_checkpoints(self, peer).await
    }
    fn tracked_upload_checkpoints(
        &self,
        peer: Option<&AccountId>,
    ) -> Vec<crate::vault::UploadCheckpoint> {
        Vault::tracked_upload_checkpoints(self, peer)
    }
    fn tracked_upload_checkpoint(
        &self,
        peer: &AccountId,
        attempt_id: &[u8; 16],
    ) -> Option<crate::vault::UploadCheckpoint> {
        Vault::tracked_upload_checkpoint(self, peer, attempt_id)
    }
    fn history_upper_bound(&self, peer: &AccountId) -> Option<u64> {
        Some(Vault::history_upper_bound(self, peer))
    }
    async fn forget<'a>(
        &self,
        state: &AppState,
        deferred: &DeferredRecord,
        peer: &AccountId,
        entries: impl IntoIterator<Item = &'a (AccountId, u64, HistoryEntry)>,
        outgoing: impl IntoIterator<Item = &'a (AccountId, u64, Option<OutgoingRecord>)>,
    ) -> crate::vault::Result<()> {
        Vault::forget(self, state, deferred, peer, entries, outgoing).await
    }
}

impl<V: VaultStore> Inner<V> {
    /// Atomically apply an [`UploadMutation`] together with updated state, deferred record,
    /// history entries, and outbox records in one vault transaction.
    pub(super) async fn commit_upload_tx(
        &mut self,
        upload: UploadMutation<'_>,
        entries: &[(AccountId, u64, HistoryEntry)],
        outgoing: &[(AccountId, u64, Option<OutgoingRecord>)],
    ) -> crate::vault::Result<()> {
        let mut state = self.app_state();
        let deferred = self.deferred_record();
        if !crate::glue::owns_lock() || crate::glue::lock_generation() != self.lock_generation {
            return Err(crate::vault::Error::Storage(
                "page is closing; tab lock released".into(),
            ));
        }
        self.vault
            .commit_upload_tx(
                &state,
                &deferred,
                upload,
                self.unsaved.iter().chain(entries),
                self.unsaved_outbox.iter().chain(outgoing),
            )
            .await?;
        self.record_persisted_attachment_ids(entries, outgoing, None);
        self.finish_state_save(std::mem::take(&mut state.pending_inbox_acks));
        self.saved_late
            .extend(self.unsaved.drain(..).map(|(peer, _, _)| peer));
        self.unsaved_outbox.clear();
        Ok(())
    }

    /// Persist deletion of `peer` (and any pending records of other chats) via `VaultStore::forget`
    /// and update all in-memory peer/state tracking atomically on success.
    pub(super) async fn forget_peer(
        &mut self,
        peer: &AccountId,
        mut state: GuardedAppState,
        deferred: DeferredRecord,
    ) -> crate::vault::Result<()> {
        if !crate::glue::owns_lock() || crate::glue::lock_generation() != self.lock_generation {
            return Err(crate::vault::Error::Storage(
                "page is closing; tab lock released".into(),
            ));
        }
        let unsaved = self
            .unsaved
            .iter()
            .filter(|(unsaved, _, _)| unsaved != peer);
        let unsaved_outbox = self
            .unsaved_outbox
            .iter()
            .filter(|(unsaved, _, _)| unsaved != peer);
        self.vault
            .forget(&state, &deferred, peer, unsaved, unsaved_outbox)
            .await?;
        let forgotten_gen = self
            .contacts
            .iter()
            .find(|c| c.peer == *peer)
            .map(|c| c.state.conversation_gen)
            .unwrap_or(0);
        self.state.next_conversation_gen = self
            .state
            .next_conversation_gen
            .max(state.next_conversation_gen)
            .max(forgotten_gen.saturating_add(1))
            .max(1);
        self.state.next_session_seq = state.next_session_seq;
        self.state.farewells = std::mem::take(&mut state.farewells);
        self.state.pending_revokes = std::mem::take(&mut state.pending_revokes);
        self.state.pending_attachment_deletes =
            std::mem::take(&mut state.pending_attachment_deletes);
        self.in_flight_push.remove(peer);
        let forgotten_preserved_gens: Vec<u64> = self
            .preserved_invalid_contacts
            .iter()
            .filter(|c| c.peer.as_slice() == peer.as_bytes())
            .map(|c| c.conversation_gen)
            .collect();
        self.contacts.retain(|contact| contact.peer != *peer);
        self.preserved_invalid_contacts
            .retain(|contact| contact.peer.as_slice() != peer.as_bytes());
        self.deferred_initials = deferred.entries;
        self.carried_deferred_timestamps = deferred.carried_timestamps;
        self.deferred_envelopes = deferred.envelopes;
        self.record_persisted_attachment_ids(&[], &[], Some(peer));
        if let Some(index) = self.history_attachment_ids.as_mut() {
            index.remove_peer(peer);
        }
        if let Some(builder) = self.history_attachment_ids_builder.as_mut() {
            builder.index.remove_peer(peer);
            builder.pending.retain(|unit| unit.peer() != *peer);
            builder.committed_slots.retain(|(p, _, _)| p != peer);
            builder
                .invalidated_peers
                .insert((*peer, forgotten_gen, false));
            for gen_id in forgotten_preserved_gens {
                builder.invalidated_peers.insert((*peer, gen_id, true));
            }
        }
        self.finish_state_save(std::mem::take(&mut state.pending_inbox_acks));
        self.saved_late.extend(
            self.unsaved
                .drain(..)
                .map(|(unsaved, _, _)| unsaved)
                .filter(|unsaved| unsaved != peer),
        );
        self.unsaved_outbox.clear();
        Ok(())
    }

    /// Exclusive upper bound for history scans of `peer`.
    pub(super) fn history_scan_bound(&self, peer: &AccountId) -> u64 {
        if let Some(upper) = self.vault.history_upper_bound(peer) {
            return upper;
        }
        self.contacts
            .iter()
            .find(|contact| contact.peer == *peer)
            .map(|contact| contact.state.history_len)
            .unwrap_or(0)
    }

    #[allow(clippy::too_many_arguments)]
    fn new(
        vault: Rc<V>,
        server: String,
        audience: String,
        mut state: AppState,
        client: Client<Connect>,
        contacts: Vec<Contact>,
        deferred: DeferredRecord,
    ) -> Self {
        let opk_fallback_probe_pending = state.opk_fallback_probe_pending;
        let opk_fallback_probe_cooldown_until = state.opk_fallback_probe_cooldown_until;
        if opk_fallback_probe_pending {
            state.used_one_time_prekeys = state.used_one_time_prekeys.max(REFILL_USED);
        }
        Self {
            vault,
            lock_generation: crate::glue::lock_generation(),
            server,
            audience,
            state,
            deferred_initials: deferred.entries,
            carried_deferred_timestamps: deferred.carried_timestamps,
            deferred_envelopes: deferred.envelopes,
            client,
            contacts,
            preserved_invalid_contacts: Vec::new(),
            last_server_opks: None,
            relay_opk_queue: None,
            relay_claimed_opks: HashSet::new(),
            accepted_opks_since_baseline: HashSet::new(),
            opk_fallback_probe_pending,
            opk_fallback_probe_cooldown_until,
            unsaved_state: false,
            deferred_acks_after_save: vec![],
            contacts_dirty_late: false,
            unsaved: crate::vault::ZeroizingHistoryRecords::new(),
            unsaved_outbox: vec![],
            saved_late: vec![],
            in_flight_push: HashMap::new(),
            history_attachment_ids: None,
            history_attachment_ids_builder: None,
            pending_unsaved_peerless_deletes: Vec::new(),
        }
    }

    /// Reconcile any `provisional` contacts left on disk after a reload/crash during `start_chat`.
    pub(super) async fn cleanup_abandoned_provisional_contacts(&mut self) -> Vec<AccountId> {
        let targets: Vec<(AccountId, bool)> = self
            .contacts
            .iter()
            .filter(|c| c.state.provisional)
            .map(|c| {
                let pure_abandoned =
                    !c.state.request && c.state.history_len <= 1 && !c.session.is_known_by_peer();
                (c.peer, pure_abandoned)
            })
            .collect();
        let mut cleaned = Vec::new();
        for (peer, pure_abandoned) in targets {
            let peer_slot_id = self.client.peer_slot_id(&peer);
            let staged_revoke = self
                .client
                .allocate_grant_version()
                .ok()
                .map(|min_grant_version| (peer_slot_id, min_grant_version));
            if pure_abandoned {
                let retained_farewells = self
                    .contact(&peer)
                    .map(|c| c.state.fallback_farewells.clone())
                    .unwrap_or_default();
                let mut state = self.app_state();
                state.remove_contact(&peer);
                if let Some((slot, min_ver)) = staged_revoke {
                    if let Some(existing) = state
                        .pending_revokes
                        .iter_mut()
                        .find(|r| r.peer_slot_id.as_slice() == slot.as_slice())
                    {
                        existing.min_grant_version = existing.min_grant_version.max(min_ver);
                    } else {
                        state.pending_revokes.push(PendingRevoke {
                            peer_slot_id: slot.to_vec(),
                            min_grant_version: min_ver,
                        });
                    }
                }
                for farewell in &retained_farewells {
                    if !state
                        .farewells
                        .iter()
                        .any(|existing| existing.push_v3 == farewell.push_v3)
                    {
                        state.farewells.push(farewell.clone());
                    }
                }
                let deferred = self.deferred_record_without_peer(&peer);
                if self.forget_peer(&peer, state, deferred).await.is_ok() {
                    cleaned.push(peer);
                    continue;
                }
                // Storage failed transiently: neutralize into an unaccepted request so the
                // abandoned start never shows as a bricked active chat or transmits a greeting.
                if let Some(contact) = self.contact(&peer) {
                    contact.session.discard_active();
                    contact.session.clear_pending_grants();
                    contact.state.request = true;
                    contact.state.provisional = false;
                    contact.state.greeting_delivery = crate::vault::GREETING_DELIVERY_CONFIRMED;
                    contact.state.awaiting_peer_acceptance = false;
                    contact.state.fallback_farewells.clear();
                }
                if let Some((slot, min_ver)) = staged_revoke {
                    if let Some(existing) = self
                        .state
                        .pending_revokes
                        .iter_mut()
                        .find(|r| r.peer_slot_id.as_slice() == slot.as_slice())
                    {
                        existing.min_grant_version = existing.min_grant_version.max(min_ver);
                    } else {
                        self.state.pending_revokes.push(PendingRevoke {
                            peer_slot_id: slot.to_vec(),
                            min_grant_version: min_ver,
                        });
                    }
                }
                for farewell in &retained_farewells {
                    if !self
                        .state
                        .farewells
                        .iter()
                        .any(|existing| existing.push_v3 == farewell.push_v3)
                    {
                        self.state.farewells.push(farewell.clone());
                    }
                }
                self.unsaved_state = true;
                cleaned.push(peer);
            } else {
                if let Some(contact) = self.contact(&peer) {
                    if !contact.session.is_known_by_peer() {
                        contact.session.discard_active();
                    }
                    contact.session.clear_pending_grants();
                    contact.state.request = true;
                    contact.state.provisional = false;
                    contact.state.greeting_delivery = crate::vault::GREETING_DELIVERY_CONFIRMED;
                    contact.state.greeting_sent_at = 0;
                    contact.state.awaiting_peer_acceptance = false;
                }
                if let Some((slot, min_ver)) = staged_revoke {
                    if let Some(existing) = self
                        .state
                        .pending_revokes
                        .iter_mut()
                        .find(|r| r.peer_slot_id.as_slice() == slot.as_slice())
                    {
                        existing.min_grant_version = existing.min_grant_version.max(min_ver);
                    } else {
                        self.state.pending_revokes.push(PendingRevoke {
                            peer_slot_id: slot.to_vec(),
                            min_grant_version: min_ver,
                        });
                    }
                }
                if self.save_state().await.is_err() {
                    self.unsaved_state = true;
                }
                cleaned.push(peer);
            }
        }
        cleaned
    }

    /// Allocate the next vault-wide monotonic conversation generation for a newly created contact.
    pub(super) fn allocate_conversation_gen(&mut self) -> u64 {
        let max_existing = self
            .contacts
            .iter()
            .map(|c| c.state.conversation_gen)
            .max()
            .unwrap_or(0);
        let conv_gen = self
            .state
            .next_conversation_gen
            .max(max_existing.saturating_add(1))
            .max(1);
        self.state.next_conversation_gen = conv_gen.saturating_add(1);
        conv_gen
    }

    /// Whether relay attachment ID `relay_id` collides with ANY existing upload, pending delete,
    /// kept chunk, outbox, deleted tombstone, unsaved buffer, or persisted history record across
    /// the entire vault. Rejects collisions upfront before persistence without ever cancelling
    /// the colliding ID on the relay.
    pub(super) async fn has_relay_upload_id_collision(
        &mut self,
        relay_id: &[u8; 16],
    ) -> Result<bool, String> {
        if self
            .vault
            .tracked_upload_checkpoints(None)
            .iter()
            .any(|cp| cp.relay_id.as_slice() == relay_id.as_slice())
        {
            return Ok(true);
        }
        if self
            .state
            .pending_attachment_deletes
            .iter()
            .chain(self.pending_unsaved_peerless_deletes.iter())
            .any(|d| d.id.as_slice() == relay_id.as_slice())
        {
            return Ok(true);
        }
        if self.contacts.iter().any(|c| {
            c.is_attachment_deleted(relay_id)
                || c.state
                    .outbox
                    .iter()
                    .any(|o| o.attachment_id.as_slice() == relay_id.as_slice())
        }) {
            return Ok(true);
        }
        if self.vault.has_kept_chunks_for_id(relay_id) || self.has_unsaved_attachment_id(relay_id) {
            return Ok(true);
        }
        let index = self
            .ensure_history_attachment_ids_index()
            .await
            .map_err(|e| describe(&e))?;
        Ok(index.contains(relay_id))
    }

    pub(super) fn stage_write_token_revoke(&mut self, peer: &AccountId) {
        let peer_slot_id = self.client.peer_slot_id(peer);
        if let Ok(min_grant_version) = self.client.allocate_grant_version() {
            if let Some(existing) = self
                .state
                .pending_revokes
                .iter_mut()
                .find(|r| r.peer_slot_id.as_slice() == peer_slot_id.as_slice())
            {
                existing.min_grant_version = existing.min_grant_version.max(min_grant_version);
            } else {
                self.state.pending_revokes.push(PendingRevoke {
                    peer_slot_id: peer_slot_id.to_vec(),
                    min_grant_version,
                });
            }
        }
    }

    /// Retire any awaiting-challenge outbound handshake whose `cert_seq_a` no longer has a local
    /// `ML-KEM-1024` identity key (e.g. after compromise revocation or retained-key expiry) so
    /// the existing greeting/outbox recovery flow re-initiates cleanly under the active cert while
    /// preserving all queued messages.
    pub(super) fn retire_uncompletable_outbound_handshakes(&mut self) -> Vec<AccountId> {
        let mut retired = Vec::new();
        for contact in &mut self.contacts {
            if let Some(cert_seq_a) = contact.session.pending_outbound_cert_seq()
                && self.client.ik_kem_key_for_cert_seq(cert_seq_a).is_none()
            {
                contact.session.discard_active();
                contact.state.pending_handshake_confirm = None;
                contact.state.greeting_delivery = crate::vault::GREETING_DELIVERY_UNSENT;
                retired.push(contact.peer);
            }
        }
        retired
    }

    pub(super) fn stage_write_token_grant(
        &mut self,
        peer: &AccountId,
        token_hash: [u8; session::protocol::mailbox_v3::WRITE_TOKEN_HASH_LENGTH],
        pin_active: bool,
    ) -> Result<(), String> {
        let grant_version = self
            .client
            .allocate_grant_version()
            .map_err(|e| describe(&e))?;
        if let Some(contact) = self.contact(peer) {
            contact
                .session
                .queue_pending_grant(PendingGrant {
                    token_hash,
                    grant_version,
                    pin_active,
                })
                .map_err(|e| describe(&e))?;
        }
        Ok(())
    }

    /// Monotonic outgoing `Hello.session_seq` for a newly initiated chat, strictly above any
    /// previously started/deleted chat and floored with the current Unix timestamp in ms so
    /// recreating a deleted chat never collides with a peer's retained `peer_session_seq`.
    pub(super) fn next_new_chat_session_seq(&self) -> u64 {
        let contact_max = self
            .contacts
            .iter()
            .map(|c| c.session.next_session_seq())
            .max()
            .unwrap_or(1);
        self.state
            .next_session_seq
            .max(contact_max)
            .max(crate::util::now().min(session::protocol::MAX_SAFE_INTEGER))
            .clamp(1, session::protocol::MAX_SAFE_INTEGER)
    }

    /// What the vault keeps in `STATE`, guarded so temporary snapshots wipe secrets on drop.
    fn app_state(&self) -> GuardedAppState {
        let mut state = GuardedAppState::new(AppState {
            client: Some(self.client.state().into()),
            contacts: stored_contacts_with_preserved(
                &self.contacts,
                &self.preserved_invalid_contacts,
            ),
            opk_fallback_probe_pending: self.opk_fallback_probe_pending,
            opk_fallback_probe_cooldown_until: self.opk_fallback_probe_cooldown_until,
            ..self.state.clone()
        });
        for &id in &self.deferred_acks_after_save {
            handshake::stage_inbox_ack(&mut state.pending_inbox_acks, id);
        }
        state
    }

    fn deferred_record(&self) -> DeferredRecord {
        DeferredRecord {
            entries: self.deferred_initials.clone(),
            carried_timestamps: self.carried_deferred_timestamps.clone(),
            envelopes: self.deferred_envelopes.clone(),
        }
    }

    pub(super) fn deferred_record_without_peer(&self, peer: &AccountId) -> DeferredRecord {
        let entries = self
            .deferred_initials
            .iter()
            .filter(|entry| {
                entry
                    .initial
                    .as_ref()
                    .and_then(|w| w.body.as_ref())
                    .is_none_or(|w| w.sender_account_id.as_ref() != peer.as_bytes())
            })
            .cloned()
            .collect();
        let mut carried_timestamps = self.carried_deferred_timestamps.clone();
        handshake::prune_carried_timestamps_for_contacts(
            &mut carried_timestamps,
            self.contacts
                .iter()
                .filter(|c| c.peer != *peer)
                .map(|c| &c.state)
                .chain(
                    self.preserved_invalid_contacts
                        .iter()
                        .filter(|c| c.peer.as_slice() != peer.as_bytes()),
                ),
        );
        let envelopes = self
            .deferred_envelopes
            .iter()
            .filter(|env| env.peer.as_slice() != peer.as_bytes())
            .cloned()
            .collect();
        DeferredRecord {
            entries,
            carried_timestamps,
            envelopes,
        }
    }

    /// Whether `peer` has ANY skipped/quarantined contact record with exact `conversation_gen`
    /// (excluding peers that already have an active contact), avoiding order-dependent loss when
    /// multiple rejected records share a peer (`Round 8e M1`, `DR #8`).
    pub(in crate::engine) fn quarantined_contact_matches(
        &self,
        peer: &AccountId,
        conversation_gen: u64,
    ) -> bool {
        if self.contacts.iter().any(|c| c.peer == *peer) {
            return false;
        }
        self.preserved_invalid_contacts
            .iter()
            .any(|c| c.peer.as_slice() == peer.as_bytes() && c.conversation_gen == conversation_gen)
    }

    /// Maximum `conversation_gen` across all skipped/quarantined contact records for `peer`
    /// (`None` if `peer` already has an active contact or has no quarantined records) (`DR #8`).
    pub(in crate::engine) fn max_quarantined_contact_gen(&self, peer: &AccountId) -> Option<u64> {
        if self.contacts.iter().any(|c| c.peer == *peer) {
            return None;
        }
        self.preserved_invalid_contacts
            .iter()
            .filter(|c| c.peer.as_slice() == peer.as_bytes())
            .map(|c| c.conversation_gen)
            .max()
    }

    /// Atomically forget any quarantined storage for `peer` AND persist the replacement
    /// conversation snapshot, deferred sidecar, and initial history/outbox entries in ONE single
    /// Vault v4 transaction (`Round 8e M2`, `DR #1, #4, #5`).
    pub(super) async fn save_snapshot_replacing_quarantined_peer(
        &mut self,
        mut state: GuardedAppState,
        deferred: &DeferredRecord,
        peer: &AccountId,
        max_quarantined_gen: u64,
        entries: &[(AccountId, u64, HistoryEntry)],
        outgoing: &[(AccountId, u64, Option<OutgoingRecord>)],
    ) -> crate::vault::Result<()> {
        for &id in &self.deferred_acks_after_save {
            handshake::stage_inbox_ack(&mut state.pending_inbox_acks, id);
        }
        let unsaved = self.unsaved.iter().filter(|(p, _, _)| p != peer);
        let unsaved_outbox = self.unsaved_outbox.iter().filter(|(p, _, _)| p != peer);
        self.vault
            .forget(
                &state,
                deferred,
                peer,
                unsaved.chain(entries),
                unsaved_outbox.chain(outgoing),
            )
            .await?;
        if let Some(index) = self.history_attachment_ids.as_mut() {
            index.remove_peer(peer);
        }
        if let Some(builder) = self.history_attachment_ids_builder.as_mut() {
            builder.index.remove_peer(peer);
            builder.pending.retain(|unit| unit.peer() != *peer);
            builder.committed_slots.retain(|(p, _, _)| p != peer);
            builder
                .invalidated_peers
                .insert((*peer, max_quarantined_gen, true));
        }
        self.unsaved.retain(|(p, _, _)| p != peer);
        self.unsaved_outbox.retain(|(p, _, _)| p != peer);
        self.record_persisted_attachment_ids(entries, outgoing, None);
        self.finish_state_save(std::mem::take(&mut state.pending_inbox_acks));
        self.saved_late
            .extend(self.unsaved.drain(..).map(|(p, _, _)| p));
        self.unsaved_outbox.clear();
        Ok(())
    }

    fn finish_state_save(&mut self, committed_acks: Vec<u64>) {
        self.state.pending_inbox_acks = committed_acks;
        self.deferred_acks_after_save.clear();
        self.contacts_dirty_late |= std::mem::take(&mut self.unsaved_state);
    }

    /// Monotonic-anchored trustworthy server timestamp (ms since Unix epoch) for destructive
    /// expiry pruning (`DR-P2-3`, `Round 8h DR #1`). Returns `0` (preserving all rows) whenever
    /// no recent server `Date` sample exists or the observed clock drift exceeds trusted bounds.
    pub(super) fn trusted_server_now_for_prune(&self) -> u64 {
        trusted_server_now_for_server(&self.server, self.client.clock())
    }

    /// Tri-state destructive expiry classification backed strictly by a recent trustworthy server
    /// clock sample (`Round 8e H3`, `DR #2`). Returns [`TrustedExpiry::Unknown`] when no
    /// trustworthy server time is available so callers preserve resumable uploads and relay-delete
    /// credentials rather than permanently retiring them on a fast/unsynchronized device clock.
    pub(in crate::engine) fn trusted_expiry(&self, expires: u64) -> TrustedExpiry {
        trusted_expiry_for_server(&self.server, self.client.clock(), expires)
    }

    fn needs_save(&self) -> bool {
        self.unsaved_state
            || !self.deferred_acks_after_save.is_empty()
            || !self.unsaved.is_empty()
            || !self.unsaved_outbox.is_empty()
    }

    /// Save a state-only mutation that remains in memory even if storage is unavailable.
    async fn save_state(&mut self) -> crate::vault::Result<()> {
        let result = self.save(&[]).await;
        if result.is_err() {
            self.unsaved_state = true;
        }
        result
    }

    /// Save the state, and `entries` with it, and the records left [unsaved](Self::unsaved).
    async fn save(
        &mut self,
        entries: &[(AccountId, u64, HistoryEntry)],
    ) -> crate::vault::Result<()> {
        self.save_with(entries, &[]).await
    }

    /// Save as [`save`](Self::save) does, and `outgoing`, the records of messages waiting to be
    /// pushed, or none for one that went.
    async fn save_with(
        &mut self,
        entries: &[(AccountId, u64, HistoryEntry)],
        outgoing: &[(AccountId, u64, Option<OutgoingRecord>)],
    ) -> crate::vault::Result<()> {
        let state = self.app_state();
        let deferred = self.deferred_record();
        self.save_snapshot(state, &deferred, entries, outgoing)
            .await
    }

    /// Whether `err` represents a recoverable local cache failure (browser quota exhaustion or a
    /// transient storage I/O error while the vault handle and tab lock remain valid), as opposed
    /// to a fatal vault lifecycle or integrity error (`Conflict`, invalidated handle, lost lock,
    /// or state corruption).
    pub(super) fn is_recoverable_cache_error(&self, err: &crate::vault::Error) -> bool {
        if self.vault.is_invalidated()
            || !crate::glue::owns_lock()
            || crate::glue::lock_generation() != self.lock_generation
        {
            return false;
        }
        matches!(
            err,
            crate::vault::Error::QuotaExceeded(_) | crate::vault::Error::Storage(_)
        )
    }

    /// Commit a prospective snapshot and all its rows in the same revision.
    async fn save_snapshot(
        &mut self,
        mut state: GuardedAppState,
        deferred: &DeferredRecord,
        entries: &[(AccountId, u64, HistoryEntry)],
        outgoing: &[(AccountId, u64, Option<OutgoingRecord>)],
    ) -> crate::vault::Result<()> {
        if !crate::glue::owns_lock() || crate::glue::lock_generation() != self.lock_generation {
            return Err(crate::vault::Error::Storage(
                "page is closing; tab lock released".into(),
            ));
        }
        self.vault
            .save(
                &state,
                deferred,
                self.unsaved.iter().chain(entries),
                self.unsaved_outbox.iter().chain(outgoing),
            )
            .await?;
        self.record_persisted_attachment_ids(entries, outgoing, None);
        self.finish_state_save(std::mem::take(&mut state.pending_inbox_acks));
        self.saved_late
            .extend(self.unsaved.drain(..).map(|(peer, _, _)| peer));
        self.unsaved_outbox.clear();
        Ok(())
    }

    /// Incrementally update `history_attachment_ids` (or any active incremental scan builder)
    /// after a committed vault transaction writes `self.unsaved` + `entries` and
    /// `self.unsaved_outbox` + `outgoing` (`R69-P1-2`, `R69-P2-9`, `P3-5`), applying exact
    /// replacement and removal deltas via reverse slot mappings.
    fn record_persisted_attachment_ids(
        &mut self,
        entries: &[(AccountId, u64, HistoryEntry)],
        outgoing: &[(AccountId, u64, Option<OutgoingRecord>)],
        skip_peer: Option<&AccountId>,
    ) {
        let (target, mut committed_slots) =
            if let Some(index) = self.history_attachment_ids.as_mut() {
                (index, None)
            } else if let Some(builder) = self.history_attachment_ids_builder.as_mut() {
                (&mut builder.index, Some(&mut builder.committed_slots))
            } else {
                return;
            };
        for (peer, idx, entry) in self.unsaved.iter().chain(entries.iter()) {
            if skip_peer.is_some_and(|sp| sp == peer) {
                continue;
            }
            let new_id = attachment_id_from_history_entry(entry);
            target.set_slot(*peer, *idx, AttachmentIdSource::History, new_id);
            if let Some(slots) = committed_slots.as_deref_mut() {
                slots.insert((*peer, *idx, AttachmentIdSource::History));
            }
        }
        for (peer, idx, rec_opt) in self.unsaved_outbox.iter().chain(outgoing.iter()) {
            if skip_peer.is_some_and(|sp| sp == peer) {
                continue;
            }
            let new_id = rec_opt
                .as_ref()
                .and_then(attachment_id_from_outgoing_record);
            target.set_slot(*peer, *idx, AttachmentIdSource::Outgoing, new_id);
            if let Some(slots) = committed_slots.as_deref_mut() {
                slots.insert((*peer, *idx, AttachmentIdSource::Outgoing));
            }
        }
    }

    /// Build the ordered list of bounded history-page and legacy-outbox scan units across ALL live
    /// and preserved contacts so [`Self::ensure_history_attachment_ids_index`] and
    /// [`Engine::warm_history_attachment_ids_index`] share identical coverage (`DR-8`).
    fn collect_attachment_index_scan_units(
        &self,
    ) -> std::collections::VecDeque<AttachmentIndexScanUnit> {
        let mut units = std::collections::VecDeque::new();
        let mut covered_history: HashMap<AccountId, u64> = HashMap::new();
        let mut covered_outbox: HashSet<(AccountId, u64)> = HashSet::new();

        let push_legacy_outbox_batches =
            |units: &mut std::collections::VecDeque<AttachmentIndexScanUnit>,
             peer: AccountId,
             conv_gen: u64,
             is_preserved: bool,
             outbox: &[crate::vault::Outgoing],
             covered_outbox: &mut HashSet<(AccountId, u64)>| {
                let mut indices: Vec<u64> = outbox
                    .iter()
                    .filter(|o| !o.non_attachment && o.attachment_id.is_empty())
                    .map(|o| o.history_index)
                    .filter(|&idx| covered_outbox.insert((peer, idx)))
                    .collect();
                indices.sort_unstable();
                for chunk in indices.chunks(HISTORY_SHOWN as usize) {
                    units.push_back(AttachmentIndexScanUnit::LegacyOutboxBatch {
                        peer,
                        conv_gen,
                        is_preserved,
                        indices: chunk.to_vec(),
                    });
                }
            };

        for c in &self.contacts {
            let bound = self.history_scan_bound(&c.peer);
            if bound > 0 {
                units.push_back(AttachmentIndexScanUnit::HistoryPage {
                    peer: c.peer,
                    conv_gen: c.state.conversation_gen,
                    is_preserved: false,
                    start: 0,
                    end: bound,
                });
                covered_history.insert(c.peer, bound);
            }
            push_legacy_outbox_batches(
                &mut units,
                c.peer,
                c.state.conversation_gen,
                false,
                &c.state.outbox,
                &mut covered_outbox,
            );
        }

        for raw in &self.preserved_invalid_contacts {
            let Ok(peer) = AccountId::from_slice(raw.peer.as_slice()) else {
                continue;
            };
            let bound = self
                .vault
                .history_upper_bound(&peer)
                .unwrap_or(raw.history_len);
            let already = covered_history.get(&peer).copied().unwrap_or(0);
            if bound > already {
                units.push_back(AttachmentIndexScanUnit::HistoryPage {
                    peer,
                    conv_gen: raw.conversation_gen,
                    is_preserved: true,
                    start: already,
                    end: bound,
                });
                covered_history.insert(peer, bound);
            }
            push_legacy_outbox_batches(
                &mut units,
                peer,
                raw.conversation_gen,
                true,
                &raw.outbox,
                &mut covered_outbox,
            );
        }

        units
    }

    fn scan_unit_contact_still_valid(&self, unit: &AttachmentIndexScanUnit) -> bool {
        let (peer, conv_gen, is_preserved) = unit.invalidation_key();
        if is_preserved {
            self.preserved_invalid_contacts.iter().any(|raw| {
                raw.peer.as_slice() == peer.as_bytes() && raw.conversation_gen == conv_gen
            })
        } else {
            self.contacts
                .iter()
                .any(|c| c.peer == peer && c.state.conversation_gen == conv_gen)
        }
    }

    /// Whether any not-yet-persisted record in `self.unsaved` / `self.unsaved_outbox` references
    /// attachment `id` (`R69-P1-2`).
    pub(super) fn has_unsaved_attachment_id(&self, id: &[u8; 16]) -> bool {
        if self.unsaved.iter().any(|(_, _, entry)| {
            attachment_id_from_history_entry(entry).is_some_and(|eid| &eid == id)
        }) {
            return true;
        }
        self.unsaved_outbox.iter().any(|(_, _, rec_opt)| {
            rec_opt.as_ref().is_some_and(|rec| {
                attachment_id_from_outgoing_record(rec).is_some_and(|eid| &eid == id)
            })
        })
    }

    /// Lazily build (once per unlocked vault session) and return the vault-wide attachment-ID
    /// index across ALL live and isolated contacts' history entries and unsealed legacy outbox
    /// records (`R69-P1-2`, `R69-P1-3`, `R69-P2-9`, `DR-8`). Leaves `self.history_attachment_ids`
    /// as `None` if ANY transient IDB error occurs so callers never rely on a partial index.
    pub(super) async fn ensure_history_attachment_ids_index(
        &mut self,
    ) -> crate::vault::Result<&HistoryAttachmentIdIndex> {
        if self.history_attachment_ids.is_none() {
            let units = self.collect_attachment_index_scan_units();
            let mut index = HistoryAttachmentIdIndex::default();
            for unit in units {
                match unit {
                    AttachmentIndexScanUnit::HistoryPage {
                        peer,
                        start,
                        mut end,
                        ..
                    } => {
                        while end > start {
                            let slice_start = end.saturating_sub(HISTORY_SHOWN).max(start);
                            let page = self
                                .vault
                                .history_for_recovery(&peer, end, end.saturating_sub(slice_start))
                                .await?;
                            for (idx, entry) in page.entries {
                                let guard = crate::vault::ZeroizingHistoryEntry::new(entry);
                                if let Some(id) =
                                    guard.as_ref().and_then(attachment_id_from_history_entry)
                                {
                                    index.set_slot(
                                        peer,
                                        idx,
                                        AttachmentIdSource::History,
                                        Some(id),
                                    );
                                }
                            }
                            end = slice_start;
                        }
                    }
                    AttachmentIndexScanUnit::LegacyOutboxBatch { peer, indices, .. } => {
                        for idx in indices {
                            match self.vault.outgoing(&peer, idx).await {
                                Ok(rec) => {
                                    if let Some(id) = attachment_id_from_outgoing_record(&rec) {
                                        index.set_slot(
                                            peer,
                                            idx,
                                            AttachmentIdSource::Outgoing,
                                            Some(id),
                                        );
                                    }
                                }
                                Err(crate::vault::Error::Corrupt(_)) => {}
                                Err(e) => return Err(e),
                            }
                        }
                    }
                }
            }
            self.history_attachment_ids = Some(index);
            self.history_attachment_ids_builder = None;
        }
        Ok(self.history_attachment_ids.as_ref().unwrap())
    }

    fn contact(&mut self, peer: &AccountId) -> Option<&mut Contact> {
        self.contacts
            .iter_mut()
            .find(|contact| contact.peer == *peer)
    }

    /// Snapshot `peer`'s session and contact state, execute `op`, and roll back to the snapshot on
    /// `Err` so failed mutations or storage commits never leave partial state in memory.
    pub(super) async fn with_contact_tx<T>(
        &mut self,
        peer: &AccountId,
        op: impl AsyncFnOnce(&mut Self) -> Result<T, String>,
    ) -> Result<T, String> {
        let snapshot = self.contact(peer).map(|c| c.snapshot());
        match op(self).await {
            Ok(value) => Ok(value),
            Err(err) => {
                if let Some(snapshot) = snapshot {
                    self.roll_back(peer, snapshot)?;
                }
                Err(err)
            }
        }
    }

    /// Undo the changes to the contact `peer` since `snapshot`, after saving them failed, so
    /// that what is kept in memory is what the vault has.
    fn roll_back(
        &mut self,
        peer: &AccountId,
        (session, state): (proto::SessionState, ContactState),
    ) -> Result<(), String> {
        let session = SessionState::try_from(&session).map_err(|e| describe(&e))?;
        let mailbox = Fetch::client(&self.server);
        if let Some(contact) = self.contact(peer) {
            contact.session = Session::restore(mailbox, session);
            contact.state = state;
        }
        Ok(())
    }

    /// The contacts, as shown: requests first, then the latest chats.
    fn views_with(&self, approval_backed_off: impl Fn(&AccountId) -> bool) -> Vec<ContactView> {
        let mut views: Vec<_> = self
            .contacts
            .iter()
            .map(|contact| {
                let cert_seq = self
                    .client
                    .peer_pin(&contact.peer)
                    .map_or(0, |p| p.known_cert_seq());
                contact.view_with(approval_backed_off(&contact.peer), cert_seq)
            })
            .collect();
        views.sort_by_key(|view| (!view.request, u64::MAX - view.last_activity));
        views
    }

    fn me_with_rotating(&self, cert_rotating: bool) -> Me {
        let cert = self.client.active_cert();
        Me {
            name: self.state.name.clone(),
            root_pk: self.client.root_pk(),
            account_id: self.client.account_id(),
            server: self.server.clone(),
            cert_seq: cert.cert_seq(),
            cert_issued_at: cert.issued_at(),
            cert_expires_at: cert.expires_at(),
            cert_rotating,
        }
    }
}

impl<V: VaultStore> Engine<V> {
    /// Warm `Inner::history_attachment_ids` in bounded [`HISTORY_SHOWN`]-record pages while
    /// releasing `Engine::inner` between every page, so the first upload or delete settlement on
    /// a large vault never holds the global engine lock across the entire vault scan.
    ///
    /// Progress is preserved across transient storage errors (resuming from the failed page) and
    /// reconciled with concurrent history commits and contact deletions.
    pub(super) async fn warm_history_attachment_ids_index(
        &self,
        vgen: u64,
    ) -> crate::vault::Result<()> {
        loop {
            let step = {
                let mut guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    return Err(crate::vault::Error::Storage("locked".into()));
                }
                let Some(inner) = guard.as_mut() else {
                    return Err(crate::vault::Error::Storage("locked".into()));
                };
                if inner.history_attachment_ids.is_some() {
                    return Ok(());
                }
                if let Some(current_id) =
                    inner.history_attachment_ids_builder.as_ref().map(|b| b.id)
                {
                    let mut aborted = self.aborted_attachment_index_builders.borrow_mut();
                    let was_aborted = aborted.remove(&current_id);
                    aborted.retain(|&id| id > current_id);
                    if was_aborted {
                        inner.history_attachment_ids_builder = None;
                    }
                }
                if inner.history_attachment_ids_builder.is_none() {
                    let builder_id = self.next_attachment_index_builder_id.get();
                    self.next_attachment_index_builder_id
                        .set(builder_id.wrapping_add(1).max(1));
                    let pending = inner.collect_attachment_index_scan_units();
                    inner.history_attachment_ids_builder = Some(HistoryAttachmentIdBuilder {
                        id: builder_id,
                        index: HistoryAttachmentIdIndex::default(),
                        pending,
                        active_chunks: 0,
                        invalidated_peers: HashSet::new(),
                        committed_slots: HashSet::new(),
                    });
                }
                let builder = inner
                    .history_attachment_ids_builder
                    .as_mut()
                    .expect("builder initialized above");
                let builder_id = builder.id;
                if let Some(unit) = builder.pending.pop_front() {
                    let leased = match unit {
                        AttachmentIndexScanUnit::HistoryPage {
                            peer,
                            conv_gen,
                            is_preserved,
                            start,
                            end,
                        } => {
                            let slice_start = end.saturating_sub(HISTORY_SHOWN).max(start);
                            if slice_start > start {
                                builder
                                    .pending
                                    .push_front(AttachmentIndexScanUnit::HistoryPage {
                                        peer,
                                        conv_gen,
                                        is_preserved,
                                        start,
                                        end: slice_start,
                                    });
                            }
                            AttachmentIndexScanUnit::HistoryPage {
                                peer,
                                conv_gen,
                                is_preserved,
                                start: slice_start,
                                end,
                            }
                        }
                        batch @ AttachmentIndexScanUnit::LegacyOutboxBatch { .. } => batch,
                    };
                    builder.active_chunks = builder.active_chunks.saturating_add(1);
                    Some((Rc::clone(&inner.vault), builder_id, leased))
                } else if builder.active_chunks == 0 {
                    let finished = inner
                        .history_attachment_ids_builder
                        .take()
                        .expect("builder checked above");
                    inner.history_attachment_ids = Some(finished.index);
                    return Ok(());
                } else {
                    None
                }
            };
            let Some((vault, builder_id, unit)) = step else {
                sleep(1).await;
                continue;
            };
            // Cancel-safety guard bound to `(vgen, builder_id)`: if this future is dropped
            // mid-`.await`, return the unit only to the exact same builder or mark only `builder_id`
            // aborted so delayed workers from an older builder can never corrupt a replacement
            // builder (`DR-7`).
            let chunk_completed = Rc::new(Cell::new(false));
            let _cancel_guard = {
                let chunk_completed = Rc::clone(&chunk_completed);
                let unit_for_cancel = unit.clone();
                scopeguard::guard((), move |()| {
                    if !chunk_completed.get() && self.is_live(vgen) {
                        if let Some(mut guard) = self.inner.try_lock() {
                            if let Some(inner) = guard.as_mut()
                                && let Some(builder) = inner.history_attachment_ids_builder.as_mut()
                                && builder.id == builder_id
                            {
                                builder.active_chunks = builder.active_chunks.saturating_sub(1);
                                if !builder
                                    .invalidated_peers
                                    .contains(&unit_for_cancel.invalidation_key())
                                {
                                    builder.pending.push_front(unit_for_cancel);
                                }
                            }
                        } else {
                            self.aborted_attachment_index_builders
                                .borrow_mut()
                                .insert(builder_id);
                        }
                    }
                })
            };

            let scan_res: crate::vault::Result<Vec<(u64, [u8; 16])>> = match &unit {
                AttachmentIndexScanUnit::HistoryPage {
                    peer, start, end, ..
                } => vault
                    .history_for_recovery(peer, *end, end.saturating_sub(*start))
                    .await
                    .map(|page| {
                        page.entries
                            .into_iter()
                            .filter_map(|(idx, entry)| {
                                let guard = crate::vault::ZeroizingHistoryEntry::new(entry);
                                guard
                                    .as_ref()
                                    .and_then(attachment_id_from_history_entry)
                                    .map(|id| (idx, id))
                            })
                            .collect()
                    }),
                AttachmentIndexScanUnit::LegacyOutboxBatch { peer, indices, .. } => {
                    let mut found = Vec::new();
                    let mut err: Option<crate::vault::Error> = None;
                    for &idx in indices {
                        match vault.outgoing(peer, idx).await {
                            Ok(rec) => {
                                if let Some(id) = attachment_id_from_outgoing_record(&rec) {
                                    found.push((idx, id));
                                }
                            }
                            Err(crate::vault::Error::Corrupt(_)) => {}
                            Err(e) => {
                                err = Some(e);
                                break;
                            }
                        }
                    }
                    match err {
                        Some(e) => Err(e),
                        None => Ok(found),
                    }
                }
            };

            let mut guard = self.lock_inner().await;
            chunk_completed.set(true);
            if !self.is_live(vgen) {
                return Err(crate::vault::Error::Storage("locked".into()));
            }
            let Some(inner) = guard.as_mut() else {
                return Err(crate::vault::Error::Storage("locked".into()));
            };
            if inner.history_attachment_ids.is_some() {
                inner.history_attachment_ids_builder = None;
                return Ok(());
            }
            let still_same_contact = inner.scan_unit_contact_still_valid(&unit);
            let inv_key = unit.invalidation_key();
            let peer = unit.peer();
            let source = match &unit {
                AttachmentIndexScanUnit::HistoryPage { .. } => AttachmentIdSource::History,
                AttachmentIndexScanUnit::LegacyOutboxBatch { .. } => AttachmentIdSource::Outgoing,
            };
            match scan_res {
                Ok(found) => {
                    if let Some(builder) = inner.history_attachment_ids_builder.as_mut()
                        && builder.id == builder_id
                    {
                        builder.active_chunks = builder.active_chunks.saturating_sub(1);
                        if still_same_contact && !builder.invalidated_peers.contains(&inv_key) {
                            for (idx, id) in found {
                                if !builder.committed_slots.contains(&(peer, idx, source)) {
                                    builder.index.set_slot(peer, idx, source, Some(id));
                                }
                            }
                        }
                        if builder.pending.is_empty() && builder.active_chunks == 0 {
                            let finished = inner
                                .history_attachment_ids_builder
                                .take()
                                .expect("builder present");
                            inner.history_attachment_ids = Some(finished.index);
                            return Ok(());
                        }
                    }
                }
                Err(e) => {
                    if let Some(builder) = inner.history_attachment_ids_builder.as_mut()
                        && builder.id == builder_id
                    {
                        builder.active_chunks = builder.active_chunks.saturating_sub(1);
                        if !builder.invalidated_peers.contains(&inv_key) {
                            builder.pending.push_front(unit);
                        }
                    }
                    return Err(e);
                }
            }
        }
    }

    pub(super) fn set_cert_rotating(&self, active: bool) {
        self.cert_rotating.set(active);
        if !self.shutting_down.get() && !crate::glue::lock_released() {
            let _ = self.ui.cert_rotating.try_set(active);
        }
    }

    pub(super) fn refresh_me(&self, inner: &Inner<impl VaultStore>) {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return;
        }
        self.ui
            .me
            .set(Some(inner.me_with_rotating(self.cert_rotating.get())));
    }

    pub(super) fn refresh_contacts(&self, inner: &Inner<impl VaultStore>) {
        self.ui
            .set_contacts(inner.views_with(|peer| self.queue.has_approval_backoff(peer)));
    }

    /// Mark `(peer, index)` as held waiting for server sign-in in `ui.held`.
    pub(super) fn hold(&self, peer: &AccountId, index: u64) {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return;
        }
        self.ui.held.update(|held| {
            held.insert((*peer, index));
        });
    }

    /// Release `(peer, index)` from `ui.held`.
    pub(super) fn release(&self, peer: &AccountId, index: u64) {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return;
        }
        self.ui.held.update(|held| {
            held.remove(&(*peer, index));
        });
    }

    /// Release `(peer, index)` from `ui.held` unless a waiting-upload outbox row still holds it.
    pub(super) fn release_if_unheld(
        &self,
        inner: &Inner<impl VaultStore>,
        peer: &AccountId,
        index: u64,
    ) {
        let still_waiting = inner.contacts.iter().any(|c| {
            c.peer == *peer
                && c.state
                    .outbox
                    .iter()
                    .any(|o| o.history_index == index && o.awaits_upload)
        });
        if !still_waiting {
            self.release(peer, index);
        }
    }

    /// Centralized post-commit settlement after an outbox row at `(peer, index)` leaves `outbox`
    /// (`B3-P2-8`): wakes any `flush_through_index` waiter, releases `ui.held` unless a waiting
    /// upload placeholder still occupies `index`, and clears a stale per-peer `waits_for_sign_in`
    /// latch when no pushable outbox/event/greeting work remains for `peer`.
    pub(super) fn on_outbox_index_settled(
        &self,
        inner: &Inner<impl VaultStore>,
        peer: &AccountId,
        index: u64,
    ) {
        let still_in_outbox = inner
            .contacts
            .iter()
            .any(|c| c.peer == *peer && c.state.outbox.iter().any(|o| o.history_index == index));
        if !still_in_outbox {
            self.queue.notify_outbox_index_settled(peer, index);
        }
        self.release_if_unheld(inner, peer, index);
        self.reconcile_peer_sign_in_wait(inner, peer);
    }

    /// Clear `queue.waits_for_sign_in(peer)` if `peer` no longer has any non-waiting outbox rows,
    /// pending events/sealed_events, or unconfirmed greeting retry work that could be waiting on
    /// server sign-in (`B3-P2-8`).
    pub(super) fn reconcile_peer_sign_in_wait(
        &self,
        inner: &Inner<impl VaultStore>,
        peer: &AccountId,
    ) {
        if !self.queue.waits_for_sign_in(peer) {
            return;
        }
        let now_ms = now();
        let still_has_work = inner
            .contacts
            .iter()
            .find(|c| c.peer == *peer)
            .is_some_and(|c| {
                c.state.outbox.iter().any(|o| !o.awaits_upload)
                    || c.state.sealed_events.is_some()
                    || c.state.events.as_ref().is_some_and(|e| !e.is_empty())
                    || sync::contact_has_eligible_greeting_work(c, now_ms)
            });
        if !still_has_work {
            self.queue.clear_peer_sign_in_wait(peer);
        }
    }

    /// Show `views`, new in the chat with `peer`, if it is on screen, in its order.
    pub(super) fn show_new(
        &self,
        inner: &Inner<impl VaultStore>,
        peer: &AccountId,
        views: Vec<MessageView>,
    ) {
        if self.shutting_down.get()
            || crate::glue::lock_released()
            || self.ui.open.get_untracked() != Some(*peer)
            || views.is_empty()
        {
            return;
        }
        let has_file_view = views.iter().any(|v| {
            matches!(
                v.body,
                crate::state::Body::Remote(_) | crate::state::Body::File(_)
            )
        });
        let me = inner.client.account_id();
        let added_rows = self.open_chat.upsert_new_rows(*peer, views);
        if !added_rows.is_empty() {
            let has_outgoing = added_rows.iter().any(|r| r.outgoing);
            self.ui.messages.update(|messages| {
                merge_ordered_rows(messages, added_rows, &me, peer);
            });
            self.ui.record_messages_change(MessagesChangeKind::Append {
                outgoing: has_outgoing,
            });
            if has_file_view {
                self.ui.files_revision.update(|v| {
                    *v = v.wrapping_add(1);
                });
            }
        }
    }

    /// Show the history entries of the chat with `peer` that changed, `entries`, if it is on
    /// screen: how far each got, its place, and updated body (such as held attachments gaining
    /// their real upload pointer once signed in, or a relocated slot changing `Body` variant),
    /// in the chat's order.
    fn show_changes(
        &self,
        inner: &Inner<impl VaultStore>,
        peer: &AccountId,
        entries: &[(u64, HistoryEntry)],
    ) {
        if self.shutting_down.get()
            || crate::glue::lock_released()
            || self.ui.open.get_untracked() != Some(*peer)
            || entries.is_empty()
        {
            return;
        }
        let me = inner.client.account_id();
        let server_now = inner.client.clock().now();
        let contact = inner.contacts.iter().find(|contact| contact.peer == *peer);
        let (place_updates, replaced_rows, disposed_signals) = self
            .open_chat
            .apply_row_changes(peer, contact, entries, server_now);
        if !place_updates.is_empty() || !replaced_rows.is_empty() {
            let mut replaced_map: HashMap<u64, crate::state::MessageRow> = replaced_rows
                .into_iter()
                .map(|row| (row.index, row))
                .collect();
            let place_map: HashMap<u64, u64> = place_updates.into_iter().collect();
            let mut reordered = false;
            self.ui.messages.update(|messages| {
                let mut order_dirty = false;
                for message in messages.iter_mut() {
                    if let Some(row) = replaced_map.remove(&message.index) {
                        if row.place != message.place {
                            order_dirty = true;
                        }
                        *message = row;
                    }
                    if let Some(&place) = place_map.get(&message.index)
                        && message.place != place
                    {
                        message.place = place;
                        order_dirty = true;
                    }
                }
                if order_dirty {
                    order_rows(messages, &me, peer);
                    reordered = true;
                }
            });
            if reordered {
                self.ui.record_messages_change(MessagesChangeKind::Reorder);
            }
        }
        for signals in disposed_signals {
            signals.dispose();
        }
    }

    /// Update displayed history rows for `peer` in an open chat, inserting any absent rows via
    /// [`Self::show_new`] (e.g. a relocated message whose initial cancel rollback failed before it
    /// was ever added to `ui.messages`, `R53-P3-2`).
    pub(super) fn show_changes_or_new(
        &self,
        inner: &Inner<impl VaultStore>,
        peer: &AccountId,
        entries: &[(u64, HistoryEntry)],
    ) {
        if self.shutting_down.get()
            || crate::glue::lock_released()
            || self.ui.open.get_untracked() != Some(*peer)
            || entries.is_empty()
        {
            return;
        }
        let mut existing = Vec::new();
        let mut missing = Vec::new();
        for (idx, entry) in entries {
            if self.open_chat.has_displayed_row(peer, *idx) {
                existing.push((*idx, entry.clone()));
            } else {
                missing.push((*idx, entry.clone()));
            }
        }
        if !existing.is_empty() {
            self.show_changes(inner, peer, &existing);
        }
        if !missing.is_empty()
            && let Some(contact) = inner.contacts.iter().find(|c| c.peer == *peer)
        {
            let server_now = inner.client.clock().now();
            let views = missing
                .into_iter()
                .map(|(idx, entry)| contact.message_at(idx, entry, server_now))
                .collect();
            self.show_new(inner, peer, views);
        }
        for (_, mut e) in existing {
            e.zeroize_secrets();
        }
    }
}

/// Exact plain-text HTTP 503 body emitted by `e2ee_chat_worker/src/auth.rs` when password sign-ins
/// are unconfigured (missing `PASSWORD` / `AUTH_KEY` secrets).
const UNCONFIGURED_AUTH_503_BODY: &str =
    "this server takes no sign-ins: it has no PASSWORD and AUTH_KEY secrets";

/// Distinguish an explicit server response stating password sign-ins are unconfigured from a
/// transient intermediary/overload HTTP 503 outage.
fn is_unconfigured_auth_503(resp: &transport::CallResponse) -> bool {
    resp.status == 503
        && resp.retry_after_ms.is_none()
        && resp.body.trim() == UNCONFIGURED_AUTH_503_BODY
}

/// Normalize a protocol-deprecation / `Unimplemented` reason into clear refresh guidance for the UI.
pub(super) fn normalize_update_reason(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("procedure not implemented by server") {
        return "This app version is no longer supported by the server. Refresh the page to load the latest version."
            .to_string();
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("refresh") || lower.contains("reload") || lower.contains("upgrade") {
        trimmed.to_string()
    } else {
        format!(
            "This app version is out of date ({trimmed}). Refresh the page to load the latest version."
        )
    }
}

/// Shared monotonic-anchored trustworthy server timestamp (ms since Unix epoch) for destructive
/// expiry pruning across unlock, runtime deferred replay, uploads, and relay deletes
/// (`Round 8h DR #1`). Returns `0` when no recent valid server sample exists or drift is exceeded.
pub(in crate::engine) fn trusted_server_now_for_server(
    server: &str,
    clock: &session::ServerClock,
) -> u64 {
    crate::transport::trusted_server_now_ms(server, clock).unwrap_or(0)
}

/// Tri-state destructive expiry classification for `server` backed strictly by a recent trustworthy
/// server clock sample (`Round 8e H3`, `DR #2`, `Round 8h DR #1`).
pub(in crate::engine) fn trusted_expiry_for_server(
    server: &str,
    clock: &session::ServerClock,
    expires: u64,
) -> TrustedExpiry {
    if expires == 0 {
        return TrustedExpiry::Live;
    }
    let trusted_now = trusted_server_now_for_server(server, clock);
    if trusted_now == 0 {
        return TrustedExpiry::Unknown;
    }
    if expires <= trusted_now {
        TrustedExpiry::Expired
    } else {
        TrustedExpiry::Live
    }
}

/// The typed records of `entries` of the chat with `peer`, RAII-zeroized on drop (`Round 8e L3`).
fn records(
    peer: &AccountId,
    entries: &[(u64, HistoryEntry)],
) -> crate::vault::ZeroizingHistoryRecords {
    crate::vault::ZeroizingHistoryRecords(
        entries
            .iter()
            .map(|(index, entry)| (*peer, *index, entry.clone()))
            .collect(),
    )
}

/// The page's origin, e.g. `https://chat.example.com`.
#[cfg(target_arch = "wasm32")]
pub fn origin() -> String {
    window().location().origin().unwrap_or_default()
}

/// The page's origin in native tests.
#[cfg(not(target_arch = "wasm32"))]
pub fn origin() -> String {
    "http://localhost".to_string()
}

/// The address of `server`, as saved: the page's origin if empty.
fn address(server: &str) -> String {
    if server.is_empty() {
        origin()
    } else {
        server.to_string()
    }
}

/// Whether `a` and `b` resolve to the same HTTP/HTTPS origin (normalizing default ports such as
/// `https://host:443` == `https://host`, scheme/host case, and trailing slashes).
pub fn same_server(a: &str, b: &str) -> bool {
    let (Ok(url_a), Ok(url_b)) = (url::Url::parse(a.trim()), url::Url::parse(b.trim())) else {
        return false;
    };
    let (origin_a, origin_b) = (url_a.origin(), url_b.origin());
    origin_a.is_tuple() && origin_a == origin_b
}

/// RFC 3986 unreserved-preserving percent-encoding set for invitation fragment parameters.
const INVITE_ENCODE_SET: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// Build a Pure-PQC v3 invitation link for `me` relative to `page_origin`:
/// `<origin>/#chat=<86-char-unpadded-base64url(root_pk[64])>[&name=<uri>][&server=<validated_relay_origin>]`
/// bounded to [`MAX_INVITE_URL_LEN`] bytes total.
pub fn build_invitation_link(page_origin: &str, me: &Me) -> String {
    let base_origin = page_origin.trim_end_matches('/');
    let mut link = format!("{base_origin}/#chat={}", root_pk_to_url(&me.root_pk));
    let server_part = if !same_server(&me.server, page_origin) {
        crate::util::validate_relay_url(&me.server)
            .ok()
            .map(|validated| {
                format!(
                    "&server={}",
                    percent_encoding::utf8_percent_encode(&validated, INVITE_ENCODE_SET)
                )
            })
            .unwrap_or_default()
    } else {
        String::new()
    };
    if !me.name.is_empty() {
        let encoded_name =
            percent_encoding::utf8_percent_encode(&me.name, INVITE_ENCODE_SET).to_string();
        let candidate_len = link.len() + "&name=".len() + encoded_name.len() + server_part.len();
        if candidate_len <= MAX_INVITE_URL_LEN {
            link.push_str("&name=");
            link.push_str(&encoded_name);
        }
    }
    if link.len() + server_part.len() <= MAX_INVITE_URL_LEN {
        link.push_str(&server_part);
    }
    link
}

/// Parse a `#chat=<86-char-b64url(root_pk)>&name=<name>&server=<relay_origin>` fragment into a
/// `Dialog::NewChat`, enforcing [`MAX_INVITE_URL_LEN`], exact 64-byte `RootAccountId` decoding
/// (rejecting legacy 32-byte or hex keys), validated relay origin when `&server=` is present, and
/// sanitizing any suggested `name` with [`sanitize_shared_name`].
pub fn parse_invitation_hash(hash: &str) -> Option<Dialog> {
    if hash.len() > MAX_INVITE_URL_LEN {
        return None;
    }
    let mut root_pk: Option<RootPublicKey> = None;
    let mut name = String::new();
    let mut server = None;
    for pair in hash.trim_start_matches('#').split('&') {
        match pair.split_once('=') {
            Some(("chat", value)) => {
                root_pk = Some(root_pk_from_invite(value)?);
            }
            Some(("name", value)) => {
                if let Ok(decoded) = percent_encoding::percent_decode_str(value).decode_utf8() {
                    name = sanitize_shared_name(&decoded);
                } else {
                    name.clear();
                }
            }
            Some(("server", value)) if !value.is_empty() => {
                let decoded = percent_encoding::percent_decode_str(value)
                    .decode_utf8()
                    .ok()?;
                server = Some(crate::util::validate_relay_url(&decoded).ok()?);
            }
            _ => {}
        }
    }
    let root_pk = root_pk?;
    Some(Dialog::NewChat {
        key: root_pk_to_url(&root_pk),
        name,
        server,
    })
}

/// The invitation link's `#chat=<root_pk>&name=<name>&server=<server>` in the page's address, as
/// a dialog to start the chat.
pub fn invitation() -> Option<Dialog> {
    let hash = window().location().hash().ok()?;
    parse_invitation_hash(&hash)
}

/// Stage a `#chat=...` invitation hash in the page's address while locked, preserving any
/// existing `history.state` token stamped by session-history management.
fn set_invitation_hash(hash: &str) {
    let location = window().location();
    if let (Ok(history), Ok(path)) = (window().history(), location.pathname()) {
        let state = history.state().unwrap_or(wasm_bindgen::JsValue::NULL);
        let next_url = format!("{path}{hash}");
        let _ = history.replace_state_with_url(&state, "", Some(&next_url));
    }
}

/// Remove the invitation from the page's address, once it shows, preserving any existing
/// `history.state` token stamped by session-history management.
fn forget_invitation() {
    let location = window().location();
    if let (Ok(history), Ok(path)) = (window().history(), location.pathname()) {
        let state = history.state().unwrap_or(wasm_bindgen::JsValue::NULL);
        let _ = history.replace_state_with_url(&state, "", Some(&path));
    }
}
