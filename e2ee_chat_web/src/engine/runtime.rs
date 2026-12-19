//! Cohesive runtime state sub-structs owned by [`super::Engine`].
//!
//! Each sub-struct encapsulates a single domain's interior-mutable runtime state with focused
//! helper methods and an explicit `clear_on_teardown` hook invoked synchronously by
//! [`super::Engine::teardown_on_pagehide`]. Keeping fine-grained `RefCell`/`Cell` fields inside
//! each sub-struct preserves exact re-entrancy and borrow lifetimes (especially across Leptos
//! signal writes and async boundaries).

use super::attachments::{ChunkSource, Fetching};
use super::contact::{Contact, DisplayedEntry};
use super::streaming::Stream;
use super::{CHUNKS_DECRYPTED_KEPT, ChunkOf, DecryptedChunk, Sending, StartChatError};
use crate::preview;
use crate::state::{
    Body, Delivery, Dialog, MessageRow, MessageView, MessagesChangeKind, PendingNewChat,
    SignInFlow, SignInSuccessAction, Ui,
};
use crate::transport::MAX_RETRY_AFTER_MS;
use crate::util::{CancelSignal, jittered_delay_ms, monotonic_now_ms};
use crate::vault::HistoryEntry;
use futures_channel::oneshot;
use futures_util::{
    future::{Either, select},
    lock::{Mutex, MutexGuard},
};
use leptos::prelude::*;
use pq_identity::AccountId;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque, hash_map};
use std::rc::{Rc, Weak};
use std::sync::Arc;

// ---------------------------------------------------------------------------
// 1. UploadRegistry
// ---------------------------------------------------------------------------

/// Key identifying a decoupled sender preview file handle `(peer, conv_gen, relay_id, key_hash)`.
pub(super) type PreviewFileKey = (AccountId, u64, [u8; 16], [u8; 32]);

/// Live control handle for one active upload/promotion/verification task, keyed by immutable
/// client `attempt_id`. Never authoritative over vault state; used solely for single-flight
/// execution and wakeable cancellation of in-flight network/file I/O.
struct ActiveAttempt {
    peer: AccountId,
    #[allow(dead_code)]
    conversation_gen: u64,
    relay_id: Option<[u8; 16]>,
    /// Authoritative post-commit abort signal (`abort_attempt`, `abort_peer`, `clear_on_teardown`).
    abort: CancelSignal,
    /// Ephemeral pre-commit cancel waiters woken by `latch_cancel()` without permanently latching
    /// an abort so a transiently failed cancel cannot poison a surviving worker (`R8-4`).
    interrupt_waiters: Rc<RefCell<Vec<oneshot::Sender<()>>>>,
}

/// Guarded relay credentials from a staged in-memory allocation (`P2-20`), zeroized on drop.
#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub(super) struct StagedAllocationInfo {
    #[zeroize(skip)]
    pub(super) relay_id: [u8; 16],
    pub(super) key: Vec<u8>,
    pub(super) token: Vec<u8>,
    #[zeroize(skip)]
    pub(super) expires: u64,
}

/// Maximum concurrent attachment transfer workers holding chunk buffers (`P2-23`), keeping FIFO
/// placeholder persistence independent of transfer permits.
pub(super) const MAX_CONCURRENT_UPLOAD_TRANSFERS: usize = 3;

/// RAII concurrency permit bounding simultaneous in-flight upload chunk transfers (`P2-23`),
/// using direct reserved-permit handoff through FIFO waiter channels (`#10`) so cancelling or
/// dropping an awakened waiter before repoll can NEVER lose a wakeup or starve queued transfers.
pub(super) struct UploadTransferPermit {
    in_use: Rc<Cell<usize>>,
    waiters: Rc<RefCell<VecDeque<oneshot::Sender<UploadTransferPermit>>>>,
    released: bool,
}

impl Drop for UploadTransferPermit {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        loop {
            let next = self.waiters.borrow_mut().pop_front();
            let Some(tx) = next else {
                self.in_use.set(self.in_use.get().saturating_sub(1));
                return;
            };
            let transferred = UploadTransferPermit {
                in_use: Rc::clone(&self.in_use),
                waiters: Rc::clone(&self.waiters),
                released: false,
            };
            match tx.send(transferred) {
                Ok(()) => return,
                Err(mut returned) => {
                    // Receiver was already cancelled/dropped before receiving the permit; disarm
                    // `returned`'s Drop and immediately hand off to the next live waiter!
                    returned.released = true;
                }
            }
        }
    }
}

/// Waiters notified when `(peer, history_index)` leaves `outbox`.
type OutboxIndexWaiters = HashMap<(AccountId, u64), Vec<oneshot::Sender<()>>>;

/// RAII guard holding single-flight ownership of `attempt_id` in [`UploadRegistry::active`].
pub(super) struct ActiveAttemptGuard {
    registry: Rc<UploadRegistry>,
    attempt_id: [u8; 16],
    abort: CancelSignal,
    interrupt_waiters: Rc<RefCell<Vec<oneshot::Sender<()>>>>,
}

impl ActiveAttemptGuard {
    pub(super) fn is_aborted(&self) -> bool {
        self.abort.is_cancelled()
    }

    /// Whether this attempt is permanently aborted OR currently has user cancellation latched.
    pub(super) fn is_cancelled(&self) -> bool {
        self.abort.is_cancelled() || self.registry.is_cancelling(&self.attempt_id)
    }

    /// Resolve when this attempt is permanently aborted OR while user cancellation is currently
    /// latched, allowing upload tasks to drop live XHRs and retry sleeps immediately. Reversible:
    /// if a pre-commit `latch_cancel()` fails transiently and clears before this future resumes,
    /// the stale wakeup is ignored so surviving workers are never stranded (`R8-4`).
    pub(super) async fn cancelled(&self) {
        loop {
            if self.is_cancelled() {
                return;
            }
            let (tx, rx) = oneshot::channel();
            {
                let mut waiters = self.interrupt_waiters.borrow_mut();
                waiters.retain(|sender| !sender.is_canceled());
                waiters.push(tx);
            }
            if self.is_cancelled() {
                return;
            }
            let abort_fut = std::pin::pin!(self.abort.cancelled());
            match select(abort_fut, rx).await {
                Either::Left(_) => return,
                Either::Right(_) => {
                    if self.is_cancelled() {
                        return;
                    }
                }
            }
        }
    }

    pub(super) fn set_relay_id(&self, relay_id: [u8; 16]) {
        if let Some(entry) = self.registry.active.borrow_mut().get_mut(&self.attempt_id) {
            entry.relay_id = Some(relay_id);
        }
    }
}

impl Drop for ActiveAttemptGuard {
    fn drop(&mut self) {
        self.registry.active.borrow_mut().remove(&self.attempt_id);
    }
}

/// RAII guard reserving one durable cleanup slot in `pending_attachment_deletes` while an upload
/// allocation (`StartUpload` -> `commit_upload_tx` / peerless cancel) is in flight (`R7-10`).
pub(super) struct AllocationSlotGuard {
    counter: Rc<Cell<usize>>,
}

impl Drop for AllocationSlotGuard {
    fn drop(&mut self) {
        self.counter.set(self.counter.get().saturating_sub(1));
    }
}

/// Maximum sender-preview `ChunkSource` handles retained in memory within an unlocked session
/// (LRU-evicted oldest-first; evicted outgoing previews fall back to encrypted relay streaming).
pub(super) const MAX_PREVIEW_FILES: usize = 64;
/// Maximum total in-memory plaintext bytes retained across `ChunkSource::Bytes` sender previews
/// (`Round 8e DR #10`), preventing offline voice queues from retaining unbounded decrypted audio.
pub(super) const MAX_PREVIEW_IN_MEMORY_BYTES: usize = 16 * 1024 * 1024;
/// Maximum queued outbound sends waiting in [`SendQueue`] before applying backpressure.
pub(super) const MAX_QUEUED_SENDS: usize = 256;

/// Minimal in-memory upload runtime state.
///
/// Authoritative durability lives strictly in `Vault` (`PendingUpload` keyed by immutable
/// `attempt_id`, plus `AppState.pending_attachment_deletes`). This registry holds only ephemeral
/// browser handles (`ChunkSource`), cooperative abort flags, single-flight guards, and sign-in
/// wake latches.
#[derive(Default)]
pub(super) struct UploadRegistry {
    /// Active single-flight upload/promotion/verification tasks keyed by `attempt_id`.
    active: RefCell<HashMap<[u8; 16], ActiveAttempt>>,
    /// Local plaintext `ChunkSource` handles for active or sign-in-paused uploads, keyed by
    /// immutable `attempt_id` together with owning `peer`.
    upload_files: RefCell<HashMap<[u8; 16], (AccountId, ChunkSource)>>,
    /// Lightweight metadata index of persisted encrypted voice recordings in Vault v4
    /// (`attempt_id -> peer`), allowing restore/scheduling/UI to recognize resumable voice uploads
    /// without eagerly decrypting megabytes of plaintext under `Engine::inner` (`Round 8e DR #10`).
    persisted_voice_sources: RefCell<HashMap<[u8; 16], AccountId>>,
    /// Decoupled sender preview cache for reading/streaming our own outgoing attachments without
    /// re-downloading chunks from the relay. Stores `(source_rev, ChunkSource)` so replacing a
    /// resume file bumps the revision and never serves stale cached suffix chunks (`P2-17`).
    /// Bounded by [`MAX_PREVIEW_FILES`] via LRU order; evicting a preview handle NEVER touches
    /// `upload_files` or `paused_for_sign_in`.
    preview_files: RefCell<HashMap<PreviewFileKey, (u64, ChunkSource)>>,
    /// Monotonic local preview source revision generator (strictly `>= 1`; `0` is reserved for
    /// server/vault-authenticated chunks in `ChunkOf`).
    next_preview_rev: Cell<u64>,
    /// Oldest-to-newest access order for [`Self::preview_files`].
    preview_files_lru: RefCell<VecDeque<PreviewFileKey>>,
    /// Single-flight guard for in-flight `DeleteAttachment` RPCs, keyed by `relay_id`.
    in_flight_deletes: RefCell<HashSet<[u8; 16]>>,
    /// Set when a drain skips a row whose `relay_id` already has an in-flight delete, so the
    /// active drainer re-scans once that RPC finishes instead of stranding the new row.
    delete_drain_dirty: Cell<bool>,
    /// Single-flight guard preventing overlapping background delete drainers.
    delete_drain_running: Cell<bool>,
    /// Monotonic counter incremented on external immediate kicks (`kick_pending_deletes(true)`)
    /// so an in-flight drainer whose snapshot became empty still re-scans once for new work.
    delete_drain_kick_epoch: Cell<u64>,
    /// Consecutive transient-failure passes of the delete drainer (drives exponential backoff).
    delete_drain_failures: Cell<u32>,
    /// Monotonic ms timestamp for local resettable exponential backoff of the delete drainer.
    delete_drain_backoff_until_ms: Cell<u64>,
    /// Monotonic ms timestamp for server-imposed `Retry-After` on relay deletes; preserved across
    /// local backoff resets, sibling successes, and immediate/dirty kicks.
    delete_drain_retry_after_until_ms: Cell<u64>,
    /// Consecutive transient save failures when promoting `pending_unsaved_peerless_deletes`
    /// (`DR-P2-4`), driving bounded backoff so repeated storage failures never tight-loop `sync()`.
    peerless_promote_failures: Cell<u32>,
    /// Monotonic ms timestamp until the next peerless-delete staging promotion attempt.
    peerless_promote_backoff_until_ms: Cell<u64>,
    /// Consecutive transient-failure passes of waiting-upload promotion (drives backoff).
    start_waiting_failures: Cell<u32>,
    /// Monotonic ms timestamp for local resettable exponential backoff of waiting-upload promotion.
    start_waiting_backoff_until_ms: Cell<u64>,
    /// Monotonic ms timestamp for server-imposed `Retry-After` on upload allocations/chunks;
    /// preserved across sibling upload successes and local backoff resets.
    start_waiting_retry_after_until_ms: Cell<u64>,
    /// Authoritative relay terminal events (`RelayNotFound` / `RelayPermanentError`) whose vault
    /// commit failed transiently; retried before ordinary restore and blocks first dispatch.
    pending_terminations:
        RefCell<HashMap<[u8; 16], (AccountId, u64, super::attachments::machine::AttemptEvent)>>,
    /// Active `Uploading` attempts paused specifically on `SignInRequired` that still hold a local
    /// file in `upload_files` and should auto-resume after sign-in (`attempt_id -> peer`).
    paused_for_sign_in: RefCell<HashMap<[u8; 16], AccountId>>,
    /// Active `Uploading` attempts deferred for automatic retry (e.g. server `Retry-After` or
    /// exhausted stale-auth retries) independently of sign-in holds (`#12`).
    deferred_retry_uploads: RefCell<HashMap<[u8; 16], AccountId>>,
    /// Waiting attempts whose history index is occupied by a conflicting readable entry (`#16`),
    /// quarantined from repeated automatic `StartUpload` + compensate loops.
    quarantined_uploads: RefCell<HashSet<[u8; 16]>>,
    /// Whether `restore_uploads_from_vault` needs to run (or retry after a transient IDB error).
    restore_needed: Cell<bool>,
    /// Whether `WaitingSignIn` / `paused_for_sign_in` uploads are latched waiting for sign-in.
    waiting_uploads_wait_sign_in: Cell<bool>,
    /// Whether `start_waiting_uploads` should run on the next sync tick.
    start_waiting_needed: Cell<bool>,
    /// Single-flight guard preventing overlapping `start_waiting_uploads` passes.
    start_waiting_running: Cell<bool>,
    /// Attempts whose user cancellation was observed while live under `Engine::inner` (`R7-2`),
    /// ref-counted so concurrent cancellation calls keep the latch armed while waiting on
    /// `peer_flush_lock`, preventing an in-flight chunk worker from calling `forget_upload`.
    cancelling_attempts: RefCell<HashMap<[u8; 16], usize>>,
    /// Relay allocations whose post-`StartUpload` collision check failed transiently (`R7-9`),
    /// retained in memory so retry re-checks collision on the same allocation without re-allocating.
    staged_allocations: RefCell<HashMap<[u8; 16], (AccountId, session::attachment::Upload)>>,
    /// Number of in-flight `StartUpload` / pre-commit allocations currently holding a reserved
    /// cleanup slot via [`AllocationSlotGuard`] (`R7-10`).
    in_flight_allocations: Rc<Cell<usize>>,
    /// Active concurrent transfer workers holding an [`UploadTransferPermit`] (`P2-23`).
    transfer_permits_in_use: Rc<Cell<usize>>,
    /// FIFO waiters blocked on [`UploadRegistry::acquire_transfer_permit`], each receiving an
    /// already-reserved [`UploadTransferPermit`] directly on handoff (`#10`).
    transfer_permit_waiters: Rc<RefCell<VecDeque<oneshot::Sender<UploadTransferPermit>>>>,
}

impl UploadRegistry {
    pub(super) fn try_begin_active(
        self: &Rc<Self>,
        attempt_id: [u8; 16],
        peer: AccountId,
        conversation_gen: u64,
        relay_id: Option<[u8; 16]>,
    ) -> Option<ActiveAttemptGuard> {
        let mut active = self.active.borrow_mut();
        if active.contains_key(&attempt_id) {
            return None;
        }
        let abort = CancelSignal::default();
        let interrupt_waiters = Rc::new(RefCell::new(Vec::new()));
        active.insert(
            attempt_id,
            ActiveAttempt {
                peer,
                conversation_gen,
                relay_id,
                abort: abort.clone(),
                interrupt_waiters: Rc::clone(&interrupt_waiters),
            },
        );
        Some(ActiveAttemptGuard {
            registry: Rc::clone(self),
            attempt_id,
            abort,
            interrupt_waiters,
        })
    }

    pub(super) fn is_active(&self, attempt_id: &[u8; 16]) -> bool {
        self.active.borrow().contains_key(attempt_id)
    }

    pub(super) fn is_relay_id_uploading(&self, relay_id: &[u8; 16]) -> bool {
        self.active
            .borrow()
            .values()
            .any(|a| a.relay_id.as_ref() == Some(relay_id))
    }

    pub(super) fn abort_attempt(&self, attempt_id: &[u8; 16]) {
        if let Some(entry) = self.active.borrow().get(attempt_id) {
            entry.abort.cancel();
            for tx in entry.interrupt_waiters.borrow_mut().drain(..) {
                let _ = tx.send(());
            }
        }
    }

    pub(super) fn abort_peer(&self, peer: &AccountId) {
        for entry in self.active.borrow().values() {
            if entry.peer == *peer {
                entry.abort.cancel();
                for tx in entry.interrupt_waiters.borrow_mut().drain(..) {
                    let _ = tx.send(());
                }
            }
        }
    }

    pub(super) fn abort_relay_id(&self, relay_id: &[u8; 16]) {
        for entry in self.active.borrow().values() {
            if entry.relay_id.as_ref() == Some(relay_id) {
                entry.abort.cancel();
                for tx in entry.interrupt_waiters.borrow_mut().drain(..) {
                    let _ = tx.send(());
                }
            }
        }
    }

    pub(super) fn insert_upload_file(
        &self,
        attempt_id: [u8; 16],
        peer: AccountId,
        file: ChunkSource,
    ) {
        self.upload_files
            .borrow_mut()
            .insert(attempt_id, (peer, file));
    }

    pub(super) fn get_upload_file(&self, attempt_id: &[u8; 16]) -> Option<ChunkSource> {
        self.upload_files
            .borrow()
            .get(attempt_id)
            .map(|(_, f)| f.clone())
    }

    pub(super) fn mark_persisted_voice_source(&self, attempt_id: [u8; 16], peer: AccountId) {
        self.persisted_voice_sources
            .borrow_mut()
            .insert(attempt_id, peer);
    }

    pub(super) fn clear_persisted_voice_source(&self, attempt_id: &[u8; 16]) {
        self.persisted_voice_sources.borrow_mut().remove(attempt_id);
    }

    pub(super) fn has_persisted_voice_source(&self, attempt_id: &[u8; 16]) -> bool {
        self.persisted_voice_sources
            .borrow()
            .contains_key(attempt_id)
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn has_in_memory_upload_file(&self, attempt_id: &[u8; 16]) -> bool {
        self.upload_files.borrow().contains_key(attempt_id)
    }

    pub(super) fn has_upload_file(&self, attempt_id: &[u8; 16]) -> bool {
        self.upload_files.borrow().contains_key(attempt_id)
            || self
                .persisted_voice_sources
                .borrow()
                .contains_key(attempt_id)
    }

    pub(super) fn remove_upload_file(&self, attempt_id: &[u8; 16]) {
        self.upload_files.borrow_mut().remove(attempt_id);
        self.persisted_voice_sources.borrow_mut().remove(attempt_id);
    }

    pub(super) fn remove_upload_file_if_same(
        &self,
        attempt_id: &[u8; 16],
        file: &ChunkSource,
    ) -> bool {
        let mut map = self.upload_files.borrow_mut();
        if map
            .get(attempt_id)
            .is_some_and(|(_, existing)| existing.is_same_handle(file))
        {
            map.remove(attempt_id);
            true
        } else {
            false
        }
    }

    pub(super) fn insert_preview_file(&self, key: PreviewFileKey, file: ChunkSource) -> u64 {
        let rev = self.next_preview_rev.get().wrapping_add(1).max(1);
        self.next_preview_rev.set(rev);
        let mut map = self.preview_files.borrow_mut();
        let mut order = self.preview_files_lru.borrow_mut();
        if let Some(pos) = order.iter().position(|existing| existing == &key) {
            order.remove(pos);
        }
        // Skip pinning single oversized in-memory byte blobs above the preview budget.
        let in_mem_size = |src: &ChunkSource| -> usize {
            match src {
                ChunkSource::Bytes { data, .. } => data.len(),
                _ => 0,
            }
        };
        if in_mem_size(&file) > MAX_PREVIEW_IN_MEMORY_BYTES {
            map.remove(&key);
            return rev;
        }
        order.push_back(key);
        map.insert(key, (rev, file));
        let mut total_in_mem: usize = map
            .values()
            .map(|(_, src)| in_mem_size(src))
            .fold(0usize, usize::saturating_add);
        while map.len() > MAX_PREVIEW_FILES || total_in_mem > MAX_PREVIEW_IN_MEMORY_BYTES {
            if let Some(oldest) = order.pop_front() {
                if let Some((_, evicted)) = map.remove(&oldest) {
                    total_in_mem = total_in_mem.saturating_sub(in_mem_size(&evicted));
                }
            } else {
                break;
            }
        }
        rev
    }

    pub(super) fn get_preview_file_with_rev(
        &self,
        key: &PreviewFileKey,
    ) -> Option<(u64, ChunkSource)> {
        let found = self.preview_files.borrow().get(key).cloned()?;
        let mut order = self.preview_files_lru.borrow_mut();
        if let Some(pos) = order.iter().position(|existing| existing == key) {
            order.remove(pos);
        }
        order.push_back(*key);
        Some(found)
    }

    pub(super) fn preview_file_rev(&self, key: &PreviewFileKey) -> u64 {
        self.preview_files
            .borrow()
            .get(key)
            .map_or(0, |(rev, _)| *rev)
    }

    pub(super) fn remove_preview_file_if_same(
        &self,
        key: &PreviewFileKey,
        file: &ChunkSource,
    ) -> bool {
        let mut map = self.preview_files.borrow_mut();
        if map
            .get(key)
            .is_some_and(|(_, existing)| existing.is_same_handle(file))
        {
            map.remove(key);
            self.preview_files_lru
                .borrow_mut()
                .retain(|existing| existing != key);
            true
        } else {
            false
        }
    }

    pub(super) fn remove_preview_files_for_relay_id(&self, peer: &AccountId, relay_id: &[u8; 16]) {
        self.preview_files
            .borrow_mut()
            .retain(|(p, _, id, _), _| !(p == peer && id == relay_id));
        self.preview_files_lru
            .borrow_mut()
            .retain(|(p, _, id, _)| !(p == peer && id == relay_id));
    }

    pub(super) fn try_begin_delete(&self, relay_id: [u8; 16]) -> bool {
        self.in_flight_deletes.borrow_mut().insert(relay_id)
    }

    pub(super) fn end_delete(&self, relay_id: &[u8; 16]) {
        self.in_flight_deletes.borrow_mut().remove(relay_id);
    }

    pub(super) fn is_delete_in_flight(&self, relay_id: &[u8; 16]) -> bool {
        self.in_flight_deletes.borrow().contains(relay_id)
    }

    pub(super) fn mark_delete_drain_dirty(&self) {
        self.delete_drain_dirty.set(true);
    }

    pub(super) fn clear_delete_drain_dirty(&self) {
        self.delete_drain_dirty.set(false);
    }

    pub(super) fn delete_drain_dirty(&self) -> bool {
        self.delete_drain_dirty.get()
    }

    pub(super) fn try_begin_delete_drain(&self) -> bool {
        !self.delete_drain_running.replace(true)
    }

    pub(super) fn end_delete_drain(&self) {
        self.delete_drain_running.set(false);
    }

    pub(super) fn bump_delete_drain_kick_epoch(&self) {
        self.delete_drain_kick_epoch
            .set(self.delete_drain_kick_epoch.get().wrapping_add(1));
    }

    pub(super) fn delete_drain_kick_epoch(&self) -> u64 {
        self.delete_drain_kick_epoch.get()
    }

    pub(super) fn start_waiting_backoff_until_ms(&self) -> u64 {
        self.start_waiting_backoff_until_ms
            .get()
            .max(self.start_waiting_retry_after_until_ms.get())
    }

    pub(super) fn start_waiting_retry_after_until_ms(&self) -> u64 {
        self.start_waiting_retry_after_until_ms.get()
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn clear_start_waiting_retry_after_for_test(&self) {
        self.start_waiting_retry_after_until_ms.set(0);
    }

    pub(super) fn record_start_waiting_retry_after(&self, retry_after_ms: u64) {
        let bounded = retry_after_ms.min(MAX_RETRY_AFTER_MS);
        let target = monotonic_now_ms().saturating_add(bounded);
        self.start_waiting_retry_after_until_ms
            .set(self.start_waiting_retry_after_until_ms.get().max(target));
    }

    pub(super) fn reset_start_waiting_backoff(&self) {
        self.start_waiting_failures.set(0);
        self.start_waiting_backoff_until_ms.set(0);
    }

    pub(super) fn record_start_waiting_transient_failure(&self, retry_after_ms: Option<u64>) {
        if let Some(ms) = retry_after_ms {
            self.record_start_waiting_retry_after(ms);
        }
        let failures = self.start_waiting_failures.get().saturating_add(1).min(5);
        self.start_waiting_failures.set(failures);
        // 2s, 4s, 8s, 16s, 30s capped exponential backoff combined with jitter.
        let local_ms = (2_000u64 << (failures - 1)).min(30_000);
        let delay_ms = jittered_delay_ms(local_ms, 1_000, MAX_RETRY_AFTER_MS);
        let target = monotonic_now_ms().saturating_add(delay_ms);
        self.start_waiting_backoff_until_ms
            .set(self.start_waiting_backoff_until_ms.get().max(target));
    }

    pub(super) fn delete_drain_backoff_until_ms(&self) -> u64 {
        self.delete_drain_backoff_until_ms
            .get()
            .max(self.delete_drain_retry_after_until_ms.get())
    }

    pub(super) fn delete_drain_retry_after_until_ms(&self) -> u64 {
        self.delete_drain_retry_after_until_ms.get()
    }

    pub(super) fn record_delete_drain_retry_after(&self, retry_after_ms: u64) {
        let bounded = retry_after_ms.min(MAX_RETRY_AFTER_MS);
        let target = monotonic_now_ms().saturating_add(bounded);
        self.delete_drain_retry_after_until_ms
            .set(self.delete_drain_retry_after_until_ms.get().max(target));
    }

    pub(super) fn reset_delete_drain_backoff(&self) {
        self.delete_drain_failures.set(0);
        self.delete_drain_backoff_until_ms.set(0);
    }

    pub(super) fn peerless_promote_backoff_until_ms(&self) -> u64 {
        self.peerless_promote_backoff_until_ms.get()
    }

    pub(super) fn reset_peerless_promote_backoff(&self) {
        self.peerless_promote_failures.set(0);
        self.peerless_promote_backoff_until_ms.set(0);
    }

    pub(super) fn record_peerless_promote_failure(&self) {
        let failures = self
            .peerless_promote_failures
            .get()
            .saturating_add(1)
            .min(5);
        self.peerless_promote_failures.set(failures);
        let local_ms = (2_000u64 << (failures - 1)).min(30_000);
        let delay_ms = jittered_delay_ms(local_ms, 1_000, MAX_RETRY_AFTER_MS);
        let target = monotonic_now_ms().saturating_add(delay_ms);
        self.peerless_promote_backoff_until_ms
            .set(self.peerless_promote_backoff_until_ms.get().max(target));
    }

    pub(super) fn record_delete_drain_transient_failure(&self, retry_after_ms: Option<u64>) {
        if let Some(ms) = retry_after_ms {
            self.record_delete_drain_retry_after(ms);
        }
        let failures = self.delete_drain_failures.get().saturating_add(1).min(5);
        self.delete_drain_failures.set(failures);
        // 2s, 4s, 8s, 16s, 30s capped exponential backoff combined with jitter.
        let local_ms = (2_000u64 << (failures - 1)).min(30_000);
        let delay_ms = jittered_delay_ms(local_ms, 1_000, MAX_RETRY_AFTER_MS);
        let target = monotonic_now_ms().saturating_add(delay_ms);
        self.delete_drain_backoff_until_ms
            .set(self.delete_drain_backoff_until_ms.get().max(target));
    }

    pub(super) fn has_any_pending_terminations(&self) -> bool {
        !self.pending_terminations.borrow().is_empty()
    }

    pub(super) fn record_pending_termination(
        &self,
        attempt_id: [u8; 16],
        peer: AccountId,
        conversation_gen: u64,
        event: super::attachments::machine::AttemptEvent,
    ) {
        self.pending_terminations
            .borrow_mut()
            .insert(attempt_id, (peer, conversation_gen, event));
    }

    pub(super) fn clear_pending_termination(&self, attempt_id: &[u8; 16]) {
        self.pending_terminations.borrow_mut().remove(attempt_id);
    }

    pub(super) fn has_pending_termination(&self, attempt_id: &[u8; 16]) -> bool {
        self.pending_terminations.borrow().contains_key(attempt_id)
    }

    pub(super) fn pending_terminations(
        &self,
    ) -> Vec<(
        [u8; 16],
        AccountId,
        u64,
        super::attachments::machine::AttemptEvent,
    )> {
        self.pending_terminations
            .borrow()
            .iter()
            .map(|(aid, (peer, conv_gen, ev))| (*aid, *peer, *conv_gen, *ev))
            .collect()
    }

    pub(super) fn mark_paused_for_sign_in(&self, attempt_id: [u8; 16], peer: AccountId) {
        self.paused_for_sign_in
            .borrow_mut()
            .insert(attempt_id, peer);
    }

    pub(super) fn clear_paused_for_sign_in(&self, attempt_id: &[u8; 16]) {
        self.paused_for_sign_in.borrow_mut().remove(attempt_id);
    }

    pub(super) fn is_paused_for_sign_in(&self, attempt_id: &[u8; 16]) -> bool {
        self.paused_for_sign_in.borrow().contains_key(attempt_id)
    }

    pub(super) fn has_any_paused_for_sign_in(&self) -> bool {
        !self.paused_for_sign_in.borrow().is_empty()
    }

    pub(super) fn paused_for_sign_in_entries(&self) -> Vec<([u8; 16], AccountId)> {
        self.paused_for_sign_in
            .borrow()
            .iter()
            .map(|(aid, peer)| (*aid, *peer))
            .collect()
    }

    pub(super) fn mark_deferred_retry(&self, attempt_id: [u8; 16], peer: AccountId) {
        self.deferred_retry_uploads
            .borrow_mut()
            .insert(attempt_id, peer);
    }

    pub(super) fn clear_deferred_retry(&self, attempt_id: &[u8; 16]) {
        self.deferred_retry_uploads.borrow_mut().remove(attempt_id);
    }

    pub(super) fn is_deferred_retry(&self, attempt_id: &[u8; 16]) -> bool {
        self.deferred_retry_uploads
            .borrow()
            .contains_key(attempt_id)
    }

    pub(super) fn has_any_deferred_retry(&self) -> bool {
        !self.deferred_retry_uploads.borrow().is_empty()
    }

    pub(super) fn deferred_retry_entries(&self) -> Vec<([u8; 16], AccountId)> {
        self.deferred_retry_uploads
            .borrow()
            .iter()
            .map(|(aid, peer)| (*aid, *peer))
            .collect()
    }

    pub(super) fn mark_quarantined(&self, attempt_id: [u8; 16]) {
        self.quarantined_uploads.borrow_mut().insert(attempt_id);
    }

    pub(super) fn clear_quarantined(&self, attempt_id: &[u8; 16]) {
        self.quarantined_uploads.borrow_mut().remove(attempt_id);
    }

    pub(super) fn is_quarantined(&self, attempt_id: &[u8; 16]) -> bool {
        self.quarantined_uploads.borrow().contains(attempt_id)
    }

    pub(super) fn restore_needed(&self) -> bool {
        self.restore_needed.get()
    }

    pub(super) fn set_restore_needed(&self, value: bool) {
        self.restore_needed.set(value);
    }

    pub(super) fn waiting_uploads_wait_sign_in(&self) -> bool {
        self.waiting_uploads_wait_sign_in.get()
    }

    pub(super) fn set_waiting_uploads_wait_sign_in(&self, value: bool) -> bool {
        self.waiting_uploads_wait_sign_in.replace(value)
    }

    pub(super) fn start_waiting_needed(&self) -> bool {
        self.start_waiting_needed.get()
    }

    pub(super) fn mark_start_waiting_needed(&self) {
        self.start_waiting_needed.set(true);
    }

    pub(super) fn clear_start_waiting_needed(&self) {
        self.start_waiting_needed.set(false);
    }

    pub(super) fn try_begin_start_waiting(&self) -> bool {
        !self.start_waiting_running.replace(true)
    }

    pub(super) fn end_start_waiting(&self) {
        self.start_waiting_running.set(false);
    }

    /// Atomically latch user cancellation for `attempt_id` before `cancel_upload_attempt` releases
    /// `Engine::inner` to wait on `peer_flush_lock` (`R7-2`). Deliberately does NOT flip
    /// `active_guard.abort` pre-commit (`R8-4`) so a transiently failed cancel never permanently
    /// poisons an active worker or freezes a `Running` upload card.
    pub(super) fn latch_cancel(&self, attempt_id: [u8; 16]) {
        let mut map = self.cancelling_attempts.borrow_mut();
        *map.entry(attempt_id).or_insert(0) += 1;
        drop(map);
        let waiters = self
            .active
            .borrow()
            .get(&attempt_id)
            .map(|entry| Rc::clone(&entry.interrupt_waiters));
        if let Some(waiters) = waiters {
            for tx in waiters.borrow_mut().drain(..) {
                let _ = tx.send(());
            }
        }
    }

    pub(super) fn is_cancelling(&self, attempt_id: &[u8; 16]) -> bool {
        self.cancelling_attempts
            .borrow()
            .get(attempt_id)
            .copied()
            .unwrap_or(0)
            > 0
    }

    pub(super) fn clear_cancelling(&self, attempt_id: &[u8; 16]) {
        let mut map = self.cancelling_attempts.borrow_mut();
        if let Some(count) = map.get_mut(attempt_id) {
            if *count <= 1 {
                map.remove(attempt_id);
            } else {
                *count -= 1;
            }
        }
    }

    pub(super) fn put_staged_allocation(
        &self,
        attempt_id: [u8; 16],
        peer: AccountId,
        upload: session::attachment::Upload,
    ) {
        self.staged_allocations
            .borrow_mut()
            .insert(attempt_id, (peer, upload));
    }

    pub(super) fn take_staged_allocation(
        &self,
        attempt_id: &[u8; 16],
    ) -> Option<session::attachment::Upload> {
        self.staged_allocations
            .borrow_mut()
            .remove(attempt_id)
            .map(|(_, upload)| upload)
    }

    pub(super) fn staged_allocations_len(&self) -> usize {
        self.staged_allocations.borrow().len()
    }

    pub(super) fn staged_allocation_keys(&self) -> Vec<([u8; 16], AccountId)> {
        self.staged_allocations
            .borrow()
            .iter()
            .map(|(aid, (peer, _))| (*aid, *peer))
            .collect()
    }

    pub(super) fn staged_allocations_for_peer(
        &self,
        peer: &AccountId,
    ) -> Vec<StagedAllocationInfo> {
        self.staged_allocations
            .borrow()
            .values()
            .filter(|(p, _)| p == peer)
            .map(|(_, u)| StagedAllocationInfo {
                relay_id: *u.id(),
                key: u.key().to_vec(),
                token: u.token().to_vec(),
                expires: u.expires().unwrap_or_default(),
            })
            .collect()
    }

    /// Acquire a bounded transfer permit (`P2-23`, `#10`) with strict FIFO handoff:
    /// - Direct acquisition succeeds ONLY when `in_use < MAX_CONCURRENT_UPLOAD_TRANSFERS` AND no
    ///   live waiter is already queued ahead of us (pruning closed waiters first).
    /// - Queued waiters receive a reserved [`UploadTransferPermit`] directly via their `oneshot`
    ///   channel; if cancelled right after receiving a permit, dropping that permit automatically
    ///   transfers it to the next live queued waiter with zero lost wakeups.
    pub(super) async fn acquire_transfer_permit(
        &self,
        active_guard: &ActiveAttemptGuard,
    ) -> Option<UploadTransferPermit> {
        if active_guard.is_cancelled() {
            return None;
        }
        {
            let mut waiters = self.transfer_permit_waiters.borrow_mut();
            while waiters.front().is_some_and(|tx| tx.is_canceled()) {
                waiters.pop_front();
            }
            let current = self.transfer_permits_in_use.get();
            if waiters.is_empty() && current < MAX_CONCURRENT_UPLOAD_TRANSFERS {
                self.transfer_permits_in_use.set(current + 1);
                return Some(UploadTransferPermit {
                    in_use: Rc::clone(&self.transfer_permits_in_use),
                    waiters: Rc::clone(&self.transfer_permit_waiters),
                    released: false,
                });
            }
        }
        let (tx, mut rx) = oneshot::channel();
        self.transfer_permit_waiters.borrow_mut().push_back(tx);
        if active_guard.is_cancelled() {
            // Drop any permit already handed off before we observed cancellation so it transfers
            // immediately to the next queued waiter.
            rx.close();
            let _ = rx.try_recv();
            return None;
        }
        let cancel_fut = std::pin::pin!(active_guard.cancelled());
        match select(cancel_fut, &mut rx).await {
            Either::Left(_) => {
                rx.close();
                if let Ok(Some(permit)) = rx.try_recv() {
                    drop(permit);
                }
                None
            }
            Either::Right((Ok(permit), _)) => {
                if active_guard.is_cancelled() {
                    drop(permit);
                    None
                } else {
                    Some(permit)
                }
            }
            Either::Right((Err(_), _)) => None,
        }
    }

    pub(super) fn in_flight_allocations(&self) -> usize {
        self.in_flight_allocations.get()
    }

    pub(super) fn reserve_allocation_slot(&self) -> AllocationSlotGuard {
        self.in_flight_allocations
            .set(self.in_flight_allocations.get().saturating_add(1));
        AllocationSlotGuard {
            counter: Rc::clone(&self.in_flight_allocations),
        }
    }

    /// Abort active uploads and clear all in-memory upload/preview handles for a deleted `peer`.
    pub(super) fn clear_peer(&self, peer: &AccountId) {
        self.abort_peer(peer);
        self.upload_files.borrow_mut().retain(|_, (p, _)| p != peer);
        self.persisted_voice_sources
            .borrow_mut()
            .retain(|_, p| p != peer);
        self.preview_files
            .borrow_mut()
            .retain(|(p, _, _, _), _| p != peer);
        self.preview_files_lru
            .borrow_mut()
            .retain(|(p, _, _, _)| p != peer);
        self.paused_for_sign_in
            .borrow_mut()
            .retain(|_, p| p != peer);
        self.deferred_retry_uploads
            .borrow_mut()
            .retain(|_, p| p != peer);
        self.pending_terminations
            .borrow_mut()
            .retain(|_, (p, _, _)| p != peer);
        self.staged_allocations
            .borrow_mut()
            .retain(|_, (p, _)| p != peer);
    }

    pub(super) fn clear_on_teardown(&self) {
        for entry in self.active.borrow().values() {
            entry.abort.cancel();
            for tx in entry.interrupt_waiters.borrow_mut().drain(..) {
                let _ = tx.send(());
            }
        }
        self.active.borrow_mut().clear();
        self.upload_files.borrow_mut().clear();
        self.persisted_voice_sources.borrow_mut().clear();
        self.preview_files.borrow_mut().clear();
        self.preview_files_lru.borrow_mut().clear();
        self.in_flight_deletes.borrow_mut().clear();
        self.delete_drain_dirty.set(false);
        self.delete_drain_running.set(false);
        self.delete_drain_kick_epoch.set(0);
        self.delete_drain_failures.set(0);
        self.delete_drain_backoff_until_ms.set(0);
        self.delete_drain_retry_after_until_ms.set(0);
        self.peerless_promote_failures.set(0);
        self.peerless_promote_backoff_until_ms.set(0);
        self.start_waiting_failures.set(0);
        self.start_waiting_backoff_until_ms.set(0);
        self.start_waiting_retry_after_until_ms.set(0);
        self.paused_for_sign_in.borrow_mut().clear();
        self.deferred_retry_uploads.borrow_mut().clear();
        self.quarantined_uploads.borrow_mut().clear();
        self.pending_terminations.borrow_mut().clear();
        self.cancelling_attempts.borrow_mut().clear();
        self.staged_allocations.borrow_mut().clear();
        self.restore_needed.set(false);
        self.waiting_uploads_wait_sign_in.set(false);
        self.start_waiting_needed.set(false);
        self.start_waiting_running.set(false);
        self.transfer_permit_waiters.borrow_mut().clear();
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    #[allow(dead_code)]
    pub(super) fn file_peers(&self) -> Vec<AccountId> {
        let mut peers: Vec<AccountId> = self
            .upload_files
            .borrow()
            .values()
            .map(|(p, _)| *p)
            .collect();
        peers.extend(self.preview_files.borrow().keys().map(|(p, _, _, _)| *p));
        peers
    }
}

// ---------------------------------------------------------------------------
// 2. MediaStreams
// ---------------------------------------------------------------------------

/// Validated complete attachment key `(peer, conversation_gen, id, key_hash, size)`
/// (`R35-P2-6`, `R36-P2-9`).
type ValidatedAttachmentSize = (AccountId, u64, [u8; 16], [u8; 32], u64);

/// Key identifying a deferred peer attachment download receipt `(peer, index, clock, conv_gen)`.
type PendingDownloadReceiptKey = (AccountId, u64, u64, u64);

/// Stored retry metadata for a deferred peer attachment download receipt (`R37-P3-3`, `R38-P3-3`,
/// `P2-15`).
#[derive(Clone)]
struct PendingDownloadReceiptValue {
    verify_fetching: Option<Rc<Fetching>>,
    allow_missing_row_fallback: bool,
    expected_id: Option<[u8; 16]>,
    expected_key_hash: Option<[u8; 32]>,
}

/// Snapshot entry for retrying a deferred download receipt in `Engine::sync()`.
pub(super) type PendingDownloadReceipt = (
    AccountId,
    u64,
    u64,
    u64,
    Option<Rc<Fetching>>,
    bool,
    Option<[u8; 16]>,
    Option<[u8; 32]>,
);

/// Deferred local `note_gone_by_id_for_gen` reconciliation key `(peer, index_hint, relay_id,
/// expected_gen)` retained after a transient storage error on download/stream HTTP 404 (`P2-14`).
pub(super) type PendingGoneMark = (AccountId, Option<u64>, [u8; 16], Option<u64>);

/// Active single-flight background receipt-verification state keyed by
/// `(peer, index, clock, conv_gen)` (`Round 8a #3`).
struct StreamReceiptJob {
    fetching: Rc<Fetching>,
    from_server: bool,
    dirty: bool,
}

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(super) type DeferredStreamReceiptJob = (u64, PendingDownloadReceiptKey, Rc<Fetching>, bool);

/// Active service-worker media streams, bounded LRU plaintext chunk cache (zeroized on eviction or
/// drop), and single-flight chunk download waiters.
#[derive(Default)]
pub(super) struct MediaStreams {
    /// Attachments playing as they are fetched, keyed by their `/media/<token>` URL token.
    streams: RefCell<HashMap<String, Stream>>,
    /// Cancellation signals for active viewer attachment opens, keyed by preview `token` (`P2-16`).
    viewer_open_cancels: RefCell<HashMap<u64, (AccountId, crate::util::CancelSignal)>>,
    /// Recently decrypted stream chunks, keyed by `(peer, conversation_gen, outgoing, source_rev,
    /// id, key_hash, size, index)`, oldest first; shared only across streams with matching peer,
    /// conversation incarnation, direction, local preview source revision (isolating replaced
    /// resume files from earlier cached suffix chunks), attachment ID, key, and validated declared
    /// size; zeroized on drop (`R35-P2-6`, `R36-P2-9`, `R37-P3-2`, `P2-17`).
    decrypted: RefCell<VecDeque<(ChunkOf, DecryptedChunk)>>,
    /// Chunks currently being fetched by a stream, with waiters notified once loading finishes.
    loading: RefCell<HashMap<ChunkOf, Vec<oneshot::Sender<()>>>>,
    /// Attachments whose complete kept chunk set has already been cryptographically verified
    /// against `(peer, conversation_gen, id, key_hash, size)` (`R35-P2-6`, `R36-P2-7`,
    /// `R36-P2-9`), avoiding repeated full-chunk decryption on every range request.
    validated_complete_sizes: RefCell<HashSet<ValidatedAttachmentSize>>,
    /// Single-flight waiters for full-file `all_kept` verification (`P3-15`).
    verifying_complete:
        RefCell<HashMap<ValidatedAttachmentSize, Vec<oneshot::Sender<super::streaming::AllKept>>>>,
    /// Active decoupled background receipt verification jobs keyed by `(peer, index, clock, conv_gen)`
    /// so ready range responses never block on cold full-file verification (`Round 8a #3`).
    stream_receipt_jobs: RefCell<HashMap<PendingDownloadReceiptKey, StreamReceiptJob>>,
    /// Peer download receipts already confirmed persisted in history or queued, avoiding repeated
    /// IndexedDB entry reads during warm-cache playback (`P3-15`).
    receipts_notified: RefCell<HashSet<PendingDownloadReceiptKey>>,
    /// Peer download receipts whose persistence or `all_kept` verification failed transiently,
    /// keyed by `(peer, index, clock, conv_gen)` (`R35-P3-3`, `R37-P3-3`, `R38-P3-3`).
    pending_download_receipts:
        RefCell<HashMap<PendingDownloadReceiptKey, PendingDownloadReceiptValue>>,
    /// Download/stream `NotFound` gone marks awaiting local persistence retry after a transient
    /// storage failure (`P2-14`).
    pending_gone_marks: RefCell<HashSet<PendingGoneMark>>,
    #[cfg(all(test, not(target_arch = "wasm32")))]
    defer_stream_receipt_jobs: Cell<bool>,
    #[cfg(all(test, not(target_arch = "wasm32")))]
    deferred_stream_receipt_jobs: RefCell<VecDeque<DeferredStreamReceiptJob>>,
}

impl MediaStreams {
    pub(super) fn insert_stream(&self, token: String, stream: Stream) {
        self.streams.borrow_mut().insert(token, stream);
    }

    pub(super) fn remove_stream(&self, token: &str) {
        if let Some(stream) = self.streams.borrow_mut().remove(token) {
            stream.cancel.cancel();
        }
    }

    pub(super) fn contains_stream(&self, token: &str) -> bool {
        self.streams.borrow().contains_key(token)
    }

    pub(super) fn stream_cancel(&self, token: &str) -> Option<crate::util::CancelSignal> {
        self.streams
            .borrow()
            .get(token)
            .map(|stream| stream.cancel.clone())
    }

    /// Register a cancellation signal for viewer open `token` (superseding and cancelling any
    /// previous viewer open signal immediately, `P2-16`).
    pub(super) fn register_viewer_open(
        &self,
        token: u64,
        peer: AccountId,
    ) -> crate::util::CancelSignal {
        let mut map = self.viewer_open_cancels.borrow_mut();
        for (&existing_token, (_, sig)) in map.iter() {
            if existing_token != token {
                sig.cancel();
            }
        }
        map.retain(|&existing_token, _| existing_token == token);
        let signal = crate::util::CancelSignal::default();
        map.insert(token, (peer, signal.clone()));
        signal
    }

    pub(super) fn finish_viewer_open(&self, token: u64) {
        self.viewer_open_cancels.borrow_mut().remove(&token);
    }

    pub(super) fn cancel_peer_openings(&self, peer: &AccountId) {
        let mut map = self.viewer_open_cancels.borrow_mut();
        map.retain(|_, (p, sig)| {
            if p == peer {
                sig.cancel();
                false
            } else {
                true
            }
        });
    }

    pub(super) fn cancel_all_openings(&self) {
        for (_, (_, sig)) in self.viewer_open_cancels.borrow_mut().drain() {
            sig.cancel();
        }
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
        peer: &AccountId,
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
        peer: AccountId,
        conv_gen: u64,
        id: [u8; 16],
        key_hash: [u8; 32],
        size: u64,
    ) {
        self.validated_complete_sizes
            .borrow_mut()
            .insert((peer, conv_gen, id, key_hash, size));
    }

    /// Claim single-flight ownership for full-file `all_kept` verification of `key` (`P3-15`), or
    /// attach a waiter receiving the verifier's [`super::streaming::AllKept`] result.
    pub(super) fn begin_or_wait_complete_verify(
        &self,
        key: ValidatedAttachmentSize,
    ) -> Option<oneshot::Receiver<super::streaming::AllKept>> {
        match self.verifying_complete.borrow_mut().entry(key) {
            hash_map::Entry::Occupied(mut waiters) => {
                let (tx, rx) = oneshot::channel();
                waiters.get_mut().push(tx);
                Some(rx)
            }
            hash_map::Entry::Vacant(vacant) => {
                vacant.insert(Vec::new());
                None
            }
        }
    }

    /// Finish single-flight `all_kept` verification of `key`, broadcasting `result` (when `Some`)
    /// or dropping waiter senders (when `None`, e.g. cancelled/dropped owner) so waiters retry.
    pub(super) fn finish_complete_verify(
        &self,
        key: &ValidatedAttachmentSize,
        result: Option<super::streaming::AllKept>,
    ) {
        if let Some(waiters) = self.verifying_complete.borrow_mut().remove(key)
            && let Some(outcome) = result
        {
            for tx in waiters {
                let _ = tx.send(outcome);
            }
        }
    }

    /// Claim single-flight ownership for a detached stream receipt-verification job (`Round 8a #3`).
    /// Returns `true` if the caller should spawn/run the job, or `false` if a job for `key` is
    /// already running (marking it dirty and upgrading `from_server` for a single follow-up pass).
    pub(super) fn try_begin_stream_receipt_job(
        &self,
        key: PendingDownloadReceiptKey,
        fetching: Rc<Fetching>,
        from_server: bool,
    ) -> bool {
        let mut jobs = self.stream_receipt_jobs.borrow_mut();
        match jobs.entry(key) {
            hash_map::Entry::Occupied(mut existing) => {
                let job = existing.get_mut();
                job.fetching = fetching;
                job.from_server |= from_server;
                job.dirty = true;
                false
            }
            hash_map::Entry::Vacant(vacant) => {
                vacant.insert(StreamReceiptJob {
                    fetching,
                    from_server,
                    dirty: false,
                });
                true
            }
        }
    }

    /// Read any coalesced `from_server` upgrade recorded while the active receipt job was
    /// running (`Round 8a diff #3`) so `Complete` and `TransientError` never drop fallback
    /// eligibility when a network chunk finishes mid-verification.
    pub(super) fn stream_receipt_job_from_server(&self, key: &PendingDownloadReceiptKey) -> bool {
        self.stream_receipt_jobs
            .borrow()
            .get(key)
            .is_some_and(|job| job.from_server)
    }

    /// Consume a coalesced follow-up trigger for an active stream receipt job, or `None` if clean.
    pub(super) fn take_stream_receipt_job_dirty(
        &self,
        key: &PendingDownloadReceiptKey,
    ) -> Option<(Rc<Fetching>, bool)> {
        let mut jobs = self.stream_receipt_jobs.borrow_mut();
        let job = jobs.get_mut(key)?;
        if !job.dirty {
            return None;
        }
        job.dirty = false;
        Some((Rc::clone(&job.fetching), job.from_server))
    }

    /// Release active stream receipt-verification ownership for `key`.
    pub(super) fn finish_stream_receipt_job(&self, key: &PendingDownloadReceiptKey) {
        self.stream_receipt_jobs.borrow_mut().remove(key);
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn set_defer_stream_receipt_jobs(&self, defer: bool) {
        self.defer_stream_receipt_jobs.set(defer);
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn should_defer_stream_receipt_jobs(&self) -> bool {
        self.defer_stream_receipt_jobs.get()
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn enqueue_deferred_stream_receipt_job(&self, job: DeferredStreamReceiptJob) {
        self.deferred_stream_receipt_jobs
            .borrow_mut()
            .push_back(job);
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn pop_deferred_stream_receipt_job(&self) -> Option<DeferredStreamReceiptJob> {
        self.deferred_stream_receipt_jobs.borrow_mut().pop_front()
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn deferred_stream_receipt_job_count(&self) -> usize {
        self.deferred_stream_receipt_jobs.borrow().len()
    }

    pub(super) fn is_download_receipt_notified(
        &self,
        peer: &AccountId,
        index: u64,
        clock: u64,
        conv_gen: u64,
    ) -> bool {
        self.receipts_notified
            .borrow()
            .contains(&(*peer, index, clock, conv_gen))
    }

    pub(super) fn mark_download_receipt_notified(
        &self,
        peer: AccountId,
        index: u64,
        clock: u64,
        conv_gen: u64,
    ) {
        self.receipts_notified
            .borrow_mut()
            .insert((peer, index, clock, conv_gen));
    }

    pub(super) fn record_pending_gone_mark(&self, mark: PendingGoneMark) {
        self.pending_gone_marks.borrow_mut().insert(mark);
    }

    pub(super) fn clear_pending_gone_mark(&self, mark: &PendingGoneMark) {
        self.pending_gone_marks.borrow_mut().remove(mark);
    }

    pub(super) fn pending_gone_marks(&self) -> Vec<PendingGoneMark> {
        self.pending_gone_marks.borrow().iter().copied().collect()
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn record_pending_download_receipt(
        &self,
        peer: AccountId,
        index: u64,
        clock: u64,
        conv_gen: u64,
        allow_missing_row_fallback: bool,
        expected_id: Option<[u8; 16]>,
        expected_key_hash: Option<[u8; 32]>,
    ) {
        let mut map = self.pending_download_receipts.borrow_mut();
        let existing = map.get(&(peer, index, clock, conv_gen));
        let allow =
            allow_missing_row_fallback || existing.is_some_and(|v| v.allow_missing_row_fallback);
        let id = expected_id.or_else(|| existing.and_then(|v| v.expected_id));
        let key_hash = expected_key_hash.or_else(|| existing.and_then(|v| v.expected_key_hash));
        map.insert(
            (peer, index, clock, conv_gen),
            PendingDownloadReceiptValue {
                verify_fetching: None,
                allow_missing_row_fallback: allow,
                expected_id: id,
                expected_key_hash: key_hash,
            },
        );
    }

    pub(super) fn record_pending_download_receipt_unverified(
        &self,
        peer: AccountId,
        index: u64,
        clock: u64,
        conv_gen: u64,
        fetching: Rc<Fetching>,
        allow_missing_row_fallback: bool,
    ) {
        let expected_id = Some(fetching.id);
        let expected_key_hash = Some(fetching.key_hash);
        let mut map = self.pending_download_receipts.borrow_mut();
        map.entry((peer, index, clock, conv_gen))
            .and_modify(|existing| {
                existing.allow_missing_row_fallback |= allow_missing_row_fallback;
                if existing.expected_id.is_none() {
                    existing.expected_id = expected_id;
                }
                if existing.expected_key_hash.is_none() {
                    existing.expected_key_hash = expected_key_hash;
                }
            })
            .or_insert(PendingDownloadReceiptValue {
                verify_fetching: Some(fetching),
                allow_missing_row_fallback,
                expected_id,
                expected_key_hash,
            });
    }

    pub(super) fn has_pending_download_receipt_with_fallback(
        &self,
        peer: &AccountId,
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
                    val.expected_id,
                    val.expected_key_hash,
                )
            })
            .collect()
    }

    pub(super) fn clear_pending_download_receipt(
        &self,
        peer: &AccountId,
        index: u64,
        clock: u64,
        conv_gen: u64,
    ) {
        self.pending_download_receipts
            .borrow_mut()
            .remove(&(*peer, index, clock, conv_gen));
    }

    /// Evict locally sourced outgoing preview chunks for `(peer, conv_gen, id, key_hash)` when the
    /// resume source file is replaced so unsealed suffix chunks from the older file can never be
    /// served (`P2-17`).
    pub(super) fn invalidate_outgoing_preview_chunks(
        &self,
        peer: &AccountId,
        conv_gen: u64,
        id: &[u8; 16],
        key_hash: &[u8; 32],
    ) {
        self.decrypted
            .borrow_mut()
            .retain(|((p, g, outgoing, source_rev, i, kh, _, _), _)| {
                !(p == peer
                    && *g == conv_gen
                    && *outgoing
                    && *source_rev != 0
                    && i == id
                    && kh == key_hash)
            });
    }

    pub(super) fn remove_attachment_chunks(&self, peer: &AccountId, id: &[u8; 16]) {
        self.decrypted
            .borrow_mut()
            .retain(|((p, _, _, _, i, _, _, _), _)| !(p == peer && i == id));
        self.validated_complete_sizes
            .borrow_mut()
            .retain(|(p, _, i, _, _)| !(p == peer && i == id));
    }

    pub(super) fn remove_peer(&self, peer: &AccountId) {
        self.cancel_peer_openings(peer);
        self.decrypted
            .borrow_mut()
            .retain(|((p, _, _, _, _, _, _, _), _)| p != peer);
        self.validated_complete_sizes
            .borrow_mut()
            .retain(|(p, _, _, _, _)| p != peer);
        self.verifying_complete
            .borrow_mut()
            .retain(|(p, _, _, _, _), _| p != peer);
        self.stream_receipt_jobs
            .borrow_mut()
            .retain(|(p, _, _, _), _| p != peer);
        self.receipts_notified
            .borrow_mut()
            .retain(|(p, _, _, _)| p != peer);
        self.pending_download_receipts
            .borrow_mut()
            .retain(|(p, _, _, _), _| p != peer);
        self.pending_gone_marks
            .borrow_mut()
            .retain(|(p, _, _, _)| p != peer);
        self.streams.borrow_mut().retain(|_, stream| {
            if stream.fetching.peer == *peer {
                stream.cancel.cancel();
                false
            } else {
                true
            }
        });
    }

    pub(super) fn clear_on_teardown(&self) {
        self.cancel_all_openings();
        for (_, stream) in self.streams.borrow_mut().drain() {
            stream.cancel.cancel();
        }
        self.decrypted.borrow_mut().clear();
        self.loading.borrow_mut().clear();
        self.validated_complete_sizes.borrow_mut().clear();
        self.verifying_complete.borrow_mut().clear();
        self.stream_receipt_jobs.borrow_mut().clear();
        #[cfg(all(test, not(target_arch = "wasm32")))]
        self.deferred_stream_receipt_jobs.borrow_mut().clear();
        self.receipts_notified.borrow_mut().clear();
        self.pending_download_receipts.borrow_mut().clear();
        self.pending_gone_marks.borrow_mut().clear();
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    #[allow(dead_code)]
    pub(super) fn clear_decrypted_cache(&self) {
        self.decrypted.borrow_mut().clear();
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    #[allow(dead_code)]
    pub(super) fn stream_fetching(&self, token: &str) -> Option<Rc<Fetching>> {
        self.streams
            .borrow()
            .get(token)
            .map(|stream| stream.fetching.clone())
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    #[allow(dead_code)]
    pub(super) fn decrypted_peers(&self) -> Vec<AccountId> {
        self.decrypted
            .borrow()
            .iter()
            .map(|((p, _, _, _, _, _, _, _), _)| *p)
            .collect()
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    #[allow(dead_code)]
    pub(super) fn stream_peers(&self) -> Vec<AccountId> {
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
    peer: AccountId,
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
    waits_sign_in: RefCell<HashSet<AccountId>>,
    /// Per-peer exponential backoff after `WriteTokenRejected` while awaiting peer approval:
    /// maps `peer -> (next_try_monotonic_ms, current_delay_ms)`.
    approval_backoff: RefCell<HashMap<AccountId, (u64, u64)>>,
    /// Per-peer exponential backoff for empty-outbox `CONFIRMED`-greeting manifest SPK-rotation
    /// probes so polling stays bounded without delaying outbound `flush()` when the user writes.
    confirmed_probe_backoff: RefCell<HashMap<AccountId, (u64, u64)>>,
    /// Per-peer monotonic backoff after transient carried-initial manifest verification failures
    /// (`5s -> 15s -> 30s -> 60s`), replacing permanent prefix suppression so transient outages
    /// retry cleanly once connectivity returns.
    carried_retry_backoff: RefCell<HashMap<AccountId, (u64, u64)>>,
    /// Per-recipient monotonic backoff after recipient-specific temporary farewell failures (e.g.
    /// `MailboxFull`), allowing unrelated recipients' farewells to drain immediately.
    farewell_backoff: RefCell<HashMap<Vec<u8>, (u64, u64)>>,
    /// Per-peer serialization mutexes for outbox flushes (`ClaimBundle`, `RegisterWriteToken`,
    /// `SendInitialV2`, `PushV2`, `push_events`), stored as `Weak` handles so an in-flight flush's
    /// mutex remains uniquely shared across concurrent delete+recreate cycles and is pruned cleanly
    /// once the last holder drops.
    peer_flush_locks: RefCell<HashMap<AccountId, Weak<Mutex<()>>>>,
    /// Peers that currently have a single-flight detached background flush task running.
    active_bg_flushes: RefCell<HashSet<AccountId>>,
    /// Peers whose active detached background flush should execute one more pass before exiting.
    dirty_bg_flushes: RefCell<HashSet<AccountId>>,
    /// Peers that currently have a single-flight detached interactive flush task running (wasm32).
    active_interactive_flushes: RefCell<HashSet<AccountId>>,
    /// Peers whose active detached interactive flush should execute one more pass before exiting.
    dirty_interactive_flushes: RefCell<HashSet<AccountId>>,
    /// Single-flight guard + dirty flag for detached farewell draining (`say_farewells`) on wasm32.
    farewells_draining: Cell<bool>,
    farewells_dirty: Cell<bool>,
    /// Per-peer single-flight guards + dirty flags for detached greeting retries on wasm32 (`R7-11`).
    active_bg_greetings: RefCell<HashSet<AccountId>>,
    dirty_bg_greetings: RefCell<HashSet<AccountId>>,
    /// One-shot waiters notified immediately when `(peer, history_index)` leaves `outbox` (`R7-4`),
    /// allowing upload workers waiting on a pointer push to start chunk uploads without waiting for
    /// trailing messages held by an unrestricted flusher.
    outbox_index_waiters: RefCell<OutboxIndexWaiters>,
    /// Monotonic submission ID counter correlating queued `Sending::VoiceNote` entries with their
    /// local pre-commit persistence result waiters.
    next_voice_submission_id: Cell<u64>,
    /// One-shot waiters notified once a queued `Sending::VoiceNote` either commits durably in
    /// IndexedDB (`Ok(())`) or fails pre-commit validation/storage (`Err(message)`).
    voice_commit_waiters: RefCell<HashMap<u64, oneshot::Sender<Result<(), String>>>>,
}

impl SendQueue {
    /// Allocate a unique voice submission ID and register its local-persistence waiter.
    pub(super) fn register_voice_commit_waiter(
        &self,
    ) -> (u64, oneshot::Receiver<Result<(), String>>) {
        let id = self.next_voice_submission_id.get().wrapping_add(1).max(1);
        self.next_voice_submission_id.set(id);
        let (tx, rx) = oneshot::channel();
        self.voice_commit_waiters.borrow_mut().insert(id, tx);
        (id, rx)
    }

    /// Take the waiter for a voice submission ID when the drain loop finishes local persistence.
    pub(super) fn take_voice_commit_waiter(
        &self,
        submission_id: u64,
    ) -> Option<oneshot::Sender<Result<(), String>>> {
        self.voice_commit_waiters
            .borrow_mut()
            .remove(&submission_id)
    }
    /// Push `item` onto the bounded FIFO send queue and return `Ok(true)` if the caller must spawn
    /// a drain task (transitions `draining` from `false` -> `true`), or `Err((item, msg))` if
    /// saturated (`DR-14`).
    pub(super) fn enqueue(&self, item: Sending) -> Result<bool, (Box<Sending>, &'static str)> {
        let mut queue = self.sending.borrow_mut();
        if queue.len() >= MAX_QUEUED_SENDS {
            return Err((
                Box::new(item),
                "Too many messages are queued to send; wait for pending sends to finish.",
            ));
        }
        queue.push_back(item);
        Ok(!self.draining.replace(true))
    }

    pub(super) fn pop_front(&self) -> Option<Sending> {
        self.sending.borrow_mut().pop_front()
    }

    pub(super) fn finish_draining(&self) {
        self.draining.set(false);
    }

    /// Remove queued sends belonging to `peer`, returning how many draft-tracked text sends were
    /// purged so their reserved failed-draft recovery slots can be released (`P2 #8`).
    pub(super) fn purge_peer_sending(&self, peer: &AccountId) -> usize {
        let mut purged_drafts = 0usize;
        let mut purged_voice_ids = Vec::new();
        self.sending.borrow_mut().retain(|item| {
            if item.peer() == *peer {
                if matches!(item, Sending::ContentTracked(t) if t.draft.is_some()) {
                    purged_drafts += 1;
                }
                if let Sending::VoiceNote {
                    submission_id: Some(id),
                    ..
                } = item
                {
                    purged_voice_ids.push(*id);
                }
                false
            } else {
                true
            }
        });
        if !purged_voice_ids.is_empty() {
            let mut waiters = self.voice_commit_waiters.borrow_mut();
            for id in purged_voice_ids {
                waiters.remove(&id);
            }
        }
        purged_drafts
    }

    pub(super) fn request_wake(&self) {
        self.wake.set(true);
    }

    pub(super) fn take_wake(&self) -> bool {
        self.wake.replace(false)
    }

    pub(super) fn waits_for_sign_in(&self, peer: &AccountId) -> bool {
        self.waits_sign_in.borrow().contains(peer)
    }

    pub(super) fn mark_waits_sign_in(&self, peer: AccountId) {
        self.waits_sign_in.borrow_mut().insert(peer);
    }

    pub(super) fn clear_peer_sign_in_wait(&self, peer: &AccountId) {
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
    pub(super) fn peer_flush_lock(&self, peer: &AccountId) -> PeerFlushLock<'_> {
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
    pub(super) fn prune_peer_flush_lock(&self, peer: &AccountId) {
        let mut map = self.peer_flush_locks.borrow_mut();
        if map.get(peer).is_some_and(|weak| weak.strong_count() == 0) {
            map.remove(peer);
        }
    }

    pub(super) fn clear_approval_backoff(&self, peer: &AccountId) {
        self.approval_backoff.borrow_mut().remove(peer);
        self.confirmed_probe_backoff.borrow_mut().remove(peer);
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    #[allow(dead_code)]
    pub(super) fn clear_approval_backoff_only(&self, peer: &AccountId) {
        self.approval_backoff.borrow_mut().remove(peer);
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    #[allow(dead_code)]
    pub(super) fn clear_confirmed_probe_backoff(&self, peer: &AccountId) {
        self.confirmed_probe_backoff.borrow_mut().remove(peer);
    }

    pub(super) fn clear_all_approval_backoffs(&self) {
        self.approval_backoff.borrow_mut().clear();
        self.confirmed_probe_backoff.borrow_mut().clear();
    }

    pub(super) fn has_approval_backoff(&self, peer: &AccountId) -> bool {
        self.approval_backoff.borrow().contains_key(peer)
    }

    pub(super) fn is_approval_backed_off(&self, peer: &AccountId) -> bool {
        self.approval_backoff
            .borrow()
            .get(peer)
            .is_some_and(|&(next_try, _)| monotonic_now_ms() < next_try)
    }

    /// Record or advance per-peer approval backoff (`15s -> 30s -> 60s -> 5m`).
    pub(super) fn record_approval_backoff(&self, peer: &AccountId) -> u64 {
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

    pub(super) fn is_confirmed_probe_backed_off(&self, peer: &AccountId) -> bool {
        self.confirmed_probe_backoff
            .borrow()
            .get(peer)
            .is_some_and(|&(next_try, _)| monotonic_now_ms() < next_try)
    }

    /// Record or advance per-peer backoff for empty-outbox `CONFIRMED` greeting SPK-rotation
    /// probes (`15s -> 30s -> 60s -> 5m`) independently of `approval_backoff`.
    pub(super) fn record_confirmed_probe_backoff(&self, peer: &AccountId) -> u64 {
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

    pub(super) fn is_carried_backed_off(&self, peer: &AccountId) -> bool {
        self.carried_retry_backoff
            .borrow()
            .get(peer)
            .is_some_and(|&(next_try, _)| monotonic_now_ms() < next_try)
    }

    /// Record or advance per-peer carried-initial retry backoff (`5s -> 15s -> 30s -> 60s`).
    pub(super) fn record_carried_backoff(&self, peer: &AccountId) -> u64 {
        let mut map = self.carried_retry_backoff.borrow_mut();
        let delay = match map.get(peer).map(|&(_, prev)| prev) {
            None => 5_000,
            Some(5_000) => 15_000,
            Some(15_000) => 30_000,
            Some(_) => 60_000,
        };
        map.insert(*peer, (monotonic_now_ms().saturating_add(delay), delay));
        delay
    }

    pub(super) fn clear_carried_backoff(&self, peer: &AccountId) {
        self.carried_retry_backoff.borrow_mut().remove(peer);
    }

    pub(super) fn is_farewell_backed_off(&self, recipient: &[u8]) -> bool {
        self.farewell_backoff
            .borrow()
            .get(recipient)
            .is_some_and(|&(next_try, _)| monotonic_now_ms() < next_try)
    }

    /// Record or advance per-recipient farewell retry backoff (`15s -> 30s -> 60s -> 5m`).
    pub(super) fn record_farewell_backoff(&self, recipient: Vec<u8>) -> u64 {
        let mut map = self.farewell_backoff.borrow_mut();
        let delay = match map.get(&recipient).map(|&(_, prev)| prev) {
            None => 15_000,
            Some(15_000) => 30_000,
            Some(30_000) => 60_000,
            Some(_) => 300_000,
        };
        map.insert(recipient, (monotonic_now_ms().saturating_add(delay), delay));
        delay
    }

    pub(super) fn clear_farewell_backoff(&self, recipient: &[u8]) {
        self.farewell_backoff.borrow_mut().remove(recipient);
    }

    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(super) fn try_begin_interactive_flush(&self, peer: AccountId) -> bool {
        if self.active_interactive_flushes.borrow().contains(&peer) {
            self.dirty_interactive_flushes.borrow_mut().insert(peer);
            false
        } else {
            self.active_interactive_flushes.borrow_mut().insert(peer);
            self.dirty_interactive_flushes.borrow_mut().remove(&peer);
            true
        }
    }

    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(super) fn take_interactive_flush_dirty(&self, peer: &AccountId) -> bool {
        self.dirty_interactive_flushes.borrow_mut().remove(peer)
    }

    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(super) fn end_interactive_flush(&self, peer: &AccountId) {
        self.active_interactive_flushes.borrow_mut().remove(peer);
        self.dirty_interactive_flushes.borrow_mut().remove(peer);
    }

    /// Release single-flight ownership of an interactive flush for `peer`, returning `true` if a
    /// fresh interactive flush request arrived before exit and was not yet consumed (`DR-18`).
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(super) fn finish_interactive_flush(&self, peer: &AccountId) -> bool {
        self.active_interactive_flushes.borrow_mut().remove(peer);
        self.dirty_interactive_flushes.borrow_mut().remove(peer)
    }

    /// Try to claim single-flight ownership of a detached background flush for `peer`.
    /// Returns `true` if the caller should spawn a background flush task, or `false` if one is
    /// already running (marking `peer` dirty so the running task runs one more pass on exit).
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(super) fn try_begin_bg_flush(&self, peer: AccountId) -> bool {
        if self.active_bg_flushes.borrow().contains(&peer) {
            self.dirty_bg_flushes.borrow_mut().insert(peer);
            false
        } else {
            self.active_bg_flushes.borrow_mut().insert(peer);
            self.dirty_bg_flushes.borrow_mut().remove(&peer);
            true
        }
    }

    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(super) fn take_bg_flush_dirty(&self, peer: &AccountId) -> bool {
        self.dirty_bg_flushes.borrow_mut().remove(peer)
    }

    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(super) fn end_bg_flush(&self, peer: &AccountId) {
        self.active_bg_flushes.borrow_mut().remove(peer);
        self.dirty_bg_flushes.borrow_mut().remove(peer);
    }

    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(super) fn try_begin_farewells_drain(&self) -> bool {
        if self.farewells_draining.replace(true) {
            self.farewells_dirty.set(true);
            false
        } else {
            self.farewells_dirty.set(false);
            true
        }
    }

    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(super) fn take_farewells_dirty(&self) -> bool {
        self.farewells_dirty.replace(false)
    }

    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(super) fn end_farewells_drain(&self) {
        self.farewells_draining.set(false);
        self.farewells_dirty.set(false);
    }

    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(super) fn try_begin_bg_greeting(&self, peer: AccountId) -> bool {
        if self.active_bg_greetings.borrow().contains(&peer) {
            self.dirty_bg_greetings.borrow_mut().insert(peer);
            false
        } else {
            self.active_bg_greetings.borrow_mut().insert(peer);
            self.dirty_bg_greetings.borrow_mut().remove(&peer);
            true
        }
    }

    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(super) fn take_bg_greeting_dirty(&self, peer: &AccountId) -> bool {
        self.dirty_bg_greetings.borrow_mut().remove(peer)
    }

    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(super) fn end_bg_greeting(&self, peer: &AccountId) {
        self.active_bg_greetings.borrow_mut().remove(peer);
        self.dirty_bg_greetings.borrow_mut().remove(peer);
    }

    /// Register a one-shot waiter woken immediately when `(peer, index)` leaves `outbox` (`R7-4`).
    pub(super) fn wait_outbox_index_settled(
        &self,
        peer: AccountId,
        index: u64,
    ) -> oneshot::Receiver<()> {
        let (tx, rx) = oneshot::channel();
        let mut map = self.outbox_index_waiters.borrow_mut();
        let waiters = map.entry((peer, index)).or_default();
        waiters.retain(|sender| !sender.is_canceled());
        waiters.push(tx);
        rx
    }

    /// Wake all uploaders waiting for `(peer, index)` to leave `outbox` (`R7-4`).
    pub(super) fn notify_outbox_index_settled(&self, peer: &AccountId, index: u64) {
        if let Some(waiters) = self
            .outbox_index_waiters
            .borrow_mut()
            .remove(&(*peer, index))
        {
            for tx in waiters {
                let _ = tx.send(());
            }
        }
    }

    /// Wake all outbox-index waiters for a deleted or reset `peer`.
    pub(super) fn notify_all_outbox_indices_for_peer(&self, peer: &AccountId) {
        let keys: Vec<(AccountId, u64)> = self
            .outbox_index_waiters
            .borrow()
            .keys()
            .copied()
            .filter(|(p, _)| p == peer)
            .collect();
        let mut map = self.outbox_index_waiters.borrow_mut();
        for key in keys {
            if let Some(waiters) = map.remove(&key) {
                for tx in waiters {
                    let _ = tx.send(());
                }
            }
        }
    }

    pub(super) fn clear_on_teardown(&self) {
        self.wake.set(false);
        self.sending.borrow_mut().clear();
        self.waits_sign_in.borrow_mut().clear();
        self.approval_backoff.borrow_mut().clear();
        self.confirmed_probe_backoff.borrow_mut().clear();
        self.carried_retry_backoff.borrow_mut().clear();
        self.farewell_backoff.borrow_mut().clear();
        self.peer_flush_locks.borrow_mut().clear();
        self.active_bg_flushes.borrow_mut().clear();
        self.dirty_bg_flushes.borrow_mut().clear();
        self.active_interactive_flushes.borrow_mut().clear();
        self.dirty_interactive_flushes.borrow_mut().clear();
        self.farewells_draining.set(false);
        self.farewells_dirty.set(false);
        self.active_bg_greetings.borrow_mut().clear();
        self.dirty_bg_greetings.borrow_mut().clear();
        self.outbox_index_waiters.borrow_mut().clear();
        self.voice_commit_waiters.borrow_mut().clear();
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(super) fn push_sending(&self, item: Sending) {
        self.sending.borrow_mut().push_back(item);
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(super) fn sending_peers(&self) -> Vec<AccountId> {
        self.sending.borrow().iter().map(Sending::peer).collect()
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn peer_flush_lock_strong_count(&self, peer: &AccountId) -> Option<usize> {
        self.peer_flush_locks
            .borrow()
            .get(peer)
            .map(Weak::strong_count)
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn has_peer_flush_lock(&self, peer: &AccountId) -> bool {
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
    /// Whether a clock-skew warning has already been surfaced during the current drift episode.
    clock_skew_warned: Cell<bool>,
    /// Monotonic epoch bumped ONLY when same-origin authentication is confirmed (never on
    /// `sign_out()`), so retry-after-auth checks and negative `/auth` probes distinguish confirmed
    /// sign-in from explicit sign-out.
    origin_auth_epoch: Cell<u64>,
    /// Monotonic generation bumped ONLY on explicit `sign_out()` and vault teardown, invalidating
    /// any in-flight positive auth proof started beforehand so delayed responses cannot undo
    /// sign-out or resume notifications.
    sign_out_gen: Cell<u64>,
    /// Monotonic epoch bumped on BOTH confirmed sign-in and explicit sign-out (and synced to
    /// `transport::set_auth_epoch`) so stale transport 403 refusals from either side never fire.
    transport_auth_epoch: Cell<u64>,
    /// One-shot waiters notified immediately when `origin_auth_epoch` advances (`R35-P3-2`),
    /// allowing paused-upload batches to launch remaining uploads on the first authenticated
    /// `PushV3` during pre-upload outbox flush.
    auth_probe_waiters: RefCell<Vec<oneshot::Sender<()>>>,
    /// Whether WebSocket notification subscriptions are suspended after explicit sign-out or a
    /// confirmed signed-out `/auth` probe until authentication is established again.
    notify_suspended_signed_out: Cell<bool>,
    /// One-shot waiters woken immediately when authentication resumes after sign-out suspension.
    notify_resume_waiters: RefCell<Vec<oneshot::Sender<()>>>,
    /// Monotonic generation assigned to incoming PWA `launchQueue` invitations so out-of-order
    /// async `/auth` checks cannot clobber newer launches.
    launch_gen: Cell<u64>,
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

    pub(super) fn is_publish_paused(&self) -> bool {
        self.publish_waits_sign_in.get()
    }

    pub(super) fn on_publish_succeeded(&self) {
        self.publish_waits_sign_in.set(false);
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

    pub(super) fn sign_out_gen(&self) -> u64 {
        self.sign_out_gen.get()
    }

    pub(super) fn transport_auth_epoch(&self) -> u64 {
        self.transport_auth_epoch.get()
    }

    /// Record confirmed same-origin authentication ONLY if no explicit `sign_out()` or teardown
    /// invalidated `expected_sign_out_gen` while the proving network call was in flight.
    pub(super) fn bump_origin_auth_epoch_if_current(
        &self,
        expected_sign_out_gen: u64,
    ) -> Option<u64> {
        if self.sign_out_gen.get() != expected_sign_out_gen {
            return None;
        }
        let next = self.origin_auth_epoch.get().wrapping_add(1);
        self.origin_auth_epoch.set(next);
        let next_transport = self.transport_auth_epoch.get().wrapping_add(1);
        self.transport_auth_epoch.set(next_transport);
        crate::transport::set_auth_epoch(next_transport);
        self.resume_notify_if_suspended();
        for tx in self.auth_probe_waiters.borrow_mut().drain(..) {
            let _ = tx.send(());
        }
        Some(next)
    }

    /// Record an explicit sign-out: advance `sign_out_gen` (invalidating all in-flight positive
    /// auth proofs) and `transport_auth_epoch` (suppressing stale transport 403s) WITHOUT bumping
    /// `origin_auth_epoch` (so retry-after-auth checks never mistake sign-out for sign-in),
    /// suspend WebSocket subscriptions, and drop pending auth-proof waiters.
    pub(super) fn on_signed_out(&self) {
        self.sign_out_gen
            .set(self.sign_out_gen.get().wrapping_add(1));
        let next_transport = self.transport_auth_epoch.get().wrapping_add(1);
        self.transport_auth_epoch.set(next_transport);
        crate::transport::set_auth_epoch(next_transport);
        self.auth_probe_waiters.borrow_mut().clear();
        self.notify_suspended_signed_out.set(true);
    }

    pub(super) fn is_notify_suspended_signed_out(&self) -> bool {
        self.notify_suspended_signed_out.get()
    }

    /// Suspend WebSocket subscriptions after a negative `/auth` probe (`Ok(None)`) ONLY if no
    /// confirmed sign-in advanced `origin_auth_epoch` after the probe began.
    pub(super) fn suspend_notify_signed_out_if_auth_unchanged(
        &self,
        expected_origin_auth_epoch: u64,
    ) -> bool {
        if self.origin_auth_epoch.get() != expected_origin_auth_epoch {
            return false;
        }
        self.notify_suspended_signed_out.set(true);
        true
    }

    pub(super) fn resume_notify_if_suspended(&self) {
        if self.notify_suspended_signed_out.replace(false) {
            for tx in self.notify_resume_waiters.borrow_mut().drain(..) {
                let _ = tx.send(());
            }
        }
    }

    pub(super) fn wait_notify_resumed(&self) -> oneshot::Receiver<()> {
        let (tx, rx) = oneshot::channel();
        if !self.notify_suspended_signed_out.get() {
            let _ = tx.send(());
            return rx;
        }
        let mut waiters = self.notify_resume_waiters.borrow_mut();
        waiters.retain(|sender| !sender.is_canceled());
        waiters.push(tx);
        rx
    }

    pub(super) fn launch_gen(&self) -> u64 {
        self.launch_gen.get()
    }

    pub(super) fn next_launch_gen(&self) -> u64 {
        let next = self.launch_gen.get().wrapping_add(1).max(1);
        self.launch_gen.set(next);
        next
    }

    pub(super) fn is_current_launch(&self, lgen: u64) -> bool {
        self.launch_gen.get() == lgen
    }

    pub(super) fn has_active_submission(&self) -> bool {
        self.sign_in_flow.borrow().has_active_submission()
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    #[allow(dead_code)]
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
    #[allow(dead_code)]
    pub(super) fn auth_probe_waiter_count(&self) -> usize {
        self.auth_probe_waiters.borrow().len()
    }

    pub(super) fn on_ask_sign_in(&self, current_dialog: Option<&Dialog>) -> Option<Dialog> {
        // R25-P2-3: When a persisted `start_chat` / existing-contact acceptance flush hits
        // `SignInRequired` while `Dialog::NewChat` is still mounted, route directly through
        // `on_chat_created_greeting_needs_sign_in` instead of letting `SignInFlow::on_ask_sign_in`
        // mint a fresh orphan `pending_new_chat` ID from `active_new_chat`.
        if let Some((id, true)) = self.in_flight_start_chat.get()
            && !self.is_submission_cancelled(id)
        {
            return self
                .can_sign_in_here
                .get()
                .then(|| {
                    self.sign_in_flow
                        .borrow_mut()
                        .on_chat_created_greeting_needs_sign_in(id)
                })
                .flatten();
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
                return self
                    .can_sign_in_here
                    .get()
                    .then(|| {
                        self.sign_in_flow
                            .borrow_mut()
                            .on_chat_created_greeting_needs_sign_in(id)
                    })
                    .flatten();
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

    pub(super) fn new_chat_mounted(&self, key: String, name: String, server: Option<String>) {
        self.sign_in_flow
            .borrow_mut()
            .on_new_chat_mounted(key, name, server);
    }

    pub(super) fn new_chat_edited(&self, key: String, name: String, server: Option<String>) {
        self.sign_in_flow
            .borrow_mut()
            .on_new_chat_edited(key, name, server);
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

    pub(super) fn on_chat_created_greeting_needs_sign_in(
        &self,
        submission_id: u64,
    ) -> Option<Dialog> {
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

    pub(super) fn complete_new_chat_submit_succeeded(
        &self,
        submission_id: u64,
        current_dialog: Option<&Dialog>,
    ) -> Option<Dialog> {
        self.sign_in_flow
            .borrow_mut()
            .on_new_chat_submit_succeeded(submission_id, current_dialog)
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

    pub(super) fn on_launch_invitation(
        &self,
        dialog: Dialog,
        can_sign_in_here: bool,
        signed_in: Option<bool>,
        current_dialog: Option<&Dialog>,
    ) -> Option<Dialog> {
        self.sign_in_flow.borrow_mut().on_launch_invitation(
            dialog,
            can_sign_in_here,
            signed_in,
            current_dialog,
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

    pub(super) fn clear_on_teardown(&self) {
        self.unlocking.set(false);
        self.publish_waits_sign_in.set(false);
        self.farewells_wait_sign_in.set(false);
        self.clock_skew_warned.set(false);
        self.origin_auth_epoch
            .set(self.origin_auth_epoch.get().wrapping_add(1));
        self.sign_out_gen
            .set(self.sign_out_gen.get().wrapping_add(1));
        let next_transport = self.transport_auth_epoch.get().wrapping_add(1);
        self.transport_auth_epoch.set(next_transport);
        crate::transport::set_auth_epoch(next_transport);
        self.launch_gen.set(self.launch_gen.get().wrapping_add(1));
        self.notify_suspended_signed_out.set(false);
        self.notify_resume_waiters.borrow_mut().clear();
        *self.new_chat_feedback.borrow_mut() = None;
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
    remote_body: Option<RwSignal<Arc<Body>>>,
}

impl RowSignals {
    fn from_row(row: &MessageRow) -> Self {
        Self {
            place: row.place,
            body_discriminant: std::mem::discriminant(&*row.body),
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
    peer: Option<AccountId>,
    rows: HashMap<u64, RowSignals>,
}

/// Tracks what is currently displayed in `ui.messages` for an open chat so read acknowledgments
/// are idempotent by history index and older history pages remain reachable.
#[derive(Debug, Clone)]
pub(super) struct DisplayedHistory {
    pub(super) peer: AccountId,
    /// Whether the latest history window load (`load_history` / `show_history`) succeeded.
    pub(super) history_loaded: bool,
    /// Oldest history index boundary loaded so far (`0` means the start of history is reached).
    pub(super) loaded_start: u64,
    /// Whether any loaded page in the displayed window contained missing or corrupt history slots.
    pub(super) has_unavailable: bool,
    /// Displayed entries whose unread/receipt state has not yet been acknowledged on screen.
    pub(super) pending_entries: Vec<DisplayedEntry>,
}

/// Tracks both the latest requested chat open/close generation (`generation`/`target`) and the
/// committed currently displayed generation (`displayed_generation`/`displayed_target`) so an
/// ignored navigation attempt never invalidates the surviving displayed transcript's visibility
/// updates or read reconciliation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct OpenTracker {
    generation: u64,
    target: Option<AccountId>,
    displayed_generation: u64,
    displayed_target: Option<AccountId>,
    /// If the previous target generation was invalidated by deleting that peer (rather than by a
    /// newer navigation), record that generation so its queued `Engine::open` returns
    /// [`super::OpenOutcome::Ignored`] and reconciles browser history instead of leaving the list
    /// on a deleted chat entry.
    deleted_generation: Option<u64>,
}

impl OpenTracker {
    pub(super) fn begin_open(&mut self, peer: AccountId) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        self.target = Some(peer);
        self.deleted_generation = None;
        self.generation
    }

    /// Commit the currently displayed peer and advance `displayed_generation` to the committed
    /// navigation generation.
    pub(super) fn commit_displayed(&mut self, peer: AccountId) {
        self.displayed_generation = self.generation;
        self.displayed_target = Some(peer);
    }

    /// Revert an aborted/ignored `begin_open(peer)` back to the surviving displayed target when no
    /// newer navigation superseded it, preserving `displayed_generation` intact.
    pub(super) fn abort_open(&mut self, generation: u64) {
        if self.generation == generation {
            self.target = self.displayed_target;
        }
    }

    /// Cancel any in-flight `begin_open` while preserving the surviving displayed chat's
    /// `displayed_generation` and `displayed_target` (used when browser history keeps the current
    /// transcript mounted across a deferred replacement navigation).
    pub(super) fn cancel_pending_open(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.target = self.displayed_target;
        self.deleted_generation = None;
    }

    pub(super) fn close(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.target = None;
        self.displayed_generation = self.generation;
        self.displayed_target = None;
        self.deleted_generation = None;
    }

    pub(super) fn displayed_generation(&self) -> u64 {
        self.displayed_generation
    }

    pub(super) fn is_current(&self, generation: u64) -> bool {
        self.generation == generation
    }

    pub(super) fn was_deleted(&self, generation: u64) -> bool {
        self.deleted_generation == Some(generation)
    }

    pub(super) fn is_settled_on(&self, displayed: Option<AccountId>, peer: AccountId) -> bool {
        displayed == Some(peer) && self.displayed_target == Some(peer) && self.target == Some(peer)
    }

    pub(super) fn invalidate_peer(&mut self, peer: AccountId) {
        let was_displayed = self.displayed_target == Some(peer);
        if was_displayed {
            self.displayed_target = None;
        }
        if self.target == Some(peer) {
            let invalidated = self.generation;
            self.generation = self.generation.wrapping_add(1);
            self.target = self.displayed_target;
            self.deleted_generation = Some(invalidated);
        }
        if was_displayed {
            self.displayed_generation = self
                .displayed_generation
                .wrapping_add(1)
                .max(self.generation);
        }
    }
}

/// Currently displayed chat tracking: open/close generation tracker, displayed history window for
/// idempotent read receipts, per-row reactive signals, and monotonic deleted-peer sequence counter.
pub(super) struct OpenChatState {
    /// Monotonic generation and target peer (`None` for chat list) for [`super::Engine::open`],
    /// [`super::Engine::close_chat`], and open-chat deletion.
    open_tracker: Cell<OpenTracker>,
    /// Exact set of history entries currently rendered on screen for the open chat.
    displayed_history: RefCell<Option<DisplayedHistory>>,
    /// Whether reads must await positive viewport visibility from `<Messages>`'s
    /// `IntersectionObserver`. Defaults to `true` on `wasm32` (browser sessions fail closed and
    /// never acknowledge unseen rows before observers mount) and `false` in headless native tests
    /// unless explicitly enabled (`P1 #1`).
    viewport_tracking_active: Cell<bool>,
    /// History indices currently intersecting the `.messages` scroll viewport for the open chat.
    visible_indices: RefCell<HashSet<u64>>,
    /// Per-row reactive signals for the currently displayed chat, enabling O(1) delivery and
    /// remote-attachment updates without scanning `ui.messages` per row.
    displayed_rows: RefCell<DisplayedRows>,
    /// Monotonic counter tagging `Ui::deleted_peer` notifications.
    deleted_peer_seq: Cell<u64>,
}

impl Default for OpenChatState {
    fn default() -> Self {
        Self {
            open_tracker: Cell::new(OpenTracker::default()),
            displayed_history: RefCell::new(None),
            viewport_tracking_active: Cell::new(cfg!(target_arch = "wasm32")),
            visible_indices: RefCell::new(HashSet::new()),
            displayed_rows: RefCell::new(DisplayedRows::default()),
            deleted_peer_seq: Cell::new(0),
        }
    }
}

impl OpenChatState {
    pub(super) fn tracker(&self) -> OpenTracker {
        self.open_tracker.get()
    }

    pub(super) fn begin_open(&self, peer: AccountId) -> u64 {
        let mut tracker = self.open_tracker.get();
        let generation = tracker.begin_open(peer);
        self.open_tracker.set(tracker);
        generation
    }

    pub(super) fn abort_open(&self, generation: u64) {
        let mut tracker = self.open_tracker.get();
        tracker.abort_open(generation);
        self.open_tracker.set(tracker);
    }

    pub(super) fn commit_displayed(&self, peer: AccountId) {
        let mut tracker = self.open_tracker.get();
        tracker.commit_displayed(peer);
        self.open_tracker.set(tracker);
    }

    pub(super) fn cancel_pending_open(&self) {
        let mut tracker = self.open_tracker.get();
        tracker.cancel_pending_open();
        self.open_tracker.set(tracker);
    }

    fn close_tracker(&self) {
        let mut tracker = self.open_tracker.get();
        tracker.close();
        self.open_tracker.set(tracker);
    }

    pub(super) fn is_settled_on(&self, displayed_open: Option<AccountId>, peer: AccountId) -> bool {
        self.open_tracker.get().is_settled_on(displayed_open, peer)
            && self.is_history_loaded_for(peer)
    }

    pub(super) fn is_history_loaded_for(&self, peer: AccountId) -> bool {
        self.displayed_history
            .borrow()
            .as_ref()
            .is_some_and(|d| d.peer == peer && d.history_loaded)
    }

    pub(super) fn loaded_start_for(&self, peer: AccountId) -> Option<u64> {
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
        peer: AccountId,
        loaded_start: u64,
        has_unavailable: bool,
        entries: Vec<DisplayedEntry>,
    ) {
        if let Some(displayed) = self
            .displayed_history
            .borrow_mut()
            .as_mut()
            .filter(|d| d.peer == peer)
        {
            displayed.loaded_start = loaded_start;
            displayed.has_unavailable |= has_unavailable;
            displayed.pending_entries.extend(entries);
        }
    }

    pub(super) fn record_displayed_entries(&self, peer: &AccountId, entries: &[DisplayedEntry]) {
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
                has_unavailable: false,
                pending_entries: Vec::new(),
            }),
        };
        displayed.pending_entries.extend_from_slice(entries);
    }

    pub(super) fn set_viewport_read_tracking(&self, active: bool) {
        self.viewport_tracking_active.set(active);
        if !active {
            self.visible_indices.borrow_mut().clear();
        }
    }

    pub(super) fn is_viewport_read_tracking(&self) -> bool {
        self.viewport_tracking_active.get()
    }

    pub(super) fn clear_visible_indices_for(
        &self,
        peer: AccountId,
        expected_open_gen: Option<u64>,
    ) {
        if let Some(gen_id) = expected_open_gen
            && self.open_tracker.get().displayed_generation() != gen_id
        {
            return;
        }
        let matches_peer = self
            .displayed_history
            .borrow()
            .as_ref()
            .is_none_or(|d| d.peer == peer);
        if matches_peer {
            self.visible_indices.borrow_mut().clear();
        }
    }

    /// Update the set of `[data-index]` rows currently intersecting `.messages` for `peer`,
    /// validating both `peer` and `expected_open_gen` before mutating visibility (`P1 #1`,
    /// `P2 #4`). Returns `true` if any pending unread entry (or unavailable-history reconciliation)
    /// is now eligible for acknowledgement.
    pub(super) fn update_visible_indices(
        &self,
        peer: AccountId,
        expected_open_gen: Option<u64>,
        added: &[u64],
        removed: &[u64],
    ) -> bool {
        if let Some(gen_id) = expected_open_gen
            && self.open_tracker.get().displayed_generation() != gen_id
        {
            return false;
        }
        let slot = self.displayed_history.borrow();
        let Some(displayed) = slot.as_ref().filter(|d| d.peer == peer) else {
            return false;
        };
        let mut visible = self.visible_indices.borrow_mut();
        for &idx in removed {
            visible.remove(&idx);
        }
        for &idx in added {
            visible.insert(idx);
        }
        if displayed
            .pending_entries
            .iter()
            .any(|entry| visible.contains(&entry.index))
        {
            return true;
        }
        displayed.history_loaded
            && displayed.loaded_start == 0
            && displayed.has_unavailable
            && displayed.pending_entries.is_empty()
            && !visible.is_empty()
    }

    pub(super) fn take_pending_entries(
        &self,
        peer: &AccountId,
    ) -> Option<(Vec<DisplayedEntry>, bool)> {
        let mut slot = self.displayed_history.borrow_mut();
        let displayed = slot.as_mut().filter(|d| d.peer == *peer)?;
        if !self.viewport_tracking_active.get() {
            return Some((
                std::mem::take(&mut displayed.pending_entries),
                displayed.history_loaded
                    && displayed.loaded_start == 0
                    && displayed.has_unavailable,
            ));
        }
        let visible = self.visible_indices.borrow();
        let mut ready = Vec::new();
        let mut remaining = Vec::new();
        for entry in displayed.pending_entries.drain(..) {
            if visible.contains(&entry.index) {
                ready.push(entry);
            } else {
                remaining.push(entry);
            }
        }
        displayed.pending_entries = remaining;
        let reconcile_unavailable = displayed.history_loaded
            && displayed.loaded_start == 0
            && displayed.has_unavailable
            && displayed.pending_entries.is_empty()
            && !visible.is_empty();
        if ready.is_empty() && !reconcile_unavailable {
            return None;
        }
        Some((ready, reconcile_unavailable))
    }

    /// Clear `ui.messages` FIRST, then dispose every per-row reactive signal owned by the previous
    /// chat so mounted Leptos views never observe disposed signals.
    pub(super) fn clear_displayed_messages(&self, ui: &Ui) {
        self.visible_indices.borrow_mut().clear();
        let _ = ui.messages.try_set(vec![]);
        ui.record_messages_change(MessagesChangeKind::Reset);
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
        peer: AccountId,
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
                    let body = Arc::new(view.body);
                    if let Some(sig) = existing.remote_body
                        && sig.with_untracked(|current| **current != *body)
                    {
                        sig.set(Arc::clone(&body));
                    }
                    let row = MessageRow {
                        index: view.index,
                        place: view.place,
                        outgoing: view.outgoing,
                        at: view.at,
                        body,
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
        if !same_peer {
            self.visible_indices.borrow_mut().clear();
        } else {
            self.visible_indices
                .borrow_mut()
                .retain(|idx| next_rows.contains_key(idx));
        }
        displayed.rows = next_rows;
        drop(displayed);

        if open_peer {
            self.commit_displayed(peer);
        }
        ui.messages.set(rows);
        ui.record_messages_change(if same_peer && !open_peer {
            MessagesChangeKind::Refresh
        } else {
            MessagesChangeKind::Reset
        });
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
        peer: AccountId,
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
        peer: AccountId,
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
                        && sig.with_untracked(|current| **current != view.body)
                    {
                        sig.set(Arc::new(view.body));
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
    pub(super) fn has_displayed_row(&self, peer: &AccountId, index: u64) -> bool {
        let displayed = self.displayed_rows.borrow();
        displayed.peer == Some(*peer) && displayed.rows.contains_key(&index)
    }

    /// Apply delivery, remote-body, body-variant replacement (`R53-P3-1`), and `place` updates for
    /// `entries` in `peer`'s active chat, returning `(place_updates, replaced_rows, old_signals)`.
    pub(super) fn apply_row_changes(
        &self,
        peer: &AccountId,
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
                    let body = Arc::new(view.body);
                    let remote_body_signal =
                        matches!(&*body, Body::Remote(_)).then(|| RwSignal::new(Arc::clone(&body)));
                    let row = MessageRow {
                        index: view.index,
                        place: view.place,
                        outgoing: view.outgoing,
                        at: view.at,
                        body,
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
                    && sig.with_untracked(|current| **current != view.body)
                {
                    sig.set(Arc::new(view.body));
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
        self.close_tracker();
        *self.displayed_history.borrow_mut() = None;
        self.visible_indices.borrow_mut().clear();
        ui.has_older_messages.set(false);
        ui.open.set(None);
        self.clear_displayed_messages(ui);
    }

    /// Invalidate open-chat state for a deleted `peer` (preserving queued opens targeting another
    /// peer) and emit a monotonic `Ui::deleted_peer` notification.
    pub(super) fn on_peer_deleted(&self, peer: AccountId, ui: &Ui) {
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
        self.viewport_tracking_active.set(false);
        self.visible_indices.borrow_mut().clear();
        self.close_tracker();
        self.clear_displayed_messages(ui);
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::content::Kind;
    use zeroize::Zeroizing;

    #[test]
    fn upload_registry_tracks_attempts_files_previews_abort_and_teardown() {
        let reg = Rc::new(UploadRegistry::default());
        let peer_a = AccountId::from_bytes([0x11u8; 32]);
        let peer_b = AccountId::from_bytes([0x22u8; 32]);
        let attempt_a = [0xAAu8; 16];
        let attempt_b = [0xBBu8; 16];
        let relay_a = [0xA1u8; 16];
        let hash = [0xCCu8; 32];

        let file_a = ChunkSource::from_bytes("a.bin", "application/octet-stream", vec![1, 2]);
        let file_b = ChunkSource::from_bytes("b.bin", "application/octet-stream", vec![3, 4]);
        reg.insert_upload_file(attempt_a, peer_a, file_a.clone());
        reg.insert_upload_file(attempt_b, peer_b, file_b.clone());
        reg.insert_preview_file((peer_a, 1, relay_a, hash), file_a.clone());
        assert!(reg.has_upload_file(&attempt_a));
        assert!(reg.get_upload_file(&attempt_a).is_some());
        assert!(
            reg.get_preview_file_with_rev(&(peer_a, 1, relay_a, hash))
                .is_some()
        );

        // Single-flight ActiveAttemptGuard + cooperative abort flag.
        {
            let guard_a = reg
                .try_begin_active(attempt_a, peer_a, 1, None)
                .expect("first begin succeeds");
            assert!(
                reg.try_begin_active(attempt_a, peer_a, 1, None).is_none(),
                "duplicate begin must fail"
            );
            assert!(reg.is_active(&attempt_a));
            assert!(!reg.is_relay_id_uploading(&relay_a));
            guard_a.set_relay_id(relay_a);
            assert!(reg.is_relay_id_uploading(&relay_a));
            assert!(!guard_a.is_aborted());
            reg.abort_relay_id(&relay_a);
            assert!(guard_a.is_aborted());
        }
        assert!(!reg.is_active(&attempt_a));
        assert!(!reg.is_relay_id_uploading(&relay_a));

        // Preview eviction never affects upload_files.
        assert!(reg.remove_preview_file_if_same(&(peer_a, 1, relay_a, hash), &file_a));
        assert!(reg.has_upload_file(&attempt_a));

        // Peer cleanup removes only peer_a's handles.
        reg.mark_paused_for_sign_in(attempt_a, peer_a);
        reg.clear_peer(&peer_a);
        assert!(!reg.has_upload_file(&attempt_a));
        assert!(!reg.is_paused_for_sign_in(&attempt_a));
        assert!(reg.has_upload_file(&attempt_b));

        // Teardown aborts active attempts and clears all state.
        let guard_b = reg
            .try_begin_active(attempt_b, peer_b, 2, None)
            .expect("begin b");
        reg.mark_paused_for_sign_in(attempt_b, peer_b);
        assert!(reg.try_begin_delete(relay_a));
        reg.clear_on_teardown();
        assert!(guard_b.is_aborted());
        drop(guard_b);
        assert!(!reg.has_upload_file(&attempt_b));
        assert!(!reg.is_active(&attempt_b));
        assert!(!reg.is_paused_for_sign_in(&attempt_b));
        assert!(!reg.is_delete_in_flight(&relay_a));
    }

    #[test]
    fn media_streams_lru_eviction_single_flight_waiters_and_teardown() {
        let media = MediaStreams::default();
        let peer = AccountId::from_bytes([0x33u8; 32]);
        let id = [0x44u8; 16];
        let hash = [0x55u8; 32];

        // Fill LRU cache up to CHUNKS_DECRYPTED_KEPT, touch index 0 so index 1 becomes oldest.
        for idx in 0..CHUNKS_DECRYPTED_KEPT as u32 {
            media.cache_decrypted(
                (peer, 1, false, 0, id, hash, 1024, idx),
                Rc::new(Zeroizing::new(vec![idx as u8])),
            );
        }
        assert_eq!(
            media
                .get_decrypted(&(peer, 1, false, 0, id, hash, 1024, 0))
                .map(|c| c.as_slice().to_vec()),
            Some(vec![0])
        );
        // Inserting one more chunk evicts index 1 (not index 0, which was promoted to MRU).
        media.cache_decrypted(
            (
                peer,
                1,
                false,
                0,
                id,
                hash,
                1024,
                CHUNKS_DECRYPTED_KEPT as u32,
            ),
            Rc::new(Zeroizing::new(vec![99])),
        );
        assert!(
            media
                .get_decrypted(&(peer, 1, false, 0, id, hash, 1024, 0))
                .is_some()
        );
        assert!(
            media
                .get_decrypted(&(peer, 1, false, 0, id, hash, 1024, 1))
                .is_none()
        );

        // Single-flight loading: first caller owns load, second waits and wakes on finish_loading.
        let key = (peer, 1, false, 0, id, hash, 1024, 7);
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
        let key2 = (peer, 1, false, 0, id, hash, 1024, 8);
        assert!(media.begin_or_wait_loading(key2).is_none());
        let mut waiter2 = media.begin_or_wait_loading(key2).expect("waiter");
        media.clear_on_teardown();
        assert!(
            media
                .get_decrypted(&(peer, 1, false, 0, id, hash, 1024, 0))
                .is_none()
        );
        assert!(waiter2.try_recv().is_err());
    }

    #[test]
    fn send_queue_weak_flush_lock_raii_pruning_backoff_and_teardown() {
        let queue = SendQueue::default();
        let peer_a = AccountId::from_bytes([0xAAu8; 32]);
        let peer_b = AccountId::from_bytes([0xBBu8; 32]);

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
        assert_eq!(
            queue.enqueue(Sending::Content(peer_a, Kind::Text("1".into()))),
            Ok(true)
        );
        assert_eq!(
            queue.enqueue(Sending::Content(peer_b, Kind::Text("2".into()))),
            Ok(false)
        );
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
            auto_start: true,
        };
        let id = startup.begin_new_chat_submit(draft);
        startup.begin_sign_in_auto_start(id);
        startup.set_in_flight_start_chat(id, false);
        startup.set_publish_waits_sign_in(true);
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
        let peer_a = AccountId::from_bytes([0x11u8; 32]);
        let peer_b = AccountId::from_bytes([0x22u8; 32]);

        let gen_a = open_chat.begin_open(peer_a);
        assert!(open_chat.tracker().is_current(gen_a));
        open_chat.set_displayed_history(DisplayedHistory {
            peer: peer_a,
            history_loaded: true,
            loaded_start: 10,
            has_unavailable: false,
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
            has_unavailable: false,
            pending_entries: vec![],
        });
        open_chat.clear_on_teardown(&ui);
        assert!(!open_chat.tracker().is_current(gen_b));
        assert!(!open_chat.is_history_loaded_for(peer_b));
        assert!(ui.messages.with_untracked(Vec::is_empty));
    }

    #[test]
    fn round7d2_open_tracker_abort_and_voice_commit_waiters() {
        let peer_a = AccountId::from_bytes([0x11u8; 32]);
        let peer_b = AccountId::from_bytes([0x22u8; 32]);
        let peer_c = AccountId::from_bytes([0x33u8; 32]);

        // 1. Aborting an ignored open preserves displayed_generation and settled state on peer A.
        let mut tracker = OpenTracker::default();
        let gen_a = tracker.begin_open(peer_a);
        tracker.commit_displayed(peer_a);
        assert_eq!(tracker.displayed_generation(), gen_a);
        assert!(tracker.is_settled_on(Some(peer_a), peer_a));

        let gen_b = tracker.begin_open(peer_b);
        assert_ne!(gen_b, gen_a);
        assert_eq!(
            tracker.displayed_generation(),
            gen_a,
            "requested navigation must not invalidate committed displayed generation before commit"
        );
        tracker.abort_open(gen_b);
        assert_eq!(tracker.displayed_generation(), gen_a);
        assert!(
            tracker.is_settled_on(Some(peer_a), peer_a),
            "aborting ignored open must restore target to surviving displayed peer"
        );

        // 2. Stale abort_open must not clobber a newer pending navigation.
        let gen_b2 = tracker.begin_open(peer_b);
        let gen_c = tracker.begin_open(peer_c);
        tracker.abort_open(gen_b2);
        assert!(tracker.is_current(gen_c));
        assert!(!tracker.is_settled_on(Some(peer_a), peer_a));

        // 3. Deleting displayed peer A while open(C) is in-flight bumps displayed_generation so
        //    stale A callbacks fail closed, without cancelling pending open(C).
        tracker.invalidate_peer(peer_a);
        assert_ne!(tracker.displayed_generation(), gen_a);
        assert!(tracker.is_current(gen_c));

        // 4. `cancel_pending_open()` supersedes an in-flight navigation while preserving the
        //    surviving mounted chat's `displayed_generation` and `displayed_target`.
        let mut tracker2 = OpenTracker::default();
        let gen_a2 = tracker2.begin_open(peer_a);
        tracker2.commit_displayed(peer_a);
        let gen_b_pending = tracker2.begin_open(peer_b);
        assert!(tracker2.is_current(gen_b_pending));
        tracker2.cancel_pending_open();
        assert!(!tracker2.is_current(gen_b_pending));
        assert_eq!(tracker2.displayed_generation(), gen_a2);
        assert!(tracker2.is_settled_on(Some(peer_a), peer_a));
        // A subsequent deferred open that aborts still restores target to surviving peer A.
        let gen_c_deferred = tracker2.begin_open(peer_c);
        tracker2.abort_open(gen_c_deferred);
        assert_eq!(tracker2.displayed_generation(), gen_a2);
        assert!(tracker2.is_settled_on(Some(peer_a), peer_a));

        // 5. SendQueue voice commit waiters deliver Ok/Err and cancel cleanly on teardown.
        let queue = SendQueue::default();
        let (id1, mut rx1) = queue.register_voice_commit_waiter();
        let (id2, mut rx2) = queue.register_voice_commit_waiter();
        let (id3, mut rx3) = queue.register_voice_commit_waiter();
        assert_ne!(id1, id2);
        assert_ne!(id2, id3);

        queue
            .take_voice_commit_waiter(id1)
            .expect("waiter 1 registered")
            .send(Ok(()))
            .unwrap();
        assert_eq!(rx1.try_recv().unwrap(), Some(Ok(())));

        queue
            .take_voice_commit_waiter(id2)
            .expect("waiter 2 registered")
            .send(Err("storage full".into()))
            .unwrap();
        assert_eq!(rx2.try_recv().unwrap(), Some(Err("storage full".into())));

        queue.clear_on_teardown();
        assert!(
            rx3.try_recv().is_err(),
            "teardown must drop unresolved voice commit waiters"
        );
    }
}
