//! Durable outgoing messages, delivery updates and session replacement recovery.

use super::attachments::machine::{HARD_MAX_PENDING_ATTACHMENT_DELETES, enqueue_pending_delete};
use super::contact::{Contact, forget_told, keep_last};
use super::sync::{confirmed_greeting_probe_eligible, uncertain_greeting_reclaim_eligible};
use super::{
    Engine, Inner, NOT_SIGNED_IN_HERE, ProtocolRpcScope, VaultStore, origin, records, same_server,
    should_require_update_for_rpc,
};
use crate::content::{Content, Events, Kind, stamp};
use crate::state::{Delivery, MessageView, Step, Ui};
use crate::transport::Fetch;
use crate::util::{describe, now, short};
use crate::vault::{
    Awaiting, CLASSICAL_APPROVAL_NONE, CLASSICAL_APPROVAL_SERVER_PQ_DISABLED,
    CLASSICAL_APPROVAL_SIGNED_OFF, ContactState, GREETING_DELIVERY_CONFIRMED,
    GREETING_DELIVERY_UNCERTAIN, GREETING_DELIVERY_UNSENT, HistoryEntry, Outgoing, OutgoingRecord,
    PendingAttachmentDelete, SECURITY_ALERT_DOWNGRADE, SECURITY_ALERT_MANIFEST_EXPIRED,
    SECURITY_ALERT_NONE, SECURITY_ALERT_PQ_REQUIRED, SealedEvents, UPLOAD_PHASE_UPLOADING,
    UPLOAD_PHASE_WAITING, UploadMutation,
};
use bytes::Bytes;
use leptos::prelude::*;
use session::protocol::handshake_v2::{LocalHandshakeV2, SendInitialV2Request};
use session::protocol::mailbox_v2::{LocalMailboxV2, PushV2Request};
use session::{ErrorKind, PublicKey};
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Whether `history_ptr` and `verified_ptr` refer to the exact same attachment message and differ
/// solely in `history_ptr.key` (`R60-P2-6`): requires a valid 32-byte `verified_ptr.key`, exact
/// equality of all non-key metadata (`id`, `name`, `size`, `mime`, `expires`), AND (when a 32-byte
/// `expected_digest` is present) that substituting `verified_ptr.key` into `history_ptr`
/// reproduces `expected_digest`.
pub(super) fn attachment_pointer_only_key_damaged(
    history_ptr: &crate::content::AttachmentPointer,
    verified_ptr: &crate::content::AttachmentPointer,
    expected_digest: &[u8],
) -> bool {
    if verified_ptr.key.len() != session::attachment::KEY_LENGTH
        || history_ptr.id != verified_ptr.id
        || history_ptr.name != verified_ptr.name
        || history_ptr.size != verified_ptr.size
        || history_ptr.mime != verified_ptr.mime
        || history_ptr.expires != verified_ptr.expires
    {
        return false;
    }
    if expected_digest.len() == 32 {
        // R62-P3-3: Metadata equality was already verified above, so hash a `ZeroizingKind`
        // constructed directly from `verified_ptr` without ever cloning `history_ptr.key`.
        let kind = crate::vault::ZeroizingKind::new(Kind::Attachment(verified_ptr.clone()));
        return kind.as_ref().is_some_and(|k| {
            crate::vault::content_kind_digest_of(k).as_slice() == expected_digest
        });
    }
    true
}

/// Wire payload and metadata prepared under `self.inner` before releasing the mutex for `PushV2`.
struct PreparedPush {
    conversation_gen: u64,
    outgoing: Outgoing,
    session_id: Vec<u8>,
    push_req: PushV2Request,
    server: String,
    audience: String,
    retry_initial: Option<SendInitialV2Request>,
    promoted_from_unsent: bool,
    known_at_dispatch: bool,
    /// `true` iff this is the very first wire attempt for `outgoing` (`!outgoing.dispatched`
    /// before Phase 1 persisted `dispatched = true`), so any definitive refusal proves no earlier
    /// attempt could have committed on the relay.
    first_dispatch: bool,
    /// When pushing the bounded target of `flush_through_index`, fires immediately if a concurrent
    /// peer receipt or deletion durably settles `outgoing.history_index` while `PushV2` waits (`R8-9`).
    target_settled_rx: Option<futures_channel::oneshot::Receiver<()>>,
}

/// Next action prepared under `self.inner` during [`Engine::flush`] before dropping the lock.
enum NextPush {
    Done,
    FlushPendingGrant,
    NeedsNewSession,
    Push(Box<PreparedPush>),
}

/// Outcome of committing one completed outbox item under `self.inner`.
pub(super) enum CommitOutcome {
    Committed,
    Aborted,
}

/// Outcome of establishing a replacement session via lock-free `ClaimBundle` +
/// `RegisterWriteToken` + `SendInitialV2`.
pub(super) enum RekeyOutcome {
    /// Active session is now ready (either newly created or an inbound session arrived).
    Ready,
    /// Paused pending explicit user security decision (alert/approval already persisted).
    Paused,
    /// Permanently failed (`NotFound` / `InvalidKeys`): waiting outbox items marked failed.
    Failed,
    /// Contact was deleted or isolated concurrently while rekeying.
    ContactGone,
    /// Server rejected v2 protocol (`Unimplemented`); prompt user to refresh.
    UpdateRequired(String),
    /// `pagehide` / vault teardown fired while rekeying.
    Aborted,
}

/// Result of sealing one unsealed outbox item on an already-active session under `self.inner`.
pub(super) enum LocalSealOutcome {
    Ready,
    CorruptDropped {
        index: u64,
        history: Vec<(u64, HistoryEntry)>,
        attachment_id: Vec<u8>,
        unconfirmed_digest_reject: bool,
        dropped_attempt_id: Option<[u8; 16]>,
    },
}

impl<V: VaultStore> Engine<V> {
    /// Push the messages waiting for `peer`, in order, each encrypted as its turn comes, then
    /// the events to tell the peer. Returns whether any went.
    ///
    /// Serialized per peer via `peer_flush_locks` while releasing `Engine::inner` across every
    /// network RPC (`ClaimBundle`, `RegisterWriteToken`, `SendInitialV2`, `PushV2`, `push_events`)
    /// so UI operations and independent peers' flushes never stall behind slow RTTs.
    pub(super) async fn flush(&self, peer: &PublicKey) -> Result<bool, String> {
        self.flush_with_mode(peer, false).await
    }

    /// Background variant of [`Self::flush`] used by periodic `sync()` and WebSocket notification
    /// handlers so `SignInRequired` respects `declined_sign_in` and never hijacks an unrelated
    /// active `start_chat` (`R24-P2-4`).
    pub(super) async fn flush_background(&self, peer: &PublicKey) -> Result<bool, String> {
        self.flush_with_mode(peer, true).await
    }

    pub(super) async fn flush_with_mode(
        &self,
        peer: &PublicKey,
        background: bool,
    ) -> Result<bool, String> {
        Box::pin(self.flush_with_mode_inner(peer, background)).await
    }

    /// Push `peer`'s outbox only through `target_index`, stopping once `target_index` leaves
    /// `outbox` so an attachment upload can start chunk transfers immediately without waiting
    /// behind slower trailing messages (scheduling a background pass for any trailing work).
    ///
    /// If another unrestricted flusher (e.g. `Engine::send` on `wasm32`) already holds
    /// `peer_flush_lock` and durably settles `target_index` before stalling on a trailing message,
    /// the one-shot waiter registered under `self.inner` wakes immediately without blocking on
    /// `peer_flush_lock` (`R7-4`).
    pub(in crate::engine) async fn flush_through_index(
        &self,
        peer: &PublicKey,
        target_index: u64,
        background: bool,
    ) -> Result<bool, String> {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return Ok(false);
        }
        if (background && self.queue.waits_for_sign_in(peer))
            || self.queue.is_approval_backed_off(peer)
        {
            return Ok(false);
        }
        // R8-9: Register the settlement waiter under `Engine::inner` BEFORE any `take_initial_messages`
        // preflight so if another flusher establishes the session and sends `target_index` while
        // we are listing inbox initials OR waiting for `peer_flush_lock`, we wake immediately.
        let (waits, mut settled_rx) = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Ok(false);
            }
            let Some(inner) = guard.as_ref() else {
                return Ok(false);
            };
            let Some(contact) = inner.contacts.iter().find(|c| c.peer == *peer) else {
                return Ok(false);
            };
            if contact.state.request
                || contact.state.provisional
                || contact.is_new_quarantined()
                || !contact
                    .state
                    .outbox
                    .iter()
                    .any(|o| o.history_index == target_index)
            {
                return Ok(false);
            }
            let rx = self.queue.wait_outbox_index_settled(*peer, target_index);
            (contact.session.needs_new_session(), rx)
        };
        let mut pending_rx = if waits {
            // R9-1: Only cancel `take_initial_messages` at clean pre-commit suspension points
            // (`inbox_lock.lock()` and `list_initial_messages`) rather than wrapping the entire
            // future in `select(...)`, so settlement never drops an in-progress IndexedDB commit,
            // skips `pending_attachment_deletes` persistence, or skips upgrade/deferred replays.
            let mut settled_during_inbox = false;
            let _ = self
                .take_initial_messages_until_settled(&mut settled_rx, &mut settled_during_inbox)
                .await;
            if settled_during_inbox {
                None
            } else {
                Some(settled_rx)
            }
        } else {
            Some(settled_rx)
        };
        if !self.is_live(vgen) {
            return Ok(false);
        }
        let peer_lock = self.queue.peer_flush_lock(peer);
        let peer_guard = loop {
            let settled_rx = match pending_rx.take() {
                Some(rx) => rx,
                None => {
                    let guard = self.lock_inner().await;
                    if !self.is_live(vgen) {
                        return Ok(false);
                    }
                    let still_in_outbox = guard.as_ref().is_some_and(|inner| {
                        inner.contacts.iter().any(|c| {
                            c.peer == *peer
                                && !c.state.request
                                && !c.state.provisional
                                && !c.is_new_quarantined()
                                && c.state
                                    .outbox
                                    .iter()
                                    .any(|o| o.history_index == target_index)
                        })
                    });
                    if !still_in_outbox {
                        return Ok(false);
                    }
                    self.queue.wait_outbox_index_settled(*peer, target_index)
                }
            };
            let lock_fut = peer_lock.lock();
            futures_util::pin_mut!(lock_fut);
            futures_util::pin_mut!(settled_rx);
            match futures_util::future::select(lock_fut, settled_rx).await {
                futures_util::future::Either::Left((guard, _)) => break guard,
                futures_util::future::Either::Right((_, _)) => {
                    if !self.is_live(vgen) {
                        return Ok(false);
                    }
                }
            }
        };
        if !self.is_live(vgen) {
            return Ok(false);
        }
        Box::pin(self.flush_with_mode_locked(
            vgen,
            peer,
            background,
            Some(target_index),
            peer_guard,
        ))
        .await
    }

    /// Schedule a single-flight detached background flush for `peer` on `wasm32`, so one peer's
    /// stalled `PushV2` never blocks periodic sync, WebSocket notification delivery for other
    /// chats, or opening a downloaded attachment.
    #[cfg(target_arch = "wasm32")]
    pub(in crate::engine) fn schedule_peer_flush(&self, vgen: u64, peer: PublicKey) {
        if !self.is_live(vgen) || !self.queue.try_begin_bg_flush(peer) {
            return;
        }
        let Some(engine) = self.handle.upgrade() else {
            self.queue.end_bg_flush(&peer);
            return;
        };
        leptos::task::spawn_local(async move {
            let _guard = scopeguard::guard((), |()| {
                if engine.is_live(vgen) {
                    engine.queue.end_bg_flush(&peer);
                }
            });
            let mut retried_after_error = false;
            loop {
                if !engine.is_live(vgen) {
                    return;
                }
                match engine.flush_background(&peer).await {
                    Ok(true) => {
                        retried_after_error = false;
                        if engine.is_live(vgen) {
                            engine.wake();
                        }
                    }
                    Ok(false) => {
                        retried_after_error = false;
                    }
                    Err(e) => {
                        if !engine.is_live(vgen) {
                            return;
                        }
                        if !retried_after_error && engine.queue.take_bg_flush_dirty(&peer) {
                            retried_after_error = true;
                            continue;
                        }
                        engine.ui.link.set(crate::state::Link::Offline(e));
                        return;
                    }
                }
                if !engine.is_live(vgen) || !engine.queue.take_bg_flush_dirty(&peer) {
                    return;
                }
            }
        });
    }

    async fn flush_with_mode_inner(
        &self,
        peer: &PublicKey,
        background: bool,
    ) -> Result<bool, String> {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return Ok(false);
        }
        // R25-P1-1: Only background flushes short-circuit on a prior `waits_for_sign_in` flag so
        // explicit interactive sends/accepts/starts still attempt delivery (picking up a sign-in
        // from another tab), mark the head in `ui.held`, and re-open `Dialog::SignIn` on 403.
        if (background && self.queue.waits_for_sign_in(peer))
            || self.queue.is_approval_backed_off(peer)
        {
            return Ok(false);
        }
        // With messages waiting and no session to send on, the peer may have started one, e.g.
        // having deleted the chat and started it again: taken first, it is sent on, rather than
        // another started, which the peer might set aside. If taking fails, one starts.
        // Run this BEFORE acquiring `peer_flush_lock(peer)` because `take_initial_messages` can
        // invoke `upgrade_to_pq` (which acquires `peer_flush_lock`), preventing both self-deadlock
        // and cross-peer AB-BA deadlocks.
        let waits = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Ok(false);
            }
            guard.as_ref().is_some_and(|inner| {
                inner.contacts.iter().any(|contact| {
                    contact.peer == *peer
                        && contact.session.needs_new_session()
                        && !contact.state.outbox.is_empty()
                })
            })
        };
        if waits {
            let _ = self.take_initial_messages().await;
        }
        if !self.is_live(vgen) {
            return Ok(false);
        }
        // RAII `PeerFlushLock` guarantees `peer_guard` drops first, then the `Rc<Mutex<()>>`, and
        // finally removes the `Weak` entry iff `strong_count() == 0`.
        let peer_lock = self.queue.peer_flush_lock(peer);
        let peer_guard = peer_lock.lock().await;
        Box::pin(self.flush_with_mode_locked(vgen, peer, background, None, peer_guard)).await
    }

    async fn flush_with_mode_locked(
        &self,
        vgen: u64,
        peer: &PublicKey,
        background: bool,
        stop_after_index: Option<u64>,
        peer_guard: futures_util::lock::MutexGuard<'_, ()>,
    ) -> Result<bool, String> {
        if !self.is_live(vgen) {
            return Ok(false);
        }
        if (background && self.queue.waits_for_sign_in(peer))
            || self.queue.is_approval_backed_off(peer)
        {
            return Ok(false);
        }

        let mut changed = false;
        let mut result: Result<(), String> = Ok(());
        let mut needs_delete_drain = false;
        let mut observed_existing_delete = false;
        let mut signs_in_here = false;
        let mut tried_grant_flush = false;
        let mut hit_sign_in_required = false;
        let mut has_trailing_work = false;

        loop {
            if !self.is_live(vgen) {
                return Ok(false);
            }
            if hit_sign_in_required
                || (background && self.queue.waits_for_sign_in(peer))
                || self.queue.is_approval_backed_off(peer)
            {
                break;
            }

            // Phase 1 under `self.inner`: recover unsaved state / requeue / seal locally and
            // extract the exact `PushV2Request` to transmit outside the mutex.
            let next_push = {
                let mut guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    return Ok(false);
                }
                let Some(inner) = guard.as_mut() else {
                    return Ok(false);
                };
                signs_in_here = same_server(&inner.server, &origin());
                // Flush any unsaved requeued outbox records before sealing reads from IndexedDB,
                // ensuring we never encrypt stale empty-content records after a prior save failure.
                if inner.unsaved_state || inner.unsaved_outbox.iter().any(|(p, _, _)| p == peer) {
                    if let Err(e) = inner.save(&[]).await {
                        result = Err(describe(&e));
                        break;
                    }
                    if !self.is_live(vgen) {
                        return Ok(false);
                    }
                }
                // Never send or send receipts on an unaccepted request, provisional start, or
                // brand-new quarantined classical contact (`R11-P1-3`).
                if inner.contacts.iter().any(|c| {
                    c.peer == *peer
                        && (c.state.request || c.state.provisional || c.is_new_quarantined())
                }) {
                    return Ok(false);
                }
                // If a previous `PushV2` already succeeded on the relay (`relayed == true`) but
                // `commit_outbox_item` failed transiently on IndexedDB, complete the local commit
                // directly BEFORE `requeue_before_push` or another `PushV2` can run so we never
                // unseal or duplicate an already-delivered message.
                if let Some(relayed) = inner
                    .in_flight_push
                    .get(peer)
                    .copied()
                    .filter(|f| f.relayed)
                {
                    let matched_relayed =
                        inner
                            .contacts
                            .iter()
                            .find(|c| c.peer == *peer)
                            .and_then(|c| {
                                if c.state.conversation_gen != relayed.conversation_gen {
                                    return None;
                                }
                                let head = c.state.outbox.iter().find(|head| {
                                    head.history_index == relayed.history_index
                                        && head.sealed
                                        && head.clock == relayed.clock
                                })?;
                                let confirm_session = !c.session.needs_new_session()
                                    && if let Some(sid) = relayed.session_id.as_ref() {
                                        c.session.active_id() == Some(sid)
                                    } else {
                                        !c.state.needs_requeue_sealed
                                    };
                                Some((head.clone(), confirm_session))
                            });
                    if let Some((outgoing, confirm_session)) = matched_relayed {
                        match self
                            .commit_outbox_item(
                                vgen,
                                inner,
                                peer,
                                &outgoing,
                                Step::Pushed,
                                outgoing.clock,
                                confirm_session,
                                true,
                                &mut needs_delete_drain,
                            )
                            .await
                        {
                            Ok(CommitOutcome::Committed) => {
                                inner.in_flight_push.remove(peer);
                                self.clear_approval_backoff(peer);
                                self.release_if_unheld(inner, peer, outgoing.history_index);
                                changed = true;
                            }
                            Ok(CommitOutcome::Aborted) => return Ok(false),
                            Err(e) => {
                                result = Err(e);
                                break;
                            }
                        }
                    } else {
                        inner.in_flight_push.remove(peer);
                    }
                }
                match inner.requeue_before_push(peer).await {
                    Ok(Some(outcome)) => {
                        if !self.is_live(vgen) {
                            return Ok(false);
                        }
                        outcome.log_missing(&self.ui, peer);
                        self.finalize_requeue_gone(vgen, inner, peer, &outcome)
                            .await;
                        if !self.is_live(vgen) {
                            return Ok(false);
                        }
                        self.show_changes_or_new(inner, peer, &outcome.history);
                    }
                    Ok(None) => {}
                    Err(e) => {
                        result = Err(e);
                        break;
                    }
                }

                // Loop locally while sealing/recovering without network RPCs.
                let mut step = NextPush::Done;
                while let Some(contact) = inner.contact(peer)
                    && let Some(mut outgoing) = contact.state.outbox.first().cloned()
                {
                    if !self.is_live(vgen) {
                        return Ok(false);
                    }
                    if let Some(stop_idx) = stop_after_index
                        && !contact
                            .state
                            .outbox
                            .iter()
                            .any(|o| o.history_index == stop_idx)
                    {
                        step = NextPush::Done;
                        break;
                    }
                    if contact.state.request || contact.state.provisional {
                        step = NextPush::Done;
                        break;
                    }
                    // Never transmit `PushV2` while the active session's inbound write-token
                    // registration is still pending confirmation on our DO: otherwise the peer
                    // marks `known_by_peer = true`, hits `WriteTokenRejected`, and retires the
                    // session. Attempt one lock-free grant flush first, then wait if still pending.
                    if contact.session.has_pending_active_grant() {
                        step = if !tried_grant_flush {
                            NextPush::FlushPendingGrant
                        } else {
                            NextPush::Done
                        };
                        break;
                    }
                    // An attachment whose upload has not started yet (waiting for server sign-in):
                    // it and every message queued behind it wait in strict FIFO order.
                    if outgoing.awaits_upload {
                        if outgoing.non_attachment || outgoing.dispatched {
                            if outgoing.dispatched && outgoing.sealed {
                                let clear_res = inner
                                    .with_contact_tx(peer, async |inner| {
                                        let contact = inner
                                            .contact(peer)
                                            .ok_or_else(|| "no such chat".to_string())?;
                                        if let Some(head) = contact.state.outbox.first_mut() {
                                            head.awaits_upload = false;
                                        }
                                        inner.save_state().await.map_err(|e| describe(&e))
                                    })
                                    .await;
                                match clear_res {
                                    Ok(()) => {
                                        if !self.is_live(vgen) {
                                            return Ok(false);
                                        }
                                        changed = true;
                                        continue;
                                    }
                                    Err(e) => {
                                        result = Err(e);
                                        step = NextPush::Done;
                                        break;
                                    }
                                }
                            }
                            let idx = outgoing.history_index;
                            let non_att = outgoing.non_attachment;
                            let was_dispatched = outgoing.dispatched;
                            let outgoing_clock = outgoing.clock;
                            let expected_digest = outgoing.content_digest.clone();
                            let outgoing_att_id = outgoing.attachment_id.clone();
                            let retire_res = inner
                                .with_contact_tx(peer, async |inner| {
                                    let (has_remaining_at_idx, already_awaiting) = {
                                        let contact = inner
                                            .contact(peer)
                                            .ok_or_else(|| "no such chat".to_string())?;
                                        if contact.state.outbox.is_empty() {
                                            return Ok((Vec::new(), false));
                                        }
                                        contact.state.outbox.remove(0);
                                        let has_remaining = contact
                                            .state
                                            .outbox
                                            .iter()
                                            .any(|o| o.history_index == idx);
                                        let already_aw = outgoing_clock > 0
                                            && contact.state.awaiting.iter().any(|a| {
                                                a.place == outgoing_clock && a.history_index == idx
                                            });
                                        (has_remaining, already_aw)
                                    };
                                    let mut hist = Vec::new();
                                    let mut new_awaiting = None;
                                    // R56-P2-12: Preserve `OutgoingRecord` when a colliding
                                    // sibling still shares `idx` (`has_remaining_at_idx`), while
                                    // still running digest-verified `was_dispatched` history and
                                    // `Awaiting` preservation so late receipts can settle it.
                                    let outbox_deletes: Vec<(
                                        PublicKey,
                                        u64,
                                        Option<crate::vault::OutgoingRecord>,
                                    )> = if has_remaining_at_idx {
                                        Vec::new()
                                    } else {
                                        vec![(*peer, idx, None)]
                                    };
                                    // R55-P2-9 + R55-P2-10 + R56-P2-12: Use async
                                    // `entry_matches_outbox_item` so file-backed (`entry.file > 0`)
                                    // rows verify their digest before mutation; and when
                                    // `dispatched && !sealed`, preserve delivery (never mark
                                    // `Failed`) and record `Awaiting` for `outgoing_clock > 0` so
                                    // late receipts can still settle history even when another
                                    // outbox row shares `idx`.
                                    if was_dispatched || (!has_remaining_at_idx && non_att) {
                                        match inner.vault.entry(peer, idx).await {
                                            Ok(Some(entry)) => {
                                                let mut entry_guard =
                                                    crate::vault::ZeroizingHistoryEntry::new(entry);
                                                let entry_matches = match entry_guard.as_ref() {
                                                    Some(e) if non_att => inner
                                                        .entry_matches_outbox_item(
                                                            peer,
                                                            idx,
                                                            e,
                                                            &[],
                                                            false,
                                                            true,
                                                            &expected_digest,
                                                            was_dispatched,
                                                        )
                                                        .await
                                                        .map_err(|err| describe(&err))?,
                                                    Some(e) => {
                                                        inner
                                                            .entry_matches_outbox_item(
                                                                peer,
                                                                idx,
                                                                e,
                                                                &outgoing_att_id,
                                                                true,
                                                                false,
                                                                &expected_digest,
                                                                true,
                                                            )
                                                            .await
                                                            .map_err(|err| describe(&err))?
                                                            || inner
                                                                .entry_matches_outbox_item(
                                                                    peer,
                                                                    idx,
                                                                    e,
                                                                    &outgoing_att_id,
                                                                    false,
                                                                    false,
                                                                    &expected_digest,
                                                                    true,
                                                                )
                                                                .await
                                                                .map_err(|err| describe(&err))?
                                                    }
                                                    None => false,
                                                };
                                                if entry_matches
                                                    && let Some(mut taken) = entry_guard.take()
                                                {
                                                    if was_dispatched {
                                                        let was_pending =
                                                            taken.delivery() == Delivery::Pending;
                                                        if outgoing_clock > 0 {
                                                            if taken.place == 0 {
                                                                taken.place = outgoing_clock;
                                                            }
                                                            let content = taken
                                                                .content
                                                                .get_or_insert_default();
                                                            if content.clock == 0 {
                                                                content.clock = outgoing_clock;
                                                            }
                                                            if was_pending && !already_awaiting {
                                                                let attachment = matches!(
                                                                    content.kind,
                                                                    Some(Kind::Attachment(_))
                                                                );
                                                                new_awaiting = Some(Awaiting {
                                                                    place: outgoing_clock,
                                                                    history_index: idx,
                                                                    read: false,
                                                                    attachment,
                                                                    content_digest: expected_digest
                                                                        .clone(),
                                                                    entry_place: 0,
                                                                    cancelled_by_sender: false,
                                                                    delivery_unconfirmed: !outgoing
                                                                        .previously_announced,
                                                                });
                                                            }
                                                        }
                                                    } else {
                                                        taken.set_delivery(Delivery::Failed);
                                                    }
                                                    hist.push((idx, taken));
                                                }
                                            }
                                            Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {}
                                            Err(e) => return Err(describe(&e)),
                                        }
                                    }
                                    if (!hist.is_empty() || new_awaiting.is_some())
                                        && let Some(contact) = inner.contact(peer)
                                    {
                                        if !hist.is_empty() {
                                            contact.state.history_len = contact
                                                .state
                                                .history_len
                                                .max(idx.saturating_add(1));
                                        }
                                        if let Some(awaiting) = new_awaiting {
                                            contact.state.awaiting.push(awaiting);
                                            keep_last(&mut contact.state.awaiting);
                                        }
                                    }
                                    inner
                                        .save_with(&records(peer, &hist), &outbox_deletes)
                                        .await
                                        .map_err(|e| describe(&e))?;
                                    Ok((hist, has_remaining_at_idx))
                                })
                                .await;
                            match retire_res {
                                Ok((hist, has_remaining_at_idx)) => {
                                    if !self.is_live(vgen) {
                                        return Ok(false);
                                    }
                                    if !has_remaining_at_idx {
                                        self.queue.notify_outbox_index_settled(peer, idx);
                                    }
                                    self.release_if_unheld(inner, peer, idx);
                                    if !hist.is_empty() {
                                        self.show_changes(inner, peer, &hist);
                                    }
                                    changed = true;
                                    continue;
                                }
                                Err(e) => {
                                    result = Err(e);
                                    step = NextPush::Done;
                                    break;
                                }
                            }
                        }
                        let conv_gen = contact.state.conversation_gen;
                        let attempt_id_opt =
                            <[u8; 16]>::try_from(outgoing.upload_attempt_id.as_slice()).ok();
                        let mut waiting_intact = false;
                        let mut stale_pending: Option<crate::vault::PendingUpload> = None;
                        if let Some(attempt_id) = attempt_id_opt {
                            match inner.vault.upload(peer, &attempt_id).await {
                                _ if !self.is_live(vgen) => return Ok(false),
                                Ok(Some(pending))
                                    if pending.phase == UPLOAD_PHASE_WAITING
                                        && pending.conversation_gen == conv_gen
                                        && pending.history_index == outgoing.history_index =>
                                {
                                    waiting_intact = true;
                                }
                                Ok(Some(pending)) => {
                                    stale_pending = Some(pending);
                                }
                                Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {}
                                Err(e) => {
                                    result = Err(describe(&e));
                                    step = NextPush::Done;
                                    break;
                                }
                            }
                        }
                        if waiting_intact {
                            step = NextPush::Done;
                            break;
                        }
                        let stage_delete = stale_pending
                            .as_ref()
                            .is_some_and(|p| p.phase == UPLOAD_PHASE_UPLOADING);
                        match self
                            .settle_dead_undispatched_outbox_head(
                                vgen,
                                inner,
                                peer,
                                &outgoing,
                                attempt_id_opt,
                                stale_pending.as_ref(),
                                stage_delete,
                            )
                            .await
                        {
                            Ok(Some(staged)) => {
                                needs_delete_drain |= staged;
                                changed = true;
                                continue;
                            }
                            Ok(None) => return Ok(false),
                            Err(e) => {
                                result = Err(e);
                                step = NextPush::Done;
                                break;
                            }
                        }
                    }

                    let needs_new_session = contact.session.needs_new_session();
                    let pause_sealing = contact.state.quarantined
                        || contact.state.classical_approval_needed != CLASSICAL_APPROVAL_NONE
                        || contact.state.security_alert != SECURITY_ALERT_NONE;

                    // Guard undispatched attachments: settle dead/expired/deleted/corrupt uploads
                    // locally without publishing dead pointers, and pause reload-paused 0-chunk
                    // uploads until the user re-picks the file or cancels.
                    let mut first_dispatch_relay_id: Option<[u8; 16]> = None;
                    let mut first_dispatch_attempt_id: Option<[u8; 16]> = None;
                    let mut first_dispatch_needs_file = false;
                    if !outgoing.dispatched && !outgoing.non_attachment {
                        let conv_gen = contact.state.conversation_gen;
                        let relay_id_opt =
                            <[u8; 16]>::try_from(outgoing.attachment_id.as_slice()).ok();
                        let already_deleted =
                            relay_id_opt.is_some_and(|rid| contact.is_attachment_deleted(&rid));
                        let server_now = inner.client.clock().now();
                        let attempt_id_opt =
                            <[u8; 16]>::try_from(outgoing.upload_attempt_id.as_slice())
                                .ok()
                                .or_else(|| {
                                    let rid = relay_id_opt?;
                                    inner
                                        .vault
                                        .tracked_upload_checkpoints(Some(peer))
                                        .into_iter()
                                        .find(|cp| {
                                            cp.relay_id.as_slice() == rid.as_slice()
                                                && cp.conversation_gen == conv_gen
                                                && cp.history_index == outgoing.history_index
                                        })
                                        .and_then(|cp| {
                                            <[u8; 16]>::try_from(cp.attempt_id.as_slice()).ok()
                                        })
                                });
                        first_dispatch_relay_id = relay_id_opt;
                        first_dispatch_attempt_id = attempt_id_opt;

                        let expired = outgoing
                            .attachment_expires
                            .is_some_and(|exp| exp > 0 && exp <= server_now);
                        let has_blocking_delete = relay_id_opt.is_some_and(|rid| {
                            inner.state.pending_attachment_deletes.iter().any(|d| {
                                d.id.as_slice() == rid.as_slice()
                                    && (!d.only_if_incomplete || outgoing.protects_completed_blob())
                            })
                        });
                        let entry_is_gone =
                            match inner.vault.entry(peer, outgoing.history_index).await {
                                _ if !self.is_live(vgen) => return Ok(false),
                                Ok(Some(e)) if e.outgoing && e.gone => {
                                    match e.content.as_ref().and_then(|c| c.kind.as_ref()) {
                                        Some(Kind::Attachment(ptr)) => relay_id_opt
                                            .is_none_or(|rid| ptr.id.as_slice() == rid.as_slice()),
                                        _ => false,
                                    }
                                }
                                Ok(_) | Err(crate::vault::Error::Corrupt(_)) => false,
                                Err(e) => {
                                    result = Err(describe(&e));
                                    step = NextPush::Done;
                                    break;
                                }
                            };

                        let pending_lookup = if let Some(aid) = attempt_id_opt {
                            match inner.vault.upload(peer, &aid).await {
                                _ if !self.is_live(vgen) => return Ok(false),
                                Ok(opt) => Ok(opt),
                                Err(crate::vault::Error::Corrupt(_)) => Err(true),
                                Err(e) => {
                                    result = Err(describe(&e));
                                    step = NextPush::Done;
                                    break;
                                }
                            }
                        } else {
                            Ok(None)
                        };

                        if already_deleted || expired || entry_is_gone {
                            let pending_opt = pending_lookup.ok().flatten();
                            let stage_delete = !already_deleted && !expired;
                            match self
                                .settle_dead_undispatched_outbox_head(
                                    vgen,
                                    inner,
                                    peer,
                                    &outgoing,
                                    attempt_id_opt,
                                    pending_opt.as_ref(),
                                    stage_delete,
                                )
                                .await
                            {
                                Ok(Some(staged)) => {
                                    needs_delete_drain |= staged;
                                    changed = true;
                                    continue;
                                }
                                Ok(None) => return Ok(false),
                                Err(e) => {
                                    result = Err(e);
                                    step = NextPush::Done;
                                    break;
                                }
                            }
                        }

                        if has_blocking_delete {
                            // Unconfirmed pending delete (unconditional, or conditional for a
                            // `previously_announced` resend verifying whether the relay blob is
                            // complete): pause dispatch and drain deletes with backoff until relay
                            // confirmation.
                            observed_existing_delete = true;
                            step = NextPush::Done;
                            break;
                        }
                        if attempt_id_opt.is_some_and(|aid| {
                            self.uploads.has_pending_termination(&aid)
                                || self.uploads.is_cancelling(&aid)
                        }) {
                            step = NextPush::Done;
                            break;
                        }

                        match pending_lookup {
                            Err(_corrupt) => {
                                if outgoing.protects_completed_blob()
                                    && let Some(aid) = attempt_id_opt
                                {
                                    // Preserve the intact `previously_announced` resend while
                                    // checking whether the relay blob is complete via conditional
                                    // cleanup (`only_if_incomplete: true`): `PreservedComplete`
                                    // unblocks delivery, whereas `Deleted` retires the resend.
                                    let ptr_opt = match inner
                                        .vault
                                        .entry(peer, outgoing.history_index)
                                        .await
                                    {
                                        _ if !self.is_live(vgen) => return Ok(false),
                                        Ok(Some(entry)) => match entry
                                            .content
                                            .as_ref()
                                            .and_then(|c| c.kind.as_ref())
                                        {
                                            Some(Kind::Attachment(ptr))
                                                if relay_id_opt.is_none_or(|rid| {
                                                    ptr.id.as_slice() == rid.as_slice()
                                                }) && ptr.key.len()
                                                    == session::attachment::KEY_LENGTH =>
                                            {
                                                Some((ptr.id.clone(), ptr.key.clone(), ptr.expires))
                                            }
                                            _ => None,
                                        },
                                        Ok(None) | Err(crate::vault::Error::Corrupt(_)) => None,
                                        Err(e) => {
                                            result = Err(describe(&e));
                                            step = NextPush::Done;
                                            break;
                                        }
                                    };
                                    if let Some((ptr_id, ptr_key, ptr_expires)) = ptr_opt
                                        && !(ptr_expires > 0 && ptr_expires <= server_now)
                                    {
                                        let saved_pending =
                                            inner.state.pending_attachment_deletes.clone();
                                        if !crate::engine::attachments::machine::enqueue_pending_delete(
                                            &mut inner.state.pending_attachment_deletes,
                                            crate::vault::PendingAttachmentDelete {
                                                id: ptr_id,
                                                key: ptr_key,
                                                peer: peer.to_vec(),
                                                conversation_gen: conv_gen,
                                                history_index: Some(outgoing.history_index),
                                                upload_token: Vec::new(),
                                                only_if_incomplete: true,
                                                expires: ptr_expires,
                                            },
                                            server_now,
                                            crate::engine::attachments::machine::HARD_MAX_PENDING_ATTACHMENT_DELETES,
                                        ) {
                                            inner.state.pending_attachment_deletes = saved_pending;
                                            observed_existing_delete = true;
                                            step = NextPush::Done;
                                            break;
                                        }
                                        if let Err(e) = inner
                                            .commit_upload_tx(
                                                UploadMutation::Delete {
                                                    peer: *peer,
                                                    attempt_id: aid,
                                                },
                                                &[],
                                                &[],
                                            )
                                            .await
                                        {
                                            inner.state.pending_attachment_deletes = saved_pending;
                                            result = Err(describe(&e));
                                            step = NextPush::Done;
                                            break;
                                        }
                                        if !self.is_live(vgen) {
                                            return Ok(false);
                                        }
                                        self.uploads.abort_attempt(&aid);
                                        self.uploads.remove_upload_file(&aid);
                                        self.uploads.clear_paused_for_sign_in(&aid);
                                        self.reconcile_waiting_sign_in_latch(inner);
                                        self.remove_upload_view(&aid);
                                        needs_delete_drain = true;
                                        step = NextPush::Done;
                                        break;
                                    }
                                }
                                match self
                                    .settle_dead_undispatched_outbox_head(
                                        vgen,
                                        inner,
                                        peer,
                                        &outgoing,
                                        attempt_id_opt,
                                        None,
                                        true,
                                    )
                                    .await
                                {
                                    Ok(Some(staged)) => {
                                        needs_delete_drain |= staged;
                                        changed = true;
                                        continue;
                                    }
                                    Ok(None) => return Ok(false),
                                    Err(e) => {
                                        result = Err(e);
                                        step = NextPush::Done;
                                        break;
                                    }
                                }
                            }
                            Ok(Some(pending)) => {
                                let valid = pending.phase == UPLOAD_PHASE_UPLOADING
                                    && pending.conversation_gen == conv_gen
                                    && pending.relay_id.len() == 16
                                    && pending.key.len() == session::attachment::KEY_LENGTH
                                    && !pending.token.is_empty()
                                    && relay_id_opt.is_none_or(|rid| {
                                        pending.relay_id.as_slice() == rid.as_slice()
                                    });
                                if !valid {
                                    match self
                                        .settle_dead_undispatched_outbox_head(
                                            vgen,
                                            inner,
                                            peer,
                                            &outgoing,
                                            attempt_id_opt,
                                            Some(&pending),
                                            true,
                                        )
                                        .await
                                    {
                                        Ok(Some(staged)) => {
                                            needs_delete_drain |= staged;
                                            changed = true;
                                            continue;
                                        }
                                        Ok(None) => return Ok(false),
                                        Err(e) => {
                                            result = Err(e);
                                            step = NextPush::Done;
                                            break;
                                        }
                                    }
                                }
                                if pending.encrypted > pending.uploaded {
                                    // An encrypted chunk has not yet been confirmed by the relay
                                    // (e.g. crash/reload after failed terminal write): pause first
                                    // dispatch until relay reconciliation confirms or terminates it.
                                    step = NextPush::Done;
                                    break;
                                }
                                if pending.uploaded == 0
                                    && let Some(aid) = attempt_id_opt
                                {
                                    first_dispatch_needs_file = true;
                                    if !self.uploads.is_active(&aid)
                                        || !self.uploads.has_upload_file(&aid)
                                        || self.uploads.is_cancelling(&aid)
                                    {
                                        step = NextPush::Done;
                                        break;
                                    }
                                }
                            }
                            Ok(None) => {}
                        }

                        if relay_id_opt.is_some_and(|rid| self.uploads.is_delete_in_flight(&rid)) {
                            step = NextPush::Done;
                            break;
                        }
                    }
                    if !outgoing.sealed {
                        if needs_new_session {
                            // Pause sealing if waiting on explicit user action (quarantine /
                            // classical approval / security alert).
                            if pause_sealing {
                                step = NextPush::Done;
                                break;
                            }
                            step = NextPush::NeedsNewSession;
                            break;
                        }
                        // R22-P1-1: Never seal a new outbox message onto an active classical
                        // session (including a peer-confirmed classical session) while local PQ
                        // policy blocks classical transmission (e.g. `strict_pq`, live downgrade
                        // alarm, or refused `#chat=...&pq=1` pin).
                        let strict_pq = inner.client.pq_config().strict_pq;
                        let local_pq = inner.local_pq_enabled();
                        let blocked_classical = inner.contacts.iter().any(|c| {
                            c.peer == *peer
                                && c.is_classical_session()
                                && super::classical_policy_blocked(
                                    strict_pq,
                                    local_pq,
                                    c.session.peer_pq_state(),
                                )
                        });
                        if blocked_classical {
                            if strict_pq
                                && let Some(c) = inner.contact(peer)
                                && c.state.security_alert != SECURITY_ALERT_PQ_REQUIRED
                                && c.state.security_alert != SECURITY_ALERT_DOWNGRADE
                            {
                                c.state.security_alert = SECURITY_ALERT_PQ_REQUIRED;
                                if inner.save_state().await.is_err() {
                                    inner.unsaved_state = true;
                                }
                                if !self.is_live(vgen) {
                                    return Ok(false);
                                }
                                self.refresh_contacts(inner);
                            }
                            step = NextPush::Done;
                            break;
                        }
                        match inner.seal_head_on_active_session(peer).await {
                            _ if !self.is_live(vgen) => return Ok(false),
                            Ok(LocalSealOutcome::Ready) => continue,
                            Ok(LocalSealOutcome::CorruptDropped {
                                index: dropped_index,
                                history,
                                attachment_id: dropped_att_id,
                                unconfirmed_digest_reject,
                                dropped_attempt_id,
                            }) => {
                                if inner.contact(peer).is_none_or(|c| {
                                    !c.state
                                        .outbox
                                        .iter()
                                        .any(|o| o.history_index == dropped_index)
                                }) {
                                    self.queue.notify_outbox_index_settled(peer, dropped_index);
                                }
                                self.release_if_unheld(inner, peer, dropped_index);
                                let stayed_delivered = !history.is_empty()
                                    && history.iter().all(|(_, e)| {
                                        !e.gone
                                            && matches!(
                                                e.delivery(),
                                                Delivery::Sent
                                                    | Delivery::Read
                                                    | Delivery::Downloaded
                                            )
                                    });
                                if !unconfirmed_digest_reject
                                    && !outgoing.non_attachment
                                    && !stayed_delivered
                                {
                                    let attempt_opt = dropped_attempt_id.or_else(|| {
                                        <[u8; 16]>::try_from(outgoing.upload_attempt_id.as_slice())
                                            .ok()
                                    });
                                    let relay_opt = if !outgoing.protects_completed_blob() {
                                        <[u8; 16]>::try_from(dropped_att_id.as_slice()).ok()
                                    } else {
                                        None
                                    };
                                    if let Some(aid) = attempt_opt {
                                        let saved_pending =
                                            inner.state.pending_attachment_deletes.clone();
                                        match self
                                            .stage_delete_for_staged_allocation(
                                                vgen, inner, *peer, &aid,
                                            )
                                            .await
                                        {
                                            Ok((true, staged_alloc)) => {
                                                if inner.save_state().await.is_err() {
                                                    inner.state.pending_attachment_deletes =
                                                        saved_pending;
                                                    if self.is_live(vgen)
                                                        && let Some(staged) = staged_alloc
                                                    {
                                                        self.uploads.put_staged_allocation(
                                                            aid, *peer, staged,
                                                        );
                                                    }
                                                    self.uploads.set_restore_needed(true);
                                                }
                                                if !self.is_live(vgen) {
                                                    return Ok(false);
                                                }
                                                needs_delete_drain = true;
                                            }
                                            Ok((false, _)) => {}
                                            Err(_) => {
                                                inner.state.pending_attachment_deletes =
                                                    saved_pending;
                                                self.uploads.set_restore_needed(true);
                                                needs_delete_drain = true;
                                            }
                                        }
                                    }
                                    if attempt_opt.is_some() || relay_opt.is_some() {
                                        self.cleanup_aborted_upload_ram(
                                            inner,
                                            peer,
                                            attempt_opt,
                                            relay_opt,
                                        );
                                        needs_delete_drain = true;
                                    }
                                }
                                self.ui.log(format!(
                                    "Dropped corrupt pending message #{dropped_index} for {}: outbox record could not be recovered",
                                    short(peer)
                                ));
                                if !outgoing.non_attachment && !history.is_empty() {
                                    self.ui.files_revision.update(|v| {
                                        *v = v.wrapping_add(1);
                                    });
                                }
                                self.show_changes(inner, peer, &history);
                                changed = true;
                                continue;
                            }
                            Err(e) => {
                                result = Err(e);
                                step = NextPush::Done;
                                break;
                            }
                        }
                    }

                    let record = match inner.vault.outgoing(peer, outgoing.history_index).await {
                        _ if !self.is_live(vgen) => return Ok(false),
                        Ok(record) => record,
                        Err(crate::vault::Error::Corrupt(reason)) => {
                            if outgoing.dispatched && outgoing.resend_after_delete {
                                // R7-6: A dispatched sealed row marked `resend_after_delete` whose
                                // sealed vault record is corrupt/missing must restage onto the
                                // replacement chat via digest-verified `Step::Unknown` instead of
                                // parking in the retired session's `awaiting` list.
                                match self
                                    .commit_outbox_item(
                                        vgen,
                                        inner,
                                        peer,
                                        &outgoing,
                                        Step::Unknown,
                                        outgoing.clock,
                                        false,
                                        true,
                                        &mut needs_delete_drain,
                                    )
                                    .await
                                {
                                    Ok(CommitOutcome::Committed) => {
                                        self.release_if_unheld(inner, peer, outgoing.history_index);
                                        self.ui.log(format!(
                                            "Restaged corrupt dispatched outbox record #{} for {} after peer deletion ({reason})",
                                            outgoing.history_index,
                                            short(peer)
                                        ));
                                        changed = true;
                                        continue;
                                    }
                                    Ok(CommitOutcome::Aborted) => return Ok(false),
                                    Err(e) => {
                                        result = Err(e);
                                        step = NextPush::Done;
                                        break;
                                    }
                                }
                            }
                            match Box::pin(
                                inner.recover_corrupt_outbox(peer, outgoing.history_index),
                            )
                            .await
                            {
                                _ if !self.is_live(vgen) => return Ok(false),
                                Ok(CorruptOutboxRecovery::Rebuilt(_)) => {
                                    self.ui.log(format!(
                                        "Rebuilt corrupt outbox record #{} for {} ({reason})",
                                        outgoing.history_index,
                                        short(peer)
                                    ));
                                    changed = true;
                                    continue;
                                }
                                Ok(CorruptOutboxRecovery::Dropped {
                                    history,
                                    was_dispatched,
                                    unconfirmed_digest_reject,
                                    dropped_attempt_id,
                                }) => {
                                    if inner.contact(peer).is_none_or(|c| {
                                        !c.state
                                            .outbox
                                            .iter()
                                            .any(|o| o.history_index == outgoing.history_index)
                                    }) {
                                        self.queue.notify_outbox_index_settled(
                                            peer,
                                            outgoing.history_index,
                                        );
                                    }
                                    self.release_if_unheld(inner, peer, outgoing.history_index);
                                    let stayed_delivered = !history.is_empty()
                                        && history.iter().all(|(_, e)| {
                                            !e.gone
                                                && matches!(
                                                    e.delivery(),
                                                    Delivery::Sent
                                                        | Delivery::Read
                                                        | Delivery::Downloaded
                                                )
                                        });
                                    if !was_dispatched
                                        && !unconfirmed_digest_reject
                                        && !outgoing.non_attachment
                                        && !stayed_delivered
                                    {
                                        let attempt_opt = dropped_attempt_id.or_else(|| {
                                            <[u8; 16]>::try_from(
                                                outgoing.upload_attempt_id.as_slice(),
                                            )
                                            .ok()
                                        });
                                        let relay_opt = if !outgoing.protects_completed_blob() {
                                            <[u8; 16]>::try_from(outgoing.attachment_id.as_slice())
                                                .ok()
                                        } else {
                                            None
                                        };
                                        if let Some(aid) = attempt_opt {
                                            let saved_pending =
                                                inner.state.pending_attachment_deletes.clone();
                                            match self
                                                .stage_delete_for_staged_allocation(
                                                    vgen, inner, *peer, &aid,
                                                )
                                                .await
                                            {
                                                Ok((true, staged_alloc)) => {
                                                    if inner.save_state().await.is_err() {
                                                        inner.state.pending_attachment_deletes =
                                                            saved_pending;
                                                        if self.is_live(vgen)
                                                            && let Some(staged) = staged_alloc
                                                        {
                                                            self.uploads.put_staged_allocation(
                                                                aid, *peer, staged,
                                                            );
                                                        }
                                                        self.uploads.set_restore_needed(true);
                                                    }
                                                    if !self.is_live(vgen) {
                                                        return Ok(false);
                                                    }
                                                    needs_delete_drain = true;
                                                }
                                                Ok((false, _)) => {}
                                                Err(_) => {
                                                    inner.state.pending_attachment_deletes =
                                                        saved_pending;
                                                    self.uploads.set_restore_needed(true);
                                                    needs_delete_drain = true;
                                                }
                                            }
                                        }
                                        if attempt_opt.is_some() || relay_opt.is_some() {
                                            self.cleanup_aborted_upload_ram(
                                                inner,
                                                peer,
                                                attempt_opt,
                                                relay_opt,
                                            );
                                            needs_delete_drain = true;
                                        }
                                    }
                                    self.ui.log(if was_dispatched {
                                        format!(
                                            "Dropped corrupt already-dispatched outbox record #{} for {} (delivery status unknown; preserved attachment and refused to re-encrypt and duplicate: {reason})",
                                            outgoing.history_index,
                                            short(peer)
                                        )
                                    } else {
                                        format!(
                                            "Dropped corrupt outbox record #{} for {} ({reason})",
                                            outgoing.history_index,
                                            short(peer)
                                        )
                                    });
                                    if !outgoing.non_attachment && !history.is_empty() {
                                        self.ui.files_revision.update(|v| {
                                            *v = v.wrapping_add(1);
                                        });
                                    }
                                    self.show_changes(inner, peer, &history);
                                    // R16-P1-1: Settling a dispatched head unblocks deferred
                                    // `needs_requeue_sealed` before the next item seals/pushes.
                                    if was_dispatched
                                        && inner
                                            .contact(peer)
                                            .is_some_and(|c| c.state.needs_requeue_sealed)
                                    {
                                        match inner.requeue_before_push(peer).await {
                                            Ok(Some(outcome)) => {
                                                if !self.is_live(vgen) {
                                                    return Ok(false);
                                                }
                                                outcome.log_missing(&self.ui, peer);
                                                self.finalize_requeue_gone(
                                                    vgen, inner, peer, &outcome,
                                                )
                                                .await;
                                                if !self.is_live(vgen) {
                                                    return Ok(false);
                                                }
                                                self.show_changes_or_new(
                                                    inner,
                                                    peer,
                                                    &outcome.history,
                                                );
                                            }
                                            Ok(None) => {
                                                if !self.is_live(vgen) {
                                                    return Ok(false);
                                                }
                                            }
                                            Err(e) => {
                                                result = Err(e);
                                                step = NextPush::Done;
                                                break;
                                            }
                                        }
                                    }
                                    changed = true;
                                    continue;
                                }
                                Err(e) => {
                                    result = Err(e);
                                    step = NextPush::Done;
                                    break;
                                }
                            }
                        }
                        Err(e) => {
                            result = Err(describe(&e));
                            step = NextPush::Done;
                            break;
                        }
                    };

                    // If this sealed record belongs to an older session than `active_id` and has
                    // NOT been dispatched on the wire yet, requeue sealed outbox items on the
                    // current active session before transmitting. Already-dispatched records must
                    // be reconciled with the relay using their original `client_message_id` first
                    // so a reload or lost response never duplicates a delivered message.
                    let stale_session = !outgoing.dispatched
                        && !record.session_id.is_empty()
                        && inner.contact(peer).is_some_and(|c| {
                            c.session
                                .active_id()
                                .is_some_and(|id| id.as_slice() != record.session_id.as_slice())
                        });
                    if stale_session {
                        if let Some(contact) = inner.contact(peer) {
                            contact.state.needs_requeue_sealed = true;
                        }
                        match inner.requeue_before_push(peer).await {
                            Ok(Some(outcome)) => {
                                if !self.is_live(vgen) {
                                    return Ok(false);
                                }
                                outcome.log_missing(&self.ui, peer);
                                self.finalize_requeue_gone(vgen, inner, peer, &outcome)
                                    .await;
                                if !self.is_live(vgen) {
                                    return Ok(false);
                                }
                                self.show_changes_or_new(inner, peer, &outcome.history);
                            }
                            Ok(None) => {}
                            Err(e) => {
                                result = Err(e);
                                step = NextPush::Done;
                                break;
                            }
                        }
                        continue;
                    }

                    let Some(sealed_msg) = record.to_sealed() else {
                        // R8-7: Route a decodable-but-incomplete sealed record on a dispatched
                        // `resend_after_delete` row through the exact same `Step::Unknown`
                        // restaging used for vault decode errors so it isn't dropped.
                        if outgoing.dispatched && outgoing.resend_after_delete {
                            match self
                                .commit_outbox_item(
                                    vgen,
                                    inner,
                                    peer,
                                    &outgoing,
                                    Step::Unknown,
                                    outgoing.clock,
                                    false,
                                    true,
                                    &mut needs_delete_drain,
                                )
                                .await
                            {
                                Ok(CommitOutcome::Committed) => {
                                    self.release_if_unheld(inner, peer, outgoing.history_index);
                                    self.ui.log(format!(
                                        "Restaged incomplete dispatched outbox record #{} for {} after peer deletion",
                                        outgoing.history_index,
                                        short(peer)
                                    ));
                                    changed = true;
                                    continue;
                                }
                                Ok(CommitOutcome::Aborted) => return Ok(false),
                                Err(e) => {
                                    result = Err(e);
                                    step = NextPush::Done;
                                    break;
                                }
                            }
                        }
                        match inner
                            .recover_corrupt_outbox(peer, outgoing.history_index)
                            .await
                        {
                            _ if !self.is_live(vgen) => return Ok(false),
                            Ok(CorruptOutboxRecovery::Rebuilt(_)) => {
                                self.ui.log(format!(
                                    "Rebuilt incomplete sealed outbox record #{} for {}",
                                    outgoing.history_index,
                                    short(peer)
                                ));
                                changed = true;
                                continue;
                            }
                            Ok(CorruptOutboxRecovery::Dropped {
                                history,
                                was_dispatched,
                                unconfirmed_digest_reject,
                                dropped_attempt_id,
                            }) => {
                                if inner.contact(peer).is_none_or(|c| {
                                    !c.state
                                        .outbox
                                        .iter()
                                        .any(|o| o.history_index == outgoing.history_index)
                                }) {
                                    self.queue
                                        .notify_outbox_index_settled(peer, outgoing.history_index);
                                }
                                self.release_if_unheld(inner, peer, outgoing.history_index);
                                let stayed_delivered = !history.is_empty()
                                    && history.iter().all(|(_, e)| {
                                        !e.gone
                                            && matches!(
                                                e.delivery(),
                                                Delivery::Sent
                                                    | Delivery::Read
                                                    | Delivery::Downloaded
                                            )
                                    });
                                if !was_dispatched
                                    && !unconfirmed_digest_reject
                                    && !outgoing.non_attachment
                                    && !stayed_delivered
                                {
                                    let attempt_opt = dropped_attempt_id.or_else(|| {
                                        <[u8; 16]>::try_from(outgoing.upload_attempt_id.as_slice())
                                            .ok()
                                    });
                                    let relay_opt = if !outgoing.protects_completed_blob() {
                                        <[u8; 16]>::try_from(outgoing.attachment_id.as_slice()).ok()
                                    } else {
                                        None
                                    };
                                    if let Some(aid) = attempt_opt {
                                        let saved_pending =
                                            inner.state.pending_attachment_deletes.clone();
                                        match self
                                            .stage_delete_for_staged_allocation(
                                                vgen, inner, *peer, &aid,
                                            )
                                            .await
                                        {
                                            Ok((true, staged_alloc)) => {
                                                if inner.save_state().await.is_err() {
                                                    inner.state.pending_attachment_deletes =
                                                        saved_pending;
                                                    if self.is_live(vgen)
                                                        && let Some(staged) = staged_alloc
                                                    {
                                                        self.uploads.put_staged_allocation(
                                                            aid, *peer, staged,
                                                        );
                                                    }
                                                    self.uploads.set_restore_needed(true);
                                                }
                                                if !self.is_live(vgen) {
                                                    return Ok(false);
                                                }
                                                needs_delete_drain = true;
                                            }
                                            Ok((false, _)) => {}
                                            Err(_) => {
                                                inner.state.pending_attachment_deletes =
                                                    saved_pending;
                                                self.uploads.set_restore_needed(true);
                                                needs_delete_drain = true;
                                            }
                                        }
                                    }
                                    if attempt_opt.is_some() || relay_opt.is_some() {
                                        self.cleanup_aborted_upload_ram(
                                            inner,
                                            peer,
                                            attempt_opt,
                                            relay_opt,
                                        );
                                        needs_delete_drain = true;
                                    }
                                }
                                if was_dispatched {
                                    self.ui.log(format!(
                                        "Dropped incomplete already-dispatched outbox record #{} for {} (delivery status unknown; preserved attachment and refused to re-encrypt and duplicate)",
                                        outgoing.history_index,
                                        short(peer)
                                    ));
                                }
                                if !outgoing.non_attachment && !history.is_empty() {
                                    self.ui.files_revision.update(|v| {
                                        *v = v.wrapping_add(1);
                                    });
                                }
                                self.show_changes(inner, peer, &history);
                                // R16-P1-1: Settling a dispatched head unblocks deferred
                                // `needs_requeue_sealed` before the next item seals/pushes.
                                if was_dispatched
                                    && inner
                                        .contact(peer)
                                        .is_some_and(|c| c.state.needs_requeue_sealed)
                                {
                                    match inner.requeue_before_push(peer).await {
                                        Ok(Some(outcome)) => {
                                            if !self.is_live(vgen) {
                                                return Ok(false);
                                            }
                                            outcome.log_missing(&self.ui, peer);
                                            self.finalize_requeue_gone(vgen, inner, peer, &outcome)
                                                .await;
                                            if !self.is_live(vgen) {
                                                return Ok(false);
                                            }
                                            self.show_changes_or_new(inner, peer, &outcome.history);
                                        }
                                        Ok(None) => {
                                            if !self.is_live(vgen) {
                                                return Ok(false);
                                            }
                                        }
                                        Err(e) => {
                                            result = Err(e);
                                            step = NextPush::Done;
                                            break;
                                        }
                                    }
                                }
                                changed = true;
                                continue;
                            }
                            Err(e) => {
                                result = Err(e);
                                step = NextPush::Done;
                                break;
                            }
                        }
                    };

                    // Persist `Outgoing.dispatched = true` (and `GREETING_DELIVERY_UNCERTAIN` when
                    // promoted from `UNSENT`) BEFORE dropping `guard` and transmitting `PushV2` so
                    // a reload or lost response never lets `requeue_sealed` unseal and duplicate an
                    // already-dispatched message.
                    // R8-P2-2: Only promote `UNSENT -> UNCERTAIN` when this sealed record actually
                    // carries an initial for the CURRENT active session (never when retrying old
                    // ciphertext from a superseded session `S1` while `S2` is still `UNSENT`).
                    let first_dispatch = !outgoing.dispatched;
                    let first_dispatch_blocked = |inner: &Inner<V>| {
                        first_dispatch
                            && (first_dispatch_relay_id.is_some_and(|rid| {
                                inner
                                    .contacts
                                    .iter()
                                    .any(|c| c.peer == *peer && c.is_attachment_deleted(&rid))
                                    || self.uploads.is_delete_in_flight(&rid)
                                    || inner.state.pending_attachment_deletes.iter().any(|d| {
                                        d.id.as_slice() == rid.as_slice()
                                            && (!d.only_if_incomplete
                                                || outgoing.protects_completed_blob())
                                    })
                            }) || first_dispatch_attempt_id.is_some_and(|aid| {
                                self.uploads.has_pending_termination(&aid)
                                    || self.uploads.is_cancelling(&aid)
                                    || inner
                                        .vault
                                        .tracked_upload_checkpoints(Some(peer))
                                        .iter()
                                        .any(|cp| {
                                            cp.attempt_id.as_slice() == aid.as_slice()
                                                && cp.encrypted > cp.uploaded
                                        })
                            }) || (first_dispatch_needs_file
                                && first_dispatch_attempt_id.is_some_and(|aid| {
                                    !self.uploads.is_active(&aid)
                                        || !self.uploads.has_upload_file(&aid)
                                        || self.uploads.is_cancelling(&aid)
                                })))
                    };
                    if first_dispatch_blocked(inner) {
                        step = NextPush::Done;
                        break;
                    }
                    let promoted_from_unsent = !record.carried_initial.is_empty()
                        && inner.contacts.iter().any(|c| {
                            c.peer == *peer
                                && c.state.greeting_delivery == GREETING_DELIVERY_UNSENT
                                && (record.session_id.is_empty()
                                    || c.session.active_id().is_some_and(|id| {
                                        id.as_slice() == record.session_id.as_slice()
                                    }))
                        });
                    // R13-P1-2 + R14-P1-1 + R14-P1-2 + R22-P1-1: Never transmit a classical
                    // carried initial OR a message on an active classical session (including a
                    // peer-confirmed classical session with empty `carried_initial`) when current
                    // local PQ policy blocks classical sessions.
                    let carries_classical_initial = !record.carried_initial.is_empty()
                        && session::protocol::mailbox_v2::decode_carried_initial(
                            &record.carried_initial,
                        )
                        .is_some_and(|w| w.version < 2);
                    let on_active_classical_session = inner.contacts.iter().any(|c| {
                        c.peer == *peer
                            && c.is_classical_session()
                            && (record.session_id.is_empty()
                                || c.session.active_id().is_some_and(|id| {
                                    id.as_slice() == record.session_id.as_slice()
                                }))
                    });
                    if carries_classical_initial || on_active_classical_session {
                        let strict_pq = inner.client.pq_config().strict_pq;
                        let local_pq = inner.local_pq_enabled();
                        let blocked = inner.contacts.iter().any(|c| {
                            c.peer == *peer
                                && super::classical_policy_blocked(
                                    strict_pq,
                                    local_pq,
                                    c.session.peer_pq_state(),
                                )
                        });
                        if blocked {
                            // R15-P1-2: If this sealed record was ALREADY dispatched on a
                            // superseded classical session before a PQ upgrade, settle it cleanly
                            // via `Step::Unknown` instead of permanently wedging the upgraded PQ
                            // session's subsequent messages behind it.
                            let session_matches = inner.contacts.iter().any(|c| {
                                c.peer == *peer
                                    && if record.session_id.is_empty() {
                                        !c.session.security().is_some_and(|s| s.is_pq)
                                    } else {
                                        c.session.active_id().is_some_and(|id| {
                                            id.as_slice() == record.session_id.as_slice()
                                        })
                                    }
                            });
                            if outgoing.dispatched && !session_matches {
                                match self
                                    .commit_outbox_item(
                                        vgen,
                                        inner,
                                        peer,
                                        &outgoing,
                                        Step::Unknown,
                                        outgoing.clock,
                                        false,
                                        true,
                                        &mut needs_delete_drain,
                                    )
                                    .await
                                {
                                    Ok(CommitOutcome::Committed) => {
                                        self.release_if_unheld(inner, peer, outgoing.history_index);
                                        // R16-P1-1: Settling a superseded dispatched head unblocks
                                        // deferred `needs_requeue_sealed` so the next queued item
                                        // seals/pushes cleanly with `session_matches == true`.
                                        if inner
                                            .contact(peer)
                                            .is_some_and(|c| c.state.needs_requeue_sealed)
                                        {
                                            match inner.requeue_before_push(peer).await {
                                                Ok(Some(outcome)) => {
                                                    if !self.is_live(vgen) {
                                                        return Ok(false);
                                                    }
                                                    outcome.log_missing(&self.ui, peer);
                                                    self.finalize_requeue_gone(
                                                        vgen, inner, peer, &outcome,
                                                    )
                                                    .await;
                                                    if !self.is_live(vgen) {
                                                        return Ok(false);
                                                    }
                                                    self.show_changes(
                                                        inner,
                                                        peer,
                                                        &outcome.history,
                                                    );
                                                }
                                                Ok(None) => {
                                                    if !self.is_live(vgen) {
                                                        return Ok(false);
                                                    }
                                                }
                                                Err(e) => {
                                                    result = Err(e);
                                                    step = NextPush::Done;
                                                    break;
                                                }
                                            }
                                        }
                                        changed = true;
                                        continue;
                                    }
                                    Ok(CommitOutcome::Aborted) => return Ok(false),
                                    Err(e) => {
                                        result = Err(e);
                                        step = NextPush::Done;
                                        break;
                                    }
                                }
                            }
                            if strict_pq
                                && let Some(c) = inner.contact(peer)
                                && c.state.security_alert != SECURITY_ALERT_PQ_REQUIRED
                                && c.state.security_alert != SECURITY_ALERT_DOWNGRADE
                            {
                                c.state.security_alert = SECURITY_ALERT_PQ_REQUIRED;
                                if inner.save_state().await.is_err() {
                                    inner.unsaved_state = true;
                                }
                                if !self.is_live(vgen) {
                                    return Ok(false);
                                }
                                self.refresh_contacts(inner);
                            }
                            step = NextPush::Done;
                            break;
                        }
                    }
                    if first_dispatch || promoted_from_unsent {
                        let target_index = outgoing.history_index;
                        let target_clock = outgoing.clock;
                        if let Err(e) = inner
                            .with_contact_tx(peer, async |inner| {
                                if let Some(contact) = inner.contact(peer) {
                                    if let Some(head) = contact.state.outbox.first_mut()
                                        && head.history_index == target_index
                                        && head.sealed
                                        && head.clock == target_clock
                                    {
                                        head.dispatched = true;
                                    }
                                    if promoted_from_unsent
                                        && contact.state.greeting_delivery
                                            == GREETING_DELIVERY_UNSENT
                                    {
                                        contact.state.greeting_delivery =
                                            GREETING_DELIVERY_UNCERTAIN;
                                        if contact.state.greeting_sent_at == 0 {
                                            contact.state.greeting_sent_at = now();
                                        }
                                    }
                                }
                                inner.save(&[]).await.map_err(|e| describe(&e))
                            })
                            .await
                        {
                            result = Err(e);
                            step = NextPush::Done;
                            break;
                        }
                        if !self.is_live(vgen) {
                            return Ok(false);
                        }
                        if first_dispatch_blocked(inner) {
                            if let Some(contact) = inner.contact(peer) {
                                if let Some(head) = contact.state.outbox.first_mut()
                                    && head.history_index == target_index
                                    && head.clock == target_clock
                                {
                                    head.dispatched = false;
                                }
                                if promoted_from_unsent
                                    && contact.state.greeting_delivery
                                        == GREETING_DELIVERY_UNCERTAIN
                                {
                                    contact.state.greeting_delivery = GREETING_DELIVERY_UNSENT;
                                    contact.state.greeting_sent_at = 0;
                                }
                            }
                            if inner.save_state().await.is_err() {
                                inner.unsaved_state = true;
                            }
                            if !self.is_live(vgen) {
                                return Ok(false);
                            }
                            step = NextPush::Done;
                            break;
                        }
                        outgoing.dispatched = true;
                    }

                    let (conversation_gen, session_id, known_at_dispatch) = {
                        let c = inner.contacts.iter().find(|c| c.peer == *peer);
                        let conv_gen = c.map_or(0, |c| c.state.conversation_gen);
                        let sid = if !record.session_id.is_empty() {
                            record.session_id.clone()
                        } else {
                            c.and_then(|c| c.session.active_id().map(|id| id.to_vec()))
                                .unwrap_or_default()
                        };
                        let known = c.is_some_and(|c| c.session.is_known_by_peer());
                        (conv_gen, sid, known)
                    };
                    // Protect this exact in-flight outbox head from concurrent `requeue_sealed`
                    // unsealing while `PushV2` is suspended outside `self.inner` and across local
                    // `commit_outbox_item` persistence.
                    inner.in_flight_push.insert(
                        *peer,
                        super::InFlightPush {
                            conversation_gen,
                            history_index: outgoing.history_index,
                            clock: outgoing.clock,
                            session_id: <[u8; 32]>::try_from(session_id.as_slice()).ok(),
                            relayed: false,
                        },
                    );
                    let push_req = sealed_msg.push_v2_request(peer);
                    let retry_initial = (!record.carried_initial.is_empty())
                        .then(|| {
                            session::protocol::mailbox_v2::decode_carried_initial(
                                &record.carried_initial,
                            )
                            .map(|wire_initial| SendInitialV2Request {
                                recipient: Bytes::copy_from_slice(peer),
                                message: Some(wire_initial),
                            })
                        })
                        .flatten();
                    let target_settled_rx = (stop_after_index == Some(outgoing.history_index))
                        .then(|| {
                            self.queue
                                .wait_outbox_index_settled(*peer, outgoing.history_index)
                        });
                    step = NextPush::Push(Box::new(PreparedPush {
                        conversation_gen,
                        outgoing,
                        session_id,
                        push_req,
                        server: inner.server.clone(),
                        audience: inner.audience.clone(),
                        retry_initial,
                        promoted_from_unsent,
                        known_at_dispatch,
                        first_dispatch,
                        target_settled_rx,
                    }));
                    break;
                }
                // If the outbox is empty, `Events { accepted: true }` is queued (e.g. user
                // accepted a cancelled crossed-start request whose dead outbound session was
                // discarded), and no active session exists yet, establish a fresh session so the
                // acceptance immediately reaches the peer instead of stalling until the next text.
                if stop_after_index.is_none()
                    && matches!(step, NextPush::Done)
                    && let Some(contact) = inner.contact(peer)
                    && contact.state.outbox.is_empty()
                    && !contact.state.request
                    && !contact.state.quarantined
                    && contact.state.classical_approval_needed == CLASSICAL_APPROVAL_NONE
                    && contact.state.security_alert == SECURITY_ALERT_NONE
                    && contact.session.needs_new_session()
                    && contact.state.events.as_ref().is_some_and(|e| e.accepted)
                {
                    step = NextPush::NeedsNewSession;
                }
                if stop_after_index.is_some() && matches!(step, NextPush::Done) {
                    has_trailing_work = inner.contact(peer).is_some_and(|c| {
                        !c.state.outbox.is_empty()
                            || c.state.events.is_some()
                            || c.state.sealed_events.is_some()
                    });
                }
                step
            };

            if result.is_err() {
                break;
            }

            // Phase 2 outside `self.inner`: run lock-free grant flush, rekey, or `PushV2`.
            match next_push {
                NextPush::Done => break,
                NextPush::FlushPendingGrant => {
                    tried_grant_flush = true;
                    if let Err(e) = self.flush_pending_grants_for_peer(peer).await {
                        result = Err(e);
                        break;
                    }
                    continue;
                }
                NextPush::NeedsNewSession => {
                    match self.ensure_session_for_outbox(vgen, peer, background).await {
                        Ok(RekeyOutcome::Aborted) => return Ok(false),
                        Ok(RekeyOutcome::Ready) => continue,
                        Ok(RekeyOutcome::Paused) => {
                            if self.queue.waits_for_sign_in(peer) {
                                hit_sign_in_required = true;
                            }
                            break;
                        }
                        Ok(RekeyOutcome::ContactGone) => break,
                        Ok(RekeyOutcome::Failed) => {
                            needs_delete_drain = true;
                            // R8-P1-2: `fail_waiting` already failed every unsealed item in
                            // `outbox` (and is a no-op when `outbox` is empty with
                            // `events.accepted == true`). Record approval backoff and break so an
                            // empty-outbox acceptance rekey never livelocks on `NotFound`/`InvalidKeys`.
                            self.queue.record_approval_backoff(peer);
                            changed = true;
                            break;
                        }
                        Ok(RekeyOutcome::UpdateRequired(reason)) => {
                            self.require_update(reason.clone());
                            result = Err(reason);
                            break;
                        }
                        Err(e) => {
                            result = Err(e);
                            break;
                        }
                    }
                }
                NextPush::Push(prepared) => {
                    let PreparedPush {
                        conversation_gen,
                        outgoing,
                        session_id,
                        push_req,
                        server,
                        audience,
                        retry_initial,
                        promoted_from_unsent,
                        known_at_dispatch,
                        first_dispatch,
                        target_settled_rx,
                    } = *prepared;
                    let push_auth_epoch = self.startup.origin_auth_epoch();
                    let push_res_or_settled: Option<session::Result<()>> =
                        if let Some(settled_rx) = target_settled_rx {
                            let client = Fetch::client_without_refused_hook(&server);
                            let push_fut = client.push_v2(push_req);
                            futures_util::pin_mut!(push_fut);
                            futures_util::pin_mut!(settled_rx);
                            match futures_util::future::select(push_fut, settled_rx).await {
                                futures_util::future::Either::Left((res, _)) => {
                                    Some(res.map(|_| ()).map_err(session::Error::from))
                                }
                                futures_util::future::Either::Right((_, _)) => None,
                            }
                        } else {
                            Some(
                                Fetch::client_without_refused_hook(&server)
                                    .push_v2(push_req)
                                    .await
                                    .map(|_| ())
                                    .map_err(session::Error::from),
                            )
                        };
                    if !self.is_live(vgen) {
                        return Ok(false);
                    }
                    let Some(push_res) = push_res_or_settled else {
                        // R8-9: Target index was durably settled concurrently (e.g. peer `Read`
                        // receipt in `receive_mailbox` or chat delete) while our `PushV2` response
                        // was still in flight. Clean up `in_flight_push` and wake the uploader now.
                        let mut guard = self.lock_inner().await;
                        if !self.is_live(vgen) {
                            return Ok(false);
                        }
                        let Some(inner) = guard.as_mut() else {
                            return Ok(false);
                        };
                        if inner.in_flight_push.get(peer).is_some_and(|f| {
                            f.conversation_gen == conversation_gen
                                && f.history_index == outgoing.history_index
                                && f.clock == outgoing.clock
                        }) {
                            inner.in_flight_push.remove(peer);
                        }
                        let still_present = inner.contacts.iter().any(|c| {
                            c.peer == *peer
                                && c.state.conversation_gen == conversation_gen
                                && c.state
                                    .outbox
                                    .iter()
                                    .any(|o| o.history_index == outgoing.history_index)
                        });
                        if !still_present {
                            has_trailing_work = inner.contact(peer).is_some_and(|c| {
                                !c.state.outbox.is_empty()
                                    || c.state.events.is_some()
                                    || c.state.sealed_events.is_some()
                            });
                            changed = true;
                            break;
                        }
                        continue;
                    };

                    // Phase 3: Re-acquire `self.inner` and validate live generation, conversation
                    // incarnation, active session, and head index. Keep `in_flight_push` armed
                    // (marking `relayed = true`) until `commit_outbox_item` persists `Step::Pushed`
                    // so a transient storage error after relay `200 OK` never lets `requeue_sealed`
                    // unseal and duplicate the delivered message.
                    let mut guard = self.lock_inner().await;
                    if !self.is_live(vgen) {
                        return Ok(false);
                    }
                    let Some(inner) = guard.as_mut() else {
                        return Ok(false);
                    };
                    // R27-P2-1 + R27-P2-2 + R27-P2-3 + R29-P3-2: Any same-origin `PushV2` response
                    // that passed Worker auth (`Ok` or post-auth server refusal !=
                    // `SignInRequired`) proves the origin session cookie is valid, even if the
                    // contact was deleted or recreated while `PushV2` was suspended.
                    let auth_proven = signs_in_here
                        && (push_res.is_ok()
                            || push_res.as_ref().is_err_and(|e| {
                                e.is_server_refusal() && e.kind() != ErrorKind::SignInRequired
                            }));
                    if auth_proven {
                        self.on_origin_auth_proven_locked(vgen, inner);
                    }
                    if inner.contact(peer).is_none() {
                        inner.in_flight_push.remove(peer);
                        break;
                    }
                    let same_conversation = inner
                        .contacts
                        .iter()
                        .find(|c| c.peer == *peer)
                        .is_some_and(|c| c.state.conversation_gen == conversation_gen);
                    if !same_conversation {
                        // The chat was deleted and recreated while `PushV2` was suspended: stop
                        // this stale flush cleanly without touching the new conversation.
                        inner.in_flight_push.remove(peer);
                        break;
                    }
                    // On transient non-403 errors after `head.dispatched = true`, release
                    // `outgoing.history_index` from `ui.held` so it never shows a stale
                    // `"waiting for server sign-in"` / broken `"Cancel it"` button.
                    if !auth_proven
                        && push_res
                            .as_ref()
                            .is_err_and(|e| e.kind() != ErrorKind::SignInRequired)
                        && !inner.contacts.iter().any(|c| {
                            c.peer == *peer
                                && c.state.outbox.iter().any(|o| {
                                    o.history_index == outgoing.history_index && o.awaits_upload
                                })
                        })
                    {
                        self.release(peer, outgoing.history_index);
                    }
                    let session_matches = same_conversation
                        && inner
                            .contacts
                            .iter()
                            .find(|c| c.peer == *peer)
                            .is_some_and(|c| {
                                !c.session.needs_new_session()
                                    && if session_id.is_empty() {
                                        !c.state.needs_requeue_sealed
                                    } else {
                                        c.session.active_id().is_some_and(|id| {
                                            id.as_slice() == session_id.as_slice()
                                        })
                                    }
                            });
                    let will_retry_initial = session_matches
                        && matches!(&push_res, Err(e) if e.kind() == ErrorKind::WriteTokenRejected)
                        && retry_initial.is_some()
                        && inner
                            .contacts
                            .iter()
                            .find(|c| c.peer == *peer)
                            .is_some_and(|c| {
                                !c.session.is_known_by_peer()
                                    && !c.session.has_pending_active_grant()
                                    && c.state.greeting_delivery != GREETING_DELIVERY_CONFIRMED
                            });
                    // Only revert `UNCERTAIN -> UNSENT` when NOT about to transmit a `SendInitialV2`
                    // retry, and NEVER downgrade a greeting already confirmed concurrently.
                    if let Err(ref e) = push_res
                        && e.is_server_refusal()
                        && promoted_from_unsent
                        && session_matches
                        && !will_retry_initial
                    {
                        let reverted = inner.contact(peer).is_some_and(|contact| {
                            if contact.state.greeting_delivery == GREETING_DELIVERY_UNCERTAIN {
                                contact.state.greeting_delivery = GREETING_DELIVERY_UNSENT;
                                contact.state.greeting_sent_at = 0;
                                true
                            } else {
                                false
                            }
                        });
                        if reverted {
                            let _ = inner.save_state().await;
                            if !self.is_live(vgen) {
                                return Ok(false);
                            }
                        }
                    }
                    // Locate the exact in-flight row anywhere in `outbox` (a concurrent peer-delete
                    // rebuild may have spliced older unread resends ahead of this in-flight push).
                    let row_matches = same_conversation
                        && inner.contact(peer).is_some_and(|c| {
                            c.state.outbox.iter().any(|row| {
                                row.history_index == outgoing.history_index
                                    && row.sealed
                                    && row.clock == outgoing.clock
                            })
                        });
                    if !row_matches {
                        // In-flight item was already settled (e.g. via peer receipt), requeued, or
                        // cancelled while `PushV2` was suspended: continue with the current head.
                        inner.in_flight_push.remove(peer);
                        continue;
                    }
                    // If `PushV2` already succeeded on the relay, commit `Step::Pushed` even if a
                    // concurrent inbound session rotated `active_id` or set `needs_requeue_sealed`
                    // (otherwise looping to requeue would re-encrypt and duplicate a delivered
                    // message). Only clear `Outgoing.dispatched` on the VERY FIRST wire attempt
                    // (`first_dispatch == true`) after a definitive server refusal, because on a
                    // retry after a lost response/reload (`first_dispatch == false`) even
                    // `WriteTokenRejected`, `SignInRequired`, `LimitExceeded`, or `MailboxFull`
                    // run before dedup and can occur AFTER an earlier attempt committed!
                    if let Err(ref e) = push_res {
                        inner.in_flight_push.remove(peer);
                        let can_clear_dispatched = e.is_server_refusal() && first_dispatch;
                        if can_clear_dispatched {
                            let cleared = inner.contact(peer).is_some_and(|c| {
                                if let Some(row) = c.state.outbox.iter_mut().find(|row| {
                                    row.history_index == outgoing.history_index
                                        && row.sealed
                                        && row.clock == outgoing.clock
                                        && row.dispatched
                                }) {
                                    row.dispatched = false;
                                    if !session_matches {
                                        c.state.needs_requeue_sealed = true;
                                    }
                                    true
                                } else {
                                    false
                                }
                            });
                            if cleared {
                                if let Err(save_err) = inner.save_state().await {
                                    result = Err(describe(&save_err));
                                    break;
                                }
                                if !self.is_live(vgen) {
                                    return Ok(false);
                                }
                            }
                            if !session_matches {
                                continue;
                            }
                        } else if !session_matches
                            && !(e.kind() == ErrorKind::SignInRequired && signs_in_here)
                        {
                            // R7-P1-1: If a previously dispatched head (`!first_dispatch`) hits a
                            // definitive refusal (`WriteTokenRejected`, foreign `SignInRequired`,
                            // or server-refusal `LimitExceeded`) AFTER its session was already
                            // retired or replaced (`!session_matches`), settle this head as
                            // delivery-unknown (`Step::Unknown`, preserving `Awaiting` and
                            // attachments) and continue draining the remaining outbox on the
                            // current/new session without retiring any replacement session!
                            let settle_superseded_head = !first_dispatch
                                && (e.kind() == ErrorKind::WriteTokenRejected
                                    || (e.kind() == ErrorKind::SignInRequired && !signs_in_here)
                                    || (e.is_server_refusal()
                                        && e.kind() == ErrorKind::LimitExceeded));
                            if settle_superseded_head {
                                match self
                                    .commit_outbox_item(
                                        vgen,
                                        inner,
                                        peer,
                                        &outgoing,
                                        Step::Unknown,
                                        outgoing.clock,
                                        false,
                                        true,
                                        &mut needs_delete_drain,
                                    )
                                    .await
                                {
                                    Ok(CommitOutcome::Committed) => {
                                        self.release_if_unheld(inner, peer, outgoing.history_index);
                                        self.ui.log(format!(
                                            "Delivery status unknown for message #{} to {} after session replacement/revocation ({}); advancing outbox without duplicating.",
                                            outgoing.history_index,
                                            short(peer),
                                            describe(e)
                                        ));
                                        changed = true;
                                        continue;
                                    }
                                    Ok(CommitOutcome::Aborted) => return Ok(false),
                                    Err(err) => {
                                        result = Err(err);
                                        break;
                                    }
                                }
                            }
                            self.check_protocol_error(ProtocolRpcScope::CoreV2, e);
                            result = Err(describe(e));
                            break;
                        }
                    }

                    match push_res {
                        Ok(()) => {
                            self.queue.clear_peer_sign_in_wait(peer);
                            if let Some(in_flight) = inner.in_flight_push.get_mut(peer) {
                                in_flight.relayed = true;
                            }
                            match self
                                .commit_outbox_item(
                                    vgen,
                                    inner,
                                    peer,
                                    &outgoing,
                                    Step::Pushed,
                                    outgoing.clock,
                                    session_matches,
                                    true,
                                    &mut needs_delete_drain,
                                )
                                .await
                            {
                                Ok(CommitOutcome::Committed) => {
                                    inner.in_flight_push.remove(peer);
                                    self.clear_approval_backoff(peer);
                                    self.release_if_unheld(inner, peer, outgoing.history_index);
                                    changed = true;
                                }
                                Ok(CommitOutcome::Aborted) => return Ok(false),
                                Err(e) => {
                                    // M-18 + R3-P2-5: Outbox entry AND `in_flight_push` (`relayed = true`)
                                    // stay intact when reading/saving failed so the next flush
                                    // retries local commit without unsealing or re-pushing.
                                    result = Err(e);
                                    break;
                                }
                            }
                        }
                        Err(e) if e.kind() == ErrorKind::WriteTokenRejected => {
                            let known = inner
                                .contact(peer)
                                .is_some_and(|c| c.session.is_known_by_peer());
                            if known && !known_at_dispatch {
                                // Pre-approval `PushV2` raced with peer acceptance on this exact
                                // session (`is_known_by_peer` flipped true while `PushV2` was in
                                // flight): clear approval backoff and retry on the working session
                                // instead of retiring it.
                                self.clear_approval_backoff(peer);
                                continue;
                            }
                            if known {
                                // Peer previously accepted us BEFORE dispatch and has since
                                // revoked/deleted the chat.
                                if !first_dispatch {
                                    // An earlier dispatch lost its response before the token was
                                    // revoked: settle this head as delivery-unknown (preserving
                                    // attachments and allowing a late receipt to settle history)
                                    // so retiring the session NEVER reseals & duplicates it!
                                    match self
                                        .commit_outbox_item(
                                            vgen,
                                            inner,
                                            peer,
                                            &outgoing,
                                            Step::Unknown,
                                            outgoing.clock,
                                            false,
                                            true,
                                            &mut needs_delete_drain,
                                        )
                                        .await
                                    {
                                        Ok(CommitOutcome::Committed) => {
                                            self.release_if_unheld(
                                                inner,
                                                peer,
                                                outgoing.history_index,
                                            );
                                            self.ui.log(format!(
                                                "Delivery status unknown for message #{} to {} after write-token revocation; refused to re-encrypt and duplicate.",
                                                outgoing.history_index,
                                                short(peer)
                                            ));
                                            changed = true;
                                        }
                                        Ok(CommitOutcome::Aborted) => return Ok(false),
                                        Err(err) => {
                                            result = Err(err);
                                            break;
                                        }
                                    }
                                }
                                // Retire the revoked session and mark remaining undispatched
                                // sealed outbox items for requeue on the next sync.
                                if let Some(contact) = inner.contact(peer) {
                                    contact.state.needs_requeue_sealed = true;
                                    contact.session.retire();
                                }
                                let _ = inner.save_state().await;
                                if self.is_live(vgen) {
                                    self.refresh_contacts(inner);
                                }
                                break;
                            }
                            // Peer has not yet accepted our chat request:
                            // - If greeting delivery wasn't confirmed, retry idempotent
                            //   `SendInitialV2` (persisting `GREETING_DELIVERY_UNCERTAIN` first).
                            // - If greeting delivery WAS `CONFIRMED` and eligible for a post-2-
                            //   rotation SPK-eviction probe (within the 14-day window, not yet
                            //   delivery-verified, and not backed off), probe signed `GetManifest`
                            //   first; only if `manifest.generation >= target_generation + 2` AND
                            //   revalidation under `self.inner` still holds do we probe idempotent
                            //   `SendInitialV2` (`Ok(())` marks `greeting_delivery_verified = true`
                            //   via live row or 30d ACK tombstone; `StaleVersion` reclaims fresh).
                            let (can_retry_or_probe, greeting_unconfirmed, target_generation) =
                                inner
                                    .contact(peer)
                                    .map(|c| {
                                        let is_unsent =
                                            c.state.greeting_delivery == GREETING_DELIVERY_UNSENT;
                                        let is_uncertain_eligible = c.state.greeting_delivery
                                            == GREETING_DELIVERY_UNCERTAIN
                                            && uncertain_greeting_reclaim_eligible(&c.state, now());
                                        let unconfirmed = is_unsent || is_uncertain_eligible;
                                        let is_confirmed_probe = c.state.greeting_delivery
                                            == GREETING_DELIVERY_CONFIRMED
                                            && confirmed_greeting_probe_eligible(&c.state, now())
                                            && !self.queue.is_confirmed_probe_backed_off(peer);
                                        let eligible = !c.state.provisional
                                            && !c.state.request
                                            && !c.state.quarantined
                                            && !c.session.has_pending_active_grant()
                                            && (unconfirmed || is_confirmed_probe);
                                        (eligible, unconfirmed, c.state.greeting_target_generation)
                                    })
                                    .unwrap_or((false, false, 0));
                            let mut retry_failed = false;
                            let mut retry_retired_spk = false;
                            let mut stale_aborted = false;
                            // R14-P1-2: Enforce current PQ policy before standalone
                            // `SendInitialV2` fallback on `WriteTokenRejected` (matching
                            // `retry_pending_greetings`).
                            let retry_is_blocked_classical =
                                retry_initial.as_ref().is_some_and(|req| {
                                    let req_is_pq =
                                        req.message.as_ref().is_some_and(|m| m.version >= 2);
                                    let strict_pq = inner.client.pq_config().strict_pq;
                                    let local_pq = inner.local_pq_enabled();
                                    !req_is_pq
                                        && inner.contacts.iter().any(|c| {
                                            c.peer == *peer
                                                && super::classical_policy_blocked(
                                                    strict_pq,
                                                    local_pq,
                                                    c.session.peer_pq_state(),
                                                )
                                        })
                                });
                            if can_retry_or_probe && retry_is_blocked_classical {
                                if inner.client.pq_config().strict_pq
                                    && let Some(c) = inner.contact(peer)
                                    && c.state.security_alert != SECURITY_ALERT_PQ_REQUIRED
                                {
                                    c.state.security_alert = SECURITY_ALERT_PQ_REQUIRED;
                                    if inner.save_state().await.is_err() {
                                        inner.unsaved_state = true;
                                    }
                                    if !self.is_live(vgen) {
                                        return Ok(false);
                                    }
                                    self.refresh_contacts(inner);
                                }
                            } else if can_retry_or_probe && let Some(retry_req) = retry_initial {
                                let mut retry_promoted = promoted_from_unsent;
                                let mut ready_for_retry = true;
                                if greeting_unconfirmed
                                    && inner.contacts.iter().any(|c| {
                                        c.peer == *peer
                                            && c.state.greeting_delivery == GREETING_DELIVERY_UNSENT
                                    })
                                {
                                    match inner
                                        .with_contact_tx(peer, async |inner| {
                                            if let Some(contact) = inner.contact(peer) {
                                                contact.state.greeting_delivery =
                                                    GREETING_DELIVERY_UNCERTAIN;
                                                if contact.state.greeting_sent_at == 0 {
                                                    contact.state.greeting_sent_at = now();
                                                }
                                            }
                                            inner.save(&[]).await.map_err(|e| describe(&e))
                                        })
                                        .await
                                    {
                                        Ok(()) => {
                                            retry_promoted = true;
                                        }
                                        Err(save_err) => {
                                            ready_for_retry = false;
                                            retry_failed = true;
                                            result = Err(save_err);
                                        }
                                    }
                                    if !self.is_live(vgen) {
                                        return Ok(false);
                                    }
                                }
                                if ready_for_retry {
                                    let retry_is_pq =
                                        retry_req.message.as_ref().is_some_and(|m| m.version >= 2);
                                    let probe_clock = inner.client.clock().clone();
                                    drop(guard);
                                    let should_send_initial = if greeting_unconfirmed {
                                        true
                                    } else {
                                        let greeting_spk = retry_req
                                            .message
                                            .as_ref()
                                            .map(|m| m.signed_prekey.as_ref())
                                            .unwrap_or(&[]);
                                        let probe = self
                                            .probe_confirmed_greeting_spk_rotated(
                                                &server,
                                                &audience,
                                                peer,
                                                greeting_spk,
                                                target_generation,
                                                &probe_clock,
                                            )
                                            .await;
                                        if !self.is_live(vgen) {
                                            return Ok(false);
                                        }
                                        // R20-P1-7: Always persist any verified peer manifest pin
                                        // learned during the SPK-rotation probe BEFORE rechecking
                                        // classical policy or retiring/reclaiming the session so a
                                        // newer signed PQ-ON manifest is never discarded.
                                        let mut guard_check = self.lock_inner().await;
                                        if !self.is_live(vgen) {
                                            return Ok(false);
                                        }
                                        if let Some(ref probe) = probe
                                            && let Some(inner) = guard_check.as_mut()
                                            && !self
                                                .apply_verified_probe_manifest(
                                                    vgen,
                                                    inner,
                                                    peer,
                                                    conversation_gen,
                                                    probe,
                                                )
                                                .await
                                        {
                                            return Ok(false);
                                        }
                                        if !probe.is_some_and(|p| p.rotated) {
                                            drop(guard_check);
                                            self.queue.record_confirmed_probe_backoff(peer);
                                            false
                                        } else {
                                            // Revalidate contact incarnation, session identity,
                                            // peer knowledge, and grant state right before
                                            // transmitting `SendInitialV2` so a concurrent delete
                                            // or session swap during `GetManifest` never emits a
                                            // stale greeting.
                                            guard_check.as_ref().is_some_and(|inner| {
                                                let strict_pq = inner.client.pq_config().strict_pq;
                                                let local_pq = inner.local_pq_enabled();
                                                inner
                                                    .contacts
                                                    .iter()
                                                    .find(|c| c.peer == *peer)
                                                    .is_some_and(|c| {
                                                        !c.state.provisional
                                                            && !c.state.request
                                                            && !c.state.quarantined
                                                            && c.state.conversation_gen
                                                                == conversation_gen
                                                            && !c.session.needs_new_session()
                                                            && !c.session.is_known_by_peer()
                                                            && !c.session.has_pending_active_grant()
                                                            && (retry_is_pq
                                                                || !super::classical_policy_blocked(
                                                                    strict_pq,
                                                                    local_pq,
                                                                    c.session.peer_pq_state(),
                                                                ))
                                                            && (session_id.is_empty()
                                                                || c.session
                                                                    .active_id()
                                                                    .is_some_and(|id| {
                                                                        id.as_slice()
                                                                            == session_id.as_slice()
                                                                    }))
                                                            && confirmed_greeting_probe_eligible(
                                                                &c.state,
                                                                now(),
                                                            )
                                                    })
                                            })
                                        }
                                    };
                                    if !self.is_live(vgen) {
                                        return Ok(false);
                                    }
                                    let retry_auth_epoch = self.startup.origin_auth_epoch();
                                    let retry_res = if should_send_initial {
                                        Some(
                                            // R21-P2-12: Suppress global `REFUSED` sign-in hook so
                                            // a late 403 for a superseded/deleted chat never opens
                                            // `Dialog::SignIn` before validating `still_matches`.
                                            Fetch::client_without_refused_hook(&server)
                                                .send_initial_v2(retry_req)
                                                .await
                                                .map(|_| ())
                                                .map_err(session::Error::from),
                                        )
                                    } else {
                                        None
                                    };
                                    if !self.is_live(vgen) {
                                        return Ok(false);
                                    }
                                    guard = self.lock_inner().await;
                                    if !self.is_live(vgen) {
                                        return Ok(false);
                                    }
                                    let Some(inner) = guard.as_mut() else {
                                        return Ok(false);
                                    };
                                    // R28-P2-4: Any `Ok` or non-`SignInRequired` server refusal
                                    // from `SendInitialV2` proves origin auth even if the contact
                                    // was deleted or superseded while the RPC was in flight.
                                    if signs_in_here
                                        && retry_res.as_ref().is_some_and(|res| {
                                            res.is_ok()
                                                || res.as_ref().is_err_and(|e| {
                                                    e.is_server_refusal()
                                                        && e.kind() != ErrorKind::SignInRequired
                                                })
                                        })
                                    {
                                        self.on_origin_auth_proven_locked(vgen, inner);
                                    }
                                    if inner.contact(peer).is_none() {
                                        break;
                                    }
                                    // Revalidate exact conversation generation, active session, AND
                                    // `!is_known_by_peer()` so neither a recreated conversation nor
                                    // a session that received an inbound reply during the RPC can
                                    // be retired or marked `awaiting_peer_acceptance`.
                                    let still_matches = inner
                                        .contacts
                                        .iter()
                                        .find(|c| c.peer == *peer)
                                        .is_some_and(|c| {
                                            c.state.conversation_gen == conversation_gen
                                                && !c.session.needs_new_session()
                                                && !c.session.is_known_by_peer()
                                                && (session_id.is_empty()
                                                    || c.session.active_id().is_some_and(|id| {
                                                        id.as_slice() == session_id.as_slice()
                                                    }))
                                        });
                                    if !still_matches {
                                        stale_aborted = true;
                                    } else if let Some(retry_res) = retry_res {
                                        match retry_res {
                                            Ok(()) => {
                                                if let Some(contact) = inner.contact(peer) {
                                                    contact.mark_greeting_confirmed();
                                                    if !greeting_unconfirmed {
                                                        contact.state.greeting_delivery_verified =
                                                            true;
                                                    }
                                                    contact.state.awaiting_peer_acceptance = true;
                                                }
                                                let _ = inner.save_state().await;
                                                if !self.is_live(vgen) {
                                                    return Ok(false);
                                                }
                                                self.queue.record_confirmed_probe_backoff(peer);
                                            }
                                            Err(retry_err)
                                                if retry_err.is_server_refusal()
                                                    && retry_err.kind()
                                                        == ErrorKind::StaleVersion =>
                                            {
                                                // Recipient retired the SPK used by this cached
                                                // greeting within the delivery-tombstone window:
                                                // Bob never received this session or registered
                                                // its write token, so atomically clear `dispatched`
                                                // on sealed items belonging ONLY to this unreceived
                                                // session (`R8-P1-3`), retire locally, and re-claim
                                                // a fresh bundle while preserving queued messages.
                                                match inner
                                                    .retire_unreceived_session_on_stale_version(
                                                        peer,
                                                        Some(session_id.as_slice()),
                                                    )
                                                    .await
                                                {
                                                    Ok(true) => {
                                                        if !self.is_live(vgen) {
                                                            return Ok(false);
                                                        }
                                                        self.refresh_contacts(inner);
                                                        retry_failed = true;
                                                        retry_retired_spk = true;
                                                    }
                                                    Ok(false) => {
                                                        if !self.is_live(vgen) {
                                                            return Ok(false);
                                                        }
                                                        stale_aborted = true;
                                                    }
                                                    Err(err) => {
                                                        if !self.is_live(vgen) {
                                                            return Ok(false);
                                                        }
                                                        retry_failed = true;
                                                        result = Err(err);
                                                    }
                                                }
                                            }
                                            Err(retry_err) => {
                                                retry_failed = true;
                                                if !greeting_unconfirmed {
                                                    self.queue.record_confirmed_probe_backoff(peer);
                                                }
                                                if retry_err.is_server_refusal()
                                                    && greeting_unconfirmed
                                                    && retry_promoted
                                                {
                                                    // Only revert `UNCERTAIN -> UNSENT`; never
                                                    // downgrade a greeting already confirmed
                                                    // concurrently.
                                                    let reverted = inner.contact(peer).is_some_and(
                                                        |contact| {
                                                            if contact.state.greeting_delivery
                                                                == GREETING_DELIVERY_UNCERTAIN
                                                            {
                                                                contact.state.greeting_delivery =
                                                                    GREETING_DELIVERY_UNSENT;
                                                                contact.state.greeting_sent_at = 0;
                                                                true
                                                            } else {
                                                                false
                                                            }
                                                        },
                                                    );
                                                    if reverted {
                                                        let _ = inner.save_state().await;
                                                        if !self.is_live(vgen) {
                                                            return Ok(false);
                                                        }
                                                    }
                                                }
                                                if retry_err.kind() == ErrorKind::SignInRequired
                                                    && signs_in_here
                                                {
                                                    if self.startup.origin_auth_epoch()
                                                        != retry_auth_epoch
                                                    {
                                                        // R36-P3-2: Same-origin sign-in succeeded
                                                        // while this pre-cookie `SendInitialV2`
                                                        // retry was in flight; retry without
                                                        // latching waits or re-opening sign-in.
                                                        self.wake();
                                                    } else {
                                                        self.queue.mark_waits_sign_in(*peer);
                                                        hit_sign_in_required = true;
                                                        self.hold(peer, outgoing.history_index);
                                                        self.ask_sign_in_for(background);
                                                    }
                                                    self.refresh_contacts(inner);
                                                } else if retry_err.kind()
                                                    == ErrorKind::SignInRequired
                                                {
                                                    self.refresh_contacts(inner);
                                                    result = Err(NOT_SIGNED_IN_HERE.to_string());
                                                } else {
                                                    self.check_send_initial_protocol_error(
                                                        inner,
                                                        retry_is_pq,
                                                        &retry_err,
                                                    );
                                                    self.refresh_contacts(inner);
                                                    result = Err(describe(&retry_err));
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            if stale_aborted {
                                break;
                            }
                            if retry_retired_spk {
                                continue;
                            }
                            if !retry_failed
                                && let Some(inner) = guard.as_mut()
                                && inner.contact(peer).is_some()
                            {
                                let mark_awaiting = inner.contact(peer).is_some_and(|contact| {
                                    if !contact.state.awaiting_peer_acceptance {
                                        contact.state.awaiting_peer_acceptance = true;
                                        true
                                    } else {
                                        false
                                    }
                                });
                                if mark_awaiting {
                                    let _ = inner.save_state().await;
                                    if !self.is_live(vgen) {
                                        return Ok(false);
                                    }
                                }
                                let delay_ms = self.queue.record_approval_backoff(peer);
                                self.refresh_contacts(inner);
                                let label = inner
                                    .contact(peer)
                                    .map_or_else(|| short(peer), |c| c.view().label());
                                self.ui.log(format!(
                                    "Waiting for {label} to accept your chat request (retrying in {}s)…",
                                    delay_ms / 1000
                                ));
                            }
                            break;
                        }
                        // Large enough to cost the server storage, which it keeps only for those
                        // signed in to it: it waits, with those after it, until this browser is.
                        // R36-P3-2: If same-origin sign-in succeeded while this pre-cookie `PushV2`
                        // was in flight, immediately retry the flush loop instead of re-latching
                        // `waits_for_sign_in`, holding the message, or re-opening `Dialog::SignIn`.
                        Err(e) if e.kind() == ErrorKind::SignInRequired && signs_in_here => {
                            if self.startup.origin_auth_epoch() != push_auth_epoch {
                                continue;
                            }
                            self.queue.mark_waits_sign_in(*peer);
                            hit_sign_in_required = true;
                            self.hold(peer, outgoing.history_index);
                            self.ask_sign_in_for(background);
                            break;
                        }
                        // The same, but this page cannot sign in to the server: it never will go.
                        // If a prior attempt was already dispatched (response lost), settle as
                        // delivery-unknown rather than `Refused` so we never delete an attachment
                        // whose announcement the recipient may already hold!
                        Err(e) if e.kind() == ErrorKind::SignInRequired => {
                            if !inner.contacts.iter().any(|c| {
                                c.peer == *peer
                                    && c.state.outbox.iter().any(|o| {
                                        o.history_index == outgoing.history_index && o.awaits_upload
                                    })
                            }) {
                                self.release(peer, outgoing.history_index);
                            }
                            let (step, commit_clock) = if first_dispatch {
                                self.ui.notify(format!(
                                    "a message could not be sent: {NOT_SIGNED_IN_HERE}"
                                ));
                                (Step::Refused, 0)
                            } else {
                                self.ui.log(format!(
                                    "Delivery status unknown for message #{} to {} ({NOT_SIGNED_IN_HERE}); preserving attachment and awaiting receipt.",
                                    outgoing.history_index,
                                    short(peer)
                                ));
                                (Step::Unknown, outgoing.clock)
                            };
                            match self
                                .commit_outbox_item(
                                    vgen,
                                    inner,
                                    peer,
                                    &outgoing,
                                    step,
                                    commit_clock,
                                    session_matches,
                                    true,
                                    &mut needs_delete_drain,
                                )
                                .await
                            {
                                Ok(CommitOutcome::Committed) => changed = true,
                                Ok(CommitOutcome::Aborted) => return Ok(false),
                                Err(err) => {
                                    result = Err(err);
                                    break;
                                }
                            }
                        }
                        // Too large for the server: it never will go (unless an earlier attempt
                        // committed before a limit change, in which case settle as unknown).
                        Err(e) if e.is_server_refusal() && e.kind() == ErrorKind::LimitExceeded => {
                            if !inner.contacts.iter().any(|c| {
                                c.peer == *peer
                                    && c.state.outbox.iter().any(|o| {
                                        o.history_index == outgoing.history_index && o.awaits_upload
                                    })
                            }) {
                                self.release(peer, outgoing.history_index);
                            }
                            let (step, commit_clock) = if first_dispatch {
                                self.ui.notify(format!(
                                    "a message could not be sent: {}",
                                    describe(&e)
                                ));
                                (Step::Refused, 0)
                            } else {
                                self.ui.log(format!(
                                    "Delivery status unknown for message #{} to {} ({}); preserving attachment and awaiting receipt.",
                                    outgoing.history_index,
                                    short(peer),
                                    describe(&e)
                                ));
                                (Step::Unknown, outgoing.clock)
                            };
                            match self
                                .commit_outbox_item(
                                    vgen,
                                    inner,
                                    peer,
                                    &outgoing,
                                    step,
                                    commit_clock,
                                    session_matches,
                                    true,
                                    &mut needs_delete_drain,
                                )
                                .await
                            {
                                Ok(CommitOutcome::Committed) => changed = true,
                                Ok(CommitOutcome::Aborted) => return Ok(false),
                                Err(err) => {
                                    result = Err(err);
                                    break;
                                }
                            }
                        }
                        Err(e) => {
                            self.check_protocol_error(ProtocolRpcScope::CoreV2, &e);
                            result = Err(describe(&e));
                            break;
                        }
                    }
                }
            }
        }

        // Not from a page that cannot sign in to the server, which takes no push from it: each
        // try would use up a key of the ratchet.
        if stop_after_index.is_none()
            && result.is_ok()
            && signs_in_here
            && self.is_live(vgen)
            && !hit_sign_in_required
            && !(background && self.queue.waits_for_sign_in(peer))
            && !self.queue.is_approval_backed_off(peer)
        {
            match self.push_events(vgen, peer, background).await {
                Ok(told) => changed |= told,
                Err(e) => result = Err(e),
            }
        }
        // Release `peer_flush_lock` (R1) BEFORE `finish_server_deletes` so post-confirmation
        // `drop_upload_for_target` can acquire R1 cleanly without self-deadlock (Invariant B).
        drop(peer_guard);
        if self.is_live(vgen) {
            if needs_delete_drain {
                self.kick_pending_deletes(true).await;
            } else if observed_existing_delete {
                self.kick_pending_deletes(false).await;
            }
            if stop_after_index.is_some()
                && has_trailing_work
                && result.is_ok()
                && !hit_sign_in_required
                && !self.queue.waits_for_sign_in(peer)
                && !self.queue.is_approval_backed_off(peer)
            {
                #[cfg(target_arch = "wasm32")]
                self.schedule_peer_flush(vgen, *peer);
                self.wake();
            }
        }
        result.map(|()| changed)
    }

    /// Record the peer's non-`awaits_upload` outbox head in `ui.held` when signing in is
    /// required (`R25-P1-1`, `R26-P3-1`), so the UI displays `"waiting for server sign-in"` and
    /// `"Cancel it"` consistently across flush, rekey, greeting retry, and PQ upgrade paths.
    pub(super) fn hold_outbox_head_for_sign_in(&self, inner: &Inner<V>, peer: &PublicKey) {
        if let Some(head_idx) = inner
            .contacts
            .iter()
            .find(|c| c.peer == *peer)
            .and_then(|c| c.state.outbox.first())
            .filter(|o| !o.awaits_upload)
            .map(|o| o.history_index)
        {
            self.hold(peer, head_idx);
        }
    }

    /// Release all `ui.held` rows whose outbox entry is not an unstarted `awaits_upload`
    /// placeholder (`R27-P2-1`), returning whether any held row was removed so proven sign-in
    /// clears `"waiting for server sign-in"` even when a peer remains queued on approval backoff,
    /// rekey, or a transient error.
    pub(super) fn release_non_waiting_held(&self, inner: &Inner<V>) -> bool {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return false;
        }
        let mut released = false;
        self.ui.held.update(|held| {
            let before = held.len();
            held.retain(|(p, idx)| {
                inner.contacts.iter().any(|c| {
                    c.peer == *p
                        && c.state
                            .outbox
                            .iter()
                            .any(|o| o.history_index == *idx && o.awaits_upload)
                })
            });
            released = held.len() < before;
        });
        released
    }

    /// Whether any same-origin sign-in wait is currently latched across peer outboxes, prekey
    /// publishing, deletion farewells, or waiting uploads (`R29-P1-1`).
    pub(super) fn has_latched_sign_in_wait(&self) -> bool {
        self.queue.has_any_sign_in_wait()
            || self.startup.publish_waits_sign_in()
            || self.startup.farewells_wait_sign_in()
            || self.uploads.waiting_uploads_wait_sign_in()
    }

    fn on_origin_auth_proven_inner(&self, vgen: u64, wake: bool) -> bool {
        if !self.is_live(vgen) {
            return false;
        }
        self.startup.bump_origin_auth_epoch();
        let cleared_peers = self.queue.clear_all_sign_in_waits();
        let cleared_publish = self.startup.set_publish_waits_sign_in(false);
        let cleared_farewells = self.startup.set_farewells_wait_sign_in(false);
        let cleared_waiting_uploads = self.uploads.set_waiting_uploads_wait_sign_in(false);
        if cleared_waiting_uploads {
            self.uploads.reset_start_waiting_backoff();
            self.uploads.mark_start_waiting_needed();
        }
        self.startup.reset_declined();
        let cleared =
            cleared_peers || cleared_publish || cleared_farewells || cleared_waiting_uploads;
        if wake && cleared {
            self.wake();
        }
        cleared
    }

    /// Record that an authenticated same-origin RPC passed the relay's sign-in gate while `vgen`
    /// is still live (`R26-P2-1`, `R27-P2-2`, `R27-P2-3`, `R27-P3-1`, `R28-P2-2`): clears all
    /// latched origin-wide sign-in wait flags (`publish_waits_sign_in`, `farewells_wait_sign_in`,
    /// `waiting_uploads_wait_sign_in`, and all peers' `waits_for_sign_in`), resets
    /// `declined_sign_in`, schedules waiting-upload promotion if any upload waited for sign-in,
    /// and wakes `Engine::run` whenever any latched wait was actually cleared.
    pub(super) fn on_origin_auth_proven(&self, vgen: u64) -> bool {
        self.on_origin_auth_proven_inner(vgen, true)
    }

    /// Locked variant of [`Self::on_origin_auth_proven`] that also releases non-`awaits_upload`
    /// `ui.held` rows immediately under the held `Engine::inner` guard (`R27-P2-1`, `R28-P2-2`).
    pub(super) fn on_origin_auth_proven_locked(&self, vgen: u64, inner: &Inner<V>) {
        if !self.is_live(vgen) {
            return;
        }
        let cleared = self.on_origin_auth_proven(vgen);
        let released = self.release_non_waiting_held(inner);
        if released && !cleared {
            self.wake();
        }
    }

    /// Async variant of [`Self::on_origin_auth_proven`] for callers that do not currently hold any
    /// lock (acquiring `Engine::inner` only when `ui.held` is non-empty, preserving Lock DAG).
    pub(super) async fn on_origin_auth_proven_async(&self, vgen: u64) {
        self.on_origin_auth_proven_async_with_wake(vgen, true).await;
    }

    /// Like [`Self::on_origin_auth_proven_async`] without calling `self.wake()` (used inside
    /// `Engine::sync` when the current sync round is already about to drain all unblocked work).
    pub(super) async fn on_origin_auth_proven_async_no_wake(&self, vgen: u64) {
        self.on_origin_auth_proven_async_with_wake(vgen, false)
            .await;
    }

    async fn on_origin_auth_proven_async_with_wake(&self, vgen: u64, wake: bool) {
        if !self.is_live(vgen) {
            return;
        }
        let cleared = self.on_origin_auth_proven_inner(vgen, wake);
        if self.ui.held.with_untracked(|held| !held.is_empty()) {
            let guard = self.lock_inner().await;
            if self.is_live(vgen)
                && let Some(inner) = guard.as_ref()
            {
                let released = self.release_non_waiting_held(inner);
                if wake && released && !cleared {
                    self.wake();
                }
            }
        }
    }

    /// Abort any active task and drop in-memory upload/preview/stream caches for a retired
    /// attachment upload attempt.
    pub(super) fn cleanup_aborted_upload_ram(
        &self,
        inner: &Inner<impl VaultStore>,
        peer: &PublicKey,
        attempt_id: Option<[u8; 16]>,
        relay_id: Option<[u8; 16]>,
    ) {
        if let Some(aid) = attempt_id {
            self.uploads.abort_attempt(&aid);
            self.uploads.remove_upload_file(&aid);
            self.uploads.clear_paused_for_sign_in(&aid);
            // R9-9: Do NOT take/drop `staged_allocations` here; callers that roll back a failed
            // delete/forget transaction restore `staged_allocations` for later retry (and
            // `restore_uploads_from_vault` sweeps any orphaned staged allocations safely).
            self.remove_upload_view(&aid);
            self.reconcile_waiting_sign_in_latch(inner);
        }
        if let Some(rid) = relay_id {
            self.uploads.abort_relay_id(&rid);
            self.uploads.remove_preview_files_for_relay_id(peer, &rid);
            self.media.remove_attachment_chunks(peer, &rid);
        }
    }

    /// Atomically settle an undispatched attachment outbox head that is dead (deleted, expired,
    /// corrupt, or orphaned): removes pos 0, deletes `OutgoingRecord` if no sibling shares
    /// `history_index`, marks `HistoryEntry` `Failed` + `gone = true` when matching, deletes any
    /// `PendingUpload` atomically in the same transaction, and optionally stages an unconditional
    /// `PendingAttachmentDelete` when relay cleanup is required.
    ///
    /// Returns `Ok(Some(staged_delete))`, `Ok(None)` if vault locked, or `Err(msg)` on transient
    /// storage failure.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn settle_dead_undispatched_outbox_head(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        outgoing: &Outgoing,
        attempt_id: Option<[u8; 16]>,
        pending: Option<&crate::vault::PendingUpload>,
        stage_relay_delete: bool,
    ) -> Result<Option<bool>, String> {
        let idx = outgoing.history_index;
        let conv_gen = inner
            .contacts
            .iter()
            .find(|c| c.peer == *peer)
            .map_or(0, |c| c.state.conversation_gen);
        let server_now = inner.client.clock().now();

        let mut entry_opt = match inner.vault.entry(peer, idx).await {
            _ if !self.is_live(vgen) => return Ok(None),
            Ok(entry) => entry.map(crate::vault::ZeroizingHistoryEntry::new),
            Err(crate::vault::Error::Corrupt(_)) => None,
            Err(e) => return Err(describe(&e)),
        };

        // Recover relay_id / key / token / expires from pending, entry, or unsealed OutgoingRecord.
        let mut relay_id = <[u8; 16]>::try_from(outgoing.attachment_id.as_slice())
            .ok()
            .or_else(|| pending.and_then(|p| <[u8; 16]>::try_from(p.relay_id.as_slice()).ok()));
        let mut key: Vec<u8> = pending
            .filter(|p| p.key.len() == session::attachment::KEY_LENGTH)
            .map(|p| p.key.clone())
            .unwrap_or_default();
        let upload_token: Vec<u8> = pending
            .filter(|p| p.phase == UPLOAD_PHASE_UPLOADING)
            .map(|p| p.token.clone())
            .unwrap_or_default();
        let mut expires = outgoing
            .attachment_expires
            .unwrap_or_else(|| pending.map_or(0, |p| p.expires));

        if let Some(entry) = entry_opt.as_ref().and_then(|g| g.as_ref())
            && entry.outgoing
            && let Some(Kind::Attachment(ptr)) =
                entry.content.as_ref().and_then(|c| c.kind.as_ref())
        {
            if relay_id.is_none() {
                relay_id = <[u8; 16]>::try_from(ptr.id.as_slice()).ok();
            }
            if key.len() != session::attachment::KEY_LENGTH
                && ptr.key.len() == session::attachment::KEY_LENGTH
                && relay_id.is_some_and(|rid| ptr.id.as_slice() == rid.as_slice())
            {
                key = ptr.key.clone();
            }
            if expires == 0 {
                expires = ptr.expires;
            }
        }
        if stage_relay_delete
            && key.len() != session::attachment::KEY_LENGTH
            && !outgoing.sealed
            && let Ok(rec) = inner.vault.outgoing(peer, idx).await
        {
            let kind = crate::vault::ZeroizingKind::from_bytes(&rec.content);
            if let Some(Kind::Attachment(ptr)) = kind.as_ref().and_then(|k| k.as_ref()) {
                if relay_id.is_none() {
                    relay_id = <[u8; 16]>::try_from(ptr.id.as_slice()).ok();
                }
                if ptr.key.len() == session::attachment::KEY_LENGTH
                    && relay_id.is_some_and(|rid| ptr.id.as_slice() == rid.as_slice())
                {
                    key = ptr.key.clone();
                }
            }
        }
        if !self.is_live(vgen) {
            return Ok(None);
        }

        let entry_matches = match entry_opt.as_ref().and_then(|g| g.as_ref()) {
            Some(entry) => inner
                .entry_matches_outbox_item(
                    peer,
                    idx,
                    entry,
                    &outgoing.attachment_id,
                    outgoing.awaits_upload,
                    outgoing.non_attachment,
                    &outgoing.content_digest,
                    false,
                )
                .await
                .map_err(|e| describe(&e))?,
            None => false,
        };
        if !self.is_live(vgen) {
            return Ok(None);
        }

        let defer_gone_until_relay_confirm =
            stage_relay_delete && outgoing.protects_completed_blob();
        let mut persisted: Vec<(u64, HistoryEntry)> = Vec::new();
        let mut mark_ui_gone = false;
        if defer_gone_until_relay_confirm {
            // Preserve `entry.gone == false` until conditional relay cleanup confirms `Deleted`,
            // while restoring `Delivery::Sent` and `prior_place` if `previously_announced` (or
            // marking `Failed` if only `blob_may_be_announced` from an unconfirmed push) so
            // abandoning this resend never leaves a permanent `Pending` spinner on `PreservedComplete`.
            if entry_matches && let Some(mut entry) = entry_opt.as_mut().and_then(|g| g.take()) {
                let mut changed = false;
                if entry.delivery() == Delivery::Pending {
                    if outgoing.previously_announced {
                        entry.set_delivery(Delivery::Sent);
                    } else {
                        entry.set_delivery(Delivery::Failed);
                    }
                    changed = true;
                }
                if outgoing.previously_announced && entry.place == 0 && outgoing.prior_place > 0 {
                    entry.place = outgoing.prior_place;
                    changed = true;
                }
                if changed {
                    persisted.push((idx, entry));
                }
            }
        } else {
            if entry_matches && let Some(mut entry) = entry_opt.as_mut().and_then(|g| g.take()) {
                if !matches!(
                    entry.delivery(),
                    Delivery::Sent | Delivery::Read | Delivery::Downloaded
                ) {
                    if outgoing.previously_announced {
                        entry.set_delivery(Delivery::Sent);
                    } else {
                        entry.set_delivery(Delivery::Failed);
                    }
                }
                if outgoing.previously_announced && entry.place == 0 && outgoing.prior_place > 0 {
                    entry.place = outgoing.prior_place;
                }
                entry.gone = true;
                mark_ui_gone = true;
                persisted.push((idx, entry));
            } else if entry_opt.is_none() {
                let mut tombstone = inner
                    .build_failed_tombstone_entry(
                        peer,
                        idx,
                        outgoing.sealed,
                        outgoing.awaits_upload,
                        outgoing.non_attachment,
                        &outgoing.attachment_id,
                        &outgoing.content_digest,
                        outgoing.previously_announced,
                        outgoing.prior_place,
                    )
                    .await
                    .map_err(|e| describe(&e))?;
                if !self.is_live(vgen) {
                    return Ok(None);
                }
                tombstone.gone = true;
                mark_ui_gone = true;
                persisted.push((idx, tombstone));
            }
        }

        let (staged_delete, has_remaining_at_idx) = inner
            .with_contact_tx(peer, async |inner| {
                let contact = inner
                    .contact(peer)
                    .ok_or_else(|| "no such chat".to_string())?;
                if !contact.state.outbox.is_empty() && contact.state.outbox[0].history_index == idx
                {
                    contact.state.outbox.remove(0);
                }
                let has_remaining_at_idx =
                    contact.state.outbox.iter().any(|o| o.history_index == idx);
                if !persisted.is_empty() {
                    contact.state.history_len =
                        contact.state.history_len.max(idx.saturating_add(1));
                }
                let already_deleted =
                    relay_id.is_some_and(|rid| contact.is_attachment_deleted(&rid));
                let saved_deletes = inner.state.pending_attachment_deletes.clone();
                let mut did_stage = false;
                let mut staged_alloc_for_rollback: Option<session::attachment::Upload> = None;
                if let Some(aid) = attempt_id {
                    match self
                        .stage_delete_for_staged_allocation(vgen, inner, *peer, &aid)
                        .await
                    {
                        Ok((did_enqueue, taken)) => {
                            did_stage |= did_enqueue;
                            staged_alloc_for_rollback = taken;
                        }
                        Err(msg) => {
                            inner.state.pending_attachment_deletes = saved_deletes;
                            return Err(msg);
                        }
                    }
                }
                if stage_relay_delete
                    && !already_deleted
                    && !(expires > 0 && expires <= server_now)
                    && let Some(rid) = relay_id
                    && (key.len() == session::attachment::KEY_LENGTH || !upload_token.is_empty())
                {
                    if !enqueue_pending_delete(
                        &mut inner.state.pending_attachment_deletes,
                        PendingAttachmentDelete {
                            id: rid.to_vec(),
                            key: key.clone(),
                            peer: peer.to_vec(),
                            conversation_gen: conv_gen,
                            history_index: Some(idx),
                            upload_token: upload_token.clone(),
                            only_if_incomplete: outgoing.protects_completed_blob(),
                            expires,
                        },
                        server_now,
                        HARD_MAX_PENDING_ATTACHMENT_DELETES,
                    ) {
                        inner.state.pending_attachment_deletes = saved_deletes;
                        if self.is_live(vgen)
                            && let (Some(aid), Some(staged)) =
                                (attempt_id, staged_alloc_for_rollback)
                        {
                            self.uploads.put_staged_allocation(aid, *peer, staged);
                        }
                        return Err(
                            "too many pending attachment deletions; reconnect to sync and retry."
                                .into(),
                        );
                    }
                    did_stage = true;
                }
                let outbox_deletes: Vec<(PublicKey, u64, Option<OutgoingRecord>)> =
                    if has_remaining_at_idx {
                        Vec::new()
                    } else {
                        vec![(*peer, idx, None)]
                    };
                let upload_mut = match attempt_id {
                    Some(aid) => UploadMutation::Delete {
                        peer: *peer,
                        attempt_id: aid,
                    },
                    None => UploadMutation::None,
                };
                if let Err(e) = inner
                    .commit_upload_tx(upload_mut, &records(peer, &persisted), &outbox_deletes)
                    .await
                {
                    inner.state.pending_attachment_deletes = saved_deletes;
                    if self.is_live(vgen)
                        && let (Some(aid), Some(staged)) = (attempt_id, staged_alloc_for_rollback)
                    {
                        self.uploads.put_staged_allocation(aid, *peer, staged);
                    }
                    return Err(describe(&e));
                }
                Ok((did_stage, has_remaining_at_idx))
            })
            .await?;

        if !self.is_live(vgen) {
            return Ok(None);
        }
        if !has_remaining_at_idx {
            self.queue.notify_outbox_index_settled(peer, idx);
        }
        self.cleanup_aborted_upload_ram(inner, peer, attempt_id, relay_id);
        self.release_if_unheld(inner, peer, idx);
        if mark_ui_gone {
            self.ui.gone.update(|gone| {
                gone.insert((*peer, idx));
            });
        }
        if mark_ui_gone || !persisted.is_empty() {
            self.ui.files_revision.update(|v| {
                *v = v.wrapping_add(1);
            });
        }
        self.show_changes(inner, peer, &persisted);
        Ok(Some(staged_delete))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn commit_outbox_item(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        outgoing: &Outgoing,
        step: Step,
        clock: u64,
        confirm_session: bool,
        allow_resend_after_delete: bool,
        needs_delete_drain: &mut bool,
    ) -> Result<CommitOutcome, String> {
        let index = outgoing.history_index;
        let (
            conv_gen,
            live_previously_announced,
            live_blob_may_be_announced,
            live_resend_after_delete,
            live_prior_place,
        ) = inner.contacts.iter().find(|c| c.peer == *peer).map_or(
            (
                0,
                outgoing.previously_announced,
                outgoing.protects_completed_blob(),
                outgoing.resend_after_delete,
                outgoing.prior_place,
            ),
            |c| {
                let live = c
                    .state
                    .outbox
                    .iter()
                    .find(|o| {
                        o.history_index == index
                            && o.sealed == outgoing.sealed
                            && o.clock == outgoing.clock
                    })
                    .or_else(|| c.state.outbox.iter().find(|o| o.history_index == index));
                let prev =
                    outgoing.previously_announced || live.is_some_and(|o| o.previously_announced);
                let may_ann = outgoing.protects_completed_blob()
                    || live.is_some_and(Outgoing::protects_completed_blob);
                let resend_del =
                    outgoing.resend_after_delete || live.is_some_and(|o| o.resend_after_delete);
                let prior = live
                    .map(|o| o.prior_place)
                    .filter(|&p| p > 0)
                    .unwrap_or(outgoing.prior_place);
                (c.state.conversation_gen, prev, may_ann, resend_del, prior)
            },
        );
        let server_now = inner.client.clock().now();
        let mut entry_opt = match inner.vault.entry(peer, index).await {
            _ if !self.is_live(vgen) => return Ok(CommitOutcome::Aborted),
            Err(crate::vault::Error::Corrupt(reason)) => {
                self.ui.log(format!(
                    "History entry #{index} for {} is corrupt ({reason}); settling outbox head without updating history",
                    short(peer)
                ));
                None
            }
            // M-18: Do NOT delete the outbox entry when reading its history entry fails transiently!
            Err(e) => return Err(describe(&e)),
            Ok(entry) => entry.map(crate::vault::ZeroizingHistoryEntry::new),
        };
        let expected_att_id = (!outgoing.awaits_upload && !outgoing.non_attachment)
            .then(|| <[u8; 16]>::try_from(outgoing.attachment_id.as_slice()).ok())
            .flatten();
        let mut entries = vec![];
        let mut new_awaiting = None;
        let mut entry_matches = match entry_opt.as_ref().and_then(|g| g.as_ref()) {
            Some(entry) => {
                let matched = inner
                    .entry_matches_outbox_item(
                        peer,
                        index,
                        entry,
                        &outgoing.attachment_id,
                        outgoing.awaits_upload,
                        outgoing.non_attachment,
                        &outgoing.content_digest,
                        true,
                    )
                    .await
                    .map_err(|e| describe(&e))?;
                if !self.is_live(vgen) {
                    return Ok(CommitOutcome::Aborted);
                }
                matched
            }
            None => false,
        };
        if !entry_matches
            && step == Step::Refused
            && let Some(entry) = entry_opt.as_mut().and_then(|g| g.as_mut())
        {
            entry_matches = inner
                .try_heal_damaged_pending_attachment_key(
                    peer,
                    index,
                    outgoing.sealed,
                    outgoing.awaits_upload,
                    outgoing.non_attachment,
                    &outgoing.attachment_id,
                    &outgoing.content_digest,
                    entry,
                )
                .await
                .map_err(|e| describe(&e))?;
            if !self.is_live(vgen) {
                return Ok(CommitOutcome::Aborted);
            }
        }
        let mut entry_stayed_delivered = live_previously_announced;
        let mut refused_pointer_key: Option<([u8; 16], zeroize::Zeroizing<Vec<u8>>, u64)> = None;
        struct ResendAfterDeletePlan {
            target_idx: u64,
            outgoing: Outgoing,
            record_bytes: zeroize::Zeroizing<Vec<u8>>,
        }
        let mut resend_after_delete_plan: Option<ResendAfterDeletePlan> = None;
        if entry_matches && let Some(mut entry) = entry_opt.as_mut().and_then(|g| g.take()) {
            if step == Step::Refused {
                inner
                    .heal_missing_attachment_key_from_outgoing(
                        peer,
                        index,
                        outgoing.sealed,
                        outgoing.awaits_upload,
                        &outgoing.attachment_id,
                        &outgoing.content_digest,
                        &mut entry,
                    )
                    .await
                    .map_err(|e| describe(&e))?;
                if !self.is_live(vgen) {
                    return Ok(CommitOutcome::Aborted);
                }
            }
            let was_pending = entry.delivery() == Delivery::Pending;
            if matches!(step, Step::Pushed | Step::Unknown) && live_resend_after_delete {
                // Peer deleted the chat while this dispatched row was in flight (`R6-1`):
                // re-queue it onto the replacement chat in place unless already Read/Downloaded,
                // deleted, expired, or unreadable, and never add dead-session rows to `awaiting`.
                let mut resend_marked_gone = false;
                if allow_resend_after_delete
                    && !entry.gone
                    && !matches!(entry.delivery(), Delivery::Read | Delivery::Downloaded)
                {
                    let loaded_content = match inner.vault.content(peer, index, &entry).await {
                        _ if !self.is_live(vgen) => return Ok(CommitOutcome::Aborted),
                        Ok(content) => content.map(crate::vault::ZeroizingKind::new),
                        Err(crate::vault::Error::Corrupt(_)) => None,
                        Err(e) => return Err(describe(&e)),
                    };
                    if let Some(kind) = loaded_content.as_ref().and_then(|k| k.as_ref()) {
                        let bytes = zeroize::Zeroizing::new(kind.to_bytes());
                        let digest_ok = outgoing.content_digest.len() != 32
                            || crate::vault::content_kind_digest(&bytes)
                                == outgoing.content_digest.as_slice();
                        if digest_ok {
                            let (can_resend_kind, att_id, is_non_att, att_exp) = match kind {
                                Kind::Attachment(ptr) => {
                                    if let Ok(rid) = <[u8; 16]>::try_from(ptr.id.as_slice()) {
                                        let exp = match outgoing.attachment_expires {
                                            Some(e) if e > 0 && ptr.expires == 0 => e,
                                            Some(e) if e > 0 && ptr.expires > 0 => {
                                                e.min(ptr.expires)
                                            }
                                            _ => ptr.expires,
                                        };
                                        let expired = exp > 0 && exp <= server_now;
                                        let deleted_att = inner
                                            .contacts
                                            .iter()
                                            .find(|c| c.peer == *peer)
                                            .is_some_and(|c| c.is_attachment_deleted(&rid));
                                        if expired || deleted_att {
                                            resend_marked_gone = true;
                                            (false, None, false, None)
                                        } else {
                                            (true, Some(rid.to_vec()), false, Some(exp))
                                        }
                                    } else {
                                        (false, None, false, None)
                                    }
                                }
                                _ => (true, None, true, None),
                            };
                            if can_resend_kind {
                                let other_outbox_at_index =
                                    inner.contacts.iter().find(|c| c.peer == *peer).is_some_and(
                                        |c| {
                                            let matching_pos = c
                                                .state
                                                .outbox
                                                .iter()
                                                .position(|o| {
                                                    o.history_index == index
                                                        && o.sealed == outgoing.sealed
                                                        && o.clock == outgoing.clock
                                                })
                                                .or_else(|| {
                                                    c.state
                                                        .outbox
                                                        .iter()
                                                        .position(|o| o.history_index == index)
                                                });
                                            c.state.outbox.iter().enumerate().any(|(i, o)| {
                                                Some(i) != matching_pos && o.history_index == index
                                            })
                                        },
                                    );
                                let target_idx_opt = if other_outbox_at_index {
                                    let mut next_free = inner
                                        .contacts
                                        .iter()
                                        .find(|c| c.peer == *peer)
                                        .map_or(0, |c| {
                                            let mut m = c
                                                .state
                                                .history_len
                                                .max(inner.history_scan_bound(peer));
                                            for o in &c.state.outbox {
                                                m = m.max(o.history_index.saturating_add(1));
                                            }
                                            for a in &c.state.awaiting {
                                                m = m.max(a.history_index.saturating_add(1));
                                            }
                                            m
                                        });
                                    if next_free == u64::MAX {
                                        None
                                    } else {
                                        next_free = next_free.max(index.saturating_add(1));
                                        (next_free != u64::MAX).then_some(next_free)
                                    }
                                } else {
                                    Some(index)
                                };
                                if let Some(target_idx) = target_idx_opt {
                                    let upload_attempt_id =
                                        if !outgoing.upload_attempt_id.is_empty() {
                                            outgoing.upload_attempt_id.clone()
                                        } else if !is_non_att
                                            && let Some(rid) = att_id.as_ref()
                                            && rid.len() == 16
                                        {
                                            inner
                                                .vault
                                                .tracked_upload_checkpoints(Some(peer))
                                                .into_iter()
                                                .find(|cp| {
                                                    cp.conversation_gen == conv_gen
                                                        && cp.relay_id.as_slice() == rid.as_slice()
                                                })
                                                .map(|cp| cp.attempt_id)
                                                .unwrap_or_default()
                                        } else {
                                            Vec::new()
                                        };
                                    let prior_place = if target_idx != index {
                                        0
                                    } else if live_prior_place > 0 {
                                        live_prior_place
                                    } else if entry.place > 0 {
                                        entry.place
                                    } else {
                                        clock
                                    };
                                    if target_idx != index {
                                        if entry.file > 0 {
                                            let mut loaded = loaded_content;
                                            if let Some(full_kind) =
                                                loaded.as_mut().and_then(|k| k.take())
                                            {
                                                let cclock =
                                                    entry.content.as_ref().map_or(0, |c| c.clock);
                                                entry.content = Some(Content {
                                                    clock: cclock,
                                                    kind: Some(full_kind),
                                                    events: None,
                                                });
                                                entry.file = 0;
                                            }
                                        }
                                        entry.set_delivery(Delivery::Pending);
                                        entry.place = 0;
                                        entries.push((target_idx, entry.clone()));
                                    } else {
                                        if entry.place == 0 && clock > 0 {
                                            entry.content.get_or_insert_default().clock = clock;
                                        }
                                        entry.set_delivery(Delivery::Pending);
                                        entry.place = 0;
                                        entries.push((index, entry.clone()));
                                    }
                                    resend_after_delete_plan = Some(ResendAfterDeletePlan {
                                        target_idx,
                                        outgoing: Outgoing {
                                            history_index: target_idx,
                                            content_digest: outgoing.content_digest.clone(),
                                            attachment_id: att_id.unwrap_or_default(),
                                            non_attachment: is_non_att,
                                            attachment_expires: att_exp,
                                            upload_attempt_id,
                                            previously_announced: live_previously_announced
                                                || step == Step::Pushed,
                                            prior_place,
                                            blob_may_be_announced: true,
                                            ..Default::default()
                                        },
                                        record_bytes: bytes,
                                    });
                                }
                            }
                        }
                    }
                }
                if resend_after_delete_plan.is_none() {
                    if resend_marked_gone {
                        entry.gone = true;
                    }
                    if !matches!(entry.delivery(), Delivery::Read | Delivery::Downloaded) {
                        if step == Step::Pushed || live_previously_announced {
                            entry.set_delivery(Delivery::Sent);
                            if entry.place == 0 {
                                entry.place = if live_prior_place > 0 {
                                    live_prior_place
                                } else {
                                    clock
                                };
                            }
                        } else {
                            entry.set_delivery(Delivery::Failed);
                        }
                    }
                    entries.push((index, entry));
                }
            } else {
                if matches!(step, Step::Refused | Step::Unknown) && live_previously_announced {
                    if was_pending {
                        entry.set_delivery(Delivery::Sent);
                    }
                    // R7-7: Always restore the pre-resend display position (`prior_place`) when
                    // abandoning a previously announced resend (even on `Step::Unknown` with a
                    // positive retry clock), recording `entry.place` on `Awaiting.entry_place`
                    // below so late receipts for the retry clock still match!
                    if entry.place == 0 && live_prior_place > 0 {
                        entry.place = live_prior_place;
                    }
                } else {
                    entry.set_delivery(entry.delivery().after(step));
                }
                if step == Step::Refused {
                    if !entry.gone
                        && matches!(
                            entry.delivery(),
                            Delivery::Sent | Delivery::Read | Delivery::Downloaded
                        )
                    {
                        entry_stayed_delivered = true;
                    } else if !entry.gone
                        && let Some(Kind::Attachment(ptr)) =
                            entry.content.as_ref().and_then(|c| c.kind.as_ref())
                        && let Ok(rid) = <[u8; 16]>::try_from(ptr.id.as_slice())
                        && expected_att_id.is_none_or(|want| want == rid)
                    {
                        refused_pointer_key =
                            Some((rid, zeroize::Zeroizing::new(ptr.key.clone()), ptr.expires));
                    }
                }
                // Pushed (or delivery-unknown after a prior wire dispatch): record its clock and
                // await a peer receipt so history settles if the peer receives/reads it.
                if step == Step::Pushed || (step == Step::Unknown && clock > 0) {
                    if entry.place == 0 {
                        entry.place = clock;
                    }
                    let content = entry.content.get_or_insert_default();
                    if content.clock == 0 {
                        content.clock = clock;
                    }
                    if step == Step::Pushed || was_pending {
                        let attachment = matches!(content.kind, Some(Kind::Attachment(_)));
                        let entry_place = if entry.place > 0 && entry.place != clock {
                            entry.place
                        } else {
                            0
                        };
                        new_awaiting = Some(Awaiting {
                            place: clock,
                            history_index: index,
                            read: false,
                            attachment,
                            content_digest: outgoing.content_digest.clone(),
                            entry_place,
                            cancelled_by_sender: !allow_resend_after_delete,
                            delivery_unconfirmed: step == Step::Unknown
                                && !live_previously_announced
                                && entry.delivery() == Delivery::Pending,
                        });
                    }
                }
                entries.push((index, entry));
            }
        } else if step == Step::Refused && entry_opt.is_none() {
            let tombstone = inner
                .build_failed_tombstone_entry(
                    peer,
                    index,
                    outgoing.sealed,
                    outgoing.awaits_upload,
                    outgoing.non_attachment,
                    &outgoing.attachment_id,
                    &outgoing.content_digest,
                    live_previously_announced,
                    live_prior_place,
                )
                .await
                .map_err(|e| describe(&e))?;
            if !self.is_live(vgen) {
                return Ok(CommitOutcome::Aborted);
            }
            if let Some(Kind::Attachment(ptr)) =
                tombstone.content.as_ref().and_then(|c| c.kind.as_ref())
                && let Ok(rid) = <[u8; 16]>::try_from(ptr.id.as_slice())
                && expected_att_id.is_none_or(|want| want == rid)
            {
                refused_pointer_key =
                    Some((rid, zeroize::Zeroizing::new(ptr.key.clone()), ptr.expires));
            }
            entries.push((index, tombstone));
        }

        // On `Step::Refused` (which only fires when `first_dispatch == true`, i.e., peer never
        // received this pointer), pre-read any active `PendingUpload` so we delete it and stage an
        // unconditional `PendingAttachmentDelete` in ONE atomic vault transaction.
        let mut refused_attempt_id: Option<[u8; 16]> = None;
        let mut refused_pending: Option<crate::vault::PendingUpload> = None;
        if step == Step::Refused
            && !entry_stayed_delivered
            && !outgoing.awaits_upload
            && !outgoing.non_attachment
        {
            let aid_opt = <[u8; 16]>::try_from(outgoing.upload_attempt_id.as_slice())
                .ok()
                .or_else(|| {
                    let rid =
                        expected_att_id.or(refused_pointer_key.as_ref().map(|(r, _, _)| *r))?;
                    inner
                        .vault
                        .tracked_upload_checkpoints(Some(peer))
                        .into_iter()
                        .find(|cp| {
                            cp.relay_id.as_slice() == rid.as_slice()
                                && cp.conversation_gen == conv_gen
                                && cp.history_index == index
                        })
                        .and_then(|cp| <[u8; 16]>::try_from(cp.attempt_id.as_slice()).ok())
                });
            if let Some(aid) = aid_opt {
                match inner.vault.upload(peer, &aid).await {
                    _ if !self.is_live(vgen) => return Ok(CommitOutcome::Aborted),
                    Ok(Some(pending)) => {
                        refused_attempt_id = Some(aid);
                        refused_pending = Some(pending);
                    }
                    Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {
                        refused_attempt_id = Some(aid);
                    }
                    Err(e) => return Err(describe(&e)),
                }
            }
        }

        let snapshot = inner.contact(peer).map(|c| c.snapshot());
        let saved_pending_deletes = if step == Step::Refused {
            Some(inner.state.pending_attachment_deletes.clone())
        } else {
            None
        };
        let mut has_remaining_outbox_at_index = false;
        let mut already_deleted = false;
        let mut refused_relay_id: Option<[u8; 16]> = None;
        let mut staged_delete = false;

        if let Some(contact) = inner.contact(peer) {
            if let Some(pos) = contact
                .state
                .outbox
                .iter()
                .position(|o| {
                    o.history_index == index
                        && o.sealed == outgoing.sealed
                        && o.clock == outgoing.clock
                })
                .or_else(|| {
                    contact
                        .state
                        .outbox
                        .iter()
                        .position(|o| o.history_index == index)
                })
            {
                if let Some(ref plan) = resend_after_delete_plan {
                    contact.state.outbox[pos] = plan.outgoing.clone();
                } else {
                    contact.state.outbox.remove(pos);
                }
            } else if let Some(ref plan) = resend_after_delete_plan {
                contact.state.outbox.push(plan.outgoing.clone());
            }
            has_remaining_outbox_at_index = contact
                .state
                .outbox
                .iter()
                .any(|o| o.history_index == index);
            if let Some(max_idx) = entries.iter().map(|(i, _)| *i).max() {
                contact.state.history_len =
                    contact.state.history_len.max(max_idx.saturating_add(1));
            }
            if step == Step::Pushed && confirm_session && !live_resend_after_delete {
                contact.mark_greeting_confirmed();
                contact.state.awaiting_peer_acceptance = false;
            }
            if !allow_resend_after_delete {
                // R8-1: Explicit sender cancellation (`cancel_held`) marks every awaiting row for
                // this index as receipt-only so a subsequent peer chat deletion never resends it.
                for a in &mut contact.state.awaiting {
                    if a.history_index == index {
                        a.cancelled_by_sender = true;
                    }
                }
            }
            if let Some(awaiting) = new_awaiting {
                contact.state.awaiting.push(awaiting);
                keep_last(&mut contact.state.awaiting);
            }
            if step == Step::Refused && !entry_stayed_delivered && !outgoing.non_attachment {
                refused_relay_id = expected_att_id
                    .or_else(|| {
                        refused_pending
                            .as_ref()
                            .and_then(|p| <[u8; 16]>::try_from(p.relay_id.as_slice()).ok())
                    })
                    .or_else(|| refused_pointer_key.as_ref().map(|(r, _, _)| *r));
                already_deleted =
                    refused_relay_id.is_some_and(|rid| contact.is_attachment_deleted(&rid));
            }
        }

        if step == Step::Refused
            && !entry_stayed_delivered
            && !outgoing.awaits_upload
            && !outgoing.non_attachment
            && !already_deleted
            && (!live_blob_may_be_announced || refused_pending.is_some())
            && let Some(rid) = refused_relay_id
        {
            let key = refused_pending
                .as_ref()
                .filter(|p| p.key.len() == session::attachment::KEY_LENGTH)
                .map(|p| p.key.clone())
                .or_else(|| {
                    refused_pointer_key
                        .as_ref()
                        .filter(|(_, k, _)| k.len() == session::attachment::KEY_LENGTH)
                        .map(|(_, k, _)| k.to_vec())
                })
                .unwrap_or_default();
            let upload_token = refused_pending
                .as_ref()
                .filter(|p| p.phase == UPLOAD_PHASE_UPLOADING)
                .map(|p| p.token.clone())
                .unwrap_or_default();
            let expires = outgoing.attachment_expires.unwrap_or_else(|| {
                refused_pending.as_ref().map_or_else(
                    || refused_pointer_key.as_ref().map_or(0, |(_, _, e)| *e),
                    |p| p.expires,
                )
            });
            if !(expires > 0 && expires <= server_now)
                && (key.len() == session::attachment::KEY_LENGTH || !upload_token.is_empty())
            {
                if !enqueue_pending_delete(
                    &mut inner.state.pending_attachment_deletes,
                    PendingAttachmentDelete {
                        id: rid.to_vec(),
                        key,
                        peer: peer.to_vec(),
                        conversation_gen: conv_gen,
                        history_index: Some(index),
                        upload_token,
                        only_if_incomplete: live_blob_may_be_announced,
                        expires,
                    },
                    server_now,
                    HARD_MAX_PENDING_ATTACHMENT_DELETES,
                ) {
                    if let Some(prev) = saved_pending_deletes {
                        inner.state.pending_attachment_deletes = prev;
                    }
                    if let Some(snapshot) = snapshot {
                        inner.roll_back(peer, snapshot)?;
                    }
                    return Err(
                        "too many pending attachment deletions; reconnect to sync and retry."
                            .into(),
                    );
                }
                staged_delete = true;
            }
        }

        let outbox_updates: Vec<(PublicKey, u64, Option<OutgoingRecord>)> =
            if let Some(mut plan) = resend_after_delete_plan {
                let mut updates = vec![(
                    *peer,
                    plan.target_idx,
                    Some(OutgoingRecord::unsealed(std::mem::take(
                        &mut *plan.record_bytes,
                    ))),
                )];
                if plan.target_idx != index && !has_remaining_outbox_at_index {
                    updates.push((*peer, index, None));
                }
                updates
            } else if has_remaining_outbox_at_index {
                Vec::new()
            } else {
                vec![(*peer, index, None)]
            };
        let upload_mut = match refused_attempt_id {
            Some(aid) => UploadMutation::Delete {
                peer: *peer,
                attempt_id: aid,
            },
            None => UploadMutation::None,
        };
        if let Err(e) = inner
            .commit_upload_tx(upload_mut, &records(peer, &entries), &outbox_updates)
            .await
        {
            if let Some(prev) = saved_pending_deletes {
                inner.state.pending_attachment_deletes = prev;
            }
            if let Some(snapshot) = snapshot {
                inner.roll_back(peer, snapshot)?;
            }
            if !self.is_live(vgen) {
                return Ok(CommitOutcome::Aborted);
            }
            return Err(describe(&e));
        }
        if !self.is_live(vgen) {
            return Ok(CommitOutcome::Aborted);
        }
        if !has_remaining_outbox_at_index {
            self.queue.notify_outbox_index_settled(peer, index);
        }
        let gone_indices: Vec<u64> = entries
            .iter()
            .filter_map(|(idx, e)| e.gone.then_some(*idx))
            .collect();
        if !gone_indices.is_empty() {
            self.ui.gone.update(|gone| {
                for &idx in &gone_indices {
                    gone.insert((*peer, idx));
                }
            });
        }
        let has_attachment_change = entries.iter().any(|(_, e)| {
            e.gone
                || matches!(
                    e.content.as_ref().and_then(|c| c.kind.as_ref()),
                    Some(Kind::Attachment(_))
                )
        });
        if !gone_indices.is_empty() || has_attachment_change {
            self.ui.files_revision.update(|v| {
                *v = v.wrapping_add(1);
            });
        }
        self.show_changes(inner, peer, &entries);
        if step == Step::Pushed {
            self.refresh_contacts(inner);
        }
        if step == Step::Refused && !entry_stayed_delivered && !outgoing.non_attachment {
            if !live_blob_may_be_announced {
                self.cleanup_aborted_upload_ram(inner, peer, refused_attempt_id, refused_relay_id);
            } else if refused_attempt_id.is_some() {
                self.cleanup_aborted_upload_ram(inner, peer, refused_attempt_id, None);
            }
            if staged_delete {
                *needs_delete_drain = true;
            }
        }
        Ok(CommitOutcome::Committed)
    }

    pub(super) async fn handle_rekey_session_error(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        clock: &session::ServerClock,
        error: session::Error,
        background: bool,
    ) -> Result<RekeyOutcome, String> {
        let kind = error.kind();
        if matches!(kind, ErrorKind::NotFound | ErrorKind::InvalidKeys) {
            let outcome = inner.fail_waiting(peer, describe(&error)).await?;
            if !self.is_live(vgen) {
                return Ok(RekeyOutcome::Aborted);
            }
            for idx in &outcome.released_indices {
                self.release_if_unheld(inner, peer, *idx);
                if inner
                    .contact(peer)
                    .is_none_or(|c| !c.state.outbox.iter().any(|o| o.history_index == *idx))
                {
                    self.queue.notify_outbox_index_settled(peer, *idx);
                }
            }
            let mut needs_delete_wake = outcome.staged_deletes;
            for aid in &outcome.aborted_attempts {
                let saved_pending = inner.state.pending_attachment_deletes.clone();
                let (staged_enqueued, staged_alloc) = match self
                    .stage_delete_for_staged_allocation(vgen, inner, *peer, aid)
                    .await
                {
                    Ok(res) => res,
                    Err(_) => {
                        inner.state.pending_attachment_deletes = saved_pending;
                        self.uploads.set_restore_needed(true);
                        needs_delete_wake = true;
                        continue;
                    }
                };
                let forget_res = if staged_enqueued {
                    inner
                        .commit_upload_tx(
                            UploadMutation::Delete {
                                peer: *peer,
                                attempt_id: *aid,
                            },
                            &[],
                            &[],
                        )
                        .await
                } else {
                    inner.vault.forget_upload(peer, aid).await
                };
                if forget_res.is_err() {
                    inner.state.pending_attachment_deletes = saved_pending;
                    if self.is_live(vgen)
                        && let Some(staged) = staged_alloc
                    {
                        self.uploads.put_staged_allocation(*aid, *peer, staged);
                    }
                    self.uploads.set_restore_needed(true);
                } else if staged_enqueued {
                    needs_delete_wake = true;
                }
                if !self.is_live(vgen) {
                    return Ok(RekeyOutcome::Aborted);
                }
                self.cleanup_aborted_upload_ram(inner, peer, Some(*aid), None);
            }
            for rid in &outcome.cleared_relay_ids {
                self.cleanup_aborted_upload_ram(inner, peer, None, Some(*rid));
            }
            if needs_delete_wake {
                self.wake();
            }
            if !outcome.released_indices.is_empty() {
                self.ui.files_revision.update(|v| {
                    *v = v.wrapping_add(1);
                });
                self.ui
                    .notify(format!("messages could not be sent: {}", outcome.reason));
            } else {
                self.ui.log(format!(
                    "could not establish a new session with {}: {}",
                    short(peer),
                    outcome.reason
                ));
            }
            if self.ui.open.get_untracked() == Some(*peer) {
                self.show_history(inner, peer).await;
            }
            return Ok(RekeyOutcome::Failed);
        }
        if should_require_update_for_rpc(ProtocolRpcScope::CoreV2, &error) {
            return Ok(RekeyOutcome::UpdateRequired(describe(&error)));
        }
        // R22-P2-7 + R25-P1-1: Handle `SignInRequired` ONLY after `ensure_session_for_outbox`
        // verified the live `conversation_gen` so a late 403 for a deleted/replaced chat never
        // opens sign-in, and mark any non-`awaits_upload` outbox head in `ui.held`.
        if kind == ErrorKind::SignInRequired {
            if same_server(&inner.server, &origin()) {
                self.queue.mark_waits_sign_in(*peer);
                self.hold_outbox_head_for_sign_in(inner, peer);
                self.ask_sign_in_for(background);
                self.refresh_contacts(inner);
                return Ok(RekeyOutcome::Paused);
            }
            return Err(describe(&error));
        }
        let paused = match kind {
            ErrorKind::ClassicalApprovalRequired => {
                let server_disabled = error.is_server_pq_disabled_approval();
                if server_disabled {
                    inner.set_server_pq(crate::state::ServerPqStatus::Disabled);
                    if self.is_live(vgen) {
                        self.ui.me.set(Some(inner.me()));
                    }
                }
                if let Some(contact) = inner.contact(peer) {
                    if matches!(
                        contact.state.security_alert,
                        SECURITY_ALERT_PQ_REQUIRED | SECURITY_ALERT_MANIFEST_EXPIRED
                    ) {
                        contact.state.security_alert = SECURITY_ALERT_NONE;
                    }
                    // R19-P1-1 + R20-P1-1 + R20-P1-4: Persist verified signed PQ-OFF manifest pin
                    // via `commit_signed_pq_off_manifest` (enforcing pre-manifest PQ pins and
                    // monotonic rollback rejection) so legitimate signed PQ-OFF peers reach
                    // explicit `"Allow classical"` approval while violations fail closed.
                    let mut downgraded = false;
                    if !server_disabled
                        && !contact.state.quarantined
                        && !contact.session.peer_pq_state().downgrade_detected
                        && contact.state.security_alert != SECURITY_ALERT_DOWNGRADE
                        && let Some((seq, digest)) = error.signed_pq_off_manifest()
                    {
                        let ppq = contact.session.peer_pq_state_mut();
                        if ppq.commit_signed_pq_off_manifest(seq, digest).is_ok() {
                            ppq.clear_classical_exception();
                        } else {
                            contact.record_policy_error(ErrorKind::DowngradeDetected);
                            downgraded = true;
                        }
                    }
                    if !downgraded {
                        contact.state.classical_approval_needed = if server_disabled {
                            CLASSICAL_APPROVAL_SERVER_PQ_DISABLED
                        } else {
                            CLASSICAL_APPROVAL_SIGNED_OFF
                        };
                    }
                }
                true
            }
            ErrorKind::DowngradeDetected => {
                if let Some(contact) = inner.contact(peer) {
                    // R19-P1-2: Route through `record_policy_error` so pre-downgrade classical
                    // exceptions and stale prompts are cleared atomically with the downgrade flag.
                    contact.record_policy_error(ErrorKind::DowngradeDetected);
                }
                true
            }
            ErrorKind::PeerManifestExpired => {
                if let Some(contact) = inner.contact(peer) {
                    contact.state.security_alert = SECURITY_ALERT_MANIFEST_EXPIRED;
                }
                true
            }
            ErrorKind::PqRequired => {
                if let Some(contact) = inner.contact(peer) {
                    contact.state.security_alert = SECURITY_ALERT_PQ_REQUIRED;
                }
                true
            }
            _ => false,
        };
        if paused {
            inner.save_state().await.map_err(|e| describe(&e))?;
            if !self.is_live(vgen) {
                return Ok(RekeyOutcome::Aborted);
            }
            self.refresh_contacts(inner);
            return Ok(RekeyOutcome::Paused);
        }
        if kind == ErrorKind::ClockSkew {
            self.warn_clock_skew(clock.offset_ms());
            return Err(super::CLOCK_SKEW_MESSAGE.to_string());
        }
        Err(describe(&error))
    }

    /// Establish a replacement session for `peer` under `peer_flush_locks`, releasing
    /// `Engine::inner` across `ClaimBundle`, `RegisterWriteToken`, and `SendInitialV2`.
    ///
    /// If an inbound session arrives from `peer` while `ClaimBundle` is suspended, the stale
    /// claimed bundle is discarded cleanly without corrupting the inbound ratchet!
    pub(super) async fn ensure_session_for_outbox(
        &self,
        vgen: u64,
        peer: &PublicKey,
        background: bool,
    ) -> Result<RekeyOutcome, String> {
        const MAX_CONFIG_RETRIES: usize = 2;
        let mut attempt = 0usize;
        let mut retried_claim_after_auth = false;

        let (server, expected_conversation_gen, new_session_id, outgoing_req) = loop {
            if !self.is_live(vgen) {
                return Ok(RekeyOutcome::Aborted);
            }
            // Snapshot immutable inputs under `self.inner`, then drop `guard` before `ClaimBundle`.
            let (server, audience, pq_config, clock, peer_pq, expected_conversation_gen) = {
                let guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    return Ok(RekeyOutcome::Aborted);
                }
                let Some(inner) = guard.as_ref() else {
                    return Ok(RekeyOutcome::Aborted);
                };
                if inner.is_isolated_peer(peer) {
                    return Ok(RekeyOutcome::ContactGone);
                }
                let Some(contact) = inner.contacts.iter().find(|c| c.peer == *peer) else {
                    return Ok(RekeyOutcome::ContactGone);
                };
                if !contact.session.needs_new_session() {
                    return Ok(RekeyOutcome::Ready);
                }
                if contact.state.quarantined
                    || contact.state.classical_approval_needed != CLASSICAL_APPROVAL_NONE
                    || contact.state.security_alert != SECURITY_ALERT_NONE
                {
                    return Ok(RekeyOutcome::Paused);
                }
                (
                    inner.server.clone(),
                    inner.audience.clone(),
                    inner.client.pq_config().clone(),
                    inner.client.clock().clone(),
                    contact.session.peer_pq_state().clone(),
                    contact.state.conversation_gen,
                )
            };

            // R22-P2-7: Suppress the global `REFUSED` sign-in hook so a late 403 for a chat
            // deleted or replaced while `ClaimBundle` was suspended cannot open `Dialog::SignIn`.
            let claim_auth_epoch = self.startup.origin_auth_epoch();
            let claim_res = session::claim_peer_bundle_v2(
                &Fetch::client_without_refused_hook(&server),
                &audience,
                peer,
                &peer_pq,
                &pq_config,
                &clock,
            )
            .await;
            if !self.is_live(vgen) {
                return Ok(RekeyOutcome::Aborted);
            }

            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Ok(RekeyOutcome::Aborted);
            }
            let Some(inner) = guard.as_mut() else {
                return Ok(RekeyOutcome::Aborted);
            };
            // R26-P2-1 + R27-P2-1 + R27-P2-3 + R29-P3-2: Clear all origin sign-in waits and
            // non-`awaits_upload` `ui.held` rows on authenticated `ClaimBundle` completion BEFORE
            // any early contact/session/config-drift exit.
            let local_pq_at_claim = pq_config.pq_enabled && !pq_config.offered_suites().is_empty();
            if same_server(&inner.server, &origin())
                && (claim_res.is_ok()
                    || claim_res
                        .as_ref()
                        .is_err_and(|e| is_post_auth_claim_error(e, &pq_config, local_pq_at_claim)))
            {
                self.on_origin_auth_proven_locked(vgen, inner);
            }
            if inner.is_isolated_peer(peer) {
                return Ok(RekeyOutcome::ContactGone);
            }
            let Some(index) = inner.contacts.iter().position(|c| c.peer == *peer) else {
                return Ok(RekeyOutcome::ContactGone);
            };
            if inner.contacts[index].state.conversation_gen != expected_conversation_gen {
                drop(claim_res);
                return Ok(RekeyOutcome::ContactGone);
            }
            if !inner.contacts[index].session.needs_new_session() {
                // An inbound session arrived while `ClaimBundle` was suspended: discard the stale
                // bundle (or claim error) cleanly without corrupting the inbound ratchet!
                drop(claim_res);
                return Ok(RekeyOutcome::Ready);
            }
            if inner.contacts[index].state.quarantined
                || inner.contacts[index].state.classical_approval_needed != CLASSICAL_APPROVAL_NONE
                || inner.contacts[index].state.security_alert != SECURITY_ALERT_NONE
            {
                drop(claim_res);
                return Ok(RekeyOutcome::Paused);
            }
            if *inner.client.pq_config() != pq_config
                || *inner.contacts[index].session.peer_pq_state() != peer_pq
            {
                drop(claim_res);
                if attempt < MAX_CONFIG_RETRIES {
                    attempt += 1;
                    continue;
                }
                return Err(
                    "Post-quantum settings changed while establishing a new session; retrying later."
                        .to_string(),
                );
            }

            let claimed = match claim_res {
                Ok(claimed) => claimed,
                Err(e)
                    if e.kind() == ErrorKind::SignInRequired
                        && same_server(&inner.server, &origin())
                        && self.startup.origin_auth_epoch() != claim_auth_epoch =>
                {
                    if !retried_claim_after_auth {
                        retried_claim_after_auth = true;
                        continue;
                    }
                    self.wake();
                    return Ok(RekeyOutcome::Paused);
                }
                Err(e) => {
                    return self
                        .handle_rekey_session_error(vgen, inner, peer, &clock, e, background)
                        .await;
                }
            };

            // Synchronous Phase 2: complete handshake, stage grant, persist BEFORE transmitting!
            let snapshot = inner.contacts[index].snapshot();
            let prev_next_session_seq = inner.state.next_session_seq;
            let session_seq = inner.next_new_chat_session_seq();
            inner.state.next_session_seq = session_seq
                .saturating_add(1)
                .min(session::protocol::MAX_SAFE_INTEGER);
            let greeting = Kind::Hello(
                inner
                    .client
                    .make_hello(inner.state.name.clone(), session_seq),
            );
            inner.contacts[index].state.clock = inner.contacts[index].state.clock.saturating_add(1);
            let mut hello = greeting.to_bytes();
            stamp(&mut hello, inner.contacts[index].state.clock);

            let target_prekey_generation = claimed.manifest().generation;
            let prepared = {
                let client = &inner.client;
                let contact = &mut inner.contacts[index];
                client.finish_prepare_start_again_v2(claimed, &mut contact.session, &hello)
            };
            let outgoing_req = match prepared {
                Ok(req) => req,
                Err(e) => {
                    inner.state.next_session_seq = prev_next_session_seq;
                    inner.roll_back(peer, snapshot)?;
                    return self
                        .handle_rekey_session_error(vgen, inner, peer, &clock, e, background)
                        .await;
                }
            };

            let (new_session_id, token_hash) = inner
                .contact(peer)
                .map(|contact| {
                    contact.state.classical_approval_needed = CLASSICAL_APPROVAL_NONE;
                    contact.state.security_alert = SECURITY_ALERT_NONE;
                    contact.state.greeting_delivery = GREETING_DELIVERY_UNCERTAIN;
                    contact.state.greeting_target_generation = target_prekey_generation;
                    contact.state.greeting_sent_at = now();
                    contact.state.greeting_delivery_verified = false;
                    (
                        contact.session.active_id().copied(),
                        contact.session.active_inbound_token_hash(),
                    )
                })
                .unwrap_or((None, None));
            if let Some(token_hash) = token_hash
                && let Err(e) = inner.stage_write_token_grant(peer, token_hash, true)
            {
                inner.state.next_session_seq = prev_next_session_seq;
                inner.roll_back(peer, snapshot)?;
                return Err(e);
            }
            let prev_pending_deletes = inner.state.pending_attachment_deletes.clone();
            let requeued = match inner.requeue_sealed(peer).await {
                Ok(requeued) => requeued,
                Err(e) => {
                    inner.state.pending_attachment_deletes = prev_pending_deletes;
                    inner.state.next_session_seq = prev_next_session_seq;
                    inner.roll_back(peer, snapshot)?;
                    return Err(e);
                }
            };
            // H-2: Persist new session, grant, requeued outbox, and uncertain delivery marker BEFORE transmitting!
            if let Err(e) = inner
                .save_with(&records(peer, &requeued.history), &requeued.outbox)
                .await
            {
                inner.state.pending_attachment_deletes = prev_pending_deletes;
                inner.state.next_session_seq = prev_next_session_seq;
                inner.roll_back(peer, snapshot)?;
                if !self.is_live(vgen) {
                    return Ok(RekeyOutcome::Aborted);
                }
                return Err(describe(&e));
            }
            if !self.is_live(vgen) {
                return Ok(RekeyOutcome::Aborted);
            }
            requeued.log_missing(&self.ui, peer);
            self.finalize_requeue_gone(vgen, inner, peer, &requeued)
                .await;
            if !self.is_live(vgen) {
                return Ok(RekeyOutcome::Aborted);
            }
            self.show_changes(inner, peer, &requeued.history);
            self.refresh_contacts(inner);
            break (
                server,
                expected_conversation_gen,
                new_session_id,
                outgoing_req,
            );
        };

        // Phase 3 outside `self.inner`: register our new inbound write token BEFORE sending the
        // re-initiation `SendInitialV2`.
        let _ = self.flush_pending_grants_for_peer(peer).await;
        if !self.is_live(vgen) {
            return Ok(RekeyOutcome::Aborted);
        }
        let outgoing_is_pq = outgoing_req
            .message
            .as_ref()
            .is_some_and(|m| m.version >= 2);
        // Re-verify contact existence, active session, confirmed active write-token grant, AND
        // current PQ policy immediately before transmitting `SendInitialV2` so a concurrent
        // delete, inbound session replacement, failed `RegisterWriteToken`, or mid-flight
        // `strict_pq`/PQ toggle never emits a phantom, unreplyable, or policy-blocked initial.
        {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Ok(RekeyOutcome::Aborted);
            }
            let Some(inner) = guard.as_mut() else {
                return Ok(RekeyOutcome::Aborted);
            };
            if inner.is_isolated_peer(peer) {
                return Ok(RekeyOutcome::ContactGone);
            }
            let strict_pq = inner.client.pq_config().strict_pq;
            let local_pq = inner.local_pq_enabled();
            let Some(contact) = inner.contacts.iter().find(|c| c.peer == *peer) else {
                return Ok(RekeyOutcome::ContactGone);
            };
            if contact.state.conversation_gen != expected_conversation_gen {
                return Ok(RekeyOutcome::ContactGone);
            }
            if contact.session.active_id() != new_session_id.as_ref() {
                return Ok(RekeyOutcome::Ready);
            }
            let blocked_by_pq = !outgoing_is_pq
                && super::classical_policy_blocked(
                    strict_pq,
                    local_pq,
                    contact.session.peer_pq_state(),
                );
            if contact.session.has_pending_active_grant() || blocked_by_pq {
                let mut changed = false;
                if let Some(contact) = inner.contact(peer) {
                    if contact.state.greeting_delivery == GREETING_DELIVERY_UNCERTAIN {
                        contact.state.greeting_delivery = GREETING_DELIVERY_UNSENT;
                        contact.state.greeting_sent_at = 0;
                        changed = true;
                    }
                    if blocked_by_pq
                        && strict_pq
                        && contact.state.security_alert != SECURITY_ALERT_PQ_REQUIRED
                    {
                        contact.state.security_alert = SECURITY_ALERT_PQ_REQUIRED;
                        changed = true;
                    }
                }
                if changed {
                    if inner.save_state().await.is_err() {
                        inner.unsaved_state = true;
                    }
                    if !self.is_live(vgen) {
                        return Ok(RekeyOutcome::Aborted);
                    }
                }
                self.refresh_contacts(inner);
                return Ok(RekeyOutcome::Paused);
            }
        }

        let signs_in_here = same_server(&server, &origin());
        // R21-P2-12: Suppress global `REFUSED` sign-in hook so a late 403 for a superseded or
        // deleted chat cannot open `Dialog::SignIn` or back off a recreated chat before validating
        // `matches_session`.
        let send_auth_epoch = self.startup.origin_auth_epoch();
        let send_res: session::Result<()> = Fetch::client_without_refused_hook(&server)
            .send_initial_v2(outgoing_req)
            .await
            .map(|_| ())
            .map_err(session::Error::from);
        if !self.is_live(vgen) {
            return Ok(RekeyOutcome::Aborted);
        }

        // Phase 4: Re-acquire `self.inner`, validate `is_live(vgen)`, contact existence, exact
        // `conversation_gen`, and matching `active_id` before updating `greeting_delivery` or
        // refusal/backoff state.
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Ok(RekeyOutcome::Aborted);
        }
        let Some(inner) = guard.as_mut() else {
            return Ok(RekeyOutcome::Aborted);
        };
        // R29-P3-2: Proven origin auth clears latched waits even if `peer` was deleted/recreated.
        if signs_in_here
            && (send_res.is_ok()
                || send_res
                    .as_ref()
                    .is_err_and(|e| e.is_server_refusal() && e.kind() != ErrorKind::SignInRequired))
        {
            self.on_origin_auth_proven_locked(vgen, inner);
        }
        let Some(contact_cur) = inner.contacts.iter().find(|c| c.peer == *peer) else {
            return Ok(RekeyOutcome::ContactGone);
        };
        if contact_cur.state.conversation_gen != expected_conversation_gen {
            return Ok(RekeyOutcome::ContactGone);
        }
        let matches_session = contact_cur.session.active_id() == new_session_id.as_ref();
        match send_res {
            Ok(()) => {
                if matches_session
                    && inner
                        .contact(peer)
                        .is_some_and(Contact::mark_greeting_confirmed)
                {
                    let _ = inner.save_state().await;
                    if !self.is_live(vgen) {
                        return Ok(RekeyOutcome::Aborted);
                    }
                }
            }
            Err(e) if matches_session => {
                if e.is_server_refusal() {
                    // Only revert `UNCERTAIN -> UNSENT`; never downgrade a greeting already
                    // confirmed concurrently on this session.
                    let reverted = inner.contact(peer).is_some_and(|contact| {
                        if contact.state.greeting_delivery == GREETING_DELIVERY_UNCERTAIN {
                            contact.state.greeting_delivery = GREETING_DELIVERY_UNSENT;
                            contact.state.greeting_sent_at = 0;
                            true
                        } else {
                            false
                        }
                    });
                    if reverted {
                        let _ = inner.save_state().await;
                        if !self.is_live(vgen) {
                            return Ok(RekeyOutcome::Aborted);
                        }
                    }
                }
                if e.kind() == ErrorKind::SignInRequired && signs_in_here {
                    if self.startup.origin_auth_epoch() != send_auth_epoch {
                        self.wake();
                    } else {
                        self.queue.mark_waits_sign_in(*peer);
                        self.hold_outbox_head_for_sign_in(inner, peer);
                        self.ask_sign_in_for(background);
                    }
                    self.refresh_contacts(inner);
                    return Ok(RekeyOutcome::Paused);
                }
                if self.check_send_initial_protocol_error(inner, outgoing_is_pq, &e) {
                    return Ok(RekeyOutcome::UpdateRequired(describe(&e)));
                }
                if e.is_server_refusal() {
                    self.queue.record_approval_backoff(peer);
                    self.refresh_contacts(inner);
                    return Ok(RekeyOutcome::Paused);
                }
            }
            Err(_) => {}
        }
        Ok(RekeyOutcome::Ready)
    }

    /// Tell `peer` what this client did with its messages, all in one message, once what waits
    /// for it went: on the session, never starting one for it, and never in a request or
    /// quarantined chat, whose sender learns nothing until it is accepted/approved. Encrypted and
    /// saved once under `self.inner`, then pushed outside `self.inner` so slow RTTs never stall
    /// UI or other peers. Once pushed, clearing `sealed_events` is persisted immediately to the
    /// vault after validating `is_live(vgen)`, contact existence, and matching `session_id`.
    async fn push_events(
        &self,
        vgen: u64,
        peer: &PublicKey,
        background: bool,
    ) -> Result<bool, String> {
        if !self.is_live(vgen) {
            return Ok(false);
        }
        // Phase 1 under `self.inner`: seal & persist `SealedEvents` and extract wire `PushV2Request`.
        let prepared = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Ok(false);
            }
            let Some(inner) = guard.as_mut() else {
                return Ok(false);
            };
            let strict_pq = inner.client.pq_config().strict_pq;
            let local_pq = inner.local_pq_enabled();
            let Some(contact) = inner.contact(peer) else {
                return Ok(false);
            };
            if contact.state.request
                || contact.state.provisional
                || contact.state.quarantined
                || !contact.state.outbox.is_empty()
                || contact.session.needs_new_session()
            {
                return Ok(false);
            }
            // Never transmit events while the active session's inbound write-token registration is
            // still pending confirmation on our DO (nor `Events { accepted: true }` while any
            // grant is pending), otherwise the peer marks `known_by_peer = true` and hits
            // `WriteTokenRejected`.
            let carries_accepted = contact.state.events.as_ref().is_some_and(|e| e.accepted)
                || contact
                    .state
                    .sealed_events
                    .as_ref()
                    .and_then(|s| s.events.as_ref())
                    .is_some_and(|e| e.accepted);
            if contact.session.has_pending_active_grant()
                || (carries_accepted && !contact.session.pending_register_grants().is_empty())
            {
                return Ok(false);
            }
            let active = contact.session.active_id().map(|id| id.to_vec());
            let expected_conversation_gen = contact.state.conversation_gen;
            // R22-P1-1: Never seal or push events on an active classical session while local PQ
            // policy blocks classical transmission (e.g. `strict_pq`, live downgrade alarm, or a
            // refused `#chat=...&pq=1` pin).
            if contact.is_classical_session()
                && super::classical_policy_blocked(
                    strict_pq,
                    local_pq,
                    contact.session.peer_pq_state(),
                )
            {
                if strict_pq
                    && contact.state.security_alert != SECURITY_ALERT_PQ_REQUIRED
                    && contact.state.security_alert != SECURITY_ALERT_DOWNGRADE
                {
                    contact.state.security_alert = SECURITY_ALERT_PQ_REQUIRED;
                    if inner.save_state().await.is_err() {
                        inner.unsaved_state = true;
                    }
                    if !self.is_live(vgen) {
                        return Ok(false);
                    }
                    self.refresh_contacts(inner);
                }
                return Ok(false);
            }
            // One encrypted on a session that is no longer the active one, which the peer may
            // never have had: what it tells, still in the events, is encrypted again on the active
            // one.
            if contact
                .state
                .sealed_events
                .as_ref()
                .is_some_and(|sealed| Some(&sealed.session) != active.as_ref())
            {
                contact.state.sealed_events = None;
            }
            let sealed = match contact.state.sealed_events.clone() {
                Some(sealed) => sealed,
                None => {
                    let Some(events) = contact
                        .state
                        .events
                        .clone()
                        .filter(|events| !events.is_empty())
                    else {
                        return Ok(false);
                    };
                    inner
                        .with_contact_tx(peer, async |inner| {
                            let contact = inner
                                .contact(peer)
                                .ok_or_else(|| "no such chat".to_string())?;
                            let message = contact
                                .session
                                .encrypt(&events.to_bytes())
                                .map_err(|e| describe(&e))?;
                            let session_id = active.clone().unwrap_or_default();
                            let sealed = SealedEvents {
                                record: Some(OutgoingRecord::sealed(message, &session_id)),
                                session: session_id,
                                events: Some(events),
                            };
                            contact.state.sealed_events = Some(sealed.clone());
                            inner.save(&[]).await.map_err(|e| describe(&e))?;
                            Ok::<_, String>(sealed)
                        })
                        .await?
                }
            };
            if !self.is_live(vgen) {
                return Ok(false);
            }
            let Some(message) = sealed.record.as_ref().and_then(OutgoingRecord::to_sealed) else {
                if let Some(contact) = inner.contact(peer) {
                    contact.state.sealed_events = None;
                }
                let _ = inner.save_state().await;
                return Ok(false);
            };
            // R14-P1-2: Never promote `UNSENT -> UNCERTAIN` or transmit `PushV2` carrying a
            // classical v1 initial message once current local PQ policy blocks classical sessions.
            if message
                .initial_message
                .as_ref()
                .and_then(|raw| session::protocol::mailbox_v2::decode_carried_initial(raw))
                .is_some_and(|w| w.version < 2)
            {
                let strict_pq = inner.client.pq_config().strict_pq;
                let local_pq = inner.local_pq_enabled();
                let blocked = inner.contacts.iter().any(|c| {
                    c.peer == *peer
                        && super::classical_policy_blocked(
                            strict_pq,
                            local_pq,
                            c.session.peer_pq_state(),
                        )
                });
                if blocked {
                    if strict_pq
                        && let Some(c) = inner.contact(peer)
                        && c.state.security_alert != SECURITY_ALERT_PQ_REQUIRED
                    {
                        c.state.security_alert = SECURITY_ALERT_PQ_REQUIRED;
                        if inner.save_state().await.is_err() {
                            inner.unsaved_state = true;
                        }
                        if !self.is_live(vgen) {
                            return Ok(false);
                        }
                        self.refresh_contacts(inner);
                    }
                    return Ok(false);
                }
            }
            let promoted_from_unsent = inner
                .contacts
                .iter()
                .any(|c| c.peer == *peer && c.state.greeting_delivery == GREETING_DELIVERY_UNSENT);
            if promoted_from_unsent {
                inner
                    .with_contact_tx(peer, async |inner| {
                        if let Some(contact) = inner.contact(peer) {
                            contact.state.greeting_delivery = GREETING_DELIVERY_UNCERTAIN;
                            if contact.state.greeting_sent_at == 0 {
                                contact.state.greeting_sent_at = now();
                            }
                        }
                        inner.save(&[]).await.map_err(|e| describe(&e))
                    })
                    .await?;
                if !self.is_live(vgen) {
                    return Ok(false);
                }
            }
            let known_at_dispatch = inner
                .contact(peer)
                .is_some_and(|c| c.session.is_known_by_peer());
            let signs_in_here = same_server(&inner.server, &origin());
            let push_req = message.push_v2_request(peer);
            (
                inner.server.clone(),
                expected_conversation_gen,
                signs_in_here,
                sealed,
                push_req,
                promoted_from_unsent,
                known_at_dispatch,
            )
        };
        let (
            server,
            expected_conversation_gen,
            signs_in_here,
            sealed,
            push_req,
            promoted_from_unsent,
            known_at_dispatch,
        ) = prepared;

        // Phase 2 outside `self.inner`: await `PushV2` RPC.
        // R22-P2-7: Suppress the global `REFUSED` sign-in hook so a late 403 for a chat deleted or
        // replaced while `PushV2` was suspended cannot open `Dialog::SignIn` or poison the new
        // chat's sign-in wait state.
        let auth_epoch = self.startup.origin_auth_epoch();
        let push_res: session::Result<_> = Fetch::client_without_refused_hook(&server)
            .push_v2(push_req)
            .await
            .map_err(session::Error::from);
        if !self.is_live(vgen) {
            return Ok(false);
        }

        // Phase 3: Re-acquire `self.inner` and validate live generation, contact existence, exact
        // `conversation_gen`, and matching `sealed_events.session` before mutating or persisting.
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Ok(false);
        }
        let Some(inner) = guard.as_mut() else {
            return Ok(false);
        };
        // R29-P3-2: Proven origin auth clears latched waits even if `peer` was deleted mid-RPC.
        if signs_in_here
            && (push_res.is_ok()
                || push_res
                    .as_ref()
                    .is_err_and(|e| e.is_server_refusal() && e.kind() != ErrorKind::SignInRequired))
        {
            self.on_origin_auth_proven_locked(vgen, inner);
        }
        if inner.contact(peer).is_none() {
            return Ok(false);
        }
        let matches_sealed = inner
            .contacts
            .iter()
            .find(|c| c.peer == *peer)
            .is_some_and(|c| {
                c.state.conversation_gen == expected_conversation_gen
                    && c.state
                        .sealed_events
                        .as_ref()
                        .is_some_and(|s| s.session == sealed.session)
                    && (sealed.session.is_empty()
                        || c.session
                            .active_id()
                            .is_some_and(|id| id.as_slice() == sealed.session.as_slice()))
            });
        if let Err(ref e) = push_res
            && e.is_server_refusal()
            && promoted_from_unsent
            && matches_sealed
        {
            // Only revert `UNCERTAIN -> UNSENT`; never downgrade a greeting already confirmed
            // concurrently on this session.
            let reverted = inner.contact(peer).is_some_and(|contact| {
                if contact.state.greeting_delivery == GREETING_DELIVERY_UNCERTAIN {
                    contact.state.greeting_delivery = GREETING_DELIVERY_UNSENT;
                    contact.state.greeting_sent_at = 0;
                    true
                } else {
                    false
                }
            });
            if reverted {
                let _ = inner.save_state().await;
                if !self.is_live(vgen) {
                    return Ok(false);
                }
            }
        }
        match push_res {
            Ok(_) => {
                if matches_sealed {
                    self.clear_approval_backoff(peer);
                }
            }
            Err(e) if e.kind() == ErrorKind::WriteTokenRejected => {
                if !matches_sealed {
                    return Ok(false);
                }
                let known = inner
                    .contact(peer)
                    .is_some_and(|c| c.session.is_known_by_peer());
                if known && !known_at_dispatch {
                    // Pre-approval `push_events` raced with peer acceptance on this exact session:
                    // keep `sealed_events` intact, clear approval backoff, and wake sync to retry
                    // on the working session rather than retiring it.
                    self.clear_approval_backoff(peer);
                    self.wake();
                    return Ok(false);
                }
                if known {
                    if let Some(contact) = inner.contact(peer) {
                        contact.state.sealed_events = None;
                        contact.state.needs_requeue_sealed = true;
                        contact.session.retire();
                    }
                    let _ = inner.save_state().await;
                    if self.is_live(vgen) {
                        self.refresh_contacts(inner);
                    }
                } else {
                    if let Some(contact) = inner.contact(peer)
                        && !contact.state.awaiting_peer_acceptance
                    {
                        contact.state.awaiting_peer_acceptance = true;
                        let _ = inner.save_state().await;
                        if !self.is_live(vgen) {
                            return Ok(false);
                        }
                    }
                    self.queue.record_approval_backoff(peer);
                    self.refresh_contacts(inner);
                }
                return Ok(false);
            }
            // The chat waits for the sign-in, as a message refused for it does, rather than
            // tries every round, and goes once signed in.
            Err(e) if e.kind() == ErrorKind::SignInRequired => {
                if !matches_sealed {
                    return Ok(false);
                }
                if signs_in_here && self.startup.origin_auth_epoch() != auth_epoch {
                    // R36-P3-2: Same-origin sign-in succeeded while this pre-cookie `push_events`
                    // was in flight; wake for immediate retry without re-latching sign-in waits or
                    // re-opening `Dialog::SignIn`.
                    self.wake();
                    return Ok(false);
                }
                self.queue.mark_waits_sign_in(*peer);
                if signs_in_here {
                    // R27-P3-2: If an upload promoted an outbox item while `push_events` awaited
                    // `PushV2`, mark the non-`awaits_upload` head in `ui.held` alongside setting
                    // `waits_for_sign_in`.
                    self.hold_outbox_head_for_sign_in(inner, peer);
                    self.ask_sign_in_for(background);
                    self.refresh_contacts(inner);
                }
                return Ok(false);
            }
            Err(e) => {
                if !matches_sealed {
                    return Ok(false);
                }
                self.check_protocol_error(ProtocolRpcScope::CoreV2, &e);
                return Err(describe(&e));
            }
        }
        if !matches_sealed {
            return Ok(false);
        }
        // Those told since it was encrypted stay, to go in the next. Persist immediately after
        // clearing `sealed_events` so reload never re-pushes already-sent events.
        inner
            .with_contact_tx(peer, async |inner| {
                let contact = inner
                    .contact(peer)
                    .ok_or_else(|| "no such chat".to_string())?;
                contact.mark_greeting_confirmed();
                contact.state.awaiting_peer_acceptance = false;
                contact.state.sealed_events = None;
                if let (Some(events), Some(told)) = (&mut contact.state.events, &sealed.events) {
                    forget_told(events, told);
                }
                if contact.state.events.as_ref().is_some_and(Events::is_empty) {
                    contact.state.events = None;
                }
                inner.save(&[]).await.map_err(|e| describe(&e))
            })
            .await?;
        Ok(true)
    }
}

/// Result of [`Inner::recover_corrupt_outbox`].
pub(super) enum CorruptOutboxRecovery {
    /// Rebuilt unsealed content bytes (zeroized on drop, preallocated for stamping) from
    /// `history`/`file` and reset the outbox item to unsealed.
    Rebuilt(zeroize::Zeroizing<Vec<u8>>),
    /// Original history content was missing/corrupt or record was already dispatched on the wire:
    /// dropped the outbox item without duplicating (`was_dispatched == true` leaves `Pending` +
    /// `Awaiting` and preserves attachments; `was_dispatched == false` marks `Failed`).
    Dropped {
        history: Vec<(u64, HistoryEntry)>,
        was_dispatched: bool,
        unconfirmed_digest_reject: bool,
        dropped_attempt_id: Option<[u8; 16]>,
    },
}

impl<V: VaultStore> Inner<V> {
    /// Add `content` to the chat with `peer`, to be pushed in its turn, see `flush`: one that
    /// `awaits_upload` waits, with those after it, for its attachment's upload to start. Saved,
    /// or else forgotten; returns how it shows.
    pub(super) async fn add(
        &mut self,
        peer: &PublicKey,
        content: Kind,
        awaits_upload: bool,
    ) -> Result<MessageView, String> {
        if let Kind::Text(ref text) = content
            && text.len() > super::MAX_TEXT_BYTES
        {
            return Err(format!(
                "Message is too long (maximum {} KiB).",
                super::MAX_TEXT_BYTES / 1024
            ));
        }
        let contact = self.contact(peer).ok_or("no such chat")?;
        if contact.state.request {
            return Err("accept the request first".into());
        }
        if contact.state.provisional {
            return Err("chat is still starting; please wait.".into());
        }
        if contact.state.quarantined {
            return Err("approve classical encryption or upgrade to post-quantum first".into());
        }
        // If saving fails, the message is forgotten: it never left.
        self.with_contact_tx(peer, async |inner| {
            let server_now = inner.client.clock().now();
            let contact = inner
                .contact(peer)
                .ok_or_else(|| "no such chat".to_string())?;
            let index = contact.next_history_index().map_err(str::to_string)?;
            contact.mark_index_acked(index);
            // Encrypted as it goes, once its place in the chat is known, see `flush`.
            let content_bytes = content.to_bytes();
            let content_digest = crate::vault::content_kind_digest(&content_bytes);
            let (attachment_id, non_attachment, attachment_expires) = match &content {
                Kind::Attachment(pointer) => (
                    pointer.id.clone(),
                    false,
                    (!awaits_upload).then_some(pointer.expires),
                ),
                _ => (vec![], true, None),
            };
            let record = OutgoingRecord::unsealed(content_bytes);
            contact.state.last_activity = now();
            contact.state.outbox.push(Outgoing {
                history_index: index,
                sealed: false,
                clock: 0,
                awaits_upload,
                content_digest,
                dispatched: false,
                attachment_id,
                non_attachment,
                attachment_expires,
                upload_attempt_id: Vec::new(),
                previously_announced: false,
                resend_after_delete: false,
                prior_place: 0,
                blob_may_be_announced: false,
            });
            let entry = HistoryEntry {
                outgoing: true,
                at: now(),
                content: Some(Content {
                    kind: Some(content),
                    ..Content::default()
                }),
                delivery: Delivery::Pending.into(),
                ..HistoryEntry::default()
            };
            contact.record_last_message(&entry);
            let view = contact.message_at(index, entry.clone(), server_now);
            inner
                .save_with(&[(*peer, index, entry)], &[(*peer, index, Some(record))])
                .await
                .map_err(|e| describe(&e))?;
            Ok(view)
        })
        .await
    }

    /// Encrypt the next unsealed outbox item for `peer` on its already-active session and persist
    /// the sealed [`OutgoingRecord`] to IndexedDB (pure local crypto + storage, zero network RPCs).
    pub(super) async fn seal_head_on_active_session(
        &mut self,
        peer: &PublicKey,
    ) -> Result<LocalSealOutcome, String> {
        let contact = self.contact(peer).ok_or("no such chat")?;
        let Some(next) = contact
            .state
            .outbox
            .iter()
            .position(|outgoing| !outgoing.sealed)
        else {
            return Ok(LocalSealOutcome::Ready);
        };
        let index = contact.state.outbox[next].history_index;
        let attachment_id = if contact.state.outbox[next].non_attachment {
            Vec::new()
        } else {
            contact.state.outbox[next].attachment_id.clone()
        };
        let expected_digest = contact.state.outbox[next].content_digest.clone();
        // R43-P2-6 + R43-P3-4: Verify `expected_digest` BEFORE accepting unsealed `OutgoingRecord`
        // plaintext (routing any mismatch through `recover_corrupt_outbox`), and copy into a
        // preallocated `Zeroizing<Vec<u8>>` with slack for `stamp` so plaintext is never freed
        // unwiped or reallocated outside `Zeroizing`.
        let mut content = match self.vault.outgoing(peer, index).await {
            Ok(record)
                if expected_digest.len() != 32
                    || crate::vault::content_kind_digest(&record.content) == expected_digest =>
            {
                let mut buf = zeroize::Zeroizing::new(Vec::with_capacity(
                    record.content.len().saturating_add(16),
                ));
                buf.extend_from_slice(&record.content);
                drop(record);
                buf
            }
            Ok(record) => {
                drop(record);
                match self.recover_corrupt_outbox(peer, index).await? {
                    CorruptOutboxRecovery::Rebuilt(bytes) => bytes,
                    CorruptOutboxRecovery::Dropped {
                        history,
                        unconfirmed_digest_reject,
                        dropped_attempt_id,
                        ..
                    } => {
                        return Ok(LocalSealOutcome::CorruptDropped {
                            index,
                            history,
                            attachment_id,
                            unconfirmed_digest_reject,
                            dropped_attempt_id,
                        });
                    }
                }
            }
            Err(crate::vault::Error::Corrupt(_)) => {
                match self.recover_corrupt_outbox(peer, index).await? {
                    CorruptOutboxRecovery::Rebuilt(bytes) => bytes,
                    CorruptOutboxRecovery::Dropped {
                        history,
                        unconfirmed_digest_reject,
                        dropped_attempt_id,
                        ..
                    } => {
                        return Ok(LocalSealOutcome::CorruptDropped {
                            index,
                            history,
                            attachment_id,
                            unconfirmed_digest_reject,
                            dropped_attempt_id,
                        });
                    }
                }
            }
            Err(e) => return Err(describe(&e)),
        };
        // R42-P2-5 + R43-P2-5 + R43-P2-7 + R59-P2-9: Backfill `outgoing.attachment_id`,
        // `non_attachment`, and `attachment_expires` from digest-verified unsealed plaintext
        // BEFORE sealing, and atomically repair an unambiguous pending `HistoryEntry` whose
        // `AttachmentPointer.key` was damaged so post-push `commit_outbox_item(Step::Pushed)`
        // matches strict 32-byte digest verification and creates `Awaiting`.
        let (backfill_att_id, backfill_non_att, backfill_att_expires, verified_att_ptr) = {
            let decoded = crate::vault::ZeroizingKind::from_bytes(&content);
            match decoded.as_ref().and_then(|k| k.as_ref()) {
                Some(Kind::Attachment(ptr)) => (
                    (attachment_id.len() != 16 && ptr.id.len() == 16).then(|| ptr.id.clone()),
                    false,
                    Some(ptr.expires),
                    (ptr.id.len() == 16 && ptr.key.len() == session::attachment::KEY_LENGTH)
                        .then(|| ptr.clone()),
                ),
                Some(_) => (None, true, None, None),
                None => (None, false, None, None),
            }
        };
        let verified_att_ptr = scopeguard::guard(verified_att_ptr, |mut ptr| {
            if let Some(ref mut p) = ptr {
                zeroize::Zeroize::zeroize(&mut p.key);
            }
        });
        let mut healed_history = scopeguard::guard(
            Vec::<(PublicKey, u64, HistoryEntry)>::new(),
            |mut entries| {
                for (_, _, e) in &mut entries {
                    e.zeroize_secrets();
                }
            },
        );
        if let Some(ref verified_ptr) = *verified_att_ptr {
            match self.vault.entry(peer, index).await {
                Ok(Some(entry)) => {
                    let mut guard = crate::vault::ZeroizingHistoryEntry::new(entry);
                    if let Some(e) = guard.as_mut()
                        && e.outgoing
                        && !e.gone
                        && !matches!(
                            e.delivery(),
                            Delivery::Sent | Delivery::Read | Delivery::Downloaded
                        )
                        && let Some(Kind::Attachment(h_ptr)) =
                            e.content.as_ref().and_then(|c| c.kind.as_ref())
                        && h_ptr.id == verified_ptr.id
                        && h_ptr.key != verified_ptr.key
                        && attachment_pointer_only_key_damaged(
                            h_ptr,
                            verified_ptr,
                            &expected_digest,
                        )
                    {
                        if let Some(Kind::Attachment(h_ptr_mut)) =
                            e.content.as_mut().and_then(|c| c.kind.as_mut())
                        {
                            zeroize::Zeroize::zeroize(&mut h_ptr_mut.key);
                            h_ptr_mut.key = verified_ptr.key.clone();
                        }
                        if let Some(healed) = guard.take() {
                            healed_history.push((*peer, index, healed));
                        }
                    }
                }
                Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {}
                Err(e) => return Err(describe(&e)),
            }
        }
        self.with_contact_tx(peer, async |inner| {
            let contact = inner
                .contact(peer)
                .ok_or_else(|| "no such chat".to_string())?;
            let Some(next) = contact
                .state
                .outbox
                .iter()
                .position(|outgoing| outgoing.history_index == index && !outgoing.sealed)
            else {
                return Ok(());
            };
            let clock = contact.state.clock.saturating_add(1);
            stamp(&mut content, clock);
            let session_id = contact
                .session
                .active_id()
                .map(|id| id.to_vec())
                .unwrap_or_default();
            let sealed = contact
                .session
                .encrypt(&content)
                .map_err(|e| describe(&e))?;
            contact.state.clock = clock;
            let outgoing = &mut contact.state.outbox[next];
            (outgoing.sealed, outgoing.clock, outgoing.dispatched) = (true, clock, false);
            if outgoing.attachment_id.len() != 16
                && let Some(ref att_id) = backfill_att_id
            {
                outgoing.attachment_id = att_id.clone();
            }
            if backfill_non_att {
                outgoing.non_attachment = true;
                outgoing.awaits_upload = false;
                outgoing.attachment_id.clear();
                outgoing.attachment_expires = None;
            }
            if !outgoing.non_attachment
                && outgoing.attachment_expires.is_none()
                && let Some(exp) = backfill_att_expires
            {
                outgoing.attachment_expires = Some(exp);
            }
            let record = OutgoingRecord::sealed(sealed, &session_id);
            inner
                .save_with(&healed_history, &[(*peer, index, Some(record))])
                .await
                .map_err(|e| describe(&e))
        })
        .await?;
        Ok(LocalSealOutcome::Ready)
    }

    /// Heal a matched non-gone `HistoryEntry` whose `AttachmentPointer.key` is missing/invalid —
    /// OR whose full `AttachmentPointer` disagrees with `expected_digest` (`R41-P2-10`) — by
    /// recovering the intact 32-byte key from its unsealed `OutgoingRecord` BEFORE settlement
    /// deletes `OutgoingRecord` (`R40-P2-3`), propagating transient storage errors.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn heal_missing_attachment_key_from_outgoing(
        &self,
        peer: &PublicKey,
        index: u64,
        sealed: bool,
        awaits_upload: bool,
        raw_att_id: &[u8],
        expected_digest: &[u8],
        entry: &mut HistoryEntry,
    ) -> crate::vault::Result<()> {
        if sealed
            || awaits_upload
            || entry.gone
            || matches!(
                entry.delivery(),
                Delivery::Sent | Delivery::Read | Delivery::Downloaded
            )
        {
            return Ok(());
        }
        let (want_id, wrong_length) = match entry.content.as_ref().and_then(|c| c.kind.as_ref()) {
            Some(kind @ Kind::Attachment(ptr)) => {
                let wrong_len = ptr.key.len() != session::attachment::KEY_LENGTH;
                let digest_mismatch = !wrong_len
                    && expected_digest.len() == 32
                    && crate::vault::content_kind_digest_of(kind) != expected_digest;
                if wrong_len || digest_mismatch {
                    let id = <[u8; 16]>::try_from(ptr.id.as_slice())
                        .ok()
                        .filter(|id| raw_att_id.len() != 16 || id.as_slice() == raw_att_id);
                    (id, wrong_len)
                } else {
                    (None, false)
                }
            }
            _ => (None, false),
        };
        let Some(want_id) = want_id else {
            return Ok(());
        };
        match self.vault.outgoing(peer, index).await {
            Ok(rec) => {
                let rec_digest_ok = expected_digest.len() == 32
                    && crate::vault::content_kind_digest(&rec.content) == expected_digest;
                if expected_digest.len() == 32 && !rec_digest_ok {
                    return Ok(());
                }
                let mut decoded = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                if let Some(Kind::Attachment(rec_ptr)) = decoded.as_mut().and_then(|k| k.as_mut())
                    && rec_ptr.id.as_slice() == want_id.as_slice()
                    && rec_ptr.key.len() == session::attachment::KEY_LENGTH
                    && (wrong_length || rec_digest_ok)
                    && let Some(Kind::Attachment(ptr)) =
                        entry.content.as_mut().and_then(|c| c.kind.as_mut())
                    && attachment_pointer_only_key_damaged(ptr, rec_ptr, expected_digest)
                {
                    if rec_digest_ok {
                        *ptr = std::mem::take(rec_ptr);
                    } else {
                        ptr.key = rec_ptr.key.clone();
                    }
                }
                Ok(())
            }
            Err(crate::vault::Error::Corrupt(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Narrow refusal-path healing fallback (`R40-P2-3`, `R41-P2-10`, `R58-P2-10`): when strict
    /// 32-byte digest matching rejected a `Delivery::Pending` outgoing attachment row whose
    /// `ptr.id == raw_att_id`, allow healing ONLY when the unsealed `OutgoingRecord` proves this
    /// exact item owns `index` (`rec_digest_ok`) AND only `ptr.key` was missing or corrupted
    /// (never mutating a `Delivery::Sent` row or a colliding message with different metadata).
    #[allow(clippy::too_many_arguments)]
    async fn try_heal_damaged_pending_attachment_key(
        &self,
        peer: &PublicKey,
        index: u64,
        sealed: bool,
        awaits_upload: bool,
        non_attachment: bool,
        raw_att_id: &[u8],
        expected_digest: &[u8],
        entry: &mut HistoryEntry,
    ) -> crate::vault::Result<bool> {
        if sealed
            || awaits_upload
            || non_attachment
            || raw_att_id.len() != 16
            || !entry.outgoing
            || entry.gone
            || entry.delivery() != Delivery::Pending
        {
            return Ok(false);
        }
        let Some(Kind::Attachment(ptr)) = entry.content.as_ref().and_then(|c| c.kind.as_ref())
        else {
            return Ok(false);
        };
        if ptr.id.as_slice() != raw_att_id {
            return Ok(false);
        }
        match self.vault.outgoing(peer, index).await {
            Ok(rec) => {
                let rec_digest_ok = expected_digest.len() != 32
                    || crate::vault::content_kind_digest(&rec.content) == expected_digest;
                if !rec_digest_ok {
                    return Ok(false);
                }
                let mut decoded = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                if let Some(Kind::Attachment(rec_ptr)) = decoded.as_mut().and_then(|k| k.as_mut())
                    && rec_ptr.id.as_slice() == raw_att_id
                    && attachment_pointer_only_key_damaged(ptr, rec_ptr, expected_digest)
                    && let Some(Kind::Attachment(entry_ptr)) =
                        entry.content.as_mut().and_then(|c| c.kind.as_mut())
                {
                    *entry_ptr = std::mem::take(rec_ptr);
                    return Ok(true);
                }
                Ok(false)
            }
            Err(crate::vault::Error::Corrupt(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Build a `Delivery::Failed` outgoing tombstone [`HistoryEntry`] when a permanently failed
    /// or dropped outbox item's history row is missing, corrupt, or carries a mismatched
    /// attachment pointer (`R38-P2-4`, `R39-P2-2`, `R39-P2-3`, `R40-P2-5`, `R41-P2-5`). Recovers
    /// the full [`AttachmentPointer`] from an unsealed `OutgoingRecord` when available (requiring
    /// a matching `expected_digest` when `raw_att_id` is empty and propagating transient storage
    /// errors before settlement deletes `OutgoingRecord`), keeps `ptr.id` empty for unstarted
    /// `awaits_upload` rows so client-local `waiting.id` never leaks into history, and otherwise
    /// embeds a minimal pointer carrying `raw_att_id` (if 16 bytes).
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn build_failed_tombstone_entry(
        &self,
        peer: &PublicKey,
        index: u64,
        sealed: bool,
        awaits_upload: bool,
        non_attachment: bool,
        raw_att_id: &[u8],
        expected_digest: &[u8],
        previously_announced: bool,
        prior_place: u64,
    ) -> crate::vault::Result<HistoryEntry> {
        let mut recovered_kind: Option<Kind> = None;
        if !sealed {
            match self.vault.outgoing(peer, index).await {
                Ok(rec) => {
                    let digest_matches = expected_digest.len() == 32
                        && crate::vault::content_kind_digest(&rec.content) == expected_digest;
                    let mut decoded = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                    if non_attachment {
                        // R7-8: Reconstruct non-attachment content (e.g. a restaged sent text
                        // message) from the digest-verified unsealed OutgoingRecord before
                        // retiring it so a corrupt HistoryEntry never destroys the last copy.
                        if digest_matches
                            && decoded
                                .as_ref()
                                .and_then(|k| k.as_ref())
                                .is_some_and(|k| !matches!(k, Kind::Attachment(_)))
                        {
                            recovered_kind = decoded.and_then(|mut k| k.take());
                        }
                    } else if digest_matches
                        && let Some(Kind::Attachment(ptr)) =
                            decoded.as_mut().and_then(|k| k.as_mut())
                    {
                        // R9-12: Require saved 32-byte digest match before copying attachment
                        // credentials or filename from an unsealed `OutgoingRecord`; on mismatch,
                        // fall through to the metadata-only synthetic placeholder below.
                        if awaits_upload {
                            if ptr.id.is_empty()
                                || (raw_att_id.len() == 16 && ptr.id.as_slice() == raw_att_id)
                            {
                                ptr.id.clear();
                                zeroize::Zeroize::zeroize(&mut ptr.key);
                                ptr.expires = 0;
                                recovered_kind = Some(Kind::Attachment(std::mem::take(ptr)));
                            }
                        } else if raw_att_id.len() != 16 || ptr.id.as_slice() == raw_att_id {
                            recovered_kind = Some(Kind::Attachment(std::mem::take(ptr)));
                        }
                    }
                }
                Err(crate::vault::Error::Corrupt(_)) => {}
                Err(e) => return Err(e),
            }
        }
        let mut fabricated_placeholder = false;
        if !non_attachment && recovered_kind.is_none() {
            if awaits_upload {
                fabricated_placeholder = true;
                recovered_kind = Some(Kind::Attachment(crate::content::AttachmentPointer {
                    id: Vec::new(),
                    key: Vec::new(),
                    size: 0,
                    name: String::new(),
                    mime: String::new(),
                    expires: 0,
                }));
            } else if let Ok(id) = <[u8; 16]>::try_from(raw_att_id) {
                fabricated_placeholder = true;
                recovered_kind = Some(Kind::Attachment(crate::content::AttachmentPointer {
                    id: id.to_vec(),
                    key: Vec::new(),
                    size: 0,
                    name: String::new(),
                    mime: String::new(),
                    expires: 0,
                }));
            }
        }
        let restored_place = if previously_announced { prior_place } else { 0 };
        let mut entry = HistoryEntry {
            outgoing: true,
            at: now(),
            place: restored_place,
            synthetic_attachment_placeholder: fabricated_placeholder,
            content: recovered_kind.map(|kind| Content {
                clock: restored_place,
                kind: Some(kind),
                events: None,
            }),
            ..HistoryEntry::default()
        };
        entry.set_delivery(if previously_announced {
            Delivery::Sent
        } else {
            Delivery::Failed
        });
        Ok(entry)
    }

    /// Recover from a missing or corrupt `outbox/<peer>/<index>` record instead of permanently
    /// wedging all subsequent sends to `peer`: rebuild an unsealed outbox record from
    /// `vault.entry` + `vault.content` when intact AND the record was NEVER dispatched on the wire
    /// (`dispatched == false`), otherwise mark the history entry `Failed` and drop the corrupt
    /// outbox item without re-encrypting (preventing duplicate delivery of an already-dispatched
    /// message whose ciphertext record was damaged).
    pub(super) async fn recover_corrupt_outbox(
        &mut self,
        peer: &PublicKey,
        index: u64,
    ) -> Result<CorruptOutboxRecovery, String> {
        #[derive(Default)]
        struct RecoverCorruptMeta {
            conv_gen: u64,
            expected_digest: Vec<u8>,
            was_sealed: bool,
            was_dispatched: bool,
            was_previously_announced: bool,
            was_blob_may_be_announced: bool,
            was_resend_after_delete: bool,
            outgoing_prior_place: u64,
            was_awaits_upload: bool,
            was_non_attachment: bool,
            outgoing_clock: u64,
            outgoing_att_id: Vec<u8>,
            outgoing_att_expires: Option<u64>,
            outgoing_attempt_id: Vec<u8>,
        }
        let RecoverCorruptMeta {
            conv_gen,
            expected_digest,
            was_sealed,
            was_dispatched,
            was_previously_announced,
            was_blob_may_be_announced,
            was_resend_after_delete,
            outgoing_prior_place,
            was_awaits_upload,
            was_non_attachment,
            outgoing_clock,
            outgoing_att_id,
            outgoing_att_expires,
            outgoing_attempt_id,
        } = self
            .contact(peer)
            .and_then(|c| {
                let conv_gen = c.state.conversation_gen;
                c.state
                    .outbox
                    .iter()
                    .find(|o| o.history_index == index)
                    .map(|o| RecoverCorruptMeta {
                        conv_gen,
                        expected_digest: o.content_digest.clone(),
                        was_sealed: o.sealed,
                        was_dispatched: o.dispatched,
                        was_previously_announced: o.previously_announced,
                        was_blob_may_be_announced: o.protects_completed_blob(),
                        was_resend_after_delete: o.resend_after_delete,
                        outgoing_prior_place: o.prior_place,
                        was_awaits_upload: o.awaits_upload,
                        was_non_attachment: o.non_attachment,
                        outgoing_clock: o.clock,
                        outgoing_att_id: o.attachment_id.clone(),
                        outgoing_att_expires: o.attachment_expires,
                        outgoing_attempt_id: o.upload_attempt_id.clone(),
                    })
            })
            .unwrap_or_default();
        let server_now = self.client.clock().now();
        let entry = match self.vault.entry(peer, index).await {
            Ok(entry) => entry.map(crate::vault::ZeroizingHistoryEntry::new),
            Err(crate::vault::Error::Corrupt(_)) => None,
            Err(e) => return Err(describe(&e)),
        };
        let verified_bytes = if was_dispatched {
            None
        } else {
            let content = match entry.as_ref().and_then(|g| g.as_ref()) {
                Some(entry) => match self.vault.content(peer, index, entry).await {
                    Ok(content) => content.map(crate::vault::ZeroizingKind::new),
                    Err(crate::vault::Error::Corrupt(_)) => None,
                    Err(e) => return Err(describe(&e)),
                },
                None => None,
            };
            match (entry.as_ref(), &content) {
                (Some(_), Some(kind_guard)) => {
                    if let Some(kind) = kind_guard.as_ref() {
                        let bytes = zeroize::Zeroizing::new(kind.to_bytes());
                        let digest_ok = expected_digest.len() == 32
                            && crate::vault::content_kind_digest(&bytes) == expected_digest;
                        digest_ok.then_some(bytes)
                    } else {
                        None
                    }
                }
                _ => None,
            }
        };
        match verified_bytes {
            Some(mut bytes) => {
                let mut zeroizing_bytes =
                    zeroize::Zeroizing::new(Vec::with_capacity(bytes.len().saturating_add(16)));
                zeroizing_bytes.extend_from_slice(&bytes);
                let rebuilt = OutgoingRecord::unsealed(std::mem::take(&mut *bytes));
                self.with_contact_tx(peer, async |inner| {
                    let contact = inner
                        .contact(peer)
                        .ok_or_else(|| "no such chat".to_string())?;
                    if let Some(outgoing) = contact
                        .state
                        .outbox
                        .iter_mut()
                        .find(|o| o.history_index == index)
                    {
                        outgoing.sealed = false;
                        outgoing.clock = 0;
                        outgoing.dispatched = false;
                    }
                    inner
                        .save_with(&[], &[(*peer, index, Some(rebuilt))])
                        .await
                        .map_err(|e| describe(&e))
                })
                .await?;
                Ok(CorruptOutboxRecovery::Rebuilt(zeroizing_bytes))
            }
            None => {
                let expected_att_id = (!was_awaits_upload && !was_non_attachment)
                    .then(|| <[u8; 16]>::try_from(outgoing_att_id.as_slice()).ok())
                    .flatten();
                let entry_matches = match entry.as_ref().and_then(|g| g.as_ref()) {
                    Some(entry) => self
                        .entry_matches_outbox_item(
                            peer,
                            index,
                            entry,
                            &outgoing_att_id,
                            was_awaits_upload,
                            was_non_attachment,
                            &expected_digest,
                            true,
                        )
                        .await
                        .map_err(|e| describe(&e))?,
                    None => false,
                };
                let unconfirmed_digest_reject = !was_dispatched
                    && !was_awaits_upload
                    && expected_att_id.is_none()
                    && entry.as_ref().and_then(|g| g.as_ref()).is_some_and(|e| {
                        matches!(
                            e.content.as_ref().and_then(|c| c.kind.as_ref()),
                            Some(Kind::Attachment(ptr)) if !ptr.id.is_empty()
                        )
                    });
                let mut new_awaiting = None;
                let history = match entry {
                    Some(mut entry_guard) if entry_matches => {
                        let mut entry = entry_guard.take().unwrap();
                        if was_dispatched {
                            let was_pending = entry.delivery() == Delivery::Pending;
                            if was_previously_announced && was_pending {
                                entry.set_delivery(Delivery::Sent);
                            }
                            if was_previously_announced
                                && entry.place == 0
                                && outgoing_prior_place > 0
                            {
                                entry.place = outgoing_prior_place;
                            }
                            if !was_resend_after_delete && outgoing_clock > 0 {
                                if entry.place == 0 {
                                    entry.place = outgoing_clock;
                                }
                                let content = entry.content.get_or_insert_default();
                                if content.clock == 0 {
                                    content.clock = outgoing_clock;
                                }
                                if was_pending {
                                    let attachment =
                                        matches!(content.kind, Some(Kind::Attachment(_)));
                                    let entry_place =
                                        if entry.place > 0 && entry.place != outgoing_clock {
                                            entry.place
                                        } else {
                                            0
                                        };
                                    new_awaiting = Some(Awaiting {
                                        place: outgoing_clock,
                                        history_index: index,
                                        read: false,
                                        attachment,
                                        content_digest: expected_digest.clone(),
                                        entry_place,
                                        cancelled_by_sender: false,
                                        delivery_unconfirmed: !was_previously_announced
                                            && entry.delivery() == Delivery::Pending,
                                    });
                                }
                            } else if was_resend_after_delete
                                && !was_previously_announced
                                && !matches!(
                                    entry.delivery(),
                                    Delivery::Sent | Delivery::Read | Delivery::Downloaded
                                )
                            {
                                entry.set_delivery(Delivery::Failed);
                            }
                        } else if was_previously_announced {
                            if entry.delivery() == Delivery::Pending {
                                entry.set_delivery(Delivery::Sent);
                            }
                            if entry.place == 0 && outgoing_prior_place > 0 {
                                entry.place = outgoing_prior_place;
                            }
                        } else {
                            entry.set_delivery(entry.delivery().after(Step::Refused));
                        }
                        vec![(index, entry)]
                    }
                    Some(entry_guard)
                        if !was_dispatched
                            && !was_non_attachment
                            && entry_guard.as_ref().is_some_and(|e| {
                                e.outgoing
                                    && (e.gone
                                        || !matches!(
                                            e.delivery(),
                                            Delivery::Sent | Delivery::Read | Delivery::Downloaded
                                        ))
                            })
                            && unconfirmed_digest_reject =>
                    {
                        let mut tombstone = HistoryEntry {
                            outgoing: true,
                            at: now(),
                            content: None,
                            ..HistoryEntry::default()
                        };
                        tombstone.set_delivery(Delivery::Failed);
                        vec![(index, tombstone)]
                    }
                    Some(_) => vec![],
                    None if !was_dispatched => {
                        // R9-8: Preserve authenticated `Delivery::Sent` + `outgoing_prior_place`
                        // when fabricating a missing-history tombstone for a `previously_announced`
                        // resend instead of downgrading it to `Delivery::Failed` at place 0.
                        let restored_place = if was_previously_announced {
                            outgoing_prior_place
                        } else {
                            0
                        };
                        let content = if was_awaits_upload {
                            Some(Content {
                                clock: restored_place,
                                kind: Some(Kind::Attachment(crate::content::AttachmentPointer {
                                    id: Vec::new(),
                                    key: Vec::new(),
                                    size: 0,
                                    name: String::new(),
                                    mime: String::new(),
                                    expires: 0,
                                })),
                                events: None,
                            })
                        } else {
                            expected_att_id.map(|id| Content {
                                clock: restored_place,
                                kind: Some(Kind::Attachment(crate::content::AttachmentPointer {
                                    id: id.to_vec(),
                                    key: Vec::new(),
                                    size: 0,
                                    name: String::new(),
                                    mime: String::new(),
                                    expires: 0,
                                })),
                                events: None,
                            })
                        };
                        let mut tombstone = HistoryEntry {
                            outgoing: true,
                            at: now(),
                            place: restored_place,
                            synthetic_attachment_placeholder: content.is_some(),
                            content,
                            ..HistoryEntry::default()
                        };
                        tombstone.set_delivery(if was_previously_announced {
                            Delivery::Sent
                        } else {
                            Delivery::Failed
                        });
                        vec![(index, tombstone)]
                    }
                    None => vec![],
                };
                let entry_stayed_delivered = !was_dispatched
                    && history.iter().any(|(_, e)| {
                        !e.gone
                            && matches!(
                                e.delivery(),
                                Delivery::Sent | Delivery::Read | Delivery::Downloaded
                            )
                    });
                let mut recovered_key: Option<([u8; 16], zeroize::Zeroizing<Vec<u8>>, u64)> = None;
                if !was_dispatched
                    && !entry_stayed_delivered
                    && !unconfirmed_digest_reject
                    && !was_awaits_upload
                    && !was_non_attachment
                {
                    for (_, e) in &history {
                        if !e.gone
                            && let Some(Kind::Attachment(ptr)) =
                                e.content.as_ref().and_then(|c| c.kind.as_ref())
                            && let Ok(rid) = <[u8; 16]>::try_from(ptr.id.as_slice())
                            && expected_att_id.is_none_or(|want| want == rid)
                            && ptr.key.len() == session::attachment::KEY_LENGTH
                        {
                            recovered_key =
                                Some((rid, zeroize::Zeroizing::new(ptr.key.clone()), ptr.expires));
                            break;
                        }
                    }
                    if recovered_key.is_none()
                        && !was_sealed
                        && let Some(att_id) = expected_att_id
                    {
                        match self.vault.outgoing(peer, index).await {
                            Ok(rec) => {
                                let kind = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                                if let Some(Kind::Attachment(ptr)) =
                                    kind.as_ref().and_then(|k| k.as_ref())
                                    && ptr.id.as_slice() == att_id.as_slice()
                                    && ptr.key.len() == session::attachment::KEY_LENGTH
                                {
                                    recovered_key = Some((
                                        att_id,
                                        zeroize::Zeroizing::new(ptr.key.clone()),
                                        ptr.expires,
                                    ));
                                }
                            }
                            Err(crate::vault::Error::Corrupt(_)) => {}
                            Err(e) => return Err(describe(&e)),
                        }
                    }
                }
                let mut dropped_attempt_id: Option<[u8; 16]> = None;
                let mut dropped_pending: Option<crate::vault::PendingUpload> = None;
                if !was_dispatched
                    && !entry_stayed_delivered
                    && !unconfirmed_digest_reject
                    && !was_non_attachment
                {
                    let aid_opt = <[u8; 16]>::try_from(outgoing_attempt_id.as_slice())
                        .ok()
                        .or_else(|| {
                            let rid =
                                expected_att_id.or(recovered_key.as_ref().map(|(r, _, _)| *r))?;
                            self.vault
                                .tracked_upload_checkpoints(Some(peer))
                                .into_iter()
                                .find(|cp| {
                                    cp.relay_id.as_slice() == rid.as_slice()
                                        && cp.conversation_gen == conv_gen
                                        && cp.history_index == index
                                })
                                .and_then(|cp| <[u8; 16]>::try_from(cp.attempt_id.as_slice()).ok())
                        });
                    if let Some(aid) = aid_opt {
                        match self.vault.upload(peer, &aid).await {
                            Ok(Some(pending)) => {
                                dropped_attempt_id = Some(aid);
                                dropped_pending = Some(pending);
                            }
                            Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {
                                dropped_attempt_id = Some(aid);
                            }
                            Err(e) => return Err(describe(&e)),
                        }
                    }
                }
                self.with_contact_tx(peer, async |inner| {
                    let contact = inner
                        .contact(peer)
                        .ok_or_else(|| "no such chat".to_string())?;
                    if let Some(pos) = contact
                        .state
                        .outbox
                        .iter()
                        .position(|o| o.history_index == index)
                    {
                        contact.state.outbox.remove(pos);
                    }
                    let has_remaining_outbox_at_index = contact
                        .state
                        .outbox
                        .iter()
                        .any(|o| o.history_index == index);
                    if !history.is_empty() {
                        contact.state.history_len =
                            contact.state.history_len.max(index.saturating_add(1));
                    }
                    if let Some(awaiting) = new_awaiting.clone() {
                        contact.state.awaiting.push(awaiting);
                        keep_last(&mut contact.state.awaiting);
                    }
                    let rid_opt = expected_att_id
                        .or_else(|| {
                            dropped_pending
                                .as_ref()
                                .and_then(|p| <[u8; 16]>::try_from(p.relay_id.as_slice()).ok())
                        })
                        .or_else(|| recovered_key.as_ref().map(|(r, _, _)| *r));
                    let already_deleted =
                        rid_opt.is_some_and(|rid| contact.is_attachment_deleted(&rid));
                    let saved_pending_deletes = inner.state.pending_attachment_deletes.clone();
                    if !was_dispatched
                        && (!was_blob_may_be_announced || dropped_pending.is_some())
                        && !entry_stayed_delivered
                        && !unconfirmed_digest_reject
                        && !was_awaits_upload
                        && !was_non_attachment
                        && !already_deleted
                        && let Some(rid) = rid_opt
                    {
                        let key = dropped_pending
                            .as_ref()
                            .filter(|p| p.key.len() == session::attachment::KEY_LENGTH)
                            .map(|p| p.key.clone())
                            .or_else(|| recovered_key.as_ref().map(|(_, k, _)| k.to_vec()))
                            .unwrap_or_default();
                        let upload_token = dropped_pending
                            .as_ref()
                            .filter(|p| p.phase == UPLOAD_PHASE_UPLOADING)
                            .map(|p| p.token.clone())
                            .unwrap_or_default();
                        let expires = outgoing_att_expires.unwrap_or_else(|| {
                            dropped_pending.as_ref().map_or_else(
                                || recovered_key.as_ref().map_or(0, |(_, _, e)| *e),
                                |p| p.expires,
                            )
                        });
                        if !(expires > 0 && expires <= server_now)
                            && (key.len() == session::attachment::KEY_LENGTH
                                || !upload_token.is_empty())
                            && !enqueue_pending_delete(
                                &mut inner.state.pending_attachment_deletes,
                                PendingAttachmentDelete {
                                    id: rid.to_vec(),
                                    key,
                                    peer: peer.to_vec(),
                                    conversation_gen: conv_gen,
                                    history_index: Some(index),
                                    upload_token,
                                    only_if_incomplete: was_blob_may_be_announced,
                                    expires,
                                },
                                server_now,
                                HARD_MAX_PENDING_ATTACHMENT_DELETES,
                            )
                        {
                            inner.state.pending_attachment_deletes = saved_pending_deletes;
                            return Err(
                                "too many pending attachment deletions; reconnect to sync and retry."
                                    .into(),
                            );
                        }
                    }
                    let outbox_deletes: Vec<(PublicKey, u64, Option<OutgoingRecord>)> =
                        if has_remaining_outbox_at_index {
                            Vec::new()
                        } else {
                            vec![(*peer, index, None)]
                        };
                    let upload_mut = match dropped_attempt_id {
                        Some(aid) => UploadMutation::Delete {
                            peer: *peer,
                            attempt_id: aid,
                        },
                        None => UploadMutation::None,
                    };
                    if let Err(e) = inner
                        .commit_upload_tx(upload_mut, &records(peer, &history), &outbox_deletes)
                        .await
                    {
                        inner.state.pending_attachment_deletes = saved_pending_deletes;
                        return Err(describe(&e));
                    }
                    Ok(())
                })
                .await?;
                Ok(CorruptOutboxRecovery::Dropped {
                    history,
                    was_dispatched,
                    unconfirmed_digest_reject,
                    dropped_attempt_id,
                })
            }
        }
    }

    /// Fail every unsealed outbox message waiting to `peer` (when rekey permanently fails with
    /// `NotFound` / `InvalidKeys`), staging durable unconditional `PendingAttachmentDelete` rows
    /// for any started attachment uploads in the same vault transaction.
    pub(super) async fn fail_waiting(
        &mut self,
        peer: &PublicKey,
        reason: String,
    ) -> Result<FailWaitingOutcome, String> {
        let server_now = self.client.clock().now();
        let (conv_gen, waiting_items, sealed_indices) = {
            let contact = self.contact(peer).ok_or("no such chat")?;
            let items: Vec<Outgoing> = contact
                .state
                .outbox
                .iter()
                .filter(|o| !o.sealed)
                .cloned()
                .collect();
            let sealed: HashSet<u64> = contact
                .state
                .outbox
                .iter()
                .filter(|o| o.sealed)
                .map(|o| o.history_index)
                .collect();
            (contact.state.conversation_gen, items, sealed)
        };
        let mut persisted_entries: BTreeMap<u64, HistoryEntry> = BTreeMap::new();
        let mut released_indices: Vec<u64> = Vec::new();
        let mut aborted_attempts: Vec<[u8; 16]> = Vec::new();
        let mut cleared_relay_ids: Vec<[u8; 16]> = Vec::new();
        let mut deletes_to_stage: Vec<PendingAttachmentDelete> = Vec::new();

        for item in &waiting_items {
            let idx = item.history_index;
            released_indices.push(idx);
            let mut entry_opt = match self.vault.entry(peer, idx).await {
                Ok(entry) => entry.map(crate::vault::ZeroizingHistoryEntry::new),
                Err(crate::vault::Error::Corrupt(_)) => None,
                Err(e) => return Err(describe(&e)),
            };
            let mut entry_matches = match entry_opt.as_ref().and_then(|g| g.as_ref()) {
                Some(entry) => self
                    .entry_matches_outbox_item(
                        peer,
                        idx,
                        entry,
                        &item.attachment_id,
                        item.awaits_upload,
                        item.non_attachment,
                        &item.content_digest,
                        true,
                    )
                    .await
                    .map_err(|e| describe(&e))?,
                None => false,
            };
            if !entry_matches && let Some(entry) = entry_opt.as_mut().and_then(|g| g.as_mut()) {
                entry_matches = self
                    .try_heal_damaged_pending_attachment_key(
                        peer,
                        idx,
                        false,
                        item.awaits_upload,
                        item.non_attachment,
                        &item.attachment_id,
                        &item.content_digest,
                        entry,
                    )
                    .await
                    .map_err(|e| describe(&e))?;
            }
            let mut stayed_delivered = item.previously_announced;
            let mut entry_ptr: Option<([u8; 16], Vec<u8>, u64)> = None;
            if entry_matches && let Some(mut entry) = entry_opt.as_mut().and_then(|g| g.take()) {
                if item.previously_announced {
                    if entry.delivery() == Delivery::Pending {
                        entry.set_delivery(Delivery::Sent);
                    }
                    if entry.place == 0 && item.prior_place > 0 {
                        entry.place = item.prior_place;
                    }
                } else {
                    entry.set_delivery(entry.delivery().after(Step::Refused));
                }
                self.heal_missing_attachment_key_from_outgoing(
                    peer,
                    idx,
                    false,
                    item.awaits_upload,
                    &item.attachment_id,
                    &item.content_digest,
                    &mut entry,
                )
                .await
                .map_err(|e| describe(&e))?;
                stayed_delivered |= !entry.gone
                    && matches!(
                        entry.delivery(),
                        Delivery::Sent | Delivery::Read | Delivery::Downloaded
                    );
                if !stayed_delivered
                    && !entry.gone
                    && let Some(Kind::Attachment(ptr)) =
                        entry.content.as_ref().and_then(|c| c.kind.as_ref())
                    && let Ok(rid) = <[u8; 16]>::try_from(ptr.id.as_slice())
                {
                    entry_ptr = Some((rid, ptr.key.clone(), ptr.expires));
                }
                persisted_entries.insert(idx, entry);
            } else if entry_opt.is_none() && !sealed_indices.contains(&idx) {
                let tombstone = self
                    .build_failed_tombstone_entry(
                        peer,
                        idx,
                        false,
                        item.awaits_upload,
                        item.non_attachment,
                        &item.attachment_id,
                        &item.content_digest,
                        item.previously_announced,
                        item.prior_place,
                    )
                    .await
                    .map_err(|e| describe(&e))?;
                if let Some(Kind::Attachment(ptr)) =
                    tombstone.content.as_ref().and_then(|c| c.kind.as_ref())
                    && let Ok(rid) = <[u8; 16]>::try_from(ptr.id.as_slice())
                {
                    entry_ptr = Some((rid, ptr.key.clone(), ptr.expires));
                }
                persisted_entries.insert(idx, tombstone);
            }

            if !item.non_attachment && !stayed_delivered {
                let protect_blob = item.protects_completed_blob();
                let rid_opt = (!item.awaits_upload)
                    .then(|| <[u8; 16]>::try_from(item.attachment_id.as_slice()).ok())
                    .flatten()
                    .or_else(|| entry_ptr.as_ref().map(|(r, _, _)| *r));
                let aid_opt = <[u8; 16]>::try_from(item.upload_attempt_id.as_slice())
                    .ok()
                    .or_else(|| {
                        let rid = rid_opt?;
                        self.vault
                            .tracked_upload_checkpoints(Some(peer))
                            .into_iter()
                            .find(|cp| {
                                cp.relay_id.as_slice() == rid.as_slice()
                                    && cp.conversation_gen == conv_gen
                                    && cp.history_index == idx
                            })
                            .and_then(|cp| <[u8; 16]>::try_from(cp.attempt_id.as_slice()).ok())
                    });
                let mut pending_opt = None;
                if let Some(aid) = aid_opt {
                    if !aborted_attempts.contains(&aid) {
                        aborted_attempts.push(aid);
                    }
                    match self.vault.upload(peer, &aid).await {
                        Ok(opt) => pending_opt = opt,
                        Err(crate::vault::Error::Corrupt(_)) => {}
                        Err(e) => return Err(describe(&e)),
                    }
                }
                if !item.awaits_upload
                    && (!protect_blob || pending_opt.is_some())
                    && let Some(rid) = rid_opt.or_else(|| {
                        pending_opt
                            .as_ref()
                            .and_then(|p| <[u8; 16]>::try_from(p.relay_id.as_slice()).ok())
                    })
                {
                    if !protect_blob && !cleared_relay_ids.contains(&rid) {
                        cleared_relay_ids.push(rid);
                    }
                    let key = pending_opt
                        .as_ref()
                        .filter(|p| p.key.len() == session::attachment::KEY_LENGTH)
                        .map(|p| p.key.clone())
                        .or_else(|| {
                            entry_ptr
                                .as_ref()
                                .filter(|(_, k, _)| k.len() == session::attachment::KEY_LENGTH)
                                .map(|(_, k, _)| k.clone())
                        })
                        .unwrap_or_default();
                    let upload_token = pending_opt
                        .as_ref()
                        .filter(|p| p.phase == UPLOAD_PHASE_UPLOADING)
                        .map(|p| p.token.clone())
                        .unwrap_or_default();
                    let expires = item.attachment_expires.unwrap_or_else(|| {
                        pending_opt.as_ref().map_or_else(
                            || entry_ptr.as_ref().map_or(0, |(_, _, e)| *e),
                            |p| p.expires,
                        )
                    });
                    if !(expires > 0 && expires <= server_now)
                        && (key.len() == session::attachment::KEY_LENGTH
                            || !upload_token.is_empty())
                    {
                        deletes_to_stage.push(PendingAttachmentDelete {
                            id: rid.to_vec(),
                            key,
                            peer: peer.to_vec(),
                            conversation_gen: conv_gen,
                            history_index: Some(idx),
                            upload_token,
                            only_if_incomplete: protect_blob,
                            expires,
                        });
                    }
                }
            }
        }

        let persisted_vec: Vec<(u64, HistoryEntry)> = persisted_entries.into_iter().collect();
        let staged_deletes = self
            .with_contact_tx(peer, async |inner| {
                let contact = inner
                    .contact(peer)
                    .ok_or_else(|| "no such chat".to_string())?;
                contact.state.outbox.retain(|outgoing| outgoing.sealed);
                if let Some(max_idx) = persisted_vec.iter().map(|(idx, _)| *idx).max() {
                    contact.state.history_len =
                        contact.state.history_len.max(max_idx.saturating_add(1));
                }
                let deleted_ids: HashSet<[u8; 16]> = contact
                    .state
                    .deleted_attachments
                    .iter()
                    .filter_map(|d| <[u8; 16]>::try_from(d.id.as_slice()).ok())
                    .collect();
                let saved_deletes = inner.state.pending_attachment_deletes.clone();
                let mut did_stage = false;
                for del in deletes_to_stage {
                    if let Ok(rid) = <[u8; 16]>::try_from(del.id.as_slice())
                        && deleted_ids.contains(&rid)
                    {
                        continue;
                    }
                    if !enqueue_pending_delete(
                        &mut inner.state.pending_attachment_deletes,
                        del,
                        server_now,
                        HARD_MAX_PENDING_ATTACHMENT_DELETES,
                    ) {
                        inner.state.pending_attachment_deletes = saved_deletes;
                        return Err(
                            "too many pending attachment deletions; reconnect to sync and retry."
                                .into(),
                        );
                    }
                    did_stage = true;
                }
                let gone: Vec<_> = released_indices
                    .iter()
                    .copied()
                    .filter(|idx| !sealed_indices.contains(idx))
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .map(|index| (*peer, index, None))
                    .collect();
                if let Err(e) = inner.save_with(&records(peer, &persisted_vec), &gone).await {
                    inner.state.pending_attachment_deletes = saved_deletes;
                    return Err(describe(&e));
                }
                Ok(did_stage)
            })
            .await?;

        Ok(FailWaitingOutcome {
            reason,
            released_indices,
            aborted_attempts,
            cleared_relay_ids,
            staged_deletes,
        })
    }

    /// Move the history entries of the chat with `peer` on by `steps`, each read from the vault
    /// into `entries`, unless there already. Per-entry `vault::Error::Corrupt` is isolated (and
    /// returned in the skipped index list) so one corrupt history record referenced by a receipt
    /// never aborts or rolls back mailbox processing for healthy contacts, while transient storage
    /// errors still propagate.
    /// Advance delivery state of history entries matched by peer receipts (`R46-P2-10`),
    /// validating each row's ownership evidence (`entry.outgoing`, `attachment_id`,
    /// `non_attachment`, `from_awaiting_attachment`, and `content_digest`) BEFORE mutating
    /// `entries` so a receipt for message A can never stamp delivery status onto unrelated
    /// history row B.
    pub(super) async fn step(
        &self,
        peer: &PublicKey,
        entries: &mut BTreeMap<u64, HistoryEntry>,
        steps: impl IntoIterator<Item = super::contact::ReceiptStep>,
    ) -> crate::vault::Result<Vec<u64>> {
        let mut skipped_corrupt = Vec::new();
        for receipt in steps {
            let index = receipt.history_index;
            // R49-P3-1: Borrow occupied map entries directly (mutating in place without cloning a
            // discarded copy) and wrap fresh `vault.entry` loads in `ZeroizingHistoryEntry` so
            // rejected entries wipe plaintext/keys immediately on drop.
            if let Some(existing) = entries.get(&index) {
                if !self
                    .entry_matches_receipt(peer, index, existing, &receipt)
                    .await?
                {
                    continue;
                }
                let entry = entries.get_mut(&index).unwrap();
                entry.set_delivery(entry.delivery().after(receipt.step));
                if entry.delivery() == Delivery::Pending {
                    entry.place = 0;
                }
            } else {
                let mut loaded = match self.vault.entry(peer, index).await {
                    Ok(Some(entry)) => crate::vault::ZeroizingHistoryEntry::new(entry),
                    Ok(None) => continue,
                    Err(crate::vault::Error::Corrupt(_)) => {
                        skipped_corrupt.push(index);
                        continue;
                    }
                    Err(e) => return Err(e),
                };
                if !self
                    .entry_matches_receipt(peer, index, loaded.as_ref().unwrap(), &receipt)
                    .await?
                {
                    continue;
                }
                if let Some(mut entry) = loaded.take() {
                    entry.set_delivery(entry.delivery().after(receipt.step));
                    // Waiting again, it has no place until it goes.
                    if entry.delivery() == Delivery::Pending {
                        entry.place = 0;
                    }
                    entries.insert(index, entry);
                }
            }
        }
        Ok(skipped_corrupt)
    }

    async fn entry_matches_receipt(
        &self,
        peer: &PublicKey,
        index: u64,
        entry: &HistoryEntry,
        receipt: &super::contact::ReceiptStep,
    ) -> crate::vault::Result<bool> {
        if !entry.outgoing {
            return Ok(false);
        }
        // R48-P2-15 + R7-7: Reject receipts whose known message clock disagrees with an
        // already-stamped history row (`entry.place > 0`), while allowing unstamped
        // (`entry.place == 0`) rows AND abandoned resends whose `Awaiting.entry_place` records
        // their preserved pre-resend display position.
        if receipt.clock > 0
            && entry.place > 0
            && entry.place != receipt.clock
            && !(receipt.entry_place > 0 && entry.place == receipt.entry_place)
        {
            return Ok(false);
        }
        let kind_ref = entry.content.as_ref().and_then(|c| c.kind.as_ref());
        // R48-P2-3: Always give `receipt.non_attachment` precedence over any stale 16-byte
        // `receipt.attachment_id`.
        if receipt.non_attachment {
            if matches!(kind_ref, Some(Kind::Attachment(_))) {
                return Ok(false);
            }
        } else if receipt.attachment_id.len() == 16 {
            let Some(kind @ Kind::Attachment(ptr)) = kind_ref else {
                return Ok(false);
            };
            if ptr.id.as_slice() != receipt.attachment_id.as_slice() {
                return Ok(false);
            }
            if receipt.content_digest.len() == 32
                && crate::vault::content_kind_digest_of(kind) != receipt.content_digest
            {
                return Ok(false);
            }
            return Ok(true);
        } else if receipt.from_awaiting_attachment == Some(true)
            && !matches!(kind_ref, Some(Kind::Attachment(_)))
        {
            return Ok(false);
        }
        if receipt.content_digest.len() == 32 {
            if entry.file > 0 {
                return match self.vault.content(peer, index, entry).await {
                    Ok(Some(kind)) => {
                        let kind = crate::vault::ZeroizingKind::new(kind);
                        Ok(kind.as_ref().is_some_and(|k| {
                            crate::vault::content_kind_digest_of(k) == receipt.content_digest
                        }))
                    }
                    Ok(None) | Err(crate::vault::Error::Corrupt(_)) => Ok(false),
                    Err(e) => Err(e),
                };
            }
            let Some(kind) = kind_ref else {
                return Ok(false);
            };
            if crate::vault::content_kind_digest_of(kind) != receipt.content_digest {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Validate whether `entry` at `settled.history_index` is owned by `settled` (`R47-P2-9`,
    /// `R48-P2-15`), reusing [`Self::entry_matches_receipt`] so `sync.rs` never stamps a settled
    /// outbox clock onto an unrelated history row that another receipt placed in `changed`.
    pub(super) async fn entry_matches_settled_outbox(
        &self,
        peer: &PublicKey,
        entry: &HistoryEntry,
        settled: &super::contact::SettledOutbox,
    ) -> crate::vault::Result<bool> {
        let receipt = super::contact::ReceiptStep {
            history_index: settled.history_index,
            clock: settled.clock,
            entry_place: 0,
            step: Step::Pushed,
            attachment_id: if settled.non_attachment {
                Vec::new()
            } else {
                settled.attachment_id.clone()
            },
            non_attachment: settled.non_attachment,
            content_digest: settled.content_digest.clone(),
            from_awaiting_attachment: None,
        };
        self.entry_matches_receipt(peer, settled.history_index, entry, &receipt)
            .await
    }

    /// Rebuild ciphertext from the retired session, and messages the peer had not read when
    /// they deleted the chat. Delivery changes from this mailbox page take precedence over disk.
    #[cfg(test)]
    pub(super) async fn requeue(
        &mut self,
        peer: &PublicKey,
        deleted: bool,
        entries: &BTreeMap<u64, HistoryEntry>,
    ) -> Result<RequeueOutcome, String> {
        self.requeue_excluding_gone(peer, deleted, entries).await
    }

    /// Rebuild ciphertext from the retired session and unread resends, excluding durably deleted
    /// or unconditionally pending-deleted attachments.
    pub(super) async fn requeue_excluding_gone(
        &mut self,
        peer: &PublicKey,
        deleted: bool,
        entries: &BTreeMap<u64, HistoryEntry>,
    ) -> Result<RequeueOutcome, String> {
        let contact = self.contact(peer).ok_or("no such chat")?;
        let again = if deleted {
            contact
                .state
                .awaiting
                .iter()
                .filter(|a| !a.read && !a.cancelled_by_sender)
                .map(|a| a.history_index)
                .collect()
        } else {
            BTreeSet::new()
        };
        let all_sealed = contact.state.needs_requeue_sealed || contact.session.needs_new_session();
        let outcome = self
            .rebuild_outbox_with_delete(peer, again, all_sealed, entries, deleted)
            .await?;
        if deleted {
            let contact = self.contact(peer).ok_or("no such chat")?;
            // R9-6: Retain bounded receipt-only (`cancelled_by_sender == true`) `Awaiting` rows
            // across peer deletion so deferred `Read`/`Downloaded` receipts replayed afterwards
            // can still match the cancelled message's clock in `Contact::told`.
            contact.state.awaiting.retain(|a| a.cancelled_by_sender);
            keep_last(&mut contact.state.awaiting);
            contact.state.events = None;
            contact.state.sealed_events = None;
            contact.state.unseen.clear();
        }
        Ok(outcome)
    }

    /// Atomically retire an unreceived (`!is_known_by_peer()`) active session after
    /// `SendInitialV2` returned `StaleVersion` within the delivery-tombstone window (`R8-P1-3`).
    ///
    /// Because `StaleVersion` proves the recipient never received this session's initial or
    /// registered its write token (and `PushV2` enforces auth-before-dedup), any sealed outbox
    /// items belonging strictly to this retired session could never have been accepted by the
    /// relay: clearing `dispatched = false` on those exact items lets `requeue_sealed` re-encrypt
    /// and deliver them on the replacement session instead of dropping them as `Step::Unknown`.
    pub(super) async fn retire_unreceived_session_on_stale_version(
        &mut self,
        peer: &PublicKey,
        expected_session_id: Option<&[u8]>,
    ) -> Result<bool, String> {
        let Some(contact) = self.contact(peer) else {
            return Ok(false);
        };
        if contact.session.needs_new_session() || contact.session.is_known_by_peer() {
            return Ok(false);
        }
        let active_id = contact.session.active_id().copied();
        if let Some(expected) = expected_session_id
            && !expected.is_empty()
            && active_id.as_ref().map(|id| id.as_slice()) != Some(expected)
        {
            return Ok(false);
        }
        let dispatched_candidates: Vec<(u64, u64)> = contact
            .state
            .outbox
            .iter()
            .filter(|o| o.sealed && o.dispatched)
            .map(|o| (o.history_index, o.clock))
            .collect();
        let mut clear_dispatched: Vec<(u64, u64)> = Vec::new();
        if let Some(retired_id) = active_id {
            for (idx, clock) in dispatched_candidates {
                match self.vault.outgoing(peer, idx).await {
                    Ok(rec) if rec.session_id.as_slice() == retired_id.as_slice() => {
                        clear_dispatched.push((idx, clock));
                    }
                    Ok(_) | Err(crate::vault::Error::Corrupt(_)) => {}
                    Err(e) => return Err(describe(&e)),
                }
            }
        }
        self.with_contact_tx(peer, async |inner| {
            let Some(contact) = inner.contact(peer) else {
                return Ok(false);
            };
            for o in &mut contact.state.outbox {
                if o.sealed
                    && o.dispatched
                    && clear_dispatched.contains(&(o.history_index, o.clock))
                {
                    o.dispatched = false;
                }
            }
            contact.session.retire();
            contact.state.needs_requeue_sealed = true;
            contact.state.greeting_delivery = GREETING_DELIVERY_UNSENT;
            contact.state.greeting_sent_at = 0;
            contact.state.greeting_target_generation = 0;
            contact.state.greeting_delivery_verified = false;
            inner.save_state().await.map_err(|e| describe(&e))?;
            Ok(true)
        })
        .await
    }

    /// Complete a deferred requeue before flush can read or transmit any sealed record.
    pub(super) async fn requeue_before_push(
        &mut self,
        peer: &PublicKey,
    ) -> Result<Option<RequeueOutcome>, String> {
        let Some(contact) = self.contact(peer) else {
            return Ok(None);
        };
        let retired =
            contact.session.needs_new_session() && contact.state.outbox.iter().any(|o| o.sealed);
        if !contact.state.needs_requeue_sealed && !retired {
            return Ok(None);
        }
        self.with_contact_tx(peer, async |inner| {
            let saved_pending_deletes = inner.state.pending_attachment_deletes.clone();
            let outcome = match inner.requeue_sealed(peer).await {
                Ok(outcome) => outcome,
                Err(e) => {
                    inner.state.pending_attachment_deletes = saved_pending_deletes;
                    return Err(e);
                }
            };
            if let Err(e) = inner
                .save_with(&records(peer, &outcome.history), &outcome.outbox)
                .await
            {
                inner.state.pending_attachment_deletes = saved_pending_deletes;
                return Err(describe(&e));
            }
            Ok(Some(outcome))
        })
        .await
    }

    /// Re-encrypt every sealed outbox item after an active session replacement.
    pub(super) async fn requeue_sealed(
        &mut self,
        peer: &PublicKey,
    ) -> Result<RequeueOutcome, String> {
        self.rebuild_outbox(peer, BTreeSet::new(), true, &BTreeMap::new())
            .await
    }

    pub(super) async fn rebuild_outbox(
        &mut self,
        peer: &PublicKey,
        again: BTreeSet<u64>,
        all_sealed: bool,
        entries: &BTreeMap<u64, HistoryEntry>,
    ) -> Result<RequeueOutcome, String> {
        self.rebuild_outbox_with_delete(peer, again, all_sealed, entries, false)
            .await
    }

    async fn rebuild_outbox_with_delete(
        &mut self,
        peer: &PublicKey,
        again: BTreeSet<u64>,
        all_sealed: bool,
        entries: &BTreeMap<u64, HistoryEntry>,
        peer_deleted: bool,
    ) -> Result<RequeueOutcome, String> {
        let in_flight = self.in_flight_push.get(peer).copied();
        let vault_history_upper = self.history_scan_bound(peer);
        let contact = self
            .contacts
            .iter()
            .find(|c| c.peer == *peer)
            .ok_or("no such chat")?;
        let conversation_gen = contact.state.conversation_gen;
        // Only confirmed `deleted_attachments` tombstones exclude attachments from requeue;
        // unconfirmed `pending_attachment_deletes` rows (which might carry a wrong key from
        // another row) must NOT drop a valid resend until the relay confirms deletion.
        let mut effective_gone: HashSet<[u8; 16]> = HashSet::new();
        for deleted in &contact.state.deleted_attachments {
            if let Ok(id) = <[u8; 16]>::try_from(deleted.id.as_slice()) {
                effective_gone.insert(id);
            }
        }
        // R47-P2-7 + R48-P2-14 + R49-P2-4 + R50-P2-7 + R50-P2-8: Build unread ownership evidence
        // STRICTLY from unread (`!a.read`) `Awaiting` rows, initialize fresh-slot allocation
        // against the authenticated `history_scan_bound(peer)` with checked overflow handling, and
        // track colliding rows individually by position + per-index occupancy counts.
        let mut unread_candidates: BTreeMap<u64, Vec<(bool, Vec<u8>, bool)>> = BTreeMap::new();
        for a in &contact.state.awaiting {
            if !a.read && !a.cancelled_by_sender && again.contains(&a.history_index) {
                unread_candidates.entry(a.history_index).or_default().push((
                    a.attachment,
                    a.content_digest.clone(),
                    !a.delivery_unconfirmed,
                ));
            }
        }
        struct ExistingRowSnap {
            pos: usize,
            history_index: u64,
            sealed: bool,
            dispatched: bool,
            previously_announced: bool,
            blob_may_be_announced: bool,
            prior_place: u64,
            awaits_upload: bool,
            non_attachment: bool,
            attachment_id: Option<[u8; 16]>,
            attachment_expires: Option<u64>,
            upload_attempt_id: Option<[u8; 16]>,
            content_digest: Vec<u8>,
            requeue_sealed: bool,
        }
        let mut next_free_idx = contact.state.history_len.max(vault_history_upper);
        let mut next_free_exhausted = next_free_idx == u64::MAX;
        let mut bump_next_free = |idx: u64| match idx.checked_add(1) {
            Some(next) => {
                next_free_idx = next_free_idx.max(next);
                if next_free_idx == u64::MAX {
                    next_free_exhausted = true;
                }
            }
            None => {
                next_free_idx = u64::MAX;
                next_free_exhausted = true;
            }
        };
        for o in &contact.state.outbox {
            bump_next_free(o.history_index);
        }
        for a in &contact.state.awaiting {
            bump_next_free(a.history_index);
        }
        for &idx in &again {
            bump_next_free(idx);
        }
        for &idx in entries.keys() {
            bump_next_free(idx);
        }
        let mut alloc_fresh_idx = || -> Result<u64, String> {
            if next_free_exhausted || next_free_idx == u64::MAX {
                return Err("history index overflow".to_string());
            }
            let alloc = next_free_idx;
            match next_free_idx.checked_add(1) {
                Some(next) => {
                    next_free_idx = next;
                    if next_free_idx == u64::MAX {
                        next_free_exhausted = true;
                    }
                }
                None => {
                    next_free_exhausted = true;
                }
            }
            Ok(alloc)
        };
        let mut deferred_in_flight = false;
        let mut resend_after_delete_positions: BTreeSet<usize> = BTreeSet::new();
        let mut existing_rows: Vec<ExistingRowSnap> =
            Vec::with_capacity(contact.state.outbox.len());
        let mut surviving_other_counts: BTreeMap<u64, usize> = BTreeMap::new();
        let mut remaining_requeue_sealed_counts: BTreeMap<u64, usize> = BTreeMap::new();
        for (pos, o) in contact.state.outbox.iter().enumerate() {
            let att_id = (!o.awaits_upload && !o.non_attachment)
                .then(|| <[u8; 16]>::try_from(o.attachment_id.as_slice()).ok())
                .flatten();
            let att_exp = (!o.non_attachment)
                .then_some(o.attachment_expires)
                .flatten();
            let is_in_flight = o.dispatched
                || in_flight.is_some_and(|f| {
                    f.conversation_gen == conversation_gen
                        && f.history_index == o.history_index
                        && f.clock == o.clock
                });
            if peer_deleted && o.sealed && is_in_flight {
                resend_after_delete_positions.insert(pos);
            }
            let requeue_sealed = if all_sealed && o.sealed {
                if is_in_flight {
                    // Defer unsealing any outbox row that is either in flight in `PushV2` right
                    // now OR durably marked `dispatched` so `flush` reconciles its exact
                    // `client_message_id` with the relay first.
                    deferred_in_flight = true;
                    false
                } else {
                    true
                }
            } else {
                false
            };
            if requeue_sealed {
                *remaining_requeue_sealed_counts
                    .entry(o.history_index)
                    .or_insert(0) += 1;
            } else {
                *surviving_other_counts.entry(o.history_index).or_insert(0) += 1;
            }
            existing_rows.push(ExistingRowSnap {
                pos,
                history_index: o.history_index,
                sealed: o.sealed,
                dispatched: o.dispatched,
                previously_announced: o.previously_announced,
                blob_may_be_announced: o.protects_completed_blob(),
                prior_place: o.prior_place,
                awaits_upload: o.awaits_upload,
                non_attachment: o.non_attachment,
                attachment_id: att_id,
                attachment_expires: att_exp,
                upload_attempt_id: <[u8; 16]>::try_from(o.upload_attempt_id.as_slice()).ok(),
                content_digest: o.content_digest.clone(),
                requeue_sealed,
            });
        }
        let dec_count = |counts: &mut BTreeMap<u64, usize>, idx: u64| {
            if let std::collections::btree_map::Entry::Occupied(mut e) = counts.entry(idx) {
                if *e.get() <= 1 {
                    e.remove();
                } else {
                    *e.get_mut() -= 1;
                }
            }
        };
        let server_now = self.client.clock().now();
        let mut outcome = RequeueOutcome {
            resend_after_delete_positions,
            ..RequeueOutcome::default()
        };
        let mut claimed_outbox_indices: BTreeSet<u64> = BTreeSet::new();
        let mut superseded_sealed_positions: BTreeSet<usize> = BTreeSet::new();
        let mut delete_candidate_indices: BTreeSet<u64> = BTreeSet::new();

        let mut cached_unsealed_digests: BTreeMap<u64, Option<Vec<u8>>> = BTreeMap::new();
        let mut preserved_attachment_ids: std::collections::HashSet<[u8; 16]> =
            std::collections::HashSet::new();

        // Phase 1: Stage unread `again` resends (`Awaiting` rows with `!a.read`), matching existing
        // colliding outbox rows STRICTLY against `again`'s own 32-byte `expected` digest (never
        // against a colliding sibling's history digest), unconditionally retiring positively
        // matched existing rows (updating per-index occupancy counts so siblings stay intact), and
        // allocating a fresh slot whenever a distinct sibling occupies `index` (`R49-P2-4`,
        // `R50-P2-7`, `R50-P2-8`).
        for &index in &again {
            let mut entry_was_corrupt = false;
            let entry = match entries.get(&index) {
                Some(entry) => Some(crate::vault::ZeroizingHistoryEntry::new(entry.clone())),
                None => match self.vault.entry(peer, index).await {
                    Ok(entry) => entry.map(crate::vault::ZeroizingHistoryEntry::new),
                    Err(crate::vault::Error::Corrupt(_)) => {
                        entry_was_corrupt = true;
                        None
                    }
                    Err(e) => return Err(describe(&e)),
                },
            };
            let content = match entry.as_ref().and_then(|g| g.as_ref()) {
                Some(entry) => match self.vault.content(peer, index, entry).await {
                    Ok(content) => content.map(crate::vault::ZeroizingKind::new),
                    Err(crate::vault::Error::Corrupt(_)) => None,
                    Err(e) => return Err(describe(&e)),
                },
                None => None,
            };
            let (resolved_unread_att, resolved_unread_digest, resolved_unread_confirmed) =
                if let Some(cands) = unread_candidates.get(&index) {
                    if cands.len() == 1 {
                        (Some(cands[0].0), Some(cands[0].1.clone()), cands[0].2)
                    } else {
                        let content_meta = content.as_ref().and_then(|k| k.as_ref()).map(|kind| {
                            let is_att = matches!(kind, Kind::Attachment(_));
                            let concrete_att = matches!(
                                kind,
                                Kind::Attachment(ptr) if !ptr.id.is_empty()
                            );
                            let digest = crate::vault::content_kind_digest_of(kind);
                            (is_att, concrete_att, digest)
                        });
                        let matched =
                            content_meta
                                .as_ref()
                                .and_then(|(is_att, concrete_att, digest)| {
                                    cands
                                        .iter()
                                        .find(|(cand_att, cand_digest, _)| {
                                            let kind_ok =
                                                if *cand_att { *concrete_att } else { !*is_att };
                                            kind_ok
                                                && cand_digest.len() == 32
                                                && cand_digest.as_slice() == digest.as_slice()
                                        })
                                        .or_else(|| {
                                            cands.iter().find(|(cand_att, cand_digest, _)| {
                                                let kind_ok = if *cand_att {
                                                    *concrete_att
                                                } else {
                                                    !*is_att
                                                };
                                                kind_ok && cand_digest.len() != 32
                                            })
                                        })
                                });
                        if let Some((cand_att, cand_digest, cand_confirmed)) = matched {
                            let matched_confirmed = if cand_digest.len() == 32 {
                                cands.iter().any(|(att, d, conf)| {
                                    *conf && *att == *cand_att && d == cand_digest
                                })
                            } else {
                                *cand_confirmed
                            };
                            (
                                Some(*cand_att),
                                Some(cand_digest.clone()),
                                matched_confirmed,
                            )
                        } else {
                            // R9-7: Derive fallback kind, digest, and confirmation exclusively
                            // from the same selected candidate (matching its digest & kind) rather
                            // than OR-ing confirmation across unrelated candidates at this index.
                            let all_same_att = cands.iter().all(|(att, _, _)| *att == cands[0].0);
                            let fallback_cand = cands
                                .iter()
                                .find(|(_, d, _)| d.len() == 32)
                                .unwrap_or(&cands[0]);
                            let fallback_confirmed = if fallback_cand.1.len() == 32 {
                                cands.iter().any(|(att, d, conf)| {
                                    *conf && *att == fallback_cand.0 && d == &fallback_cand.1
                                })
                            } else {
                                fallback_cand.2
                            };
                            let fallback_att = if fallback_cand.1.len() == 32 {
                                Some(fallback_cand.0)
                            } else {
                                all_same_att.then_some(fallback_cand.0)
                            };
                            (
                                fallback_att,
                                Some(fallback_cand.1.clone()),
                                fallback_confirmed,
                            )
                        }
                    }
                } else {
                    (None, None, true)
                };
            let expected = resolved_unread_digest.as_deref().unwrap_or(&[]);
            let idx_non_attachment = resolved_unread_att == Some(false);
            let idx_awaiting_attachment = resolved_unread_att == Some(true);
            // Only treat `HistoryEntry` content as verified metadata for THIS unread resend when
            // `entry.outgoing` is true and its digest and kind match `expected` (`R50-P2-7`, `R9-7`).
            let verified_kind_meta = if expected.len() == 32
                && entry
                    .as_ref()
                    .and_then(|g| g.as_ref())
                    .is_some_and(|e| e.outgoing)
            {
                content.as_ref().and_then(|k| k.as_ref()).and_then(|kind| {
                    let bytes = zeroize::Zeroizing::new(kind.to_bytes());
                    let digest = crate::vault::content_kind_digest(&bytes);
                    if digest.as_slice() != expected {
                        return None;
                    }
                    let (att_id, is_non_att) = match kind {
                        Kind::Attachment(ptr) => {
                            ((!ptr.id.is_empty()).then(|| ptr.id.clone()), false)
                        }
                        _ => (None, true),
                    };
                    if (idx_non_attachment && !is_non_att)
                        || (idx_awaiting_attachment && (is_non_att || att_id.is_none()))
                    {
                        return None;
                    }
                    Some((digest, att_id, is_non_att))
                })
            } else {
                None
            };
            // R8-6 + R9-7: Carry confirmation provenance so an unconfirmed `Step::Unknown`
            // `Awaiting` row (`delivery_unconfirmed == true`) still protects completed relay blobs
            // without fabricating `Delivery::Sent` from an unverified or unrelated `HistoryEntry`.
            let unread_confirmed = resolved_unread_confirmed
                || (verified_kind_meta.is_some()
                    && entry.as_ref().and_then(|g| g.as_ref()).is_some_and(|e| {
                        e.outgoing
                            && !e.gone
                            && matches!(
                                e.delivery(),
                                Delivery::Sent | Delivery::Read | Delivery::Downloaded
                            )
                    }));
            let mut slot_has_distinct_occupant = false;
            let mut matching_existing_positions: Vec<usize> = Vec::new();
            for row in &existing_rows {
                if row.history_index != index || outcome.removed_positions.contains(&row.pos) {
                    continue;
                }
                let matches_this_again = if expected.len() != 32
                    || row.awaits_upload
                    || row.dispatched
                    || (idx_non_attachment && !row.non_attachment)
                    || (idx_awaiting_attachment && row.non_attachment)
                {
                    false
                } else if row.content_digest.len() == 32 {
                    if row.content_digest.as_slice() != expected {
                        false
                    } else if let Some((_, ref att_id, is_non_att)) = verified_kind_meta {
                        row.non_attachment == is_non_att
                            && match (row.attachment_id, att_id.as_deref()) {
                                (Some(rid), Some(aid)) => rid.as_slice() == aid,
                                (None, _) => true,
                                (Some(_), None) => false,
                            }
                    } else {
                        true
                    }
                } else if let Some((_, ref att_id, is_non_att)) = verified_kind_meta {
                    // Legacy row with empty `content_digest`: require verified history match plus
                    // unsealed `OutgoingRecord` digest match against `expected`.
                    let kind_and_id_ok = row.non_attachment == is_non_att
                        && match (row.attachment_id, att_id.as_deref()) {
                            (Some(rid), Some(aid)) => rid.as_slice() == aid,
                            (None, _) => true,
                            (Some(_), None) => false,
                        };
                    if !kind_and_id_ok {
                        false
                    } else if !row.sealed {
                        if let std::collections::btree_map::Entry::Vacant(e) =
                            cached_unsealed_digests.entry(index)
                        {
                            let rec_digest = match self.vault.outgoing(peer, index).await {
                                Ok(rec) => Some(crate::vault::content_kind_digest(&rec.content)),
                                Err(crate::vault::Error::Corrupt(_)) => None,
                                Err(e) => return Err(describe(&e)),
                            };
                            e.insert(rec_digest);
                        }
                        cached_unsealed_digests
                            .get(&index)
                            .and_then(|d| d.as_ref())
                            .is_some_and(|rd| rd.as_slice() == expected)
                    } else {
                        true
                    }
                } else {
                    false
                };
                if matches_this_again {
                    matching_existing_positions.push(row.pos);
                } else {
                    slot_has_distinct_occupant = true;
                }
            }
            let slot_occupied_by_sibling =
                slot_has_distinct_occupant || claimed_outbox_indices.contains(&index);
            // R51-P2-14 + R52-P2-13 + R52-P2-14: When history is missing/corrupt/mismatched (so
            // `stage_item` cannot requeue from history) and `entry` did NOT mark THIS message gone
            // (never letting an unrelated colliding sibling's `entry.gone` veto a text resend or a
            // different digest), check whether a matched existing unsealed undispatched row already
            // owns a digest-verified, non-gone `OutgoingRecord` at `index`. Preserve that sendable
            // row, record its verified attachment ID into `preserved_attachment_ids`, and keep its
            // `OutgoingRecord` instead of superseding and deleting it.
            let entry_marked_gone = !idx_non_attachment
                && entry.as_ref().and_then(|g| g.as_ref()).is_some_and(|e| {
                    e.outgoing
                        && e.gone
                        && content
                            .as_ref()
                            .and_then(|k| k.as_ref())
                            .is_none_or(|kind| {
                                let kind_ok = if idx_awaiting_attachment {
                                    matches!(kind, Kind::Attachment(ptr) if !ptr.id.is_empty())
                                } else {
                                    matches!(kind, Kind::Attachment(_))
                                };
                                kind_ok
                                    && (expected.len() != 32
                                        || crate::vault::content_kind_digest_of(kind) == expected)
                            })
                });
            // R57-P2-14 + R58-P2-9: Fold ALL matching authenticated `Outgoing.attachment_expires`
            // deadlines BEFORE deciding Phase-1 preservation (taking the earliest positive expiry
            // if multiple matched rows exist) so a duplicate row carrying an expired or tighter
            // authenticated deadline is never discarded in favor of an earlier `Some(0)` row.
            let mut matched_row_expires: Option<u64> = None;
            let mut matched_row_prior_place = 0u64;
            for &pos in &matching_existing_positions {
                if matched_row_prior_place == 0 && existing_rows[pos].prior_place > 0 {
                    matched_row_prior_place = existing_rows[pos].prior_place;
                }
                if let Some(exp) = existing_rows[pos].attachment_expires {
                    matched_row_expires = Some(match matched_row_expires {
                        Some(cur) if cur > 0 && exp > 0 => cur.min(exp),
                        Some(cur) if cur > 0 => cur,
                        _ => exp,
                    });
                }
            }
            let mut preserved_unsealed_pos: Option<usize> = None;
            let mut preserved_unsealed_att: Option<([u8; 16], u64)> = None;
            if verified_kind_meta.is_none()
                && !entry_marked_gone
                && expected.len() == 32
                && let Some(&unsealed_pos) = matching_existing_positions.iter().find(|&&pos| {
                    let r = &existing_rows[pos];
                    !r.sealed && !r.dispatched && !r.awaits_upload
                })
            {
                match self.vault.outgoing(peer, index).await {
                    Ok(rec) => {
                        let rec_digest = crate::vault::content_kind_digest(&rec.content);
                        if rec_digest.as_slice() == expected {
                            let kind = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                            let sendable = match kind.as_ref().and_then(|k| k.as_ref()) {
                                Some(Kind::Attachment(ptr)) => {
                                    if let Ok(att_id) = <[u8; 16]>::try_from(ptr.id.as_slice()) {
                                        let expired = match matched_row_expires {
                                            Some(exp) => exp > 0 && exp <= server_now,
                                            None => ptr.expires > 0 && ptr.expires <= server_now,
                                        };
                                        let gone = effective_gone.contains(&att_id);
                                        if !expired && !gone {
                                            preserved_unsealed_att = Some((att_id, ptr.expires));
                                            true
                                        } else {
                                            false
                                        }
                                    } else {
                                        false
                                    }
                                }
                                Some(_) => true,
                                None => false,
                            };
                            if sendable {
                                preserved_unsealed_pos = Some(unsealed_pos);
                            }
                        }
                    }
                    Err(crate::vault::Error::Corrupt(_)) => {}
                    Err(e) => return Err(describe(&e)),
                }
            }
            if let Some(keep_pos) = preserved_unsealed_pos {
                if unread_confirmed {
                    outcome.previously_announced_backfills.insert(keep_pos);
                }
                outcome.blob_may_be_announced_backfills.insert(keep_pos);
                if let Some((att_id, _ptr_exp)) = preserved_unsealed_att {
                    preserved_attachment_ids.insert(att_id);
                    if let Some(folded_exp) = matched_row_expires
                        && folded_exp > 0
                    {
                        outcome.expiry_backfills.insert(keep_pos, folded_exp);
                    }
                }
                for pos in matching_existing_positions {
                    if pos == keep_pos {
                        continue;
                    }
                    outcome.removed_positions.insert(pos);
                    superseded_sealed_positions.insert(pos);
                    if existing_rows[pos].requeue_sealed {
                        dec_count(&mut remaining_requeue_sealed_counts, index);
                    } else {
                        dec_count(&mut surviving_other_counts, index);
                    }
                }
                continue;
            }
            let staged = outcome.stage_item(
                peer,
                index,
                slot_occupied_by_sibling,
                &mut alloc_fresh_idx,
                slot_occupied_by_sibling,
                entry,
                entry_was_corrupt,
                content,
                expected,
                true,
                unread_confirmed,
                true,
                matched_row_prior_place,
                &effective_gone,
                server_now,
                None,
                matched_row_expires,
                idx_non_attachment,
                idx_awaiting_attachment,
            )?;
            // R50-P2-7: Unconditionally retire every positively matched existing row (even when a
            // distinct sibling forced a fresh `target_idx`), decrementing per-index occupancy
            // counts so distinct siblings keep their outbox slot and `OutgoingRecord`.
            for pos in matching_existing_positions {
                outcome.removed_positions.insert(pos);
                superseded_sealed_positions.insert(pos);
                if existing_rows[pos].requeue_sealed {
                    dec_count(&mut remaining_requeue_sealed_counts, index);
                } else {
                    dec_count(&mut surviving_other_counts, index);
                }
            }
            match staged {
                StagedItemResult::Requeued {
                    target_idx: out_idx,
                    att_id,
                    non_attachment,
                    att_expires,
                    prior_place,
                } => {
                    let live_conv_gen = self
                        .contacts
                        .iter()
                        .find(|c| c.peer == *peer)
                        .map(|c| c.state.conversation_gen);
                    let upload_attempt_id = if !non_attachment
                        && let Some(rid) = att_id.as_ref()
                        && rid.len() == 16
                        && let Some(cg) = live_conv_gen
                    {
                        self.vault
                            .tracked_upload_checkpoints(Some(peer))
                            .into_iter()
                            .find(|cp| {
                                cp.conversation_gen == cg
                                    && cp.relay_id.as_slice() == rid.as_slice()
                            })
                            .map(|cp| cp.attempt_id)
                            .unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    claimed_outbox_indices.insert(out_idx);
                    outcome.spliced_again.push(Outgoing {
                        history_index: out_idx,
                        content_digest: resolved_unread_digest.unwrap_or_default(),
                        attachment_id: att_id.unwrap_or_default(),
                        non_attachment,
                        attachment_expires: att_expires,
                        upload_attempt_id,
                        previously_announced: unread_confirmed,
                        prior_place,
                        blob_may_be_announced: true,
                        ..Default::default()
                    });
                }
                StagedItemResult::Dropped => {
                    delete_candidate_indices.insert(index);
                }
            }
        }

        // Phase 2: Stage every non-deferred `requeue_sealed` outbox row individually by position
        // using ONLY that row's own metadata (`R49-P2-4`, `R50-P2-8`).
        for row in &existing_rows {
            if !row.requeue_sealed || superseded_sealed_positions.contains(&row.pos) {
                continue;
            }
            let index = row.history_index;
            dec_count(&mut remaining_requeue_sealed_counts, index);
            let mut entry_was_corrupt = false;
            let entry = match entries.get(&index) {
                Some(entry) => Some(crate::vault::ZeroizingHistoryEntry::new(entry.clone())),
                None => match self.vault.entry(peer, index).await {
                    Ok(entry) => entry.map(crate::vault::ZeroizingHistoryEntry::new),
                    Err(crate::vault::Error::Corrupt(_)) => {
                        entry_was_corrupt = true;
                        None
                    }
                    Err(e) => return Err(describe(&e)),
                },
            };
            let content = match entry.as_ref().and_then(|g| g.as_ref()) {
                Some(entry) => match self.vault.content(peer, index, entry).await {
                    Ok(content) => content.map(crate::vault::ZeroizingKind::new),
                    Err(crate::vault::Error::Corrupt(_)) => None,
                    Err(e) => return Err(describe(&e)),
                },
                None => None,
            };
            let slot_in_use = surviving_other_counts.contains_key(&index)
                || claimed_outbox_indices.contains(&index);
            let slot_occupied_by_sibling =
                slot_in_use || remaining_requeue_sealed_counts.contains_key(&index);
            let staged = outcome.stage_item(
                peer,
                index,
                slot_in_use,
                &mut alloc_fresh_idx,
                slot_occupied_by_sibling,
                entry,
                entry_was_corrupt,
                content,
                &row.content_digest,
                false,
                row.previously_announced,
                row.blob_may_be_announced,
                row.prior_place,
                &effective_gone,
                server_now,
                row.attachment_id,
                row.attachment_expires,
                row.non_attachment,
                false,
            )?;
            match staged {
                StagedItemResult::Requeued {
                    target_idx: out_idx,
                    att_id,
                    non_attachment,
                    att_expires,
                    prior_place,
                } => {
                    claimed_outbox_indices.insert(out_idx);
                    outcome.sealed_updates.insert(
                        row.pos,
                        SealedRowUpdate {
                            new_history_index: out_idx,
                            attachment_id: att_id,
                            non_attachment,
                            attachment_expires: att_expires,
                            prior_place,
                        },
                    );
                }
                StagedItemResult::Dropped => {
                    outcome.removed_positions.insert(row.pos);
                    delete_candidate_indices.insert(index);
                    if let Some(aid) = row.upload_attempt_id
                        && !outcome.dropped_attempt_ids.contains(&aid)
                    {
                        outcome.dropped_attempt_ids.push(aid);
                    }
                }
            }
        }
        // Collect every attachment ID still referenced by any surviving or requeued outbox row,
        // and exclude those IDs from dropped relay cleanup and `gone` tombstones while canceling
        // a dropped row's `Delivery::Failed` history write ONLY when a surviving or requeued row
        // still owns that exact `history_index`.
        let mut surviving_attachment_ids: std::collections::HashSet<[u8; 16]> =
            preserved_attachment_ids;
        let mut surviving_attempt_ids: std::collections::HashSet<[u8; 16]> =
            std::collections::HashSet::new();
        {
            let contact_conv_gen = self
                .contacts
                .iter()
                .find(|c| c.peer == *peer)
                .map(|c| c.state.conversation_gen);
            let contact_outbox = self
                .contacts
                .iter()
                .find(|c| c.peer == *peer)
                .map(|c| c.state.outbox.as_slice())
                .unwrap_or(&[]);
            for row in &existing_rows {
                if outcome.removed_positions.contains(&row.pos) {
                    continue;
                }
                if let Some(aid) = row.upload_attempt_id.or_else(|| {
                    contact_outbox
                        .get(row.pos)
                        .and_then(|o| <[u8; 16]>::try_from(o.upload_attempt_id.as_slice()).ok())
                }) {
                    surviving_attempt_ids.insert(aid);
                }
                if let Some(upd) = outcome.sealed_updates.get(&row.pos) {
                    if !upd.non_attachment
                        && let Some(id) = upd
                            .attachment_id
                            .as_deref()
                            .and_then(|b| <[u8; 16]>::try_from(b).ok())
                            .or(row.attachment_id)
                    {
                        surviving_attachment_ids.insert(id);
                    }
                } else if !row.non_attachment
                    && let Some(id) = row.attachment_id.or_else(|| {
                        contact_outbox
                            .get(row.pos)
                            .and_then(|o| <[u8; 16]>::try_from(o.attachment_id.as_slice()).ok())
                    })
                {
                    surviving_attachment_ids.insert(id);
                }
            }
            for o in &outcome.spliced_again {
                if !o.non_attachment
                    && let Ok(id) = <[u8; 16]>::try_from(o.attachment_id.as_slice())
                {
                    surviving_attachment_ids.insert(id);
                }
                if let Ok(aid) = <[u8; 16]>::try_from(o.upload_attempt_id.as_slice()) {
                    surviving_attempt_ids.insert(aid);
                }
            }
            // R9-13: Also preserve any tracked upload attempt whose relay ID is still owned by a
            // surviving outbox sibling so dropping one duplicate row never forgets the live
            // sibling's checkpoint or aborts its active upload worker.
            if !surviving_attachment_ids.is_empty()
                && let Some(cg) = contact_conv_gen
            {
                for cp in self.vault.tracked_upload_checkpoints(Some(peer)) {
                    if cp.conversation_gen == cg
                        && let Ok(rid) = <[u8; 16]>::try_from(cp.relay_id.as_slice())
                        && surviving_attachment_ids.contains(&rid)
                        && let Ok(aid) = <[u8; 16]>::try_from(cp.attempt_id.as_slice())
                    {
                        surviving_attempt_ids.insert(aid);
                    }
                }
            }
        }
        if !surviving_attempt_ids.is_empty() {
            outcome
                .dropped_attempt_ids
                .retain(|aid| !surviving_attempt_ids.contains(aid));
        }
        if !surviving_attachment_ids.is_empty() {
            outcome
                .dropped_attachment_ids
                .retain(|id| !surviving_attachment_ids.contains(id));
            outcome
                .protected_dropped_attachment_ids
                .retain(|id| !surviving_attachment_ids.contains(id));
            outcome
                .gone_attachment_ids
                .retain(|id| !surviving_attachment_ids.contains(id));
            outcome.dropped_non_gone_attachments.retain(|cleanup| {
                if let Some(id) = cleanup.expected_att_id
                    && surviving_attachment_ids.contains(&id)
                {
                    return false;
                }
                if let Some(hpos) = cleanup.history_pos
                    && let Some((_, entry)) = outcome.history.get(hpos)
                    && let Some(Kind::Attachment(ptr)) =
                        entry.content.as_ref().and_then(|c| c.kind.as_ref())
                    && let Ok(id) = <[u8; 16]>::try_from(ptr.id.as_slice())
                    && surviving_attachment_ids.contains(&id)
                {
                    return false;
                }
                true
            });
        }
        // R52-P2-15 + R53-P2-5 + R54-P2-10: Cancel a dropped row's `Delivery::Failed` history
        // write ONLY when a surviving or requeued outbox row still owns that exact `history_index`
        // (`claimed_outbox_indices` or `surviving_other_counts`). If no survivor owns `h_idx` but
        // `h_att_id` survives at a DIFFERENT history index, keep `Delivery::Failed` (so `h_idx`
        // does not stay permanently `Pending`) while clearing `entry.gone` and `gone_indices` ONLY
        // when the dropped row's `HistoryEntry` was NOT already `gone == true` and `h_att_id` is
        // NOT in `effective_gone`.
        if !outcome.dropped_history_writes.is_empty() {
            let mut cancelled_hpos: std::collections::HashSet<usize> =
                std::collections::HashSet::new();
            let mut clear_gone_hpos: std::collections::HashSet<usize> =
                std::collections::HashSet::new();
            for &(hpos, h_idx, h_att_id, was_already_gone) in &outcome.dropped_history_writes {
                let slot_survives = claimed_outbox_indices.contains(&h_idx)
                    || surviving_other_counts.contains_key(&h_idx);
                let att_survives =
                    h_att_id.is_some_and(|id| surviving_attachment_ids.contains(&id));
                let att_durably_gone = h_att_id.is_some_and(|id| effective_gone.contains(&id));
                if slot_survives {
                    cancelled_hpos.insert(hpos);
                } else if att_survives && !was_already_gone && !att_durably_gone {
                    clear_gone_hpos.insert(hpos);
                }
            }
            for &hpos in &clear_gone_hpos {
                if let Some((h_idx, entry)) = outcome.history.get_mut(hpos) {
                    entry.gone = false;
                    outcome.gone_indices.remove(h_idx);
                }
            }
            if !cancelled_hpos.is_empty() {
                let mut index_map: Vec<Option<usize>> = vec![None; outcome.history.len()];
                let mut new_history =
                    Vec::with_capacity(outcome.history.len().saturating_sub(cancelled_hpos.len()));
                for (old_pos, (h_idx, mut entry)) in outcome.history.drain(..).enumerate() {
                    if cancelled_hpos.contains(&old_pos) {
                        entry.zeroize_secrets();
                        outcome.gone_indices.remove(&h_idx);
                    } else {
                        index_map[old_pos] = Some(new_history.len());
                        new_history.push((h_idx, entry));
                    }
                }
                outcome.history = new_history;
                for cleanup in &mut outcome.dropped_non_gone_attachments {
                    cleanup.history_pos = cleanup
                        .history_pos
                        .and_then(|p| index_map.get(p).copied().flatten());
                }
            }
        }
        // Emit `OutgoingRecord` deletions ONLY for indices that no surviving outbox row owns.
        for idx in delete_candidate_indices {
            if !surviving_other_counts.contains_key(&idx) && !claimed_outbox_indices.contains(&idx)
            {
                outcome.outbox.push((*peer, idx, None));
            }
        }
        // Pre-read surviving `PendingUpload` credentials for any dropped non-gone attachment so
        // unconditional `PendingAttachmentDelete` rows are staged atomically before mutating state.
        type DroppedUploadCreds = (
            [u8; 16],
            [u8; 16],
            zeroize::Zeroizing<Vec<u8>>,
            zeroize::Zeroizing<Vec<u8>>,
            u64,
            bool,
        );
        let row_protects_completed_blob = |aid: [u8; 16], rid: [u8; 16]| {
            existing_rows.iter().any(|r| {
                (r.previously_announced || r.blob_may_be_announced)
                    && (r.upload_attempt_id == Some(aid) || r.attachment_id == Some(rid))
            })
        };
        let mut dropped_uploads: Vec<DroppedUploadCreds> = Vec::new();
        for &aid in &outcome.dropped_attempt_ids {
            match self.vault.upload(peer, &aid).await {
                Ok(Some(pending)) if pending.phase == UPLOAD_PHASE_UPLOADING => {
                    if let Ok(rid) = <[u8; 16]>::try_from(pending.relay_id.as_slice())
                        && !surviving_attachment_ids.contains(&rid)
                        && !outcome.gone_attachment_ids.contains(&rid)
                    {
                        dropped_uploads.push((
                            aid,
                            rid,
                            zeroize::Zeroizing::new(pending.key.clone()),
                            zeroize::Zeroizing::new(pending.token.clone()),
                            pending.expires,
                            row_protects_completed_blob(aid, rid),
                        ));
                    }
                }
                Ok(_) | Err(crate::vault::Error::Corrupt(_)) => {}
                Err(e) => return Err(describe(&e)),
            }
        }
        // Also find any tracked `PendingUpload` matching dropped attachment IDs (both unprotected
        // and `protects_completed_blob()` rows) if `Outgoing.upload_attempt_id` was empty.
        let lookup_rids: Vec<[u8; 16]> = outcome
            .dropped_attachment_ids
            .iter()
            .chain(outcome.protected_dropped_attachment_ids.iter())
            .copied()
            .collect();
        for rid in lookup_rids {
            if outcome.gone_attachment_ids.contains(&rid)
                || surviving_attachment_ids.contains(&rid)
                || dropped_uploads.iter().any(|(_, r, _, _, _, _)| *r == rid)
            {
                continue;
            }
            let matching_aid = self
                .vault
                .tracked_upload_checkpoints(Some(peer))
                .into_iter()
                .find(|cp| {
                    cp.relay_id.as_slice() == rid.as_slice()
                        && cp.conversation_gen == conversation_gen
                })
                .and_then(|cp| <[u8; 16]>::try_from(cp.attempt_id.as_slice()).ok());
            if let Some(aid) = matching_aid {
                if !outcome.dropped_attempt_ids.contains(&aid) {
                    outcome.dropped_attempt_ids.push(aid);
                }
                match self.vault.upload(peer, &aid).await {
                    Ok(Some(pending)) if pending.phase == UPLOAD_PHASE_UPLOADING => {
                        dropped_uploads.push((
                            aid,
                            rid,
                            zeroize::Zeroizing::new(pending.key.clone()),
                            zeroize::Zeroizing::new(pending.token.clone()),
                            pending.expires,
                            row_protects_completed_blob(aid, rid),
                        ));
                    }
                    Ok(_) | Err(crate::vault::Error::Corrupt(_)) => {}
                    Err(e) => return Err(describe(&e)),
                }
            }
        }

        // Stage all pending relay deletions into a cloned queue BEFORE mutating contact state so
        // capacity failures leave contact state and `pending_attachment_deletes` untouched.
        let deleted_ids: HashSet<[u8; 16]> = self
            .contacts
            .iter()
            .find(|c| c.peer == *peer)
            .ok_or("no such chat")?
            .state
            .deleted_attachments
            .iter()
            .filter_map(|d| <[u8; 16]>::try_from(d.id.as_slice()).ok())
            .collect();
        let mut staged_deletes = self.state.pending_attachment_deletes.clone();
        let mut did_stage_delete = false;
        for cleanup in &outcome.dropped_non_gone_attachments {
            if let Some(hpos) = cleanup.history_pos
                && let Some((drop_idx, entry)) = outcome.history.get(hpos)
                && !entry.gone
                && let Some(Kind::Attachment(ptr)) =
                    entry.content.as_ref().and_then(|c| c.kind.as_ref())
                && let Ok(rid) = <[u8; 16]>::try_from(ptr.id.as_slice())
                && cleanup.expected_att_id.is_none_or(|want| want == rid)
                && !deleted_ids.contains(&rid)
                && !(ptr.expires > 0 && ptr.expires <= server_now)
                && ptr.key.len() == session::attachment::KEY_LENGTH
            {
                if !enqueue_pending_delete(
                    &mut staged_deletes,
                    PendingAttachmentDelete {
                        id: rid.to_vec(),
                        key: ptr.key.clone(),
                        peer: peer.to_vec(),
                        conversation_gen,
                        history_index: Some(*drop_idx),
                        upload_token: Vec::new(),
                        only_if_incomplete: false,
                        expires: ptr.expires,
                    },
                    server_now,
                    HARD_MAX_PENDING_ATTACHMENT_DELETES,
                ) {
                    return Err(
                        "too many pending attachment deletions; reconnect to sync and retry."
                            .into(),
                    );
                }
                did_stage_delete = true;
            }
        }
        for (_aid, rid, mut key, mut token, expires, only_if_incomplete) in dropped_uploads {
            if deleted_ids.contains(&rid) || (expires > 0 && expires <= server_now) {
                continue;
            }
            if key.len() == session::attachment::KEY_LENGTH || !token.is_empty() {
                if !enqueue_pending_delete(
                    &mut staged_deletes,
                    PendingAttachmentDelete {
                        id: rid.to_vec(),
                        key: std::mem::take(&mut *key),
                        peer: peer.to_vec(),
                        conversation_gen,
                        history_index: None,
                        upload_token: std::mem::take(&mut *token),
                        only_if_incomplete,
                        expires,
                    },
                    server_now,
                    HARD_MAX_PENDING_ATTACHMENT_DELETES,
                ) {
                    return Err(
                        "too many pending attachment deletions; reconnect to sync and retry."
                            .into(),
                    );
                }
                did_stage_delete = true;
            }
        }

        // No contact state changes until every fallible read and delete-queue check has succeeded.
        let state = &mut self.contact(peer).ok_or("no such chat")?.state;
        outcome.apply(state);
        if all_sealed {
            state.needs_requeue_sealed = deferred_in_flight;
        }
        self.state.pending_attachment_deletes = staged_deletes;
        outcome.staged_deletes = did_stage_delete;
        Ok(outcome)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn entry_matches_outbox_item(
        &self,
        peer: &PublicKey,
        index: u64,
        entry: &HistoryEntry,
        raw_att_id: &[u8],
        awaits_upload: bool,
        non_attachment: bool,
        expected_digest: &[u8],
        verify_non_attachment_digest: bool,
    ) -> crate::vault::Result<bool> {
        if !entry_matches_expected_attachment_id(
            entry,
            raw_att_id,
            awaits_upload,
            non_attachment,
            expected_digest,
            verify_non_attachment_digest,
        ) {
            return Ok(false);
        }
        // R46-P2-7 + R46-P3-5: Verify file-backed non-attachment digests on EVERY settlement path
        // (wrapping the temporary `Kind` in `ZeroizingKind`), preserving unrelated readable rows
        // untouched while still allowing broken/missing files to fail when
        // `!verify_non_attachment_digest`.
        if entry.file > 0 && raw_att_id.len() != 16 && !awaits_upload && expected_digest.len() == 32
        {
            return match self.vault.content(peer, index, entry).await {
                Ok(Some(kind)) => {
                    let kind = crate::vault::ZeroizingKind::new(kind);
                    Ok(kind.as_ref().is_some_and(|k| {
                        crate::vault::content_kind_digest_of(k) == expected_digest
                    }))
                }
                Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {
                    Ok(!verify_non_attachment_digest)
                }
                Err(e) => Err(e),
            };
        }
        Ok(true)
    }
}

/// Whether `entry`'s content matches the outbox item metadata (`R39-P2-2`, `R40-P2-5`, `R41-P2-5`,
/// `R45-P2-1`, `R45-P2-2`, `R46-P2-4`, `R46-P2-7`), requiring `entry.outgoing == true`, validating
/// placeholder digests for `awaits_upload`, rejecting empty-ID placeholders for `!awaits_upload`,
/// and requiring saved `expected_digest` match before mutating any readable non-attachment row.
fn entry_matches_expected_attachment_id(
    entry: &HistoryEntry,
    raw_att_id: &[u8],
    awaits_upload: bool,
    non_attachment: bool,
    expected_digest: &[u8],
    strict_attachment_digest: bool,
) -> bool {
    if !entry.outgoing {
        return false;
    }
    if awaits_upload {
        return matches!(
            entry.content.as_ref().and_then(|c| c.kind.as_ref()),
            Some(kind @ Kind::Attachment(ptr))
                if (ptr.id.is_empty()
                    && (expected_digest.len() != 32
                        || crate::vault::content_kind_digest_of(kind) == expected_digest))
                    || (raw_att_id.len() == 16
                        && ptr.id.as_slice() == raw_att_id
                        && (!strict_attachment_digest
                            || expected_digest.len() != 32
                            || crate::vault::content_kind_digest_of(kind) == expected_digest))
        );
    }
    if non_attachment {
        if matches!(
            entry.content.as_ref().and_then(|c| c.kind.as_ref()),
            Some(Kind::Attachment(_))
        ) {
            return false;
        }
        if entry.file == 0 && expected_digest.len() == 32 {
            return entry
                .content
                .as_ref()
                .and_then(|c| c.kind.as_ref())
                .is_some_and(|kind| crate::vault::content_kind_digest_of(kind) == expected_digest);
        }
        return true;
    }
    if raw_att_id.len() != 16 {
        if let Some(kind @ Kind::Attachment(ptr)) =
            entry.content.as_ref().and_then(|c| c.kind.as_ref())
        {
            return !ptr.id.is_empty()
                && expected_digest.len() == 32
                && crate::vault::content_kind_digest_of(kind) == expected_digest;
        }
        if entry.file == 0
            && expected_digest.len() == 32
            && let Some(kind) = entry.content.as_ref().and_then(|c| c.kind.as_ref())
        {
            return crate::vault::content_kind_digest_of(kind) == expected_digest;
        }
        return true;
    }
    matches!(
        entry.content.as_ref().and_then(|c| c.kind.as_ref()),
        Some(kind @ Kind::Attachment(ptr))
            if ptr.id.as_slice() == raw_att_id
                && (!strict_attachment_digest
                    || expected_digest.len() != 32
                    || crate::vault::content_kind_digest_of(kind) == expected_digest)
    )
}

pub(super) struct FailWaitingOutcome {
    pub(super) reason: String,
    pub(super) released_indices: Vec<u64>,
    pub(super) aborted_attempts: Vec<[u8; 16]>,
    pub(super) cleared_relay_ids: Vec<[u8; 16]>,
    pub(super) staged_deletes: bool,
}

struct SealedRowUpdate {
    new_history_index: u64,
    attachment_id: Option<Vec<u8>>,
    non_attachment: bool,
    attachment_expires: Option<u64>,
    prior_place: u64,
}

enum StagedItemResult {
    Requeued {
        target_idx: u64,
        att_id: Option<Vec<u8>>,
        non_attachment: bool,
        att_expires: Option<u64>,
        prior_place: u64,
    },
    Dropped,
}

struct DroppedAttachmentCleanup {
    history_pos: Option<usize>,
    expected_att_id: Option<[u8; 16]>,
}

#[derive(Default)]
pub(super) struct RequeueOutcome {
    pub(super) outbox: Vec<(PublicKey, u64, Option<OutgoingRecord>)>,
    pub(super) history: Vec<(u64, HistoryEntry)>,
    dropped_missing: BTreeSet<u64>,
    dropped_non_gone_attachments: Vec<DroppedAttachmentCleanup>,
    dropped_history_writes: Vec<(usize, u64, Option<[u8; 16]>, bool)>,
    pub(super) dropped_attachment_ids: Vec<[u8; 16]>,
    protected_dropped_attachment_ids: Vec<[u8; 16]>,
    pub(super) gone_indices: BTreeSet<u64>,
    pub(super) gone_attachment_ids: Vec<[u8; 16]>,
    pub(super) dropped_attempt_ids: Vec<[u8; 16]>,
    pub(super) staged_deletes: bool,
    sealed_updates: BTreeMap<usize, SealedRowUpdate>,
    previously_announced_backfills: BTreeSet<usize>,
    blob_may_be_announced_backfills: BTreeSet<usize>,
    resend_after_delete_positions: BTreeSet<usize>,
    expiry_backfills: BTreeMap<usize, u64>,
    removed_positions: BTreeSet<usize>,
    spliced_again: Vec<Outgoing>,
}

impl RequeueOutcome {
    #[allow(clippy::too_many_arguments)]
    fn stage_item(
        &mut self,
        peer: &PublicKey,
        index: u64,
        needs_fresh_idx: bool,
        alloc_fresh_idx: &mut dyn FnMut() -> Result<u64, String>,
        slot_occupied_by_sibling: bool,
        mut entry: Option<crate::vault::ZeroizingHistoryEntry>,
        entry_was_corrupt: bool,
        mut content: Option<crate::vault::ZeroizingKind>,
        expected_digest: &[u8],
        resend: bool,
        previously_announced: bool,
        blob_may_be_announced: bool,
        outbox_prior_place: u64,
        pending_gone_ids: &std::collections::HashSet<[u8; 16]>,
        server_now: u64,
        outbox_att_id: Option<[u8; 16]>,
        outbox_att_expires: Option<u64>,
        outbox_non_attachment: bool,
        awaiting_attachment: bool,
    ) -> Result<StagedItemResult, String> {
        // R41-P2-6 + R42-P2-9 + R44-P3-3 + R46-P3-5 + R49-P3-1: Wrap serialized bytes in
        // `Zeroizing`, own decoded `content` in `ZeroizingKind`, and keep `entry` in
        // `ZeroizingHistoryEntry` so digest rejections wipe plaintext on drop.
        let content_bytes = content
            .as_ref()
            .and_then(|kind| kind.as_ref())
            .map(|kind| zeroize::Zeroizing::new(kind.to_bytes()));
        let digest_ok = content_bytes.as_ref().is_some_and(|bytes| {
            expected_digest.len() == 32
                && crate::vault::content_kind_digest(bytes) == expected_digest
        });
        // R46-P2-7 + R47-P2-7: Require `digest_ok` (when `expected_digest.len() == 32` and
        // `content` is readable) before mutating unrelated history rows, carry `Awaiting.attachment`
        // evidence (`outbox_non_attachment` / `awaiting_attachment`), and reject empty-ID
        // waiting upload placeholders (`ptr.id.is_empty()`) so unrelated attachment rows and
        // waiting placeholders are preserved untouched instead of overwritten with `content = None`.
        let entry_ref = entry.as_ref().and_then(|g| g.as_ref());
        let entry_matches_outbox = entry_ref.is_none_or(|e| {
            if !e.outgoing {
                return false;
            }
            let kind_ref = e.content.as_ref().and_then(|c| c.kind.as_ref());
            let entry_is_any_attachment = matches!(kind_ref, Some(Kind::Attachment(_)));
            let entry_is_concrete_attachment =
                matches!(kind_ref, Some(Kind::Attachment(ptr)) if !ptr.id.is_empty());
            if let Some(id) = outbox_att_id {
                let strict_digest = matches!(
                    e.delivery(),
                    Delivery::Sent | Delivery::Read | Delivery::Downloaded
                ) || slot_occupied_by_sibling;
                entry_matches_expected_attachment_id(
                    e,
                    &id,
                    false,
                    false,
                    expected_digest,
                    strict_digest,
                )
            } else if outbox_non_attachment {
                !entry_is_any_attachment
                    && (expected_digest.len() != 32 || content.is_none() || digest_ok)
            } else if awaiting_attachment {
                entry_is_concrete_attachment
                    && (expected_digest.len() != 32 || content.is_none() || digest_ok)
            } else if !entry_is_any_attachment {
                expected_digest.len() != 32 || content.is_none() || digest_ok
            } else {
                entry_is_concrete_attachment
                    && (expected_digest.len() != 32 || content.is_none() || digest_ok)
            }
        });
        let entry_present_mismatch = entry_ref.is_some() && !entry_matches_outbox;
        let unconfirmed_digest_reject_pre =
            outbox_att_id.is_none() && (content.is_none() || !digest_ok);
        // R44-P2-5: Prefer authenticated `Outgoing.attachment_expires` over a potentially damaged
        // `HistoryEntry` `ptr.expires`, and require `digest_ok` (or legacy empty digest) before
        // trusting `ptr.expires` on `outbox_att_id`-bound rows so a tampered past `ptr.expires`
        // cannot mark a live relay attachment `gone` and skip deletion.
        let att_expired = match outbox_att_expires {
            Some(exp) => exp > 0 && exp <= server_now,
            None => {
                (digest_ok || expected_digest.len() != 32)
                    && matches!(
                        content.as_ref().and_then(|k| k.as_ref()),
                        Some(Kind::Attachment(ptr)) if ptr.expires > 0 && ptr.expires <= server_now
                    )
            }
        };
        let excluded_gone_att_id = if unconfirmed_digest_reject_pre {
            None
        } else {
            match (entry_ref, content.as_ref().and_then(|k| k.as_ref())) {
                (Some(entry), Some(Kind::Attachment(ptr)))
                    if entry_matches_outbox
                        && (entry.gone
                            || att_expired
                            || <[u8; 16]>::try_from(ptr.id.as_slice())
                                .is_ok_and(|id| pending_gone_ids.contains(&id))) =>
                {
                    Some(<[u8; 16]>::try_from(ptr.id.as_slice()).ok())
                }
                _ => outbox_att_id
                    .filter(|id| att_expired || pending_gone_ids.contains(id))
                    .map(Some),
            }
        };
        let can_requeue = entry_ref.is_some_and(|e| !e.gone)
            && !unconfirmed_digest_reject_pre
            && entry_matches_outbox
            && excluded_gone_att_id.is_none()
            && content.as_ref().and_then(|k| k.as_ref()).is_some()
            && content_bytes.is_some()
            && digest_ok;
        if can_requeue {
            // R51-P3-5: Allocate a fresh index strictly AFTER confirming `can_requeue` so
            // dropping an already-gone or un-requeueable row never fails with `history index
            // overflow` when `history_len == u64::MAX`.
            let target_idx = if needs_fresh_idx {
                alloc_fresh_idx()?
            } else {
                index
            };
            let mut taken_entry = entry.as_mut().and_then(|g| g.take()).unwrap();
            let saved_prior_place = if target_idx != index {
                0
            } else if taken_entry.place > 0 {
                taken_entry.place
            } else {
                outbox_prior_place
            };
            let mut bytes = content_bytes.unwrap();
            let (att_id, is_non_att, att_exp) =
                match content.as_ref().and_then(|k| k.as_ref()).unwrap() {
                    Kind::Attachment(ptr) => (
                        (!ptr.id.is_empty()).then(|| ptr.id.clone()),
                        false,
                        Some(match outbox_att_expires {
                            Some(exp) if exp > 0 && ptr.expires == 0 => exp,
                            Some(exp) if exp > 0 && ptr.expires > 0 => exp.min(ptr.expires),
                            _ => ptr.expires,
                        }),
                    ),
                    _ => (None, true, None),
                };
            if target_idx != index {
                // R49-P2-4: `index` is occupied by a distinct surviving outbox sibling; materialize
                // a self-contained `Pending` history entry at `target_idx` (re-embedding any
                // separated inline `Kind::File` payload) so `target_idx` has its own consistent
                // `(HistoryEntry, OutgoingRecord)` without clobbering `index`.
                if taken_entry.file > 0
                    && let Some(full_kind) = content.as_mut().and_then(|k| k.take())
                {
                    let clock = taken_entry.content.as_ref().map_or(0, |c| c.clock);
                    taken_entry.content = Some(Content {
                        clock,
                        kind: Some(full_kind),
                        events: None,
                    });
                    taken_entry.file = 0;
                }
                taken_entry.set_delivery(Delivery::Pending);
                taken_entry.place = 0;
                self.history.push((target_idx, taken_entry));
            } else if resend {
                taken_entry.set_delivery(taken_entry.delivery().after(Step::Resent));
                if taken_entry.delivery() == Delivery::Pending {
                    taken_entry.place = 0;
                }
                self.history.push((index, taken_entry));
            } else {
                taken_entry.zeroize_secrets();
            }
            self.outbox.push((
                *peer,
                target_idx,
                Some(OutgoingRecord::unsealed(std::mem::take(&mut *bytes))),
            ));
            Ok(StagedItemResult::Requeued {
                target_idx,
                att_id,
                non_attachment: is_non_att,
                att_expires: att_exp,
                prior_place: saved_prior_place,
            })
        } else {
            let is_gone_attachment = excluded_gone_att_id.is_some();
            let digest_rejected = unconfirmed_digest_reject_pre || !digest_ok;
            let unconfirmed_digest_reject = digest_rejected && outbox_att_id.is_none();
            let mut history_pos: Option<usize> = None;
            // R50-P2-8 + R51-P2-15: Never overwrite an occupied sibling's readable history entry
            // when this row failed digest verification (`digest_rejected`, even if `outbox_att_id`
            // matches a colliding sibling's `attachment_id`), and never write a missing/corrupt
            // failure tombstone onto an index occupied by a surviving sibling.
            if entry_matches_outbox
                && !(slot_occupied_by_sibling && digest_rejected)
                && entry.as_ref().and_then(|g| g.as_ref()).is_some()
            {
                // R59-P1-2 + R59-P1-6 + R60-P3-1: Check delivery while borrowing the
                // `ZeroizingHistoryEntry` guard BEFORE calling `take()` so early return on an
                // already-delivered entry wipes its plaintext and key buffers on drop.
                if !is_gone_attachment
                    && entry.as_ref().and_then(|g| g.as_ref()).is_some_and(|e| {
                        matches!(
                            e.delivery(),
                            Delivery::Sent | Delivery::Read | Delivery::Downloaded
                        )
                    })
                {
                    self.dropped_missing.insert(index);
                    return Ok(StagedItemResult::Dropped);
                }
                let mut taken_entry = entry.as_mut().and_then(|g| g.take()).unwrap();
                let was_already_gone = taken_entry.gone;
                if !matches!(
                    taken_entry.delivery(),
                    Delivery::Sent | Delivery::Read | Delivery::Downloaded
                ) {
                    if previously_announced && !unconfirmed_digest_reject {
                        taken_entry.set_delivery(Delivery::Sent);
                    } else {
                        taken_entry.set_delivery(Delivery::Failed);
                    }
                }
                if previously_announced
                    && !unconfirmed_digest_reject
                    && taken_entry.place == 0
                    && outbox_prior_place > 0
                {
                    taken_entry.place = outbox_prior_place;
                }
                if unconfirmed_digest_reject {
                    // R41-P2-6: Strip the unverified content (and any tampered `gone` bit)
                    // from the persisted `Failed` tombstone so post-reload
                    // `started_upload_is_failed_or_gone` can never cancel an unrelated upload.
                    taken_entry.zeroize_secrets();
                    taken_entry.content = None;
                    taken_entry.gone = false;
                } else if is_gone_attachment {
                    // R24-P2-5: Heal `entry.gone = true` durably when requeue drops an
                    // expired or `deleted_attachments`-tombstoned attachment so it no longer
                    // depends on an unexpirable tombstone and immediately reflects gone in UI.
                    taken_entry.gone = true;
                } else if let Some(Kind::Attachment(ptr)) =
                    taken_entry.content.as_ref().and_then(|c| c.kind.as_ref())
                    && let Ok(att_id) = <[u8; 16]>::try_from(ptr.id.as_slice())
                {
                    if previously_announced || blob_may_be_announced {
                        if !self.protected_dropped_attachment_ids.contains(&att_id) {
                            self.protected_dropped_attachment_ids.push(att_id);
                        }
                    } else if !self.dropped_attachment_ids.contains(&att_id) {
                        self.dropped_attachment_ids.push(att_id);
                    }
                }
                let dropped_entry_att_id = taken_entry
                    .content
                    .as_ref()
                    .and_then(|c| c.kind.as_ref())
                    .and_then(|k| match k {
                        Kind::Attachment(ptr) => <[u8; 16]>::try_from(ptr.id.as_slice()).ok(),
                        _ => None,
                    })
                    .or(outbox_att_id);
                let hpos = self.history.len();
                history_pos = Some(hpos);
                self.history.push((index, taken_entry));
                self.dropped_history_writes.push((
                    hpos,
                    index,
                    dropped_entry_att_id,
                    was_already_gone,
                ));
            } else if !entry_present_mismatch
                && !slot_occupied_by_sibling
                && (outbox_att_id.is_some() || entry_was_corrupt || previously_announced)
            {
                // R39-P2-9 + R44-P2-9 + R50-P2-8 + R9-8: Overwrite a corrupt or missing history row
                // ONLY when no surviving sibling owns `index` and no unrelated readable
                // `HistoryEntry` sits at `index`, preserving `Delivery::Sent` + `outbox_prior_place`
                // whenever `previously_announced` proves the message was already delivered.
                let restored_place = if previously_announced {
                    outbox_prior_place
                } else {
                    0
                };
                let content = outbox_att_id.map(|att_id| Content {
                    clock: restored_place,
                    kind: Some(Kind::Attachment(crate::content::AttachmentPointer {
                        id: att_id.to_vec(),
                        key: Vec::new(),
                        size: 0,
                        name: String::new(),
                        mime: String::new(),
                        expires: 0,
                    })),
                    events: None,
                });
                let mut tombstone = HistoryEntry {
                    outgoing: true,
                    at: now(),
                    place: restored_place,
                    gone: is_gone_attachment,
                    synthetic_attachment_placeholder: content.is_some(),
                    content,
                    ..HistoryEntry::default()
                };
                tombstone.set_delivery(if previously_announced {
                    Delivery::Sent
                } else {
                    Delivery::Failed
                });
                let hpos = self.history.len();
                history_pos = Some(hpos);
                self.history.push((index, tombstone));
                self.dropped_history_writes
                    .push((hpos, index, outbox_att_id, false));
            }
            if is_gone_attachment {
                // R45-P1-1 + R50-P2-8: Never mark a mismatched or unowned sibling-occupied index
                // gone in `gone_indices` / `ui.gone`, while still keeping A in
                // `gone_attachment_ids` for ID-based cleanup.
                if !entry_present_mismatch && (!slot_occupied_by_sibling || history_pos.is_some()) {
                    self.gone_indices.insert(index);
                }
                if let Some(Some(att_id)) = excluded_gone_att_id
                    && !self.gone_attachment_ids.contains(&att_id)
                {
                    self.gone_attachment_ids.push(att_id);
                }
            } else {
                if let Some(att_id) = outbox_att_id {
                    if previously_announced || blob_may_be_announced {
                        if !self.protected_dropped_attachment_ids.contains(&att_id) {
                            self.protected_dropped_attachment_ids.push(att_id);
                        }
                    } else if !self.dropped_attachment_ids.contains(&att_id) {
                        self.dropped_attachment_ids.push(att_id);
                    }
                }
                if !previously_announced
                    && !blob_may_be_announced
                    && !unconfirmed_digest_reject
                    && !entry_present_mismatch
                {
                    self.dropped_non_gone_attachments
                        .push(DroppedAttachmentCleanup {
                            history_pos,
                            expected_att_id: outbox_att_id,
                        });
                }
            }
            self.dropped_missing.insert(index);
            Ok(StagedItemResult::Dropped)
        }
    }

    fn apply(&self, state: &mut ContactState) {
        if let Some(max_idx) = self.history.iter().map(|(idx, _)| *idx).max() {
            state.history_len = state.history_len.max(max_idx.saturating_add(1));
        }
        // R49-P2-4: Mutate and filter `state.outbox` strictly by original row position so
        // colliding siblings sharing `history_index` are never cross-contaminated or erased.
        let mut pos = 0usize;
        state.outbox.retain_mut(|outgoing| {
            let cur_pos = pos;
            pos += 1;
            if self.removed_positions.contains(&cur_pos) {
                return false;
            }
            if self.previously_announced_backfills.contains(&cur_pos) {
                outgoing.previously_announced = true;
            }
            if self.blob_may_be_announced_backfills.contains(&cur_pos) {
                outgoing.blob_may_be_announced = true;
            }
            if self.resend_after_delete_positions.contains(&cur_pos) {
                outgoing.resend_after_delete = true;
            }
            if let Some(upd) = self.sealed_updates.get(&cur_pos) {
                outgoing.history_index = upd.new_history_index;
                outgoing.sealed = false;
                outgoing.clock = 0;
                outgoing.dispatched = false;
                outgoing.resend_after_delete = false;
                if outgoing.prior_place == 0 && upd.prior_place > 0 {
                    outgoing.prior_place = upd.prior_place;
                }
                if !outgoing.awaits_upload
                    && outgoing.attachment_id.len() != 16
                    && let Some(ref id) = upd.attachment_id
                    && id.len() == 16
                {
                    outgoing.attachment_id = id.clone();
                }
                if upd.non_attachment {
                    outgoing.non_attachment = true;
                    outgoing.awaits_upload = false;
                    outgoing.attachment_id.clear();
                    outgoing.attachment_expires = None;
                }
                if !outgoing.non_attachment
                    && outgoing.attachment_expires.is_none()
                    && let Some(exp) = upd.attachment_expires
                {
                    outgoing.attachment_expires = Some(exp);
                }
            }
            if !outgoing.non_attachment
                && let Some(&folded_exp) = self.expiry_backfills.get(&cur_pos)
                && folded_exp > 0
            {
                outgoing.attachment_expires = Some(match outgoing.attachment_expires {
                    Some(cur) if cur > 0 => cur.min(folded_exp),
                    _ => folded_exp,
                });
            }
            true
        });
        if !self.spliced_again.is_empty() {
            state
                .outbox
                .splice(0..0, self.spliced_again.iter().cloned());
        }
    }

    pub(super) fn log_missing(&self, ui: &Ui, peer: &PublicKey) {
        for index in self.dropped_missing.difference(&self.gone_indices) {
            ui.log(format!(
                "Dropped pending message #{index} for {}: original history content missing or failed integrity check",
                short(peer)
            ));
        }
    }
}

impl<V: VaultStore> Engine<V> {
    /// Complete post-commit cleanup for any expired, deleted, or corrupt outbox items dropped
    /// during requeue: release sign-in holds, update reactive `ui.gone`, abort/forget matching
    /// upload attempts, clear preview/stream caches, and wake `sync()` to drain any staged
    /// `PendingAttachmentDelete` rows strictly outside `peer_flush_lock` and `Engine::inner`.
    pub(super) async fn finalize_requeue_gone(
        &self,
        vgen: u64,
        inner: &mut Inner<impl VaultStore>,
        peer: &PublicKey,
        outcome: &RequeueOutcome,
    ) {
        if !self.is_live(vgen)
            || (outcome.gone_indices.is_empty()
                && outcome.gone_attachment_ids.is_empty()
                && outcome.dropped_missing.is_empty()
                && outcome.dropped_attachment_ids.is_empty()
                && outcome.dropped_attempt_ids.is_empty()
                && !outcome.staged_deletes)
        {
            return;
        }
        for &idx in &outcome.dropped_missing {
            self.release_if_unheld(inner, peer, idx);
            if inner
                .contact(peer)
                .is_none_or(|c| !c.state.outbox.iter().any(|o| o.history_index == idx))
            {
                self.queue.notify_outbox_index_settled(peer, idx);
            }
        }
        for &idx in &outcome.gone_indices {
            self.release_if_unheld(inner, peer, idx);
            if inner
                .contact(peer)
                .is_none_or(|c| !c.state.outbox.iter().any(|o| o.history_index == idx))
            {
                self.queue.notify_outbox_index_settled(peer, idx);
            }
        }
        if !outcome.gone_indices.is_empty() {
            self.ui.gone.update(|gone| {
                for &idx in &outcome.gone_indices {
                    gone.insert((*peer, idx));
                }
            });
        }
        if !outcome.gone_indices.is_empty() || !outcome.dropped_missing.is_empty() {
            self.ui.files_revision.update(|v| {
                *v = v.wrapping_add(1);
            });
        }
        let conv_gen = inner
            .contacts
            .iter()
            .find(|c| c.peer == *peer)
            .map_or(0, |c| c.state.conversation_gen);
        let mut attempts_to_forget = outcome.dropped_attempt_ids.clone();
        let all_relay_ids: Vec<[u8; 16]> = outcome
            .gone_attachment_ids
            .iter()
            .chain(outcome.dropped_attachment_ids.iter())
            .copied()
            .collect();
        if !all_relay_ids.is_empty() {
            for cp in inner.vault.tracked_upload_checkpoints(Some(peer)) {
                if cp.conversation_gen == conv_gen
                    && let Ok(rid) = <[u8; 16]>::try_from(cp.relay_id.as_slice())
                    && all_relay_ids.contains(&rid)
                    && let Ok(aid) = <[u8; 16]>::try_from(cp.attempt_id.as_slice())
                    && !attempts_to_forget.contains(&aid)
                {
                    attempts_to_forget.push(aid);
                }
            }
        }
        let mut needs_wake = outcome.staged_deletes;
        for aid in attempts_to_forget {
            let saved_pending = inner.state.pending_attachment_deletes.clone();
            let (staged_enqueued, staged_alloc) = match self
                .stage_delete_for_staged_allocation(vgen, inner, *peer, &aid)
                .await
            {
                Ok(res) => res,
                Err(_) => {
                    inner.state.pending_attachment_deletes = saved_pending;
                    self.uploads.set_restore_needed(true);
                    needs_wake = true;
                    continue;
                }
            };
            let forget_res = if staged_enqueued {
                inner
                    .commit_upload_tx(
                        UploadMutation::Delete {
                            peer: *peer,
                            attempt_id: aid,
                        },
                        &[],
                        &[],
                    )
                    .await
            } else {
                inner.vault.forget_upload(peer, &aid).await
            };
            if forget_res.is_err() {
                inner.state.pending_attachment_deletes = saved_pending;
                if self.is_live(vgen)
                    && let Some(staged) = staged_alloc
                {
                    self.uploads.put_staged_allocation(aid, *peer, staged);
                }
                self.uploads.set_restore_needed(true);
            } else if staged_enqueued {
                needs_wake = true;
            }
            if !self.is_live(vgen) {
                return;
            }
            self.cleanup_aborted_upload_ram(inner, peer, Some(aid), None);
        }
        for rid in all_relay_ids {
            self.cleanup_aborted_upload_ram(inner, peer, None, Some(rid));
        }
        if needs_wake && self.is_live(vgen) {
            self.wake();
        }
    }
}

/// Whether a `claim_peer_bundle_v2` error proves the relay's sign-in gate passed (`R27-P2-2`):
/// excludes pre-RPC local `strict_pq && !local_pq_enabled` rejections, then classifies post-claim
/// manifest/policy errors and non-`SignInRequired` server refusals as authenticated.
pub(super) fn is_post_auth_claim_error(
    e: &session::Error,
    pq_config: &session::PqConfig,
    local_pq_enabled: bool,
) -> bool {
    if pq_config.strict_pq && !local_pq_enabled {
        return false;
    }
    matches!(
        e.kind(),
        ErrorKind::ClassicalApprovalRequired
            | ErrorKind::DowngradeDetected
            | ErrorKind::PqRequired
            | ErrorKind::PeerManifestExpired
            | ErrorKind::UnsupportedSuite
            | ErrorKind::ClockSkew
    ) || (e.is_server_refusal() && e.kind() != ErrorKind::SignInRequired)
}

/// Whether the chat with `peer` has no session to send on.
pub(super) fn needs_new_session<V>(inner: &Inner<V>, peer: &PublicKey) -> bool {
    inner
        .contacts
        .iter()
        .any(|contact| contact.peer == *peer && contact.session.needs_new_session())
}
