//! Peer-serialized FIFO outbox flush loop and PushV3 network orchestration.

use super::{
    ATTACHMENT_PLACEHOLDER_PROMOTE_OVERHEAD, CommitOutcome, CorruptOutboxRecovery,
    LocalSealOutcome, RekeyOutcome, UploadOwnership, classify_pending_upload_for_outbox,
    validate_inline_kind_size,
};
use crate::content::{AttachmentPointer, Kind};
use crate::engine::contact::keep_last;
use crate::engine::sync::{
    confirmed_greeting_probe_eligible, greeting_stale_version_reclaim_allowed,
    uncertain_greeting_reclaim_eligible,
};
use crate::engine::{
    Engine, Inner, NOT_SIGNED_IN_HERE, ProtocolRpcScope, VaultStore, origin, records, same_server,
    should_require_update_for_rpc,
};
use crate::state::{Delivery, Step};
use crate::transport::Fetch;
use crate::util::{describe, now, short};
use crate::vault::{
    Awaiting, GREETING_DELIVERY_CONFIRMED, GREETING_DELIVERY_UNCERTAIN, GREETING_DELIVERY_UNSENT,
    Outgoing, OutgoingRecord, SECURITY_ALERT_NONE, UPLOAD_PHASE_UPLOADING, UPLOAD_PHASE_WAITING,
    UploadMutation,
};
use bytes::Bytes;
use pq_identity::AccountId;
use session::ErrorKind;
use session::protocol::handshake_v3::{LocalHandshakeV3, SendInitialV3Request};
use session::protocol::mailbox_v3::{LocalMailboxV3, PushV3Request};

/// Wire payload and metadata prepared under `self.inner` before releasing the mutex for `PushV3`.
struct PreparedPush {
    conversation_gen: u64,
    outgoing: Outgoing,
    session_id: Vec<u8>,
    push_req: PushV3Request,
    server: String,
    audience: String,
    retry_initial: Option<SendInitialV3Request>,
    promoted_from_unsent: bool,
    known_at_dispatch: bool,
    /// `true` iff this is the very first wire attempt for `outgoing` (`!outgoing.dispatched`
    /// before Phase 1 persisted `dispatched = true`), so any definitive refusal proves no earlier
    /// attempt could have committed on the relay.
    first_dispatch: bool,
    /// When pushing the bounded target of `flush_through_index`, fires immediately if a concurrent
    /// peer receipt or deletion durably settles `outgoing.history_index` while `PushV3` waits (`R8-9`).
    target_settled_rx: Option<futures_channel::oneshot::Receiver<()>>,
}

/// Next action prepared under `self.inner` during [`Engine::flush`] before dropping the lock.
enum NextPush {
    Done,
    FlushPendingGrant,
    NeedsNewSession,
    PushHandshakeConfirm(Box<(u64, Vec<u8>, String, PushV3Request)>),
    Push(Box<PreparedPush>),
}

impl<V: VaultStore> Engine<V> {
    pub(super) async fn flush_with_mode_inner(
        &self,
        peer: &AccountId,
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

    pub(super) async fn flush_with_mode_locked(
        &self,
        vgen: u64,
        peer: &AccountId,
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
        let mut deferred_requeue_checked_key: Option<(Option<[u8; 32]>, usize)> = None;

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
                // Never send or send receipts on an unaccepted request or provisional start.
                if inner
                    .contacts
                    .iter()
                    .any(|c| c.peer == *peer && (c.state.request || c.state.provisional))
                {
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
                                        c.session.active_handshake_id() == Some(sid)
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
                let requeue_key = inner
                    .contacts
                    .iter()
                    .find(|c| c.peer == *peer)
                    .and_then(|c| {
                        (!c.session.needs_new_session()).then(|| {
                            (
                                c.session.active_handshake_id().copied(),
                                c.state
                                    .outbox
                                    .iter()
                                    .filter(|o| o.sealed && o.dispatched)
                                    .count(),
                            )
                        })
                    });
                let skip_deferred_requeue = requeue_key.is_some()
                    && requeue_key == deferred_requeue_checked_key
                    && inner
                        .contacts
                        .iter()
                        .find(|c| c.peer == *peer)
                        .is_some_and(|c| c.state.needs_requeue_sealed);
                if !skip_deferred_requeue {
                    match inner.requeue_before_push(peer).await {
                        Ok(Some(outcome)) => {
                            if !self.is_live(vgen) {
                                return Ok(false);
                            }
                            deferred_requeue_checked_key = None;
                            outcome.log_missing(&self.ui, peer);
                            self.finalize_requeue_gone(vgen, inner, peer, &outcome)
                                .await;
                            if !self.is_live(vgen) {
                                return Ok(false);
                            }
                            self.show_changes_or_new(inner, peer, &outcome.history);
                        }
                        Ok(None) => {
                            if inner
                                .contacts
                                .iter()
                                .find(|c| c.peer == *peer)
                                .is_some_and(|c| c.state.needs_requeue_sealed)
                            {
                                deferred_requeue_checked_key = requeue_key;
                            } else {
                                deferred_requeue_checked_key = None;
                            }
                        }
                        Err(e) => {
                            result = Err(e);
                            break;
                        }
                    }
                }

                // Loop locally while sealing/recovering without network RPCs.
                let mut step = NextPush::Done;
                let mut skip_outbox_loop = false;
                if let Some(contact) = inner.contact(peer)
                    && let Some(confirm_rec) = contact.state.pending_handshake_confirm.clone()
                {
                    let active_id = contact
                        .session
                        .active_handshake_id()
                        .map(|id| id.to_vec())
                        .unwrap_or_default();
                    let matches_active = !contact.session.needs_new_session()
                        && !confirm_rec.session_id.is_empty()
                        && confirm_rec.session_id == active_id;
                    if !matches_active {
                        contact.state.pending_handshake_confirm = None;
                        let _ = inner.save_state().await;
                        if !self.is_live(vgen) {
                            return Ok(false);
                        }
                    } else if contact.session.has_pending_active_grant() {
                        step = if !tried_grant_flush {
                            NextPush::FlushPendingGrant
                        } else {
                            NextPush::Done
                        };
                        skip_outbox_loop = true;
                    } else if let Some(req) = confirm_rec
                        .to_sealed()
                        .and_then(|s| s.try_push_v3_request(peer).ok())
                    {
                        step = NextPush::PushHandshakeConfirm(Box::new((
                            contact.state.conversation_gen,
                            confirm_rec.session_id.clone(),
                            inner.server.clone(),
                            req,
                        )));
                        skip_outbox_loop = true;
                    } else {
                        contact.state.pending_handshake_confirm = None;
                        let _ = inner.save_state().await;
                        if !self.is_live(vgen) {
                            return Ok(false);
                        }
                    }
                }
                while !skip_outbox_loop
                    && let Some(contact) = inner.contact(peer)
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
                    if contact.state.request
                        || contact.state.provisional
                        || contact.session.is_awaiting_challenge()
                    {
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
                                        AccountId,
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
                                Ok((hist, _has_remaining_at_idx)) => {
                                    if !self.is_live(vgen) {
                                        return Ok(false);
                                    }
                                    self.on_outbox_index_settled(inner, peer, idx);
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
                        let surviving_outbox: Vec<Outgoing> =
                            contact.state.outbox.iter().skip(1).cloned().collect();
                        let sibling_owns_attempt = attempt_id_opt.is_some_and(|aid| {
                            surviving_outbox
                                .iter()
                                .any(|o| o.upload_attempt_id.as_slice() == aid.as_slice())
                        });
                        let pending_lookup: Result<Option<crate::vault::PendingUpload>, ()> =
                            if let Some(attempt_id) = attempt_id_opt {
                                match inner.vault.upload(peer, &attempt_id).await {
                                    _ if !self.is_live(vgen) => return Ok(false),
                                    Ok(opt) => Ok(opt),
                                    Err(crate::vault::Error::Corrupt(_)) => Err(()),
                                    Err(e) => {
                                        result = Err(describe(&e));
                                        step = NextPush::Done;
                                        break;
                                    }
                                }
                            } else {
                                Ok(None)
                            };
                        let mut waiting_intact = false;
                        let mut oversized_waiting_reason: Option<String> = None;
                        let mut stale_pending: Option<crate::vault::PendingUpload> = None;
                        if let (Ok(Some(pending)), Some(attempt_id)) =
                            (&pending_lookup, attempt_id_opt)
                            && classify_pending_upload_for_outbox(
                                pending,
                                conv_gen,
                                &outgoing,
                                &attempt_id,
                                None,
                                sibling_owns_attempt,
                            ) == UploadOwnership::Owned
                        {
                            if pending.phase == UPLOAD_PHASE_WAITING {
                                // DR2-P2-2: Check inline size on restored/parked waiting
                                // placeholders so an oversized placeholder never wedges the FIFO.
                                let placeholder_kind = Kind::Attachment(AttachmentPointer {
                                    id: Vec::new(),
                                    key: Vec::new(),
                                    size: pending.size,
                                    name: pending.name.clone(),
                                    mime: pending.mime.clone(),
                                    expires: 0,
                                    voice_note: pending.voice_note,
                                    duration_ms: pending.duration_ms,
                                    waveform: pending.waveform.clone(),
                                });
                                let size_err = inner
                                    .contacts
                                    .iter()
                                    .find(|c| c.peer == *peer)
                                    .and_then(|c| {
                                        validate_inline_kind_size(
                                            &c.session,
                                            &placeholder_kind,
                                            ATTACHMENT_PLACEHOLDER_PROMOTE_OVERHEAD,
                                        )
                                        .err()
                                    });
                                if let Some(reason) = size_err {
                                    oversized_waiting_reason = Some(reason);
                                    stale_pending = Some(pending.clone());
                                } else {
                                    waiting_intact = true;
                                }
                            } else {
                                stale_pending = Some(pending.clone());
                            }
                        }
                        if waiting_intact {
                            step = NextPush::Done;
                            break;
                        }
                        let pending_ref = match &pending_lookup {
                            Ok(opt) => Ok(opt.as_ref()),
                            Err(()) => Err(()),
                        };
                        let candidate_rid = stale_pending
                            .as_ref()
                            .and_then(|p| <[u8; 16]>::try_from(p.relay_id.as_slice()).ok());
                        let auth = match inner
                            .authorize_outbox_upload_cleanup(
                                peer,
                                conv_gen,
                                &outgoing,
                                &surviving_outbox,
                                attempt_id_opt,
                                candidate_rid,
                                pending_ref,
                            )
                            .await
                        {
                            Ok(auth) => auth,
                            Err(e) => {
                                result = Err(e);
                                step = NextPush::Done;
                                break;
                            }
                        };
                        if !self.is_live(vgen) {
                            return Ok(false);
                        }
                        let owned_attempt_id = auth.attempt_id;
                        if owned_attempt_id.is_none() {
                            stale_pending = None;
                        }
                        let stage_delete = auth.allow_relay_cleanup
                            && stale_pending
                                .as_ref()
                                .is_some_and(|p| p.phase == UPLOAD_PHASE_UPLOADING);
                        match self
                            .settle_dead_undispatched_outbox_head(
                                vgen,
                                inner,
                                peer,
                                &outgoing,
                                owned_attempt_id,
                                stale_pending.as_ref(),
                                stage_delete,
                                auth.allow_relay_cleanup,
                            )
                            .await
                        {
                            Ok(Some(staged)) => {
                                needs_delete_drain |= staged;
                                if let Some(reason) = oversized_waiting_reason {
                                    self.ui.notify(format!(
                                        "an attachment could not be sent: {reason}"
                                    ));
                                }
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
                    let pause_sealing = contact.state.security_alert != SECURITY_ALERT_NONE;
                    let conv_gen = contact.state.conversation_gen;
                    let head_relay_id_opt =
                        <[u8; 16]>::try_from(outgoing.attachment_id.as_slice()).ok();
                    let head_already_deleted =
                        head_relay_id_opt.is_some_and(|rid| contact.is_attachment_deleted(&rid));

                    // DR2-P2-3: Never transmit an already-expired attachment pointer even when
                    // `dispatched == true` (e.g. after a reload following a failed rollback save);
                    // settle as delivery-unknown to preserve receipt resolution while advancing FIFO.
                    if outgoing.dispatched
                        && !outgoing.non_attachment
                        && outgoing
                            .attachment_expires
                            .is_some_and(|exp| exp > 0 && exp <= inner.client.clock().now())
                    {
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
                                self.ui.log(format!(
                                    "Expired dispatched attachment #{} for {}; settled as delivery-unknown without transmitting expired pointer.",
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

                    // Guard undispatched attachments: settle dead/expired/deleted/corrupt uploads
                    // locally without publishing dead pointers, and pause reload-paused 0-chunk
                    // uploads until the user re-picks the file or cancels.
                    let mut first_dispatch_relay_id: Option<[u8; 16]> = None;
                    let mut first_dispatch_attempt_id: Option<[u8; 16]> = None;
                    let mut first_dispatch_needs_file = false;
                    let mut owned_attempt_id_for_head: Option<[u8; 16]> = None;
                    let mut owned_pending_for_head: Option<crate::vault::PendingUpload> = None;
                    let mut allow_relay_cleanup_for_head = false;
                    if !outgoing.dispatched && !outgoing.non_attachment {
                        let relay_id_opt = head_relay_id_opt;
                        let already_deleted = head_already_deleted;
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
                        let surviving_outbox: Vec<Outgoing> = inner
                            .contacts
                            .iter()
                            .find(|c| c.peer == *peer)
                            .map(|c| c.state.outbox.iter().skip(1).cloned().collect())
                            .unwrap_or_default();
                        let sibling_owns_attempt = attempt_id_opt.is_some_and(|aid| {
                            surviving_outbox
                                .iter()
                                .any(|o| o.upload_attempt_id.as_slice() == aid.as_slice())
                        });
                        let sibling_owns_relay = relay_id_opt.is_some_and(|rid| {
                            surviving_outbox.iter().any(|o| {
                                !o.non_attachment && o.attachment_id.as_slice() == rid.as_slice()
                            })
                        });
                        first_dispatch_relay_id = relay_id_opt;
                        first_dispatch_attempt_id = attempt_id_opt;

                        let expired = outgoing.attachment_expires.is_some_and(|exp| {
                            inner.trusted_expiry(exp) == crate::engine::TrustedExpiry::Expired
                        });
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
                                Err(crate::vault::Error::Corrupt(_)) => Err(()),
                                Err(e) => {
                                    result = Err(describe(&e));
                                    step = NextPush::Done;
                                    break;
                                }
                            }
                        } else {
                            Ok(None)
                        };

                        // Separate readiness association from destructive ownership authorization
                        // (`B3-P1-1`, `DR2-P1-1`, `DR2-P1-2`, `DR2-P1-3`):
                        // - Legitimate relocated resends (`RelocatedResend`) associate for
                        //   readiness checks so they wait for chunks and deliver cleanly.
                        // - Destructive cleanup (`PendingUpload` delete, `PendingAttachmentDelete`,
                        //   `abort_relay_id`) is strictly authorized via
                        //   `authorize_outbox_upload_cleanup`.
                        let pending_ownership = match (&pending_lookup, attempt_id_opt) {
                            (Ok(Some(pending)), Some(aid)) => classify_pending_upload_for_outbox(
                                pending,
                                conv_gen,
                                &outgoing,
                                &aid,
                                relay_id_opt,
                                sibling_owns_attempt || sibling_owns_relay,
                            ),
                            _ => UploadOwnership::Unowned,
                        };
                        let pending_ref = match &pending_lookup {
                            Ok(opt) => Ok(opt.as_ref()),
                            Err(()) => Err(()),
                        };
                        let cleanup_auth = match inner
                            .authorize_outbox_upload_cleanup(
                                peer,
                                conv_gen,
                                &outgoing,
                                &surviving_outbox,
                                attempt_id_opt,
                                relay_id_opt,
                                pending_ref,
                            )
                            .await
                        {
                            Ok(auth) => auth,
                            Err(e) => {
                                result = Err(e);
                                step = NextPush::Done;
                                break;
                            }
                        };
                        if !self.is_live(vgen) {
                            return Ok(false);
                        }
                        owned_attempt_id_for_head = cleanup_auth.attempt_id;
                        allow_relay_cleanup_for_head = cleanup_auth.allow_relay_cleanup;
                        owned_pending_for_head = match &pending_lookup {
                            Ok(Some(pending)) if owned_attempt_id_for_head.is_some() => {
                                Some(pending.clone())
                            }
                            _ => None,
                        };
                        let associated_attempt_id = if pending_ownership.is_associated() {
                            attempt_id_opt
                        } else {
                            owned_attempt_id_for_head
                        };
                        if !pending_ownership.is_associated()
                            && matches!(pending_lookup, Ok(Some(_)))
                        {
                            first_dispatch_attempt_id = None;
                        }

                        if already_deleted || expired || entry_is_gone {
                            let stage_delete =
                                allow_relay_cleanup_for_head && !already_deleted && !expired;
                            match self
                                .settle_dead_undispatched_outbox_head(
                                    vgen,
                                    inner,
                                    peer,
                                    &outgoing,
                                    owned_attempt_id_for_head,
                                    owned_pending_for_head.as_ref(),
                                    stage_delete,
                                    allow_relay_cleanup_for_head,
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
                        if associated_attempt_id.is_some_and(|aid| {
                            self.uploads.has_pending_termination(&aid)
                                || self.uploads.is_cancelling(&aid)
                        }) {
                            step = NextPush::Done;
                            break;
                        }

                        match pending_lookup {
                            Err(_corrupt) => {
                                if outgoing.protects_completed_blob()
                                    && allow_relay_cleanup_for_head
                                    && let Some(aid) = owned_attempt_id_for_head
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
                                        Ok(Some(entry)) => {
                                            let guard =
                                                crate::vault::ZeroizingHistoryEntry::new(entry);
                                            match guard
                                                .as_ref()
                                                .and_then(|e| e.content.as_ref())
                                                .and_then(|c| c.kind.as_ref())
                                            {
                                                Some(Kind::Attachment(ptr))
                                                    if relay_id_opt.is_none_or(|rid| {
                                                        ptr.id.as_slice() == rid.as_slice()
                                                    }) && ptr.key.len()
                                                        == session::attachment::KEY_LENGTH =>
                                                {
                                                    Some((
                                                        ptr.id.clone(),
                                                        zeroize::Zeroizing::new(ptr.key.clone()),
                                                        ptr.expires,
                                                    ))
                                                }
                                                _ => None,
                                            }
                                        }
                                        Ok(None) | Err(crate::vault::Error::Corrupt(_)) => None,
                                        Err(e) => {
                                            result = Err(describe(&e));
                                            step = NextPush::Done;
                                            break;
                                        }
                                    };
                                    let prune_now = inner.trusted_server_now_for_prune();
                                    if let Some((ptr_id, mut ptr_key, ptr_expires)) = ptr_opt
                                        && !(prune_now > 0
                                            && ptr_expires > 0
                                            && ptr_expires <= prune_now)
                                    {
                                        let saved_pending =
                                            inner.state.pending_attachment_deletes.clone();
                                        if !crate::engine::attachments::machine::enqueue_pending_delete(
                                            &mut inner.state.pending_attachment_deletes,
                                            crate::vault::PendingAttachmentDelete {
                                                id: ptr_id,
                                                key: std::mem::take(&mut *ptr_key),
                                                peer: peer.as_bytes().to_vec(),
                                                conversation_gen: conv_gen,
                                                history_index: Some(outgoing.history_index),
                                                upload_token: Vec::new(),
                                                only_if_incomplete: true,
                                                expires: ptr_expires,
                                            },
                                            prune_now,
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
                                        owned_attempt_id_for_head,
                                        None,
                                        allow_relay_cleanup_for_head,
                                        allow_relay_cleanup_for_head,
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
                                if !pending_ownership.is_associated() {
                                    // B3-P1-1 + DR2-P1-1: Unowned `PendingUpload` belongs to a
                                    // different upload; settle only this outbox row independently
                                    // without deleting, aborting, or evicting the unowned upload
                                    // or its relay blob.
                                    match self
                                        .settle_dead_undispatched_outbox_head(
                                            vgen,
                                            inner,
                                            peer,
                                            &outgoing,
                                            None,
                                            None,
                                            allow_relay_cleanup_for_head,
                                            allow_relay_cleanup_for_head,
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
                                let valid = pending.phase == UPLOAD_PHASE_UPLOADING
                                    && pending.validate().is_ok();
                                if !valid {
                                    match self
                                        .settle_dead_undispatched_outbox_head(
                                            vgen,
                                            inner,
                                            peer,
                                            &outgoing,
                                            owned_attempt_id_for_head,
                                            owned_pending_for_head.as_ref(),
                                            allow_relay_cleanup_for_head,
                                            allow_relay_cleanup_for_head,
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
                                    && let Some(aid) = associated_attempt_id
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
                    let mut freshly_sealed_record: Option<OutgoingRecord> = None;
                    if !outgoing.sealed {
                        if needs_new_session {
                            // Pause sealing if waiting on explicit user action (security alert).
                            if pause_sealing {
                                step = NextPush::Done;
                                break;
                            }
                            step = NextPush::NeedsNewSession;
                            break;
                        }
                        match inner.seal_head_on_active_session(peer).await {
                            _ if !self.is_live(vgen) => return Ok(false),
                            Ok(LocalSealOutcome::Ready) => continue,
                            Ok(LocalSealOutcome::Sealed {
                                index: sealed_idx,
                                clock: sealed_clock,
                                record: sealed_record,
                            }) => {
                                // Reuse the freshly persisted sealed envelope directly without
                                // a second IndexedDB read (`B3-P3-10`).
                                let updated_head = inner
                                    .contacts
                                    .iter()
                                    .find(|c| c.peer == *peer)
                                    .and_then(|c| c.state.outbox.first())
                                    .filter(|head| {
                                        head.history_index == sealed_idx
                                            && head.sealed
                                            && head.clock == sealed_clock
                                    })
                                    .cloned();
                                let Some(updated_head) = updated_head else {
                                    continue;
                                };
                                // DR2-P2-1: Re-enter the attachment guard loop whenever sealing
                                // backfilled or changed attachment identity/classification so
                                // checkpoint readiness, expiry, and upload ownership are fully
                                // checked against the updated metadata; otherwise reuse the
                                // freshly sealed envelope directly without a second IDB read.
                                let attachment_metadata_changed =
                                    updated_head.non_attachment != outgoing.non_attachment
                                        || updated_head.attachment_id != outgoing.attachment_id
                                        || updated_head.attachment_expires
                                            != outgoing.attachment_expires;
                                if attachment_metadata_changed {
                                    continue;
                                }
                                outgoing = updated_head;
                                freshly_sealed_record = Some(*sealed_record);
                            }
                            Ok(LocalSealOutcome::PermanentFailed {
                                index: _failed_idx,
                                reason,
                            }) => {
                                // B3-P2-4: Permanently oversized undispatched head — settle
                                // locally (cleaning up any owned upload) and advance the FIFO.
                                if !outgoing.non_attachment
                                    && (!outgoing.attachment_id.is_empty()
                                        || owned_attempt_id_for_head.is_some())
                                {
                                    match self
                                        .settle_dead_undispatched_outbox_head(
                                            vgen,
                                            inner,
                                            peer,
                                            &outgoing,
                                            owned_attempt_id_for_head,
                                            owned_pending_for_head.as_ref(),
                                            allow_relay_cleanup_for_head,
                                            allow_relay_cleanup_for_head,
                                        )
                                        .await
                                    {
                                        Ok(Some(staged)) => {
                                            needs_delete_drain |= staged;
                                            self.ui.notify(format!(
                                                "an attachment could not be sent: {reason}"
                                            ));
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
                                } else {
                                    match self
                                        .commit_outbox_item(
                                            vgen,
                                            inner,
                                            peer,
                                            &outgoing,
                                            Step::Refused,
                                            0,
                                            false,
                                            false,
                                            &mut needs_delete_drain,
                                        )
                                        .await
                                    {
                                        Ok(CommitOutcome::Committed) => {
                                            self.ui.notify(format!(
                                                "a message could not be sent: {reason}"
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
                            }
                            Ok(LocalSealOutcome::CorruptDropped {
                                index: dropped_index,
                                history,
                                attachment_id: dropped_att_id,
                                unconfirmed_digest_reject,
                                dropped_attempt_id,
                            }) => {
                                match self
                                    .finish_corrupt_outbox_drop(
                                        vgen,
                                        inner,
                                        peer,
                                        &outgoing,
                                        dropped_index,
                                        &dropped_att_id,
                                        &history,
                                        false,
                                        unconfirmed_digest_reject,
                                        dropped_attempt_id,
                                        Some(format!(
                                            "Dropped corrupt pending message #{dropped_index} for {}: outbox record could not be recovered",
                                            short(peer)
                                        )),
                                        &mut needs_delete_drain,
                                    )
                                    .await
                                {
                                    Ok(true) => {
                                        changed = true;
                                        continue;
                                    }
                                    Ok(false) => return Ok(false),
                                    Err(e) => {
                                        result = Err(e);
                                        step = NextPush::Done;
                                        break;
                                    }
                                }
                            }
                            Err(e) => {
                                result = Err(e);
                                step = NextPush::Done;
                                break;
                            }
                        }
                    }

                    let record = if let Some(cached) = freshly_sealed_record {
                        cached
                    } else {
                        match inner.vault.outgoing(peer, outgoing.history_index).await {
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
                                        let log_msg = if was_dispatched {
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
                                        };
                                        match self
                                            .finish_corrupt_outbox_drop(
                                                vgen,
                                                inner,
                                                peer,
                                                &outgoing,
                                                outgoing.history_index,
                                                &outgoing.attachment_id,
                                                &history,
                                                was_dispatched,
                                                unconfirmed_digest_reject,
                                                dropped_attempt_id,
                                                Some(log_msg),
                                                &mut needs_delete_drain,
                                            )
                                            .await
                                        {
                                            Ok(true) => {
                                                changed = true;
                                                continue;
                                            }
                                            Ok(false) => return Ok(false),
                                            Err(e) => {
                                                result = Err(e);
                                                step = NextPush::Done;
                                                break;
                                            }
                                        }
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
                                .active_handshake_id()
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

                    let Some(push_req) = record
                        .to_sealed()
                        .and_then(|sealed_msg| sealed_msg.try_push_v3_request(peer).ok())
                    else {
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
                                let log_msg = was_dispatched.then(|| {
                                    format!(
                                        "Dropped incomplete already-dispatched outbox record #{} for {} (delivery status unknown; preserved attachment and refused to re-encrypt and duplicate)",
                                        outgoing.history_index,
                                        short(peer)
                                    )
                                });
                                match self
                                    .finish_corrupt_outbox_drop(
                                        vgen,
                                        inner,
                                        peer,
                                        &outgoing,
                                        outgoing.history_index,
                                        &outgoing.attachment_id,
                                        &history,
                                        was_dispatched,
                                        unconfirmed_digest_reject,
                                        dropped_attempt_id,
                                        log_msg,
                                        &mut needs_delete_drain,
                                    )
                                    .await
                                {
                                    Ok(true) => {
                                        changed = true;
                                        continue;
                                    }
                                    Ok(false) => return Ok(false),
                                    Err(e) => {
                                        result = Err(e);
                                        step = NextPush::Done;
                                        break;
                                    }
                                }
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
                    let first_dispatch_expired = |inner: &Inner<V>| -> bool {
                        first_dispatch
                            && !outgoing.non_attachment
                            && outgoing.attachment_expires.is_some_and(|exp| {
                                inner.trusted_expiry(exp) == crate::engine::TrustedExpiry::Expired
                            })
                    };
                    let first_dispatch_blocked = |inner: &Inner<V>| {
                        first_dispatch
                            && (first_dispatch_expired(inner)
                                || first_dispatch_relay_id.is_some_and(|rid| {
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
                                })
                                || first_dispatch_attempt_id.is_some_and(|aid| {
                                    self.uploads.has_pending_termination(&aid)
                                        || self.uploads.is_cancelling(&aid)
                                        || inner
                                            .vault
                                            .tracked_upload_checkpoint(peer, &aid)
                                            .is_some_and(|cp| cp.encrypted > cp.uploaded)
                                })
                                || (first_dispatch_needs_file
                                    && first_dispatch_attempt_id.is_some_and(|aid| {
                                        !self.uploads.is_active(&aid)
                                            || !self.uploads.has_upload_file(&aid)
                                            || self.uploads.is_cancelling(&aid)
                                    })))
                    };
                    if first_dispatch_blocked(inner) {
                        if first_dispatch_expired(inner) {
                            continue;
                        }
                        step = NextPush::Done;
                        break;
                    }
                    let promoted_from_unsent = !record.carried_initial.is_empty()
                        && inner.contacts.iter().any(|c| {
                            c.peer == *peer
                                && c.state.greeting_delivery == GREETING_DELIVERY_UNSENT
                                && (record.session_id.is_empty()
                                    || c.session.active_handshake_id().is_some_and(|id| {
                                        id.as_slice() == record.session_id.as_slice()
                                    }))
                        });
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
                            let expired_now = first_dispatch_expired(inner);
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
                            match inner.save_state().await {
                                Ok(()) => {
                                    if !self.is_live(vgen) {
                                        return Ok(false);
                                    }
                                    if expired_now {
                                        continue;
                                    }
                                }
                                Err(e) => {
                                    inner.unsaved_state = true;
                                    if !self.is_live(vgen) {
                                        return Ok(false);
                                    }
                                    self.wake();
                                    result = Err(describe(&e));
                                }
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
                            c.and_then(|c| c.session.active_handshake_id().map(|id| id.to_vec()))
                                .unwrap_or_default()
                        };
                        let known = c.is_some_and(|c| c.session.is_known_by_peer());
                        (conv_gen, sid, known)
                    };
                    // Protect this exact in-flight outbox head from concurrent `requeue_sealed`
                    // unsealing while `PushV3` is suspended outside `self.inner` and across local
                    // `commit_outbox_item` persistence.
                    inner.in_flight_push.insert(
                        *peer,
                        crate::engine::InFlightPush {
                            conversation_gen,
                            history_index: outgoing.history_index,
                            clock: outgoing.clock,
                            session_id: <[u8; 32]>::try_from(session_id.as_slice()).ok(),
                            relayed: false,
                        },
                    );
                    // DR2-P3-2: Reuse the already-decoded `initial_message` from `push_req`
                    // instead of decoding `record.carried_initial` a third time.
                    let retry_initial =
                        push_req
                            .initial_message
                            .clone()
                            .map(|wire_initial| SendInitialV3Request {
                                recipient_account_id: Bytes::copy_from_slice(peer.as_bytes()),
                                message: Some(wire_initial),
                            });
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
                NextPush::PushHandshakeConfirm(boxed) => {
                    let (conv_gen, confirm_session_id, server, push_req) = *boxed;
                    let push_res = Fetch::client(&server)
                        .push_v3(push_req)
                        .await
                        .map(|_| ())
                        .map_err(session::Error::from);
                    if !self.is_live(vgen) {
                        return Ok(false);
                    }
                    match push_res {
                        Ok(()) => {
                            let mut guard = self.lock_inner().await;
                            if !self.is_live(vgen) {
                                return Ok(false);
                            }
                            if let Some(inner) = guard.as_mut()
                                && let Some(contact) = inner.contact(peer)
                                && contact.state.conversation_gen == conv_gen
                                && contact
                                    .state
                                    .pending_handshake_confirm
                                    .as_ref()
                                    .is_some_and(|r| r.session_id == confirm_session_id)
                            {
                                contact.state.pending_handshake_confirm = None;
                                if let Err(e) = inner.save_state().await {
                                    result = Err(describe(&e));
                                    break;
                                }
                                changed = true;
                            }
                            continue;
                        }
                        Err(e) => {
                            if e.kind() == ErrorKind::WriteTokenRejected {
                                self.queue.record_approval_backoff(peer);
                            } else {
                                self.check_protocol_error(ProtocolRpcScope::CoreV3, &e);
                                result = Err(describe(&e));
                            }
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
                    let push_sign_out_gen = self.startup.sign_out_gen();
                    let push_res_or_settled: Option<session::Result<()>> =
                        if let Some(settled_rx) = target_settled_rx {
                            let client = Fetch::client_without_refused_hook(&server);
                            let push_fut = client.push_v3(push_req);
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
                                    .push_v3(push_req)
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
                        self.on_origin_auth_proven_locked(vgen, push_sign_out_gen, inner);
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
                                        c.session.active_handshake_id().is_some_and(|id| {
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
                            self.check_protocol_error(ProtocolRpcScope::CoreV3, e);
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
                            //   `SendInitialV3` (persisting `GREETING_DELIVERY_UNCERTAIN` first).
                            // - If greeting delivery WAS `CONFIRMED` and eligible for a post-2-
                            //   rotation SPK-eviction probe (within the 28-day window, not yet
                            //   delivery-verified, and not backed off), probe signed `GetManifestV3`
                            //   first; only if `manifest.generation >= target_generation + 2` AND
                            //   revalidation under `self.inner` still holds do we probe idempotent
                            //   `SendInitialV3` (`Ok(())` marks `greeting_delivery_verified = true`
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
                                            && !c.session.has_pending_active_grant()
                                            && (unconfirmed || is_confirmed_probe);
                                        (eligible, unconfirmed, c.state.greeting_target_generation)
                                    })
                                    .unwrap_or((false, false, 0));
                            let mut retry_failed = false;
                            let mut retry_retired_spk = false;
                            let mut stale_aborted = false;
                            if can_retry_or_probe && let Some(retry_req) = retry_initial {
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
                                    let probe_clock = inner.client.clock().clone();
                                    let peer_root_pk = inner
                                        .contacts
                                        .iter()
                                        .find(|c| c.peer == *peer)
                                        .map(|c| c.root_pk);
                                    let existing_pin = inner.client.peer_pin(peer).cloned();
                                    drop(guard);
                                    let should_send_initial = if greeting_unconfirmed {
                                        true
                                    } else {
                                        let greeting_spk = retry_req
                                            .message
                                            .as_ref()
                                            .map(|m| m.spk_id.as_ref())
                                            .unwrap_or(&[]);
                                        let probe = match peer_root_pk {
                                            Some(root_pk) => {
                                                self.probe_confirmed_greeting_spk_rotated(
                                                    &server,
                                                    &audience,
                                                    &root_pk,
                                                    existing_pin.as_ref(),
                                                    greeting_spk,
                                                    target_generation,
                                                    &probe_clock,
                                                )
                                                .await
                                            }
                                            None => None,
                                        };
                                        if !self.is_live(vgen) {
                                            return Ok(false);
                                        }
                                        let mut guard_check = self.lock_inner().await;
                                        if !self.is_live(vgen) {
                                            return Ok(false);
                                        }
                                        if let Some(ref probe) = probe
                                            && let Some(inner) = guard_check.as_mut()
                                            && inner
                                                .client
                                                .upsert_peer_pin(probe.updated_pin.clone())
                                                .is_ok()
                                        {
                                            let _ = inner.save_state().await;
                                            if !self.is_live(vgen) {
                                                return Ok(false);
                                            }
                                        }
                                        if !probe.is_some_and(|p| p.rotated) {
                                            drop(guard_check);
                                            self.queue.record_confirmed_probe_backoff(peer);
                                            false
                                        } else {
                                            guard_check.as_ref().is_some_and(|inner| {
                                                inner
                                                    .contacts
                                                    .iter()
                                                    .find(|c| c.peer == *peer)
                                                    .is_some_and(|c| {
                                                        !c.state.provisional
                                                            && !c.state.request
                                                            && c.state.conversation_gen
                                                                == conversation_gen
                                                            && !c.session.needs_new_session()
                                                            && !c.session.is_known_by_peer()
                                                            && !c.session.has_pending_active_grant()
                                                            && (session_id.is_empty()
                                                                || c.session
                                                                    .active_handshake_id()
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
                                    let retry_sign_out_gen = self.startup.sign_out_gen();
                                    let retry_res = if should_send_initial {
                                        Some(
                                            Fetch::client_without_refused_hook(&server)
                                                .send_initial_v3(retry_req)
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
                                        self.on_origin_auth_proven_locked(
                                            vgen,
                                            retry_sign_out_gen,
                                            inner,
                                        );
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
                                                    || c.session.active_handshake_id().is_some_and(
                                                        |id| id.as_slice() == session_id.as_slice(),
                                                    ))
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
                                                // B3-P2-3: Re-check the shared 28-day reclaim
                                                // window AFTER awaiting `SendInitialV3` so an RPC
                                                // crossing the expiry boundary never clears
                                                // ambiguous `dispatched` markers or duplicates.
                                                let allow_reclaim =
                                                    inner.contact(peer).is_some_and(|c| {
                                                        greeting_stale_version_reclaim_allowed(
                                                            &c.state,
                                                            retry_promoted,
                                                            !greeting_unconfirmed,
                                                            now(),
                                                        )
                                                    });
                                                if allow_reclaim {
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
                                                } else {
                                                    retry_failed = true;
                                                    if !greeting_unconfirmed {
                                                        self.queue
                                                            .record_confirmed_probe_backoff(peer);
                                                    } else {
                                                        self.queue.record_approval_backoff(peer);
                                                    }
                                                    self.refresh_contacts(inner);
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
                                                        // while this pre-cookie `SendInitialV3`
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
                                                    self.check_protocol_error(
                                                        ProtocolRpcScope::CoreV3,
                                                        &retry_err,
                                                    );
                                                    // B3-P3-9: Rate-limit repeated refused/failed
                                                    // unconfirmed `SendInitialV3` retries with
                                                    // approval backoff just like background
                                                    // greeting retries and rekeying.
                                                    if greeting_unconfirmed
                                                        && !should_require_update_for_rpc(
                                                            ProtocolRpcScope::CoreV3,
                                                            &retry_err,
                                                        )
                                                    {
                                                        self.queue.record_approval_backoff(peer);
                                                    }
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
                                    .map_or_else(|| short(peer), |c| c.view_with(false, 0).label());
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
                            self.check_protocol_error(ProtocolRpcScope::CoreV3, &e);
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
}
