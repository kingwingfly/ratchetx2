//! Durable outgoing messages, delivery updates and session replacement recovery.

use super::attachments::ServerDeleteJob;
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
    SECURITY_ALERT_DOWNGRADE, SECURITY_ALERT_MANIFEST_EXPIRED, SECURITY_ALERT_NONE,
    SECURITY_ALERT_PQ_REQUIRED, SealedEvents,
};
use bytes::Bytes;
use leptos::prelude::*;
use session::protocol::handshake_v2::{LocalHandshakeV2, SendInitialV2Request};
use session::protocol::mailbox_v2::{LocalMailboxV2, PushV2Request};
use session::{ErrorKind, PublicKey};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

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
        self.flush_with_mode_inner(peer, true, None).await
    }

    /// Background flush variant sharing a caller-owned [`super::attachments::ServerDeleteBatchReport`]
    /// (`R52-P3-1`) so deferred server deletes on exit consult already-attempted/confirmed IDs in
    /// the current `sync()` pass instead of firing duplicate relay RPCs.
    pub(super) async fn flush_background_with_delete_report(
        &self,
        peer: &PublicKey,
        delete_report: &mut super::attachments::ServerDeleteBatchReport,
    ) -> Result<bool, String> {
        self.flush_with_mode_inner(peer, true, Some(delete_report))
            .await
    }

    /// Background flush variant returning the [`super::attachments::ServerDeleteBatchReport`]
    /// from any deferred server deletes executed on exit (`R51-P3-3`), so callers like
    /// `cancel_upload_returning_attempted` merge cancellation-triggered flush outcomes into
    /// `sync()`'s shared delete report.
    pub(super) async fn flush_background_reporting(
        &self,
        peer: &PublicKey,
    ) -> (
        Result<bool, String>,
        super::attachments::ServerDeleteBatchReport,
    ) {
        let mut report = super::attachments::ServerDeleteBatchReport::default();
        let res = Box::pin(self.flush_with_mode_inner(peer, true, Some(&mut report))).await;
        (res, report)
    }

    pub(super) async fn flush_with_mode(
        &self,
        peer: &PublicKey,
        background: bool,
    ) -> Result<bool, String> {
        Box::pin(self.flush_with_mode_inner(peer, background, None)).await
    }

    /// With no usable pointer in the sealed head or its history, index and progress alone
    /// cannot identify an announcement. A single orphan is the legacy recovery fallback.
    pub(super) async fn first_dispatch_legacy_checkpoint(
        &self,
        vgen: u64,
        inner: &Inner<V>,
        peer: &PublicKey,
        outgoing: &crate::vault::Outgoing,
        tracked: &[(crate::vault::UploadCheckpoint, [u8; 16])],
    ) -> Result<Option<(crate::vault::UploadCheckpoint, [u8; 16])>, String> {
        let sibling_ids: HashSet<&[u8]> = inner
            .contacts
            .iter()
            .find(|c| c.peer == *peer)
            .into_iter()
            .flat_map(|c| c.state.outbox.iter().skip(1))
            .chain(
                inner
                    .isolated_contacts
                    .iter()
                    .filter(|iso| iso.peer.as_slice() == peer.as_slice())
                    .flat_map(|iso| iso.outbox.iter()),
            )
            .filter(|o| !o.non_attachment && !o.awaits_upload && o.attachment_id.len() == 16)
            .map(|o| o.attachment_id.as_slice())
            .collect();
        // R77-P1-6: Only prove a conflict with `outgoing` when `OutgoingRecord` (unsealed) or
        // `HistoryEntry` positively identifies THIS row (matching 32-byte `content_digest` when
        // present) as a non-attachment or a different valid 16-byte attachment ID; never reject a
        // matching zero-chunk checkpoint because a reused slot holds `HistoryEntry::default()`,
        // corrupt `ptr.id`, or a colliding digest.
        let mut head_proved_non_attachment = false;
        let mut head_proved_att_id: Option<[u8; 16]> = None;
        if !outgoing.sealed {
            match inner.vault.outgoing(peer, outgoing.history_index).await {
                _ if !self.is_live(vgen) => return Err("locked".into()),
                Ok(rec) => {
                    let digest_matches = outgoing.content_digest.len() != 32
                        || crate::vault::content_kind_digest(&rec.content).as_slice()
                            == outgoing.content_digest.as_slice();
                    if digest_matches {
                        let kind = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                        match kind.as_ref().and_then(|k| k.as_ref()) {
                            Some(Kind::Attachment(ptr)) => {
                                if let Ok(att_id) = <[u8; 16]>::try_from(ptr.id.as_slice()) {
                                    head_proved_att_id = Some(att_id);
                                }
                            }
                            Some(_) => head_proved_non_attachment = true,
                            None => {}
                        }
                    }
                }
                Err(crate::vault::Error::Corrupt(_)) => {}
                Err(e) => return Err(describe(&e)),
            }
        }
        if !head_proved_non_attachment && head_proved_att_id.is_none() {
            match inner.vault.entry(peer, outgoing.history_index).await {
                _ if !self.is_live(vgen) => return Err("locked".into()),
                Ok(Some(entry)) => {
                    let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
                    if let Some(entry_ref) = entry.as_ref()
                        && entry_ref.outgoing
                        && let Some(kind) = entry_ref.content.as_ref().and_then(|c| c.kind.as_ref())
                        && (outgoing.content_digest.len() != 32
                            || crate::vault::content_kind_digest_of(kind)
                                == outgoing.content_digest)
                    {
                        match kind {
                            Kind::Attachment(ptr) => {
                                if let Ok(att_id) = <[u8; 16]>::try_from(ptr.id.as_slice()) {
                                    head_proved_att_id = Some(att_id);
                                }
                            }
                            _ => head_proved_non_attachment = true,
                        }
                    }
                }
                Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {}
                Err(e) => return Err(describe(&e)),
            }
        }
        if head_proved_non_attachment {
            return Ok(None);
        }
        let mut announced = None;
        let mut orphan = None;
        let mut ambiguous_announced = false;
        let mut ambiguous = false;
        for (cp, id) in tracked {
            if sibling_ids.contains(id.as_slice())
                || inner.checkpoint_owned_only_by_isolated_contact(peer, cp, id)
                || !super::checkpoint_matches_outbox(cp, id, outgoing)
                || head_proved_att_id.is_some_and(|proved| proved != *id)
            {
                continue;
            }
            if cp.upload_state == crate::vault::UPLOAD_STATE_ANNOUNCED {
                let (_, first_id) = announced.get_or_insert((cp, id));
                ambiguous_announced |= *first_id != id;
                continue;
            }
            match inner.vault.upload(peer, id).await {
                _ if !self.is_live(vgen) => return Err("locked".into()),
                Ok(Some(pending)) if pending.has_announced_state() => {
                    let (_, first_id) = announced.get_or_insert((cp, id));
                    ambiguous_announced |= *first_id != id;
                }
                Ok(Some(_)) => {}
                Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {
                    if !inner.has_live_waiting_owner_for_checkpoint(peer, cp, id) {
                        let (_, first_id) = orphan.get_or_insert((cp, id));
                        ambiguous |= *first_id != id;
                    }
                }
                Err(e) => return Err(describe(&e)),
            }
        }
        if ambiguous_announced || (announced.is_none() && ambiguous) {
            return Err("Multiple upload checkpoints match this queued attachment.".into());
        }
        Ok(announced.or(orphan).map(|(cp, id)| (cp.clone(), *id)))
    }

    async fn flush_with_mode_inner(
        &self,
        peer: &PublicKey,
        background: bool,
        delete_report: Option<&mut super::attachments::ServerDeleteBatchReport>,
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
        let mut server_deletes: Vec<ServerDeleteJob> = vec![];
        let mut signs_in_here = false;
        let mut tried_grant_flush = false;
        let mut hit_sign_in_required = false;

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
                                let head = c.state.outbox.first()?;
                                if head.history_index == relayed.history_index
                                    && head.sealed
                                    && head.clock == relayed.clock
                                {
                                    let confirm_session = !c.session.needs_new_session()
                                        && !c.state.needs_requeue_sealed
                                        && (relayed.session_id.is_none()
                                            || c.session.active_id()
                                                == relayed.session_id.as_ref());
                                    Some((head.clone(), confirm_session))
                                } else {
                                    None
                                }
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
                                &mut server_deletes,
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
                // R16-P2-9 + R73-P1-5(b) + R73-P1-5(d): Retry any transiently failed
                // `cancel_upload` settlement for this peer before pushing so a temporary IDB error
                // during Cancel never strands the outbox; loop bounded passes per `cancel_id` when
                // both waiting and non-waiting roles are queued, an orthogonal cancel arrives
                // across Pass 1, or multiple live waiting slots share `cancel_id`.
                let mut cancel_retry_err = None;
                for cancel_id in self.uploads.pending_cancels_for_peer(peer) {
                    match self
                        .drain_pending_cancel_locked(vgen, inner, peer, cancel_id, false)
                        .await
                    {
                        Ok((jobs, _)) => {
                            server_deletes.extend(jobs);
                            changed = true;
                        }
                        Err(e) => {
                            if !self.is_live(vgen) {
                                return Ok(false);
                            }
                            cancel_retry_err = Some(e);
                            break;
                        }
                    }
                }
                if let Some(e) = cancel_retry_err {
                    result = Err(e);
                    break;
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
                        self.show_changes(inner, peer, &outcome.history);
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
                    if contact.state.request || contact.state.provisional {
                        step = NextPush::Done;
                        break;
                    }
                    // R11-P2-1: If this outbox head is a promoted attachment whose cancel-after-
                    // promote rollback failed transiently, refuse to announce it and complete the
                    // atomic rollback + server delete before flushing any subsequent items.
                    if let Some(cancel_rb) = self
                        .uploads
                        .get_pending_cancel_rollback(peer, outgoing.history_index)
                    {
                        if contact.state.conversation_gen != cancel_rb.conversation_gen {
                            self.uploads
                                .remove_pending_cancel_rollback(peer, outgoing.history_index);
                        } else {
                            let failed_changes =
                                [(outgoing.history_index, cancel_rb.failed_entry.clone())];
                            let rollback_res = inner
                                .with_contact_tx(peer, async |inner| {
                                    let contact = inner
                                        .contact(peer)
                                        .ok_or_else(|| "no such chat".to_string())?;
                                    // R49-P2-3: Remove ONLY the single promoted attachment row at
                                    // `outgoing.history_index` (never wiping colliding siblings),
                                    // and preserve `OutgoingRecord` whenever another outbox row
                                    // still shares `outgoing.history_index`.
                                    let rb_idx = outgoing.history_index;
                                    let remove_pos = contact
                                        .state
                                        .outbox
                                        .iter()
                                        .position(|o| {
                                            o.history_index == rb_idx
                                                && !o.non_attachment
                                                && !o.dispatched
                                                && !cancel_rb.pending.id.is_empty()
                                                && o.attachment_id == cancel_rb.pending.id
                                        })
                                        .or_else(|| {
                                            cancel_rb.waiting_id.and_then(|wid| {
                                                contact.state.outbox.iter().position(|o| {
                                                    o.history_index == rb_idx
                                                        && !o.non_attachment
                                                        && !o.dispatched
                                                        && o.attachment_id.as_slice()
                                                            == wid.as_slice()
                                                })
                                            })
                                        })
                                        .or_else(|| {
                                            contact.state.outbox.iter().position(|o| {
                                                o.history_index == rb_idx
                                                    && !o.non_attachment
                                                    && !o.dispatched
                                                    && if o.awaits_upload {
                                                        o.attachment_id.is_empty()
                                                    } else {
                                                        o.attachment_id.len() != 16
                                                    }
                                            })
                                        });
                                    if let Some(pos) = remove_pos {
                                        contact.state.outbox.remove(pos);
                                    }
                                    let has_remaining_at_idx = contact
                                        .state
                                        .outbox
                                        .iter()
                                        .any(|o| o.history_index == rb_idx);
                                    let outbox_deletes: Vec<(
                                        PublicKey,
                                        u64,
                                        Option<crate::vault::OutgoingRecord>,
                                    )> = if has_remaining_at_idx {
                                        Vec::new()
                                    } else {
                                        vec![(*peer, rb_idx, None)]
                                    };
                                    let saved_pending_deletes =
                                        inner.state.pending_attachment_deletes.clone();
                                    let mut credentials_retained = true;
                                    if cancel_rb.pending.has_started_state()
                                        && let Ok(att_id) =
                                            <[u8; 16]>::try_from(cancel_rb.pending.id.as_slice())
                                    {
                                        credentials_retained = inner
                                            .stage_pending_attachment_delete_with_token(
                                                peer,
                                                att_id,
                                                cancel_rb.pending.key.clone(),
                                                Some(cancel_rb.pending.token.clone()),
                                                None,
                                            );
                                    }
                                    // R45-P2-13: Only delete `PendingUpload` when every distinct
                                    // valid credential was retained in durable tag 25; otherwise
                                    // preserve the source upload record until deletion confirms.
                                    let save_res = if credentials_retained {
                                        inner
                                            .promote_upload_with(
                                                peer,
                                                &cancel_rb.pending.id,
                                                None,
                                                &records(peer, &failed_changes),
                                                &outbox_deletes,
                                            )
                                            .await
                                    } else {
                                        inner
                                            .save_with(
                                                &records(peer, &failed_changes),
                                                &outbox_deletes,
                                            )
                                            .await
                                    };
                                    if let Err(e) = save_res {
                                        inner.state.pending_attachment_deletes =
                                            saved_pending_deletes;
                                        return Err(describe(&e));
                                    }
                                    Ok(credentials_retained)
                                })
                                .await;
                            match rollback_res {
                                Ok(credentials_retained) => {
                                    self.uploads.remove_pending_cancel_rollback(
                                        peer,
                                        outgoing.history_index,
                                    );
                                    if let Some(waiting_id) = cancel_rb.waiting_id {
                                        let has_tracked_waiting_cp = inner
                                            .vault
                                            .tracked_upload_checkpoints(Some(peer))
                                            .iter()
                                            .any(|cp| {
                                                cp.id.as_slice() == waiting_id.as_slice()
                                                    && matches!(
                                                        cp.upload_state,
                                                        crate::vault::UPLOAD_STATE_WAITING | 0
                                                    )
                                                    && !cp.has_started_state()
                                            });
                                        if !has_tracked_waiting_cp
                                            && !inner.live_contact_has_waiting_for_id(
                                                peer,
                                                &waiting_id,
                                                std::iter::empty(),
                                            )
                                        {
                                            self.uploads
                                                .remove_waiting_pending_cancel(peer, &waiting_id);
                                        }
                                    }
                                    if let Ok(promoted_id) =
                                        <[u8; 16]>::try_from(cancel_rb.pending.id.as_slice())
                                    {
                                        if cancel_rb.pending.has_started_state() {
                                            self.uploads.remove_non_waiting_pending_cancel(
                                                peer,
                                                &promoted_id,
                                            );
                                        } else if !inner.live_contact_has_waiting_for_id(
                                            peer,
                                            &promoted_id,
                                            std::iter::empty(),
                                        ) {
                                            self.uploads
                                                .remove_waiting_pending_cancel(peer, &promoted_id);
                                        }
                                    }
                                    if !self.is_live(vgen) {
                                        return Ok(false);
                                    }
                                    self.release_if_unheld(inner, peer, outgoing.history_index);
                                    self.show_changes_or_new(inner, peer, &failed_changes);
                                    if let Ok(mut job) = ServerDeleteJob::for_cancelled_pending(
                                        inner.server.clone(),
                                        &cancel_rb.pending,
                                        super::attachments::DeleteJobTarget::LiveContact(
                                            cancel_rb.conversation_gen,
                                        ),
                                    ) {
                                        if !credentials_retained {
                                            job.forget_after_delete = true;
                                        }
                                        server_deletes.push(job);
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
                    // An attachment whose upload has not started: it, and what was sent after it,
                    // wait for it to start.
                    // R16-P2-5 + R16-P2-7 + R43-P2-1: Inspect ALL matching `UPLOAD_STATE_WAITING`
                    // candidates (falling back to explicit `outgoing.attachment_id` if checkpoints
                    // are absent), verify each via `waiting_slot_matches_upload`, forget any stale
                    // `NotOwned` / missing candidates when a live `Promotable` candidate exists,
                    // and fail the waiting outbox head ONLY when no promotable upload owns it.
                    if outgoing.awaits_upload {
                        // R53-P2-3 + R54-P2-2: Never route a malformed `awaits_upload &&
                        // (non_attachment || dispatched)` head into `fail_waiting_with_cleanup`,
                        // and NEVER permanently wedge subsequent messages behind it either.
                        // - If `dispatched && sealed`, clear the bogus `awaits_upload` flag so the
                        //   normal `dispatched && sealed` resend/dedup path delivers it.
                        // - Otherwise, transactionally retire ONLY position 0 (preserving any
                        //   colliding sibling at `outgoing.history_index`, only deleting
                        //   `OutgoingRecord` / failing a matching non-attachment `HistoryEntry`
                        //   when no sibling shares `history_index`) and `continue` flushing.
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
                                        self.reconcile_waiting_upload_flags(inner);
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
                                            return Ok(Vec::new());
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
                                    Ok(hist)
                                })
                                .await;
                            match retire_res {
                                Ok(hist) => {
                                    if !self.is_live(vgen) {
                                        return Ok(false);
                                    }
                                    self.release_if_unheld(inner, peer, idx);
                                    self.reconcile_waiting_upload_flags(inner);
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
                        let explicit_waiting_id =
                            <[u8; 16]>::try_from(outgoing.attachment_id.as_slice()).ok();
                        let mut waiting_candidates: Vec<[u8; 16]> = inner
                            .vault
                            .tracked_upload_checkpoints(Some(peer))
                            .into_iter()
                            .filter_map(|cp| {
                                let id = <[u8; 16]>::try_from(cp.id.as_slice()).ok()?;
                                (matches!(cp.upload_state, crate::vault::UPLOAD_STATE_WAITING | 0)
                                    && super::checkpoint_matches_outbox(&cp, &id, &outgoing))
                                .then_some(id)
                            })
                            .collect();
                        if let Some(exp_id) = explicit_waiting_id
                            && !waiting_candidates.contains(&exp_id)
                        {
                            waiting_candidates.push(exp_id);
                        }
                        let mut has_promotable = false;
                        let mut any_cancelled = false;
                        let mut unpromotable_id: Option<[u8; 16]> = None;
                        let mut other_waiting_collision_id: Option<[u8; 16]> = None;
                        let mut started_collision_id: Option<[u8; 16]> = None;
                        let mut missing_or_corrupt: Vec<[u8; 16]> = Vec::new();
                        let mut lookup_err: Option<String> = None;
                        if !waiting_candidates.is_empty() {
                            for att_id in waiting_candidates {
                                // R62-P1-6 + R68-P3-3: Only defer while an active waiting-scoped
                                // cancellation is still in progress (`has_waiting_pending_cancel`);
                                // a non-waiting pending cancel or an already-settled cancellation
                                // must never wedge a surviving waiting upload.
                                if self.uploads.has_waiting_pending_cancel(peer, &att_id) {
                                    any_cancelled = true;
                                    continue;
                                }
                                let already_cancelled =
                                    self.is_waiting_cancelled_for_peer(peer, &att_id);
                                match inner.vault.upload(peer, &att_id).await {
                                    _ if !self.is_live(vgen) => return Ok(false),
                                    Ok(Some(pending)) if !pending.has_started_state() => {
                                        // R71-P1-3: Require exact slot match before treating
                                        // `pending` as this outbox head's waiting upload — a
                                        // waiting `PendingUpload` owned by another slot
                                        // (`pending.history_index != outgoing.history_index`) must
                                        // NOT wedge this stale head or be destroyed when retiring
                                        // this head.
                                        if pending.history_index != outgoing.history_index {
                                            other_waiting_collision_id.get_or_insert(att_id);
                                            continue;
                                        }
                                        if already_cancelled {
                                            unpromotable_id.get_or_insert(att_id);
                                            continue;
                                        }
                                        match inner
                                            .waiting_slot_matches_upload_with(
                                                peer,
                                                &pending,
                                                &att_id,
                                                |cid| {
                                                    self.uploads
                                                        .has_waiting_file_or_pending_cancel_file_for_slot(
                                                            peer,
                                                            cid,
                                                            pending.history_index,
                                                        )
                                                },
                                            )
                                            .await
                                        {
                                            _ if !self.is_live(vgen) => return Ok(false),
                                            Ok(super::WaitingSlotMatch::Promotable(_)) => {
                                                has_promotable = true;
                                            }
                                            Ok(super::WaitingSlotMatch::NotOwned) => {
                                                // R44-P2-2 + R62-P2-5 + R71-P1-3 + R73-P2-1:
                                                // Preserve live waiting uploads owned by an
                                                // isolated contact; otherwise forget stale
                                                // `NotOwned` waiting records (even when another
                                                // waiting slot shares `att_id`, unless a durable
                                                // tag-25 delete retains `PendingUpload`), scoping
                                                // file/cache/UI eviction by `has_other_waiting` /
                                                // `has_started_sibling` and arming `restore_needed`
                                                // on transient error.
                                                if !inner.has_isolated_live_waiting_owner_for_upload(
                                                    peer, &att_id, &pending,
                                                ) {
                                                    let has_other_waiting = self
                                                        .peer_has_any_live_waiting_owner_other_than(
                                                            inner,
                                                            peer,
                                                            &att_id,
                                                            pending.history_index,
                                                        );
                                                    let Some(has_started_sibling) = self
                                                        .has_started_sibling_for_waiting_cleanup(
                                                            vgen, inner, peer, &att_id, false,
                                                        )
                                                        .await
                                                    else {
                                                        return Ok(false);
                                                    };
                                                    let keep_for_durable = !self
                                                        .uploads
                                                        .is_confirmed_deleted(&att_id)
                                                        && inner
                                                            .has_durable_pending_attachment_delete_for_peer(
                                                                peer, &att_id,
                                                            );
                                                    let forget_ok = if keep_for_durable {
                                                        true
                                                    } else {
                                                        match inner
                                                            .vault
                                                            .forget_upload(peer, &att_id)
                                                            .await
                                                        {
                                                            Ok(()) => true,
                                                            Err(_) => {
                                                                if !self.is_live(vgen) {
                                                                    return Ok(false);
                                                                }
                                                                self.uploads
                                                                    .set_restore_needed(true);
                                                                false
                                                            }
                                                        }
                                                    };
                                                    if !self.is_live(vgen) {
                                                        return Ok(false);
                                                    }
                                                    if forget_ok || has_other_waiting {
                                                        if has_other_waiting {
                                                            self.remove_unowned_waiting_slot_file(inner, peer, &att_id, pending.history_index);
                                                            self.ui.uploads.update(|uploads| {
                                                                uploads.retain(|u| {
                                                                    !(u.peer == *peer
                                                                        && u.id == att_id
                                                                        && u.waiting_history_index
                                                                            == Some(
                                                                                pending
                                                                                    .history_index,
                                                                            ))
                                                                });
                                                            });
                                                        } else if has_started_sibling {
                                                            self.uploads.remove_file(&(
                                                                *peer,
                                                                att_id,
                                                                super::attachment_key_hash(&[]),
                                                            ));
                                                            self.uploads
                                                                .remove_pending_resume_file(
                                                                    peer, &att_id, true,
                                                                );
                                                            // R63-P2-2: Remove ONLY the matching
                                                            // retired waiting UI card so clicking
                                                            // Cancel on it cannot later target a
                                                            // previously delivered attachment.
                                                            self.ui.uploads.update(|uploads| {
                                                                uploads.retain(|u| {
                                                                    !(u.peer == *peer
                                                                        && u.id == att_id
                                                                        && u.waiting_history_index
                                                                            == Some(
                                                                                pending
                                                                                    .history_index,
                                                                            ))
                                                                });
                                                            });
                                                        } else {
                                                            self.remove_attachment_caches(
                                                                peer, &att_id,
                                                            );
                                                            self.ui.uploads.update(|uploads| {
                                                                uploads.retain(|u| {
                                                                    !(u.peer == *peer
                                                                        && u.id == att_id)
                                                                })
                                                            });
                                                        }
                                                        self.reconcile_waiting_upload_flags(inner);
                                                    }
                                                }
                                            }
                                            Ok(super::WaitingSlotMatch::Unpromotable(_)) => {
                                                unpromotable_id.get_or_insert(att_id);
                                            }
                                            Err(e) => {
                                                lookup_err = Some(describe(&e));
                                                break;
                                            }
                                        }
                                    }
                                    Ok(Some(_)) => {
                                        // R61-P1-1: `PendingUpload` is already `STARTED`/`ANNOUNCED`
                                        // (owned by a non-waiting row or delivered message). NEVER
                                        // forget it or peer-cancel `att_id`; only retire the stale
                                        // waiting outbox row if no promotable waiting upload owns it.
                                        started_collision_id.get_or_insert(att_id);
                                    }
                                    Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {
                                        missing_or_corrupt.push(att_id);
                                    }
                                    Err(e) => {
                                        lookup_err = Some(describe(&e));
                                        break;
                                    }
                                }
                            }
                            if let Some(e) = lookup_err {
                                result = Err(e);
                                step = NextPush::Done;
                                break;
                            }
                            let cp_is_started = |inner: &Inner<V>, id: &[u8; 16]| {
                                inner
                                    .vault
                                    .tracked_upload_checkpoints(Some(peer))
                                    .into_iter()
                                    .any(|cp| {
                                        cp.id.as_slice() == id.as_slice() && cp.has_started_state()
                                    })
                            };
                            let cp_is_waiting = |inner: &Inner<V>, id: &[u8; 16]| {
                                inner
                                    .vault
                                    .tracked_upload_checkpoints(Some(peer))
                                    .into_iter()
                                    .any(|cp| {
                                        cp.id.as_slice() == id.as_slice()
                                            && cp.upload_state == crate::vault::UPLOAD_STATE_WAITING
                                    })
                            };
                            let cp_at_this_slot = |inner: &Inner<V>, id: &[u8; 16], slot: u64| {
                                inner
                                    .vault
                                    .tracked_upload_checkpoints(Some(peer))
                                    .into_iter()
                                    .any(|cp| {
                                        cp.id.as_slice() == id.as_slice()
                                            && cp.history_index == slot
                                    })
                            };
                            if has_promotable {
                                for &stale_id in &missing_or_corrupt {
                                    if cp_is_started(inner, &stale_id) {
                                        continue;
                                    }
                                    if self.peer_has_any_live_waiting_owner_other_than(
                                        inner,
                                        peer,
                                        &stale_id,
                                        outgoing.history_index,
                                    ) {
                                        self.remove_unowned_waiting_slot_file(
                                            inner,
                                            peer,
                                            &stale_id,
                                            outgoing.history_index,
                                        );
                                        self.ui.uploads.update(|uploads| {
                                            uploads.retain(|u| {
                                                !(u.peer == *peer
                                                    && u.id == stale_id
                                                    && u.waiting_history_index
                                                        == Some(outgoing.history_index))
                                            });
                                        });
                                        self.reconcile_waiting_upload_flags(inner);
                                        continue;
                                    }
                                    // R72-P2-4: Evaluate `has_started_sibling_for_waiting_cleanup`
                                    // and `keep_for_durable` BEFORE calling `forget_upload` so an
                                    // ambiguous `upload_state == 0` / corrupt started record is
                                    // never erased while a started sibling or tag-25 delete exists.
                                    let Some(has_started_sibling) = self
                                        .has_started_sibling_for_waiting_cleanup(
                                            vgen, inner, peer, &stale_id, false,
                                        )
                                        .await
                                    else {
                                        return Ok(false);
                                    };
                                    let keep_for_durable = !self
                                        .uploads
                                        .is_confirmed_deleted(&stale_id)
                                        && inner.has_durable_pending_attachment_delete_for_peer(
                                            peer, &stale_id,
                                        );
                                    let preserve_upload = keep_for_durable
                                        || (has_started_sibling
                                            && !cp_is_waiting(inner, &stale_id));
                                    if preserve_upload {
                                        self.uploads.remove_file(&(
                                            *peer,
                                            stale_id,
                                            super::attachment_key_hash(&[]),
                                        ));
                                        self.uploads
                                            .remove_pending_resume_file(peer, &stale_id, true);
                                        self.ui.uploads.update(|uploads| {
                                            uploads.retain(|u| {
                                                !(u.peer == *peer
                                                    && u.id == stale_id
                                                    && u.waiting_history_index.is_some())
                                            });
                                        });
                                        self.reconcile_waiting_upload_flags(inner);
                                        continue;
                                    }
                                    if inner.vault.forget_upload(peer, &stale_id).await.is_ok() {
                                        if !self.is_live(vgen) {
                                            return Ok(false);
                                        }
                                        if has_started_sibling {
                                            self.uploads.remove_file(&(
                                                *peer,
                                                stale_id,
                                                super::attachment_key_hash(&[]),
                                            ));
                                            self.uploads
                                                .remove_pending_resume_file(peer, &stale_id, true);
                                            self.ui.uploads.update(|uploads| {
                                                uploads.retain(|u| {
                                                    !(u.peer == *peer
                                                        && u.id == stale_id
                                                        && u.waiting_history_index.is_some())
                                                });
                                            });
                                        } else {
                                            self.remove_attachment_caches(peer, &stale_id);
                                            self.ui.uploads.update(|uploads| {
                                                uploads.retain(|u| {
                                                    !(u.peer == *peer && u.id == stale_id)
                                                });
                                            });
                                        }
                                        self.reconcile_waiting_upload_flags(inner);
                                    } else if self.is_live(vgen) {
                                        self.uploads.set_restore_needed(true);
                                    }
                                }
                            } else if let Some(bad_id) = unpromotable_id
                                .or(other_waiting_collision_id)
                                .or(started_collision_id)
                                .or_else(|| missing_or_corrupt.first().copied())
                            {
                                // R72-P1-3 + R72-P2-4: Compute `has_other_waiting` strictly from
                                // live surviving waiting owners at `other_idx != outgoing.history_index`,
                                // and evaluate `has_started_sibling_for_waiting_cleanup` +
                                // `keep_for_durable` BEFORE deciding `preserve_shared_upload`.
                                let has_other_waiting = self
                                    .peer_has_any_live_waiting_owner_other_than(
                                        inner,
                                        peer,
                                        &bad_id,
                                        outgoing.history_index,
                                    );
                                let Some(has_started_sibling) = self
                                    .has_started_sibling_for_waiting_cleanup(
                                        vgen, inner, peer, &bad_id, false,
                                    )
                                    .await
                                else {
                                    return Ok(false);
                                };
                                let keep_for_durable = !self.uploads.is_confirmed_deleted(&bad_id)
                                    && inner.has_durable_pending_attachment_delete_for_peer(
                                        peer, &bad_id,
                                    );
                                let preserve_for_other_waiting = has_other_waiting
                                    && (other_waiting_collision_id == Some(bad_id)
                                        || !cp_at_this_slot(
                                            inner,
                                            &bad_id,
                                            outgoing.history_index,
                                        ));
                                let preserve_shared_upload = preserve_for_other_waiting
                                    || started_collision_id == Some(bad_id)
                                    || cp_is_started(inner, &bad_id)
                                    || keep_for_durable
                                    || (has_started_sibling && !cp_is_waiting(inner, &bad_id));
                                let settle_res = if preserve_shared_upload {
                                    self.fail_outbox_with_upload_forget_with_opts(
                                        vgen,
                                        inner,
                                        peer,
                                        outgoing.history_index,
                                        &bad_id,
                                        false,
                                        false,
                                        true,
                                        None,
                                        false,
                                        None,
                                        &[],
                                        super::attachments::FailOutboxStageOpts::default(),
                                    )
                                    .await
                                    .map(|(removed, forgot)| removed || forgot)
                                } else {
                                    self.fail_waiting_outbox_and_forget_upload(
                                        vgen,
                                        inner,
                                        peer,
                                        outgoing.history_index,
                                        &bad_id,
                                    )
                                    .await
                                };
                                match settle_res {
                                    Ok(settled_slot) => {
                                        if !self.is_live(vgen) {
                                            return Ok(false);
                                        }
                                        if has_other_waiting {
                                            self.remove_unowned_waiting_slot_file(
                                                inner,
                                                peer,
                                                &bad_id,
                                                outgoing.history_index,
                                            );
                                            self.ui.uploads.update(|uploads| {
                                                uploads.retain(|u| {
                                                    !(u.peer == *peer
                                                        && u.id == bad_id
                                                        && u.waiting_history_index
                                                            == Some(outgoing.history_index))
                                                });
                                            });
                                        } else if preserve_shared_upload || has_started_sibling {
                                            // R72-P2-4: Evict dead waiting `File`, waiting
                                            // `pending_resume_files`, and waiting UI cards when
                                            // no other waiting slot survives, while preserving the
                                            // started sibling's files/cards/uncancelled state.
                                            self.uploads.remove_file(&(
                                                *peer,
                                                bad_id,
                                                super::attachment_key_hash(&[]),
                                            ));
                                            self.uploads
                                                .remove_pending_resume_file(peer, &bad_id, true);
                                            self.ui.uploads.update(|uploads| {
                                                uploads.retain(|u| {
                                                    !(u.peer == *peer
                                                        && u.id == bad_id
                                                        && u.waiting_history_index.is_some())
                                                });
                                            });
                                        } else {
                                            self.uploads.mark_peer_cancelled(*peer, bad_id);
                                            self.remove_attachment_caches(peer, &bad_id);
                                            self.ui.uploads.update(|uploads| {
                                                uploads.retain(|u| {
                                                    !(u.peer == *peer && u.id == bad_id)
                                                });
                                            });
                                        }
                                        if settled_slot {
                                            for &extra_id in &missing_or_corrupt {
                                                if extra_id == bad_id
                                                    || cp_is_started(inner, &extra_id)
                                                {
                                                    continue;
                                                }
                                                if self.peer_has_any_live_waiting_owner_other_than(
                                                    inner,
                                                    peer,
                                                    &extra_id,
                                                    outgoing.history_index,
                                                ) {
                                                    self.remove_unowned_waiting_slot_file(
                                                        inner,
                                                        peer,
                                                        &extra_id,
                                                        outgoing.history_index,
                                                    );
                                                    self.ui.uploads.update(|uploads| {
                                                        uploads.retain(|u| {
                                                            !(u.peer == *peer
                                                                && u.id == extra_id
                                                                && u.waiting_history_index
                                                                    == Some(outgoing.history_index))
                                                        });
                                                    });
                                                    continue;
                                                }
                                                let Some(extra_has_started_sibling) = self
                                                    .has_started_sibling_for_waiting_cleanup(
                                                        vgen, inner, peer, &extra_id, false,
                                                    )
                                                    .await
                                                else {
                                                    return Ok(false);
                                                };
                                                let extra_keep_for_durable = !self
                                                    .uploads
                                                    .is_confirmed_deleted(&extra_id)
                                                    && inner
                                                        .has_durable_pending_attachment_delete_for_peer(
                                                            peer, &extra_id,
                                                        );
                                                if extra_keep_for_durable
                                                    || (extra_has_started_sibling
                                                        && !cp_is_waiting(inner, &extra_id))
                                                {
                                                    self.uploads.remove_file(&(
                                                        *peer,
                                                        extra_id,
                                                        super::attachment_key_hash(&[]),
                                                    ));
                                                    self.uploads.remove_pending_resume_file(
                                                        peer, &extra_id, true,
                                                    );
                                                    self.ui.uploads.update(|uploads| {
                                                        uploads.retain(|u| {
                                                            !(u.peer == *peer
                                                                && u.id == extra_id
                                                                && u.waiting_history_index
                                                                    .is_some())
                                                        });
                                                    });
                                                    continue;
                                                }
                                                if inner
                                                    .vault
                                                    .forget_upload(peer, &extra_id)
                                                    .await
                                                    .is_ok()
                                                {
                                                    if !self.is_live(vgen) {
                                                        return Ok(false);
                                                    }
                                                    if extra_has_started_sibling {
                                                        self.uploads.remove_file(&(
                                                            *peer,
                                                            extra_id,
                                                            super::attachment_key_hash(&[]),
                                                        ));
                                                        self.uploads.remove_pending_resume_file(
                                                            peer, &extra_id, true,
                                                        );
                                                        self.ui.uploads.update(|uploads| {
                                                            uploads.retain(|u| {
                                                                !(u.peer == *peer
                                                                    && u.id == extra_id
                                                                    && u.waiting_history_index
                                                                        .is_some())
                                                            });
                                                        });
                                                    } else {
                                                        self.remove_attachment_caches(
                                                            peer, &extra_id,
                                                        );
                                                        self.ui.uploads.update(|uploads| {
                                                            uploads.retain(|u| {
                                                                !(u.peer == *peer
                                                                    && u.id == extra_id)
                                                            });
                                                        });
                                                    }
                                                } else if self.is_live(vgen) {
                                                    self.uploads.set_restore_needed(true);
                                                }
                                            }
                                        }
                                        self.reconcile_waiting_upload_flags(inner);
                                        changed = true;
                                        if settled_slot {
                                            continue;
                                        }
                                        step = NextPush::Done;
                                        break;
                                    }
                                    Err(e) => {
                                        result = Err(e);
                                        step = NextPush::Done;
                                        break;
                                    }
                                }
                            }
                        }
                        if !has_promotable
                            && !any_cancelled
                            && unpromotable_id.is_none()
                            && other_waiting_collision_id.is_none()
                            && started_collision_id.is_none()
                            && missing_or_corrupt.is_empty()
                        {
                            // R47-P2-1 + R49-P2-3 + R52-P1-1: Ownerless `awaits_upload` outbox head
                            // (either zero matching waiting checkpoints exist or every candidate was
                            // classified `NotOwned` and forgotten): atomically retire ONLY this
                            // `awaits_upload` outbox row while preserving colliding siblings and
                            // any unrelated readable history row, and `continue` strictly when the
                            // head actually progressed so a malformed `awaits_upload && non_attachment`
                            // head can never livelock while holding R1 and R5.
                            match self
                                .fail_waiting_with_cleanup_matching_with_status(
                                    inner,
                                    peer,
                                    outgoing.history_index,
                                    Some(true),
                                )
                                .await
                            {
                                Ok((true, ..)) => {
                                    if !self.is_live(vgen) {
                                        return Ok(false);
                                    }
                                    changed = true;
                                    continue;
                                }
                                Ok((false, ..)) => {
                                    if !self.is_live(vgen) {
                                        return Ok(false);
                                    }
                                    step = NextPush::Done;
                                    break;
                                }
                                Err(e) => {
                                    result = Err(e);
                                    step = NextPush::Done;
                                    break;
                                }
                            }
                        }
                        step = NextPush::Done;
                        break;
                    }
                    let needs_new_session = contact.session.needs_new_session();
                    let pause_sealing = contact.state.quarantined
                        || contact.state.classical_approval_needed != CLASSICAL_APPROVAL_NONE
                        || contact.state.security_alert != SECURITY_ALERT_NONE;
                    // R12-P1-4 + R13-P2-1 + R13-P1-3 + R14-P2-2 + R14-P2-3 + R16-P1-2 + R16-P2-5 +
                    // R16-P2-6 + R16-P2-7 + R17-P1-4 + R17-P2-3: Guard un-dispatched attachments
                    // tracked by a `STARTED` or `ANNOUNCED` checkpoint — aborting ANY cancelled
                    // attachment regardless of `cp.uploaded`, blocking 0-chunk uploads without a
                    // live file handle (unless already complete on disk), AND settling incomplete
                    // orphaned multi-chunk uploads before publishing an unresumable pointer.
                    let mut first_dispatch_att_id: Option<[u8; 16]> = None;
                    let mut first_dispatch_needs_file = false;
                    let mut defer_zero_guard = false;
                    if !outgoing.dispatched {
                        let explicit_outbox_att_id = (!outgoing.non_attachment)
                            .then(|| <[u8; 16]>::try_from(outgoing.attachment_id.as_slice()).ok())
                            .flatten();
                        first_dispatch_att_id = explicit_outbox_att_id;
                        // R42-P2-7 + R43-P2-5 + R43-P2-7 + R48-P2-3: Respect persisted
                        // `non_attachment` / `attachment_expires` across sealing, and inspect any
                        // unsealed `OutgoingRecord` (for both empty-ID and explicitly bound rows)
                        // BEFORE trusting `HistoryEntry` so a tampered `HistoryEntry`
                        // pointer/gone/expiry can never hijack queued text or discard a valid
                        // attachment.
                        let mut unsealed_proved_non_attachment = outgoing.non_attachment;
                        let mut unsealed_att_found = false;
                        let mut verified_att_expires: Option<u64> = if outgoing.non_attachment {
                            None
                        } else {
                            outgoing.attachment_expires
                        };
                        if !outgoing.sealed && !unsealed_proved_non_attachment {
                            match inner.vault.outgoing(peer, outgoing.history_index).await {
                                _ if !self.is_live(vgen) => return Ok(false),
                                Ok(rec) => {
                                    let digest_ok = outgoing.content_digest.len() != 32
                                        || crate::vault::content_kind_digest(&rec.content)
                                            == outgoing.content_digest;
                                    if digest_ok {
                                        let kind =
                                            crate::vault::ZeroizingKind::from_bytes(&rec.content);
                                        match kind.as_ref().and_then(|k| k.as_ref()) {
                                            Some(Kind::Attachment(ptr)) => {
                                                if explicit_outbox_att_id.is_none_or(|id| {
                                                    ptr.id.as_slice() == id.as_slice()
                                                }) {
                                                    if let Ok(att_id) =
                                                        <[u8; 16]>::try_from(ptr.id.as_slice())
                                                    {
                                                        first_dispatch_att_id = Some(att_id);
                                                        verified_att_expires
                                                            .get_or_insert(ptr.expires);
                                                        unsealed_att_found = true;
                                                    } else if explicit_outbox_att_id.is_none() {
                                                        unsealed_proved_non_attachment = true;
                                                    }
                                                }
                                            }
                                            Some(_) if explicit_outbox_att_id.is_none() => {
                                                unsealed_proved_non_attachment = true;
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                                Err(crate::vault::Error::Corrupt(_)) => {}
                                Err(e) => {
                                    result = Err(describe(&e));
                                    step = NextPush::Done;
                                    break;
                                }
                            }
                        }
                        // R72-P1-2: Include legacy `upload_state == 0` checkpoints alongside
                        // explicit `STARTED | ANNOUNCED` checkpoints and disambiguate 0-watermark
                        // state-0 records against `vault.upload` below so legacy 0-chunk announced
                        // uploads cannot bypass the first-dispatch guard while colliding waiting
                        // records do not block non-waiting rows.
                        let tracked_started: Vec<(crate::vault::UploadCheckpoint, [u8; 16])> =
                            inner
                                .vault
                                .tracked_upload_checkpoints(Some(peer))
                                .into_iter()
                                .filter_map(|cp| {
                                    if matches!(
                                        cp.upload_state,
                                        crate::vault::UPLOAD_STATE_STARTED
                                            | crate::vault::UPLOAD_STATE_ANNOUNCED
                                            | 0
                                    ) {
                                        let id = <[u8; 16]>::try_from(cp.id.as_slice()).ok()?;
                                        Some((cp, id))
                                    } else {
                                        None
                                    }
                                })
                                .collect();
                        if !tracked_started.is_empty() && !unsealed_proved_non_attachment {
                            let find_cp = |att_id: [u8; 16]| {
                                tracked_started
                                    .iter()
                                    .find(|(_, id)| *id == att_id)
                                    .cloned()
                            };
                            let mut matched_cp = first_dispatch_att_id.and_then(find_cp);
                            if matched_cp.is_none() && first_dispatch_att_id.is_none() {
                                let mut history_proved_non_attachment = false;
                                match inner.vault.entry(peer, outgoing.history_index).await {
                                    _ if !self.is_live(vgen) => return Ok(false),
                                    Ok(Some(entry)) => {
                                        let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
                                        if let Some(entry) = entry.as_ref()
                                            && entry.outgoing
                                            && let Some(kind) =
                                                entry.content.as_ref().and_then(|c| c.kind.as_ref())
                                            && (outgoing.content_digest.len() != 32
                                                || crate::vault::content_kind_digest_of(kind)
                                                    == outgoing.content_digest)
                                        {
                                            if let Kind::Attachment(ptr) = kind {
                                                if let Ok(id) =
                                                    <[u8; 16]>::try_from(ptr.id.as_slice())
                                                {
                                                    first_dispatch_att_id = Some(id);
                                                    matched_cp = find_cp(id);
                                                }
                                            } else {
                                                history_proved_non_attachment = true;
                                            }
                                        }
                                    }
                                    Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {}
                                    Err(e) => {
                                        result = Err(describe(&e));
                                        step = NextPush::Done;
                                        break;
                                    }
                                }
                                if first_dispatch_att_id.is_none() && !history_proved_non_attachment
                                {
                                    match self
                                        .first_dispatch_legacy_checkpoint(
                                            vgen,
                                            inner,
                                            peer,
                                            &outgoing,
                                            &tracked_started,
                                        )
                                        .await
                                    {
                                        _ if !self.is_live(vgen) => return Ok(false),
                                        Ok(candidate) => matched_cp = candidate,
                                        Err(err) => {
                                            result = Err(err);
                                            step = NextPush::Done;
                                            break;
                                        }
                                    }
                                }
                            }
                            if let Some((ref cp, att_id)) = matched_cp
                                && cp.upload_state == 0
                                && !cp.has_started_state()
                            {
                                // Only a head with independently verified identity can claim this
                                // zero-watermark checkpoint ahead of a colliding waiting row.
                                let explicit_head_match = first_dispatch_att_id == Some(att_id)
                                    && cp.history_index == outgoing.history_index;
                                match inner.vault.upload(peer, &att_id).await {
                                    _ if !self.is_live(vgen) => return Ok(false),
                                    Ok(Some(pending)) if !pending.has_started_state() => {
                                        matched_cp = None;
                                    }
                                    Ok(None) | Err(crate::vault::Error::Corrupt(_))
                                        if !explicit_head_match
                                            && inner.has_live_waiting_owner_for_checkpoint(
                                                peer, cp, &att_id,
                                            ) =>
                                    {
                                        matched_cp = None;
                                    }
                                    Ok(_) | Err(crate::vault::Error::Corrupt(_)) => {}
                                    Err(e) => {
                                        result = Err(describe(&e));
                                        step = NextPush::Done;
                                        break;
                                    }
                                }
                            }
                            if let Some((cp, att_id)) = matched_cp {
                                first_dispatch_att_id = Some(att_id);
                                let is_zero_chunk = cp.uploaded == 0;
                                first_dispatch_needs_file = is_zero_chunk;
                                // R17-P1-4 + R34-P2-3 + R52-P2-4: Skip upload resume/completion
                                // probing when `self.is_cancelled(&att_id)` so control proceeds to
                                // the `already_deleted_on_server` check below — settling confirmed
                                // deleted heads even when `cp` survived a transient `forget_upload`
                                // failure, while still breaking before wire dispatch on
                                // `!already_deleted_on_server && self.is_cancelled(&att_id)`.
                                let need_zero_guard = is_zero_chunk
                                    && !self.uploads.has_verified_started_file(peer, &att_id);
                                // R58-P2-6 + R59-P2-3 + R60-P2-8: Never forget `PendingUpload` /
                                // `UploadCheckpoint` while ANY unconfirmed durable tag-25 delete
                                // (unconditional or conditional) still awaits relay confirmation,
                                // while keeping missing/malformed upload resumability checks active
                                // when only a conditional tag-25 row exists so an incomplete
                                // multi-chunk pointer never reaches first dispatch.
                                let has_unconfirmed_durable_delete = !self
                                    .uploads
                                    .is_confirmed_deleted(&att_id)
                                    && inner
                                        .has_any_durable_pending_attachment_delete(peer, &att_id);
                                let has_unconditional_durable_delete =
                                    !self.uploads.is_confirmed_deleted(&att_id)
                                        && inner.has_durable_delete_intent(peer, &att_id);
                                let need_upload_check = !self
                                    .is_started_cancelled_for_contact(inner, peer, &att_id)
                                    && !has_unconditional_durable_delete
                                    && (need_zero_guard || !self.uploads.is_running(&att_id));
                                let mut completed_upload_preserved_for_tag25 = false;
                                if need_upload_check {
                                    match inner.vault.upload(peer, &att_id).await {
                                        _ if !self.is_live(vgen) => return Ok(false),
                                        Ok(Some(pending)) => {
                                            // R17-P2-3 + R19-P2-4: For any started non-running
                                            // `PendingUpload` (1-chunk or multi-chunk, even if the
                                            // local file handle is still cached after a failed
                                            // `forget_upload`), detect durable completion via
                                            // `chunks_kept`, forget the stale upload, and clear
                                            // its paused card/cache.
                                            if pending.has_started_state()
                                                && !self.uploads.is_running(&att_id)
                                            {
                                                let total_chunks =
                                                    session::attachment::chunk_count(pending.size);
                                                let kept = match inner
                                                    .vault
                                                    .chunks_kept(peer, &att_id)
                                                    .await
                                                {
                                                    _ if !self.is_live(vgen) => return Ok(false),
                                                    Ok(n) => u64::from(n),
                                                    Err(e) => {
                                                        result = Err(describe(&e));
                                                        step = NextPush::Done;
                                                        break;
                                                    }
                                                };
                                                if self.uploads.is_server_completed(&att_id)
                                                    || u64::from(pending.uploaded) >= total_chunks
                                                    || kept >= total_chunks
                                                {
                                                    let keep_for_cancel = !self
                                                        .uploads
                                                        .is_confirmed_deleted(&att_id)
                                                        && (self.is_started_cancelled_for_contact(
                                                            inner, peer, &att_id,
                                                        ) || self
                                                            .has_active_in_memory_relay_cancel_for_upload(
                                                                inner, peer, &att_id,
                                                            ));
                                                    if has_unconfirmed_durable_delete
                                                        || keep_for_cancel
                                                    {
                                                        if keep_for_cancel {
                                                            self.uploads.set_restore_needed(true);
                                                        }
                                                        completed_upload_preserved_for_tag25 = true;
                                                        first_dispatch_needs_file = false;
                                                    } else {
                                                        match inner
                                                            .vault
                                                            .forget_upload(peer, &att_id)
                                                            .await
                                                        {
                                                            Ok(()) => {
                                                                if !self.is_live(vgen) {
                                                                    return Ok(false);
                                                                }
                                                                // R18-P2-7 + R56-P2-4 + R68-P2-8: Clear any stale
                                                                // paused started UI card and peer-scoped
                                                                // completion/file state left by an earlier
                                                                // failed `forget_upload` while preserving any
                                                                // coexisting waiting upload sharing `att_id`.
                                                                let peer_has_waiting = self
                                                                    .peer_has_any_live_waiting_owner(
                                                                        inner, peer, &att_id,
                                                                    );
                                                                self.retire_server_completed_for_peer(inner, peer, &att_id, total_chunks);
                                                                self.uploads
                                                                    .clear_paused_for_sign_in(
                                                                        peer, &att_id,
                                                                    );
                                                                if peer_has_waiting {
                                                                    self.uploads.remove_non_waiting_files_for_id(peer, &att_id);
                                                                } else {
                                                                    self.uploads
                                                                        .remove_attachment_files(
                                                                            peer, &att_id,
                                                                        );
                                                                }
                                                                self.reconcile_waiting_upload_flags(
                                                                    inner,
                                                                );
                                                                self.ui.uploads.update(|uploads| {
                                                                    uploads.retain(|u| {
                                                                        !(u.peer == *peer
                                                                            && u.id == att_id
                                                                            && (!peer_has_waiting
                                                                                || u.waiting_history_index
                                                                                    .is_none()))
                                                                    })
                                                                });
                                                                changed = true;
                                                                continue;
                                                            }
                                                            Err(e) => {
                                                                if !self.is_live(vgen) {
                                                                    return Ok(false);
                                                                }
                                                                result = Err(describe(&e));
                                                                step = NextPush::Done;
                                                                break;
                                                            }
                                                        }
                                                    }
                                                } else if super::attachments::upload_of(&pending)
                                                    .is_err()
                                                {
                                                    // R24-P2-1 + R43-P2-3: Malformed incomplete
                                                    // `STARTED` / `ANNOUNCED` record can never
                                                    // resume. Recover any 16-byte upload token AND
                                                    // 32-byte delete key onto `server_deletes`,
                                                    // atomically fail the outbox item + forget the
                                                    // upload, and clear caches/UI.
                                                    let initial_del_key =
                                                        super::attachments::copy_zeroizing_array::<
                                                            { session::attachment::KEY_LENGTH },
                                                        >(
                                                            &pending.key
                                                        );
                                                    let initial_upload_token =
                                                        super::attachments::copy_zeroizing_array::<
                                                            { session::attachment::TOKEN_LENGTH },
                                                        >(
                                                            &pending.token
                                                        );
                                                    match Box::pin(
                                                        self.fail_unresumable_upload_outbox_with_meta(
                                                            vgen,
                                                            inner,
                                                            peer,
                                                            outgoing.history_index,
                                                            outgoing.sealed,
                                                            att_id,
                                                            initial_del_key,
                                                            initial_upload_token,
                                                            pending.name.clone(),
                                                            pending.mime.clone(),
                                                            pending.size,
                                                            pending.expires,
                                                            true,
                                                            &mut server_deletes,
                                                        ),
                                                    )
                                                    .await
                                                    {
                                                        Ok(Some(true)) => {
                                                            changed = true;
                                                            continue;
                                                        }
                                                        Ok(Some(false)) => {
                                                            step = NextPush::Done;
                                                            break;
                                                        }
                                                        Ok(None) => return Ok(false),
                                                        Err(e) => {
                                                            result = Err(e);
                                                            step = NextPush::Done;
                                                            break;
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {
                                            // R15-P2-6 + R16-P2-6 + R57-P2-4: Short-circuit on
                                            // `is_server_completed` first, then check completion
                                            // via fallible size + `chunks_kept` lookups so
                                            // transient storage errors or missing chunk counts
                                            // never fail a completed upload.
                                            let mut total_chunks = u64::MAX;
                                            let is_complete = if self
                                                .uploads
                                                .is_server_completed(&att_id)
                                            {
                                                true
                                            } else {
                                                let size = match inner
                                                    .attachment_size_for_outbox(
                                                        peer,
                                                        outgoing.history_index,
                                                        &att_id,
                                                        outgoing.sealed,
                                                        &outgoing.content_digest,
                                                    )
                                                    .await
                                                {
                                                    _ if !self.is_live(vgen) => return Ok(false),
                                                    Ok(size) => size,
                                                    Err(e) => {
                                                        result = Err(describe(&e));
                                                        step = NextPush::Done;
                                                        break;
                                                    }
                                                };
                                                if let Some(size) = size {
                                                    total_chunks =
                                                        session::attachment::chunk_count(size);
                                                    let kept = match inner
                                                        .vault
                                                        .chunks_kept(peer, &att_id)
                                                        .await
                                                    {
                                                        _ if !self.is_live(vgen) => {
                                                            return Ok(false);
                                                        }
                                                        Ok(n) => u64::from(n),
                                                        Err(e) => {
                                                            result = Err(describe(&e));
                                                            step = NextPush::Done;
                                                            break;
                                                        }
                                                    };
                                                    u64::from(cp.uploaded) >= total_chunks
                                                        || kept >= total_chunks
                                                } else {
                                                    false
                                                }
                                            };
                                            if is_complete {
                                                let keep_for_cancel = !self
                                                    .uploads
                                                    .is_confirmed_deleted(&att_id)
                                                    && (self.is_started_cancelled_for_contact(
                                                        inner, peer, &att_id,
                                                    ) || self
                                                        .has_active_in_memory_relay_cancel_for_upload(
                                                            inner, peer, &att_id,
                                                        ));
                                                if has_unconfirmed_durable_delete || keep_for_cancel
                                                {
                                                    if keep_for_cancel {
                                                        self.uploads.set_restore_needed(true);
                                                    }
                                                    completed_upload_preserved_for_tag25 = true;
                                                    first_dispatch_needs_file = false;
                                                } else {
                                                    // R16-P1-2 + R57-P2-4: Propagate `forget_upload`
                                                    // errors so persistent write failures release locks
                                                    // instead of busy-looping on this head, and clear
                                                    // peer completion/sign-in state on success.
                                                    match inner
                                                        .vault
                                                        .forget_upload(peer, &att_id)
                                                        .await
                                                    {
                                                        Ok(()) => {
                                                            if !self.is_live(vgen) {
                                                                return Ok(false);
                                                            }
                                                            let peer_has_waiting = self
                                                                .peer_has_any_live_waiting_owner(
                                                                    inner, peer, &att_id,
                                                                );
                                                            self.retire_server_completed_for_peer(
                                                                inner,
                                                                peer,
                                                                &att_id,
                                                                total_chunks,
                                                            );
                                                            self.uploads.clear_paused_for_sign_in(
                                                                peer, &att_id,
                                                            );
                                                            if peer_has_waiting {
                                                                self.uploads.remove_non_waiting_files_for_id(peer, &att_id);
                                                            } else {
                                                                self.uploads
                                                                    .remove_attachment_files(
                                                                        peer, &att_id,
                                                                    );
                                                            }
                                                            self.ui.uploads.update(|uploads| {
                                                                uploads.retain(|u| {
                                                                    !(u.peer == *peer
                                                                        && u.id == att_id
                                                                        && (!peer_has_waiting
                                                                            || u.waiting_history_index
                                                                                .is_none()))
                                                                })
                                                            });
                                                            self.reconcile_waiting_upload_flags(
                                                                inner,
                                                            );
                                                            changed = true;
                                                            continue;
                                                        }
                                                        Err(e) => {
                                                            if !self.is_live(vgen) {
                                                                return Ok(false);
                                                            }
                                                            result = Err(describe(&e));
                                                            step = NextPush::Done;
                                                            break;
                                                        }
                                                    }
                                                }
                                            } else {
                                                // R25-P2-4: Mirror malformed-upload cleanup for
                                                // incomplete orphan checkpoints (`Ok(None)` or
                                                // `Err(Corrupt(_))`): recover `ptr.key` for
                                                // `DeleteCompleted`, atomically fail outbox + forget
                                                // upload, and clear cancellation/caches/UI.
                                                match Box::pin(
                                                    self.fail_unresumable_upload_outbox_with_meta(
                                                        vgen,
                                                        inner,
                                                        peer,
                                                        outgoing.history_index,
                                                        outgoing.sealed,
                                                        att_id,
                                                        None,
                                                        None,
                                                        String::new(),
                                                        String::new(),
                                                        0,
                                                        0,
                                                        false,
                                                        &mut server_deletes,
                                                    ),
                                                )
                                                .await
                                                {
                                                    Ok(Some(true)) => {
                                                        changed = true;
                                                        continue;
                                                    }
                                                    Ok(Some(false)) => {
                                                        step = NextPush::Done;
                                                        break;
                                                    }
                                                    Ok(None) => return Ok(false),
                                                    Err(e) => {
                                                        result = Err(e);
                                                        step = NextPush::Done;
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            result = Err(describe(&e));
                                            step = NextPush::Done;
                                            break;
                                        }
                                    }
                                }
                                if need_zero_guard && !completed_upload_preserved_for_tag25 {
                                    // R42-P2-2: Defer breaking on `need_zero_guard` until AFTER
                                    // the expiry/gone/deleted check below so expired or durably
                                    // deleted 0-chunk attachments still settle cleanly.
                                    defer_zero_guard = true;
                                }
                            }
                        }
                        // R17-P1-4 + R22-P2-11 + R23-P2-3 + R42-P2-7: Check in-memory
                        // cancellation, durable `ContactState.deleted_attachments` /
                        // `HistoryEntry.gone`, AND server-clock expiry (`ptr.expires <= server_now`)
                        // before sealing or pushing any un-dispatched attachment (even after reload
                        // once upload checkpoints are gone), NEVER trusting an unverified
                        // `HistoryEntry` attachment pointer/gone flag for an empty-ID text message.
                        if !unsealed_proved_non_attachment {
                            let server_now = inner.client.clock().now();
                            let mut first_dispatch_entry_gone = false;
                            let mut first_dispatch_att_expired = verified_att_expires
                                .is_some_and(|exp| exp > 0 && exp <= server_now);
                            match inner.vault.entry(peer, outgoing.history_index).await {
                                _ if !self.is_live(vgen) => return Ok(false),
                                Ok(Some(entry)) => {
                                    let entry_guard =
                                        crate::vault::ZeroizingHistoryEntry::new(entry);
                                    let entry = entry_guard.as_ref().unwrap();
                                    if let Some(expected_id) = first_dispatch_att_id {
                                        // R46-P2-11: Require an outgoing, positively matched
                                        // `Kind::Attachment` pointer before trusting `entry.gone`
                                        // or `ptr.expires` on first dispatch (never trusting an
                                        // incoming copy or kindless row).
                                        if entry.outgoing
                                            && let Some(kind @ Kind::Attachment(ptr)) =
                                                entry.content.as_ref().and_then(|c| c.kind.as_ref())
                                            && ptr.id.as_slice() == expected_id.as_slice()
                                        {
                                            // R60-P2-9: Require 32-byte digest agreement before
                                            // trusting row-local `entry.gone` or `ptr.expires` so
                                            // a colliding sibling's local expiry never settles an
                                            // unrelated unexpired outbox row.
                                            let history_digest_ok = outgoing.content_digest.len()
                                                != 32
                                                || crate::vault::content_kind_digest_of(kind)
                                                    == outgoing.content_digest;
                                            if history_digest_ok {
                                                first_dispatch_entry_gone = entry.gone;
                                                if verified_att_expires.is_none()
                                                    && ptr.expires > 0
                                                    && ptr.expires <= server_now
                                                {
                                                    first_dispatch_att_expired = true;
                                                }
                                            }
                                        }
                                    } else if entry.outgoing
                                        && let Some(kind @ Kind::Attachment(ptr)) =
                                            entry.content.as_ref().and_then(|c| c.kind.as_ref())
                                        && outgoing.content_digest.len() == 32
                                        && crate::vault::content_kind_digest_of(kind)
                                            == outgoing.content_digest
                                    {
                                        first_dispatch_entry_gone = entry.gone;
                                        if verified_att_expires.is_none()
                                            && ptr.expires > 0
                                            && ptr.expires <= server_now
                                        {
                                            first_dispatch_att_expired = true;
                                        }
                                        if let Ok(att_id) = <[u8; 16]>::try_from(ptr.id.as_slice())
                                        {
                                            first_dispatch_att_id = Some(att_id);
                                        }
                                    }
                                }
                                Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {
                                    if !outgoing.sealed && !unsealed_att_found {
                                        match inner
                                            .vault
                                            .outgoing(peer, outgoing.history_index)
                                            .await
                                        {
                                            _ if !self.is_live(vgen) => return Ok(false),
                                            Ok(rec) => {
                                                let digest_ok = outgoing.content_digest.len() != 32
                                                    || crate::vault::content_kind_digest(
                                                        &rec.content,
                                                    ) == outgoing.content_digest;
                                                if digest_ok {
                                                    let kind =
                                                        crate::vault::ZeroizingKind::from_bytes(
                                                            &rec.content,
                                                        );
                                                    if let Some(Kind::Attachment(ptr)) =
                                                        kind.as_ref().and_then(|k| k.as_ref())
                                                        && first_dispatch_att_id.is_none_or(|id| {
                                                            ptr.id.as_slice() == id.as_slice()
                                                        })
                                                    {
                                                        if verified_att_expires.is_none()
                                                            && ptr.expires > 0
                                                            && ptr.expires <= server_now
                                                        {
                                                            first_dispatch_att_expired = true;
                                                        }
                                                        if first_dispatch_att_id.is_none()
                                                            && let Ok(att_id) = <[u8; 16]>::try_from(
                                                                ptr.id.as_slice(),
                                                            )
                                                        {
                                                            first_dispatch_att_id = Some(att_id);
                                                        }
                                                    }
                                                }
                                            }
                                            Err(crate::vault::Error::Corrupt(_)) => {}
                                            Err(e) => {
                                                result = Err(describe(&e));
                                                step = NextPush::Done;
                                                break;
                                            }
                                        }
                                    }
                                }
                                Err(e) => {
                                    result = Err(describe(&e));
                                    step = NextPush::Done;
                                    break;
                                }
                            }
                            let already_deleted_on_server = first_dispatch_entry_gone
                                || first_dispatch_att_id.is_some_and(|id| {
                                    self.uploads.is_confirmed_deleted(&id)
                                        || inner.contacts.iter().any(|c| {
                                            c.peer == *peer && c.is_attachment_deleted(&id)
                                        })
                                });
                            // R51-P1-1 + R58-P2-7: Only defer to a pending in-memory
                            // `cancel_upload` while the attachment is NOT already durably marked
                            // deleted (`entry.gone` / `deleted_attachments` / confirmed relay
                            // delete) AND NOT verified expired on the server clock (so two expired
                            // rows for the same attachment never stall behind `mark_peer_cancelled`
                            // after the first row settles).
                            let durably_deleted =
                                already_deleted_on_server || first_dispatch_att_expired;
                            if !durably_deleted
                                && first_dispatch_att_id.is_some_and(|id| {
                                    self.is_started_cancelled_for_contact(inner, peer, &id)
                                })
                            {
                                step = NextPush::Done;
                                break;
                            }
                            if durably_deleted {
                                match self
                                    .settle_gone_undispatched_outbox_with_head(
                                        vgen,
                                        inner,
                                        peer,
                                        outgoing.history_index,
                                        first_dispatch_att_id,
                                        Some(outgoing.content_digest.as_slice()),
                                        true,
                                    )
                                    .await
                                {
                                    Ok(Some(true)) => {
                                        changed = true;
                                        continue;
                                    }
                                    Ok(Some(false)) => {
                                        step = NextPush::Done;
                                        break;
                                    }
                                    Ok(None) => return Ok(false),
                                    Err(e) => {
                                        result = Err(e);
                                        step = NextPush::Done;
                                        break;
                                    }
                                }
                            }
                            // R47-P2-2: Defer first dispatch while a matching foreground or
                            // background attachment delete is actively in flight or durably staged
                            // in tag 25 so a delayed relay reply never races a dead pointer onto
                            // the wire.
                            if first_dispatch_att_id.is_some_and(|id| {
                                self.uploads.is_server_delete_active(&id)
                                    || inner.has_durable_pending_attachment_delete(peer, &id)
                            }) {
                                step = NextPush::Done;
                                break;
                            }
                        }
                        if defer_zero_guard {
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
                            }) => {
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
                                    let extra_att_ids: Vec<[u8; 16]> =
                                        <[u8; 16]>::try_from(dropped_att_id.as_slice())
                                            .into_iter()
                                            .collect();
                                    let failed_indices: &[u64] = if history.is_empty() {
                                        &[]
                                    } else {
                                        &[dropped_index]
                                    };
                                    server_deletes.extend(
                                        self.prepare_cancel_uploads_for_failed_with_entries(
                                            inner,
                                            peer,
                                            failed_indices,
                                            &history,
                                            &extra_att_ids,
                                        )
                                        .await,
                                    );
                                    if !self.is_live(vgen) {
                                        return Ok(false);
                                    }
                                }
                                self.ui.log(format!(
                                    "Dropped corrupt pending message #{dropped_index} for {}: outbox record could not be recovered",
                                    short(peer)
                                ));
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
                                }) => {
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
                                        let extra_att_ids: Vec<[u8; 16]> =
                                            <[u8; 16]>::try_from(outgoing.attachment_id.as_slice())
                                                .into_iter()
                                                .collect();
                                        let failed_indices: &[u64] = if history.is_empty() {
                                            &[]
                                        } else {
                                            &[outgoing.history_index]
                                        };
                                        server_deletes.extend(
                                            self.prepare_cancel_uploads_for_failed_with_entries(
                                                inner,
                                                peer,
                                                failed_indices,
                                                &history,
                                                &extra_att_ids,
                                            )
                                            .await,
                                        );
                                        if !self.is_live(vgen) {
                                            return Ok(false);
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
                                                self.show_changes(inner, peer, &outcome.history);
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
                                self.show_changes(inner, peer, &outcome.history);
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
                            }) => {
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
                                    let extra_att_ids: Vec<[u8; 16]> =
                                        <[u8; 16]>::try_from(outgoing.attachment_id.as_slice())
                                            .into_iter()
                                            .collect();
                                    let failed_indices: &[u64] = if history.is_empty() {
                                        &[]
                                    } else {
                                        &[outgoing.history_index]
                                    };
                                    server_deletes.extend(
                                        self.prepare_cancel_uploads_for_failed_with_entries(
                                            inner,
                                            peer,
                                            failed_indices,
                                            &history,
                                            &extra_att_ids,
                                        )
                                        .await,
                                    );
                                    if !self.is_live(vgen) {
                                        return Ok(false);
                                    }
                                }
                                if was_dispatched {
                                    self.ui.log(format!(
                                        "Dropped incomplete already-dispatched outbox record #{} for {} (delivery status unknown; preserved attachment and refused to re-encrypt and duplicate)",
                                        outgoing.history_index,
                                        short(peer)
                                    ));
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
                                            self.show_changes(inner, peer, &outcome.history);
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
                    // R13-P1-3 + R17-P1-4 + R22-P2-11 + R47-P2-2: Re-check synchronously right
                    // before persisting `dispatched = true` so a `cancel_upload`, active server
                    // delete, or durable deletion / tag-25 delete intent arriving during
                    // `vault.outgoing(...)` / sealing (for ANY un-dispatched attachment) never
                    // marks it dispatched or discloses its pointer.
                    if first_dispatch
                        && let Some(att_id) = first_dispatch_att_id
                        && (self.is_started_cancelled_for_contact(inner, peer, &att_id)
                            || self.uploads.is_server_delete_active(&att_id)
                            || (first_dispatch_needs_file
                                && !self.uploads.has_verified_started_file(peer, &att_id))
                            || inner.has_durable_delete_intent(peer, &att_id))
                    {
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
                                        &mut server_deletes,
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
                        // R13-P1-3 + R14-P1-5 + R48-P2-1: If `cancel_upload` OR foreground
                        // `delete_attachment` (`is_server_delete_active` / durable delete intent)
                        // arrived during the `dispatched = true` IDB save (still strictly BEFORE
                        // `PushV2` has ever been transmitted on the wire), revert `dispatched =
                        // false` directly in memory (NEVER rolling back to `true` via
                        // `with_contact_tx` on transient IDB failure!) and mark `unsaved_state =
                        // true` if persistence fails so waiting cancellation/deletion always sees
                        // `dispatched == false` without ever flushing the dead pointer.
                        if first_dispatch
                            && let Some(att_id) = first_dispatch_att_id
                            && (self.is_started_cancelled_for_contact(inner, peer, &att_id)
                                || self.uploads.is_server_delete_active(&att_id)
                                || inner.has_durable_delete_intent(peer, &att_id)
                                || (first_dispatch_needs_file
                                    && !self.uploads.has_verified_started_file(peer, &att_id)))
                        {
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
                    }));
                    break;
                }
                // If the outbox is empty, `Events { accepted: true }` is queued (e.g. user
                // accepted a cancelled crossed-start request whose dead outbound session was
                // discarded), and no active session exists yet, establish a fresh session so the
                // acceptance immediately reaches the peer instead of stalling until the next text.
                if matches!(step, NextPush::Done)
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
                    match self
                        .ensure_session_for_outbox(vgen, peer, &mut server_deletes, background)
                        .await
                    {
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
                    } = *prepared;
                    let push_auth_epoch = self.startup.origin_auth_epoch();
                    let push_res: session::Result<()> = Fetch::client_without_refused_hook(&server)
                        .push_v2(push_req)
                        .await
                        .map(|_| ())
                        .map_err(session::Error::from);
                    if !self.is_live(vgen) {
                        return Ok(false);
                    }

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
                                    && !c.state.needs_requeue_sealed
                                    && (session_id.is_empty()
                                        || c.session.active_id().is_some_and(|id| {
                                            id.as_slice() == session_id.as_slice()
                                        }))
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
                    let head_matches = same_conversation
                        && inner.contact(peer).is_some_and(|c| {
                            c.state.outbox.first().is_some_and(|head| {
                                head.history_index == outgoing.history_index
                                    && head.sealed
                                    && head.clock == outgoing.clock
                            })
                        });
                    if !head_matches {
                        // Head item was already settled (e.g. via peer receipt), requeued, or
                        // cancelled while `PushV2` was suspended: continue with the new head.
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
                                if let Some(head) = c.state.outbox.first_mut()
                                    && head.history_index == outgoing.history_index
                                    && head.sealed
                                    && head.clock == outgoing.clock
                                    && head.dispatched
                                {
                                    head.dispatched = false;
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
                                        &mut server_deletes,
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
                                    &mut server_deletes,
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
                                            &mut server_deletes,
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
                                    &mut server_deletes,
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
                                    &mut server_deletes,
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
        if result.is_ok()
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
        if !server_deletes.is_empty() && self.is_live(vgen) {
            if let Some(out) = delete_report {
                self.finish_server_deletes_with_report(peer, server_deletes, out)
                    .await;
            } else {
                let _ = self
                    .finish_server_deletes_reporting(peer, server_deletes)
                    .await;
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

    /// Recover any 32-byte attachment delete key + filename from history/outgoing, atomically fail
    /// the outbox item and forget the corrupt/orphaned upload checkpoint, clear caches/UI, and
    /// enqueue `ServerDeleteJob::for_completed` (`R24-P2-1`, `R25-P2-4`, `R26-P2-2`, `R41-P2-11`).
    ///
    /// Returns `Ok(true)` when settled, `Ok(false)` when the vault generation became stale, or
    /// `Err(msg)` on transient storage errors.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn fail_unresumable_upload_outbox(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        history_index: u64,
        sealed: bool,
        att_id: [u8; 16],
        initial_del_key: Option<zeroize::Zeroizing<[u8; session::attachment::KEY_LENGTH]>>,
        initial_upload_token: Option<zeroize::Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>>,
        name: String,
        server_deletes: &mut Vec<ServerDeleteJob>,
    ) -> Result<bool, String> {
        Ok(self
            .fail_unresumable_upload_outbox_with_status(
                vgen,
                inner,
                peer,
                history_index,
                sealed,
                att_id,
                initial_del_key,
                initial_upload_token,
                name,
                String::new(),
                0,
                0,
                server_deletes,
            )
            .await?
            .is_some())
    }

    /// Progress-reporting variant of [`Self::fail_unresumable_upload_outbox`] (`R51-P1-1`),
    /// returning `Ok(None)` if the vault became locked, `Ok(Some(true))` if the outbox slot or
    /// upload checkpoint progressed, and `Ok(Some(false))` if a slot conflict left both intact so
    /// `flush_with_mode` breaks immediately instead of spinning and duplicating `server_deletes`.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn fail_unresumable_upload_outbox_with_status(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        history_index: u64,
        sealed: bool,
        att_id: [u8; 16],
        initial_del_key: Option<zeroize::Zeroizing<[u8; session::attachment::KEY_LENGTH]>>,
        initial_upload_token: Option<zeroize::Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>>,
        name: String,
        mime: String,
        size: u64,
        pending_expires: u64,
        server_deletes: &mut Vec<ServerDeleteJob>,
    ) -> Result<Option<bool>, String> {
        let has_pending_metadata = !name.is_empty() || !mime.is_empty() || size > 0;
        self.fail_unresumable_upload_outbox_with_meta(
            vgen,
            inner,
            peer,
            history_index,
            sealed,
            att_id,
            initial_del_key,
            initial_upload_token,
            name,
            mime,
            size,
            pending_expires,
            has_pending_metadata,
            server_deletes,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn fail_unresumable_upload_outbox_with_meta(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        history_index: u64,
        sealed: bool,
        att_id: [u8; 16],
        initial_del_key: Option<zeroize::Zeroizing<[u8; session::attachment::KEY_LENGTH]>>,
        initial_upload_token: Option<zeroize::Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>>,
        mut name: String,
        mut mime: String,
        mut size: u64,
        pending_expires: u64,
        has_pending_metadata: bool,
        server_deletes: &mut Vec<ServerDeleteJob>,
    ) -> Result<Option<bool>, String> {
        // R50-P2-11: Select `expected_digest` strictly from a matching undispatched attachment row
        // at `history_index` (preferring explicit `o.attachment_id == att_id` over empty-ID) so a
        // colliding non-attachment, waiting, or other-ID sibling never poisons digest checks.
        let expected_digest = inner
            .contact(peer)
            .and_then(|c| {
                c.state
                    .outbox
                    .iter()
                    .find(|o| {
                        o.history_index == history_index
                            && !o.non_attachment
                            && !o.awaits_upload
                            && !o.dispatched
                            && o.attachment_id.as_slice() == att_id.as_slice()
                    })
                    .or_else(|| {
                        c.state.outbox.iter().find(|o| {
                            o.history_index == history_index
                                && !o.non_attachment
                                && !o.awaits_upload
                                && !o.dispatched
                                && o.attachment_id.len() != 16
                        })
                    })
                    .map(|o| o.content_digest.clone())
            })
            .unwrap_or_default();
        // R41-P2-11: Always inspect `HistoryEntry` and unsealed `OutgoingRecord` (even when
        // `initial_del_key` is already 32 bytes and `name` is non-empty) so a corrupt 32-byte
        // `pending.key` never skips verified history/outgoing delete-key recovery, while carrying
        // all distinct candidate keys as fallbacks.
        // R63-P3-3: Guard temporary `AttachmentPointer` copies with drop zeroizers so 32-byte
        // attachment keys are wiped on every normal and early-error exit.
        let mut history_ptr =
            scopeguard::guard(None::<crate::content::AttachmentPointer>, |mut opt| {
                if let Some(ref mut ptr) = opt {
                    zeroize::Zeroize::zeroize(&mut ptr.key);
                }
            });
        let mut history_ptr_is_synthetic = false;
        let mut history_key: Option<zeroize::Zeroizing<[u8; session::attachment::KEY_LENGTH]>> =
            None;
        let mut history_raw_digest: Option<Vec<u8>> = None;
        let mut history_digest_ok = false;
        let mut raw_history_is_delivered = false;
        let mut raw_history_digest_mismatch = false;
        let mut history_is_delivered = false;
        let mut history_digest_mismatch = false;
        let mut history_entry_live_mismatch = false;
        let mut history_entry_wrong_owner = false;
        match inner.vault.entry(peer, history_index).await {
            _ if !self.is_live(vgen) => return Ok(None),
            Ok(Some(entry)) => {
                let entry_guard = crate::vault::ZeroizingHistoryEntry::new(entry);
                let entry = entry_guard.as_ref().unwrap();
                let is_delivered = matches!(
                    entry.delivery(),
                    Delivery::Sent | Delivery::Read | Delivery::Downloaded
                );
                // R38-P3-1 + R59-P1-2 + R59-P2-10 + R61-P2-1 + R61-P3-2: Validate `ptr.id ==
                // att_id` BEFORE accepting `ptr.key` or `ptr.name`, compute `raw_history_*`
                // without `!entry.gone` so pre-removal `entry_mismatched` matches settlement even
                // when `entry.gone == true`, reserve `!entry.gone` strictly for
                // `history_will_stay_live`, and track `history_ptr_is_synthetic` so repeated
                // recovery never turns a synthetic placeholder into `Body::Remote`.
                if entry.outgoing
                    && let Some(kind @ Kind::Attachment(ptr)) =
                        entry.content.as_ref().and_then(|c| c.kind.as_ref())
                    && ptr.id.as_slice() == att_id.as_slice()
                {
                    let raw_dig = crate::vault::content_kind_digest_of(kind);
                    let dig_ok = expected_digest.len() == 32 && raw_dig == expected_digest;
                    let digest_mismatch = expected_digest.len() == 32 && !dig_ok;
                    history_raw_digest = Some(raw_dig);
                    raw_history_is_delivered = is_delivered;
                    raw_history_digest_mismatch = digest_mismatch;
                    if is_delivered && !entry.gone {
                        history_is_delivered = true;
                    }
                    if digest_mismatch && !entry.gone {
                        history_digest_mismatch = true;
                    }
                    if !is_delivered || dig_ok || expected_digest.len() != 32 {
                        history_key = super::attachments::copy_zeroizing_array::<
                            { session::attachment::KEY_LENGTH },
                        >(&ptr.key);
                        history_digest_ok = dig_ok;
                        history_ptr_is_synthetic = entry.synthetic_attachment_placeholder;
                        *history_ptr = Some(ptr.clone());
                    }
                } else if !entry.outgoing
                    || entry
                        .content
                        .as_ref()
                        .and_then(|c| c.kind.as_ref())
                        .is_some()
                {
                    history_entry_wrong_owner = true;
                    if entry.outgoing && !entry.gone && entry.delivery() != Delivery::Failed {
                        history_entry_live_mismatch = true;
                    }
                }
            }
            Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {}
            Err(e) => return Err(describe(&e)),
        }
        let mut outgoing_ptr =
            scopeguard::guard(None::<crate::content::AttachmentPointer>, |mut opt| {
                if let Some(ref mut ptr) = opt {
                    zeroize::Zeroize::zeroize(&mut ptr.key);
                }
            });
        let mut outgoing_key: Option<zeroize::Zeroizing<[u8; session::attachment::KEY_LENGTH]>> =
            None;
        let mut outgoing_digest_ok = false;
        if !sealed {
            match inner.vault.outgoing(peer, history_index).await {
                _ if !self.is_live(vgen) => return Ok(None),
                Ok(rec) => {
                    let mut kind = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                    if let Some(Kind::Attachment(ptr)) = kind.as_mut().and_then(|k| k.as_mut())
                        && ptr.id.as_slice() == att_id.as_slice()
                    {
                        outgoing_key = super::attachments::copy_zeroizing_array::<
                            { session::attachment::KEY_LENGTH },
                        >(&ptr.key);
                        outgoing_digest_ok = expected_digest.len() == 32
                            && crate::vault::content_kind_digest(&rec.content) == expected_digest;
                        *outgoing_ptr = Some(std::mem::take(ptr));
                    }
                }
                Err(crate::vault::Error::Corrupt(_)) => {}
                Err(e) => return Err(describe(&e)),
            }
        }
        // R58-P3-3 + R61-P3-2 + R62-P2-10: Preserve verified pointer metadata (including finite
        // `expires`) independently of whether `outgoing_ptr.key` passed 32-byte delete-key
        // validation, while NEVER promoting a digest-mismatched `outgoing_ptr` into genuine
        // display metadata (`recovered_pointer_from_vault`) — keep its 32-byte key strictly as a
        // candidate delete key when `expected_digest.len() == 32 && !outgoing_digest_ok`.
        let prefer_recovered_pointer =
            outgoing_digest_ok && outgoing_key.is_some() && !history_digest_ok;
        let outgoing_meta_ok = expected_digest.len() != 32 || outgoing_digest_ok;
        let history_ptr_is_genuine = history_ptr.is_some() && !history_ptr_is_synthetic;
        let (del_key, raw_recovered_pointer, mut recovered_pointer_from_vault) =
            if prefer_recovered_pointer {
                (
                    outgoing_key.clone(),
                    outgoing_ptr.clone(),
                    outgoing_ptr.is_some(),
                )
            } else if history_key.is_some() {
                (
                    history_key.clone(),
                    history_ptr.clone(),
                    history_ptr_is_genuine,
                )
            } else if outgoing_key.is_some() {
                if outgoing_meta_ok {
                    (
                        outgoing_key.clone(),
                        outgoing_ptr.clone(),
                        outgoing_ptr.is_some(),
                    )
                } else {
                    (
                        outgoing_key.clone(),
                        history_ptr.clone(),
                        history_ptr_is_genuine,
                    )
                }
            } else if outgoing_digest_ok && outgoing_ptr.is_some() {
                (initial_del_key.clone(), outgoing_ptr.clone(), true)
            } else if history_ptr.is_some() {
                (
                    initial_del_key.clone(),
                    history_ptr.clone(),
                    history_ptr_is_genuine,
                )
            } else if outgoing_meta_ok && outgoing_ptr.is_some() {
                (initial_del_key.clone(), outgoing_ptr.clone(), true)
            } else {
                (initial_del_key.clone(), None, false)
            };
        let mut recovered_pointer = scopeguard::guard(raw_recovered_pointer, |mut opt| {
            if let Some(ref mut ptr) = opt {
                zeroize::Zeroize::zeroize(&mut ptr.key);
            }
        });
        if let (Some(dk), Some(ptr)) = (&del_key, recovered_pointer.as_mut())
            && ptr.key.len() != session::attachment::KEY_LENGTH
        {
            zeroize::Zeroize::zeroize(&mut ptr.key);
            ptr.key = dk.to_vec();
        }
        if name.is_empty() {
            if let Some(ptr) = recovered_pointer.as_ref()
                && !ptr.name.is_empty()
            {
                name = ptr.name.clone();
            } else if let Some(ptr) = history_ptr.as_ref()
                && !ptr.name.is_empty()
            {
                name = ptr.name.clone();
            } else if outgoing_meta_ok
                && let Some(ptr) = outgoing_ptr.as_ref()
                && !ptr.name.is_empty()
            {
                name = ptr.name.clone();
            }
        }
        if mime.is_empty() {
            if let Some(ptr) = recovered_pointer.as_ref()
                && !ptr.mime.is_empty()
            {
                mime = ptr.mime.clone();
            } else if let Some(ptr) = history_ptr.as_ref()
                && !ptr.mime.is_empty()
            {
                mime = ptr.mime.clone();
            } else if outgoing_meta_ok
                && let Some(ptr) = outgoing_ptr.as_ref()
                && !ptr.mime.is_empty()
            {
                mime = ptr.mime.clone();
            }
        }
        if size == 0 {
            if let Some(ptr) = recovered_pointer.as_ref()
                && ptr.size > 0
            {
                size = ptr.size;
            } else if let Some(ptr) = history_ptr.as_ref()
                && ptr.size > 0
            {
                size = ptr.size;
            } else if outgoing_meta_ok
                && let Some(ptr) = outgoing_ptr.as_ref()
                && ptr.size > 0
            {
                size = ptr.size;
            }
        }
        let mut fallback_delete_keys: Vec<
            zeroize::Zeroizing<[u8; session::attachment::KEY_LENGTH]>,
        > = Vec::new();
        for cand in [history_key, outgoing_key, initial_del_key]
            .into_iter()
            .flatten()
        {
            if del_key
                .as_ref()
                .is_none_or(|primary| primary.as_slice() != cand.as_slice())
                && !fallback_delete_keys
                    .iter()
                    .any(|existing| existing.as_slice() == cand.as_slice())
            {
                fallback_delete_keys.push(cand);
            }
        }
        // R58-P1-1 + R59-P2-1 + R59-P1-2 + R60-P2-5 + R60-P2-6 + R60-P2-7 + R61-P2-1: Compute
        // `history_healable_pending` and `history_entry_mismatched` from un-gated
        // `raw_history_is_delivered` / `raw_history_digest_mismatch` (matching settlement even
        // when `entry.gone == true`), reserving `&& !entry.gone` strictly for
        // `history_will_stay_live`.
        let history_healable_pending = !raw_history_is_delivered
            && prefer_recovered_pointer
            && history_ptr.as_ref().is_some_and(|hp| {
                recovered_pointer
                    .as_ref()
                    .is_some_and(|rp| attachment_pointer_only_key_damaged(hp, rp, &expected_digest))
            });
        let history_entry_mismatched =
            history_entry_wrong_owner || (raw_history_digest_mismatch && !history_healable_pending);
        let history_will_stay_live = history_entry_live_mismatch
            || history_is_delivered
            || (history_digest_mismatch && !history_healable_pending);
        let hist_entry_digest = if history_entry_mismatched {
            None
        } else {
            history_raw_digest.as_deref()
        };
        let exclude_positions = inner
            .select_non_waiting_outbox_removal_positions(
                peer,
                history_index,
                &att_id,
                history_entry_mismatched,
                hist_entry_digest,
            )
            .await
            .map_err(|e| describe(&e))?;
        if !self.is_live(vgen) {
            return Ok(None);
        }
        let exclude_history: &[u64] = if history_will_stay_live {
            &[]
        } else {
            &[history_index]
        };
        let sibling_prot = Box::pin(inner.classify_attachment_sibling_protection(
            peer,
            exclude_history,
            &exclude_positions,
            &att_id,
        ))
        .await
        .map_err(|e| describe(&e))?;
        if !self.is_live(vgen) {
            return Ok(None);
        }
        let same_peer_live = sibling_prot == super::AttachmentSiblingProtection::SamePeerLive;
        let cross_peer_live = sibling_prot == super::AttachmentSiblingProtection::CrossPeerLive;
        let cross_peer_complete = cross_peer_live && self.uploads.is_server_completed(&att_id);
        let skip_relay_delete = same_peer_live || cross_peer_complete;
        let same_peer_live_outbox = if same_peer_live {
            Box::pin(inner.has_same_peer_live_outbox_for_attachment(
                peer,
                &exclude_positions,
                &att_id,
            ))
            .await
            .map_err(|e| describe(&e))?
        } else {
            false
        };
        if !self.is_live(vgen) {
            return Ok(None);
        }
        // R36-P2-5 + R37-P2-5 + R42-P3-3 + R43-P2-3 + R56-P3-2 + R57-P3-2 + R58-P1-1 + R58-P3-2 +
        // R59-P2-3 + R59-P3-2 + R60-P1-2 + R60-P2-7 + R60-P3-2 + R61-P2-3: Keep the upload
        // checkpoint in IndexedDB and stage credentials in tag 25 when scheduling relay cleanup
        // (`only_if_incomplete = cross_peer_live`); under `same_peer_live`, forget immediately ONLY
        // when positively proven server-complete (never discarding an incomplete readable upload's
        // token/checkpoint) and no live outbox, running uploader, or unconfirmed tag-25 row needs it.
        let has_any_waiting_outbox = inner.contact(peer).is_some_and(|c| {
            c.state
                .outbox
                .iter()
                .any(|o| !o.non_attachment && o.awaits_upload)
        }) || inner.isolated_contacts.iter().any(|iso| {
            iso.peer.as_slice() == peer.as_slice()
                && iso
                    .outbox
                    .iter()
                    .any(|o| !o.non_attachment && o.awaits_upload)
        });
        let (peer_has_live_waiting_upload, started_for_rescue) =
            match inner.vault.upload(peer, &att_id).await {
                _ if !self.is_live(vgen) => return Ok(None),
                Ok(Some(pending)) => {
                    let is_live_waiting = has_any_waiting_outbox
                        && !pending.has_started_state()
                        && inner.has_live_waiting_owner_for_upload(peer, &att_id, &pending);
                    let started = pending.has_started_state().then_some(pending);
                    (is_live_waiting, started)
                }
                Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {
                    let is_live_waiting = has_any_waiting_outbox
                        && inner
                            .vault
                            .tracked_upload_checkpoints(Some(peer))
                            .iter()
                            .any(|cp| {
                                cp.id.as_slice() == att_id.as_slice()
                                    && inner
                                        .has_live_waiting_owner_for_checkpoint(peer, cp, &att_id)
                            });
                    (is_live_waiting, None)
                }
                Err(e) => {
                    if has_any_waiting_outbox {
                        return Err(describe(&e));
                    }
                    (false, None)
                }
            };
        let has_in_memory_relay_cancel_pre =
            self.has_active_in_memory_relay_cancel_for_upload(inner, peer, &att_id);
        let keep_for_durable_tag25 = !self.uploads.is_confirmed_deleted(&att_id)
            && inner.has_any_durable_pending_attachment_delete(peer, &att_id);
        let keep_for_durable = keep_for_durable_tag25 || has_in_memory_relay_cancel_pre;
        let peer_has_waiting = peer_has_live_waiting_upload
            || self.peer_has_any_live_waiting_owner(inner, peer, &att_id);
        let forget_now = if peer_has_live_waiting_upload {
            false
        } else if same_peer_live {
            self.uploads.is_server_completed(&att_id)
                && !same_peer_live_outbox
                && !self.uploads.is_running(&att_id)
                && !keep_for_durable
        } else if cross_peer_complete {
            !keep_for_durable
        } else {
            del_key.is_none() && initial_upload_token.is_none() && !keep_for_durable
        };
        if let Some(ptr) = recovered_pointer.as_mut() {
            // R62-P3-1: When `recovered_pointer` came from an existing synthetic history pointer
            // (`!recovered_pointer_from_vault`) and authenticated pending metadata is available,
            // populate its fields from the pending upload before clearing the synthetic flag.
            if !recovered_pointer_from_vault && has_pending_metadata {
                if ptr.name.is_empty() && !name.is_empty() {
                    ptr.name = name.clone();
                }
                if ptr.mime.is_empty() && !mime.is_empty() {
                    ptr.mime = mime.clone();
                }
                if ptr.size == 0 && size > 0 {
                    ptr.size = size;
                }
                if ptr.expires == 0 && pending_expires > 0 {
                    ptr.expires = pending_expires;
                }
            }
        } else if has_pending_metadata
            || del_key.is_some()
            || !name.is_empty()
            || !mime.is_empty()
            || size > 0
            || pending_expires > 0
        {
            recovered_pointer_from_vault = false;
            *recovered_pointer = Some(crate::content::AttachmentPointer {
                id: att_id.to_vec(),
                key: del_key.as_ref().map(|k| k.to_vec()).unwrap_or_default(),
                size,
                name: name.clone(),
                mime: mime.clone(),
                expires: pending_expires,
            });
        }
        let recovered_pointer_is_synthetic =
            !(recovered_pointer_from_vault || has_pending_metadata);
        let (removed_outbox, did_forget) = self
            .fail_outbox_with_upload_forget_with_opts(
                vgen,
                inner,
                peer,
                history_index,
                &att_id,
                false,
                forget_now,
                false,
                scopeguard::ScopeGuard::into_inner(recovered_pointer),
                prefer_recovered_pointer,
                initial_upload_token
                    .as_deref()
                    .map(<[u8; session::attachment::TOKEN_LENGTH]>::as_slice),
                &fallback_delete_keys,
                super::attachments::FailOutboxStageOpts {
                    recovered_pointer_is_synthetic,
                    skip_tag25_staging: skip_relay_delete,
                    only_if_incomplete: cross_peer_live,
                    expected_digest: <[u8; 32]>::try_from(expected_digest.as_slice()).ok(),
                    fallback_expires: pending_expires,
                    guard_in_memory_relay_cancel: true,
                },
            )
            .await?;
        if !self.is_live(vgen) {
            return Ok(None);
        }
        let mut did_forget = did_forget;
        if did_forget
            && let Some(ref erased) = started_for_rescue
            && self
                .rescue_mid_forget_cancel_for_started(
                    vgen,
                    inner,
                    peer,
                    att_id,
                    erased,
                    self.uploads.is_server_completed(&att_id),
                    cross_peer_live || same_peer_live,
                    false,
                )
                .await
        {
            if !self.is_live(vgen) {
                return Ok(None);
            }
            did_forget = false;
        }
        let has_in_memory_relay_cancel = has_in_memory_relay_cancel_pre
            || self.has_active_in_memory_relay_cancel_for_upload(inner, peer, &att_id);
        if has_in_memory_relay_cancel {
            self.uploads.set_restore_needed(true);
        }
        let progressed = removed_outbox || did_forget;
        // R50-P2-12 + R51-P1-1 + R55-P2-5 + R58-P1-1 + R60-P1-2: Mark ONLY `(peer, att_id)`
        // peer-cancelled — and NEVER mark peer-cancelled or evict decrypted media caches when
        // `same_peer_live` is true (so an active streaming upload or delivered message's
        // `keep_chunk_for_gen` reads stay intact).
        if !same_peer_live {
            if progressed {
                if peer_has_waiting {
                    self.uploads.mark_peer_non_waiting_cancelled(*peer, att_id);
                } else {
                    self.uploads.mark_peer_cancelled(*peer, att_id);
                }
            }
            let keep_peer_completion = !self.uploads.is_confirmed_deleted(&att_id)
                && ((keep_for_durable_tag25
                    && inner.has_conditional_attachment_delete(&att_id)
                    && !did_forget)
                    || has_in_memory_relay_cancel);
            if !keep_peer_completion {
                let preserve_global =
                    !self.uploads.is_confirmed_deleted(&att_id) && cross_peer_complete;
                self.retire_server_completed_for_peer_with_preserve(
                    inner,
                    peer,
                    &att_id,
                    if size > 0 {
                        session::attachment::chunk_count(size)
                    } else {
                        u64::MAX
                    },
                    preserve_global,
                );
            }
            self.uploads.clear_paused_for_sign_in(peer, &att_id);
            if peer_has_waiting {
                self.remove_non_waiting_attachment_caches(peer, &att_id);
            } else {
                self.remove_attachment_caches(peer, &att_id);
            }
            self.ui.uploads.update(|uploads| {
                uploads.retain(|u| {
                    !(u.peer == *peer
                        && u.id == att_id
                        && (!peer_has_waiting || u.waiting_history_index.is_none()))
                })
            });
        } else if forget_now {
            self.ui.uploads.update(|uploads| {
                uploads.retain(|u| {
                    !(u.peer == *peer
                        && u.id == att_id
                        && (!peer_has_waiting || u.waiting_history_index.is_none()))
                })
            });
        }
        self.reconcile_waiting_upload_flags(inner);
        let target = inner.delete_job_target(peer);
        if !skip_relay_delete {
            if let Some(tok) = initial_upload_token {
                let mut all_keys = Vec::new();
                if let Some(key) = del_key {
                    super::attachments::push_unique_delete_key(&mut all_keys, key);
                }
                for fb in fallback_delete_keys {
                    super::attachments::push_unique_delete_key(&mut all_keys, fb);
                }
                let mut job = super::attachments::ServerDeleteJob::for_durable_pending_cancel(
                    inner.server.clone(),
                    att_id,
                    Some(history_index),
                    target,
                    tok,
                    all_keys,
                    true,
                    cross_peer_live,
                );
                job.name = name;
                server_deletes.push(job);
            } else if let Some(key) = del_key {
                let mut job = ServerDeleteJob::for_durable_pending_delete(
                    inner.server.clone(),
                    att_id,
                    Some(history_index),
                    target,
                    key,
                    true,
                    cross_peer_live,
                );
                job.name = name;
                job.fallback_delete_keys = fallback_delete_keys;
                server_deletes.push(job);
            }
        }
        self.refresh_contacts(inner);
        Ok(Some(progressed))
    }

    /// Commit one pushed or permanently refused outbox head entry immediately to the vault,
    /// preserving M-18 outbox retention if reading the history entry fails transiently while
    /// isolating permanently corrupt history entries so subsequent outbox items never stall.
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
        server_deletes: &mut Vec<ServerDeleteJob>,
    ) -> Result<CommitOutcome, String> {
        let index = outgoing.history_index;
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
        let mut cleanup_entries = vec![];
        let mut skip_cleanup_index = false;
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
        // R40-P2-3 + R41-P2-10 + R58-P2-10: On `Step::Refused`, enforce 32-byte digest matching
        // against colliding siblings, allowing healing ONLY for a `Delivery::Pending` attachment
        // row whose unsealed `OutgoingRecord` proves the damaged key belonged to this exact item.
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
        let mut history_became_failed = false;
        let mut entry_stayed_delivered = false;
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
            entry.set_delivery(entry.delivery().after(step));
            if step == Step::Refused {
                if !entry.gone
                    && matches!(
                        entry.delivery(),
                        Delivery::Sent | Delivery::Read | Delivery::Downloaded
                    )
                {
                    entry_stayed_delivered = true;
                } else {
                    history_became_failed = true;
                }
            }
            // Pushed (or delivery-unknown after a prior wire dispatch): record its clock and await
            // a peer receipt so history settles if the peer receives/reads it.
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
                    new_awaiting = Some(Awaiting {
                        place: clock,
                        history_index: index,
                        read: false,
                        attachment,
                        content_digest: outgoing.content_digest.clone(),
                    });
                }
            }
            entries.push((index, entry));
        } else if step == Step::Refused {
            let entry_present_mismatch = entry_opt.is_some();
            let unflagged_tampered_attachment = !outgoing.non_attachment
                && !outgoing.awaits_upload
                && expected_att_id.is_none()
                && entry_opt
                    .as_ref()
                    .and_then(|g| g.as_ref())
                    .is_some_and(|e| {
                        e.outgoing
                            && (e.gone
                                || !matches!(
                                    e.delivery(),
                                    Delivery::Sent | Delivery::Read | Delivery::Downloaded
                                ))
                            && matches!(
                                e.content.as_ref().and_then(|c| c.kind.as_ref()),
                                Some(Kind::Attachment(ptr)) if !ptr.id.is_empty()
                            )
                    });
            if !entry_present_mismatch || unflagged_tampered_attachment {
                // R38-P2-4 + R39-P2-2 + R39-P2-3 + R40-P2-5 + R41-P2-5 + R48-P2-3: Write a
                // `Delivery::Failed` outgoing tombstone when history is missing/corrupt or carries
                // an unflagged tampered attachment pointer, emitting `content: None` whenever
                // `outgoing.non_attachment == true`.
                let tombstone = inner
                    .build_failed_tombstone_entry(
                        peer,
                        index,
                        outgoing.sealed,
                        outgoing.awaits_upload,
                        outgoing.non_attachment,
                        &outgoing.attachment_id,
                        &outgoing.content_digest,
                    )
                    .await
                    .map_err(|e| describe(&e))?;
                if !self.is_live(vgen) {
                    return Ok(CommitOutcome::Aborted);
                }
                entries.push((index, tombstone));
                history_became_failed = true;
            } else {
                // R45-P2-1 + R45-P2-2 + R46-P2-4: Preserve an unrelated readable `HistoryEntry`
                // at `index` untouched on disk and in UI; if this outbox item was not proven to
                // be text, recover its own pointer in memory and only stage/cancel by `index`
                // when the recovered tombstone carries a concrete 16-byte `AttachmentPointer.id`
                // (never cancelling an unrelated waiting upload via an empty-ID tombstone).
                if outgoing.non_attachment {
                    skip_cleanup_index = true;
                } else {
                    let tombstone = inner
                        .build_failed_tombstone_entry(
                            peer,
                            index,
                            outgoing.sealed,
                            outgoing.awaits_upload,
                            outgoing.non_attachment,
                            &outgoing.attachment_id,
                            &outgoing.content_digest,
                        )
                        .await
                        .map_err(|e| describe(&e))?;
                    if !self.is_live(vgen) {
                        return Ok(CommitOutcome::Aborted);
                    }
                    let has_concrete_att_id = matches!(
                        tombstone.content.as_ref().and_then(|c| c.kind.as_ref()),
                        Some(Kind::Attachment(ptr)) if ptr.id.len() == 16
                    );
                    if has_concrete_att_id {
                        cleanup_entries.push((index, tombstone));
                    } else {
                        skip_cleanup_index = true;
                    }
                }
            }
        }
        // R47-P2-4: Pre-read surviving `PendingUpload` credentials BEFORE mutating contact state
        // for any retired non-`awaits_upload` attachment ID so durable tag 25 is staged in the
        // exact `save_with` transaction even when `HistoryEntry` is mismatched, missing/corrupt,
        // or lacks a 32-byte key.
        type PreReadUploadCreds = (
            [u8; 16],
            Option<u64>,
            zeroize::Zeroizing<Vec<u8>>,
            zeroize::Zeroizing<Vec<u8>>,
        );
        let mut upload_creds: Vec<PreReadUploadCreds> = Vec::new();
        if step == Step::Refused
            && !entry_stayed_delivered
            && !outgoing.awaits_upload
            && !outgoing.non_attachment
        {
            let mut att_ids_to_read: Vec<[u8; 16]> = Vec::new();
            if let Some(id) = expected_att_id {
                att_ids_to_read.push(id);
            }
            for (_, entry) in entries.iter().chain(cleanup_entries.iter()) {
                if !entry.gone
                    && !matches!(
                        entry.delivery(),
                        Delivery::Sent | Delivery::Read | Delivery::Downloaded
                    )
                    && let Some(Kind::Attachment(ptr)) =
                        entry.content.as_ref().and_then(|c| c.kind.as_ref())
                    && let Ok(id) = <[u8; 16]>::try_from(ptr.id.as_slice())
                    && expected_att_id.is_none_or(|want| want == id)
                    && !att_ids_to_read.contains(&id)
                {
                    att_ids_to_read.push(id);
                }
            }
            for att_id in att_ids_to_read {
                match inner.vault.upload(peer, &att_id).await {
                    _ if !self.is_live(vgen) => return Ok(CommitOutcome::Aborted),
                    Ok(Some(pending)) if pending.has_started_state() => {
                        upload_creds.push((
                            att_id,
                            Some(index),
                            zeroize::Zeroizing::new(pending.key.clone()),
                            zeroize::Zeroizing::new(pending.token.clone()),
                        ));
                    }
                    Ok(_) | Err(crate::vault::Error::Corrupt(_)) => {}
                    Err(e) => return Err(describe(&e)),
                }
            }
        }
        // R58-P1-1 + R59-P1-2: Pre-classify sibling protection before mutating contact state or
        // staging durable tag-25 rows on `Step::Refused` (skipping preserved delivered entries and
        // excluding `index` from history ONLY when `history_became_failed`).
        let mut sibling_prot_by_id: HashMap<[u8; 16], super::AttachmentSiblingProtection> =
            HashMap::new();
        if step == Step::Refused && !entry_stayed_delivered {
            let remove_positions: Vec<usize> = inner
                .contacts
                .iter()
                .find(|c| c.peer == *peer)
                .and_then(|c| c.state.outbox.iter().position(|o| o.history_index == index))
                .into_iter()
                .collect();
            let mut stage_ids: Vec<[u8; 16]> = Vec::new();
            for (_, entry) in entries.iter().chain(cleanup_entries.iter()) {
                if !entry.gone
                    && !matches!(
                        entry.delivery(),
                        Delivery::Sent | Delivery::Read | Delivery::Downloaded
                    )
                    && let Some(Kind::Attachment(ptr)) =
                        entry.content.as_ref().and_then(|c| c.kind.as_ref())
                    && let Ok(id) = <[u8; 16]>::try_from(ptr.id.as_slice())
                    && expected_att_id.is_none_or(|want| want == id)
                    && !stage_ids.contains(&id)
                {
                    stage_ids.push(id);
                }
            }
            for (att_id, _, _, _) in &upload_creds {
                if !stage_ids.contains(att_id) {
                    stage_ids.push(*att_id);
                }
            }
            let exclude_history: &[u64] = if history_became_failed { &[index] } else { &[] };
            for id in stage_ids {
                let prot = Box::pin(inner.classify_attachment_sibling_protection(
                    peer,
                    exclude_history,
                    &remove_positions,
                    &id,
                ))
                .await
                .map_err(|e| describe(&e))?;
                if !self.is_live(vgen) {
                    return Ok(CommitOutcome::Aborted);
                }
                sibling_prot_by_id.insert(id, prot);
            }
        }
        let snapshot = inner.contact(peer).map(|c| c.snapshot());
        let saved_pending_deletes = if step == Step::Refused {
            Some(inner.state.pending_attachment_deletes.clone())
        } else {
            None
        };
        let mut has_remaining_outbox_at_index = false;
        if let Some(contact) = inner.contact(peer) {
            if let Some(pos) = contact
                .state
                .outbox
                .iter()
                .position(|o| o.history_index == index)
            {
                contact.state.outbox.remove(pos);
            }
            has_remaining_outbox_at_index = contact
                .state
                .outbox
                .iter()
                .any(|o| o.history_index == index);
            if !entries.is_empty() {
                contact.state.history_len = contact.state.history_len.max(index.saturating_add(1));
            }
            if step == Step::Pushed && confirm_session {
                contact.mark_greeting_confirmed();
                contact.state.awaiting_peer_acceptance = false;
            }
            if let Some(awaiting) = new_awaiting {
                contact.state.awaiting.push(awaiting);
                keep_last(&mut contact.state.awaiting);
            }
        }
        if step == Step::Refused && !entry_stayed_delivered {
            let mut unretained_cleanup: Vec<([u8; 16], zeroize::Zeroizing<Vec<u8>>)> = Vec::new();
            for (idx, entry) in &entries {
                if !entry.gone
                    && matches!(
                        entry.delivery(),
                        Delivery::Sent | Delivery::Read | Delivery::Downloaded
                    )
                {
                    continue;
                }
                let entry_id = entry
                    .content
                    .as_ref()
                    .and_then(|c| c.kind.as_ref())
                    .and_then(|k| match k {
                        Kind::Attachment(ptr) => <[u8; 16]>::try_from(ptr.id.as_slice()).ok(),
                        _ => None,
                    });
                let prot = entry_id
                    .and_then(|id| sibling_prot_by_id.get(&id).copied())
                    .unwrap_or(super::AttachmentSiblingProtection::None);
                if prot != super::AttachmentSiblingProtection::SamePeerLive {
                    let _ = inner.stage_pending_attachment_delete_for_entry_mode(
                        peer,
                        *idx,
                        entry,
                        expected_att_id.as_ref(),
                        prot == super::AttachmentSiblingProtection::CrossPeerLive,
                    );
                }
            }
            for (idx, entry) in &cleanup_entries {
                let entry_id = entry
                    .content
                    .as_ref()
                    .and_then(|c| c.kind.as_ref())
                    .and_then(|k| match k {
                        Kind::Attachment(ptr) => <[u8; 16]>::try_from(ptr.id.as_slice()).ok(),
                        _ => None,
                    });
                let prot = entry_id
                    .and_then(|id| sibling_prot_by_id.get(&id).copied())
                    .unwrap_or(super::AttachmentSiblingProtection::None);
                if prot == super::AttachmentSiblingProtection::SamePeerLive {
                    continue;
                }
                if !inner.stage_pending_attachment_delete_for_entry_mode(
                    peer,
                    *idx,
                    entry,
                    expected_att_id.as_ref(),
                    prot == super::AttachmentSiblingProtection::CrossPeerLive,
                ) && let Some(Kind::Attachment(ptr)) =
                    entry.content.as_ref().and_then(|c| c.kind.as_ref())
                    && let Ok(id) = <[u8; 16]>::try_from(ptr.id.as_slice())
                    && ptr.key.len() == session::attachment::KEY_LENGTH
                {
                    unretained_cleanup.push((id, zeroize::Zeroizing::new(ptr.key.clone())));
                }
            }
            let upload_creds_ref: Vec<([u8; 16], zeroize::Zeroizing<Vec<u8>>)> = upload_creds
                .iter()
                .map(|(id, _, k, _)| (*id, k.clone()))
                .collect();
            for (att_id, opt_idx, mut key, mut token) in upload_creds {
                let prot = sibling_prot_by_id
                    .get(&att_id)
                    .copied()
                    .unwrap_or(super::AttachmentSiblingProtection::None);
                if prot == super::AttachmentSiblingProtection::SamePeerLive {
                    continue;
                }
                let _ = inner.stage_pending_attachment_delete_with_token_mode(
                    peer,
                    att_id,
                    std::mem::take(&mut *key),
                    Some(std::mem::take(&mut *token)),
                    opt_idx,
                    prot == super::AttachmentSiblingProtection::CrossPeerLive,
                );
            }
            let lost_key = unretained_cleanup.iter().any(|(id, key)| {
                !inner.has_staged_delete_key(peer, id, key)
                    && !upload_creds_ref
                        .iter()
                        .any(|(uid, uk)| uid == id && uk.as_slice() == key.as_slice())
            });
            drop(unretained_cleanup);
            if lost_key {
                if let Some(prev) = saved_pending_deletes {
                    inner.state.pending_attachment_deletes = prev;
                }
                if let Some(snapshot) = snapshot {
                    inner.roll_back(peer, snapshot)?;
                }
                return Err(
                    "too many pending attachment delete credentials; sync and retry.".into(),
                );
            }
        }
        let outbox_deletes: Vec<(PublicKey, u64, Option<OutgoingRecord>)> =
            if has_remaining_outbox_at_index {
                Vec::new()
            } else {
                vec![(*peer, index, None)]
            };
        if let Err(e) = inner
            .save_with(&records(peer, &entries), &outbox_deletes)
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
        self.show_changes(inner, peer, &entries);
        if step == Step::Pushed {
            self.refresh_contacts(inner);
        }
        let mut refused_indices: Vec<u64> = entries
            .iter()
            .chain(cleanup_entries.iter())
            .filter(|(_, entry)| entry.delivery() == Delivery::Failed)
            .map(|(idx, _)| *idx)
            .collect();
        if step == Step::Refused
            && !entry_stayed_delivered
            && !outgoing.non_attachment
            && !skip_cleanup_index
            && !refused_indices.contains(&index)
        {
            refused_indices.push(index);
        }
        let extra_att_ids: Vec<[u8; 16]> =
            if step == Step::Refused && !entry_stayed_delivered && !outgoing.non_attachment {
                <[u8; 16]>::try_from(outgoing.attachment_id.as_slice())
                    .into_iter()
                    .collect()
            } else {
                Vec::new()
            };
        let mut expected_by_idx: BTreeMap<u64, [u8; 16]> = BTreeMap::new();
        if step == Step::Refused
            && !outgoing.non_attachment
            && let Ok(att_id) = <[u8; 16]>::try_from(outgoing.attachment_id.as_slice())
        {
            expected_by_idx.insert(index, att_id);
        }
        if !refused_indices.is_empty() || !extra_att_ids.is_empty() {
            let known_for_cleanup: Vec<(u64, HistoryEntry)> = entries
                .iter()
                .chain(cleanup_entries.iter())
                .cloned()
                .collect();
            server_deletes.extend(
                Box::pin(
                    self.prepare_cancel_uploads_for_failed_with_entries_and_expected(
                        inner,
                        peer,
                        &refused_indices,
                        &known_for_cleanup,
                        &extra_att_ids,
                        &expected_by_idx,
                    ),
                )
                .await,
            );
            if !self.is_live(vgen) {
                return Ok(CommitOutcome::Aborted);
            }
        }
        Ok(CommitOutcome::Committed)
    }

    /// Atomically settle an un-dispatched outbox item whose attachment is already durably marked
    /// deleted/gone (`R22-P2-11`), removing it from the outbox, marking its history row refused +
    /// gone, deleting its `OutgoingRecord`, and forgetting any surviving upload checkpoint without
    /// transmitting it on the wire. Returns `Ok(true)` if settled, `Ok(false)` if vault locked.
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) async fn settle_gone_undispatched_outbox(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        idx: u64,
        att_id: Option<[u8; 16]>,
    ) -> Result<bool, String> {
        Ok(self
            .settle_gone_undispatched_outbox_with_head(vgen, inner, peer, idx, att_id, None, false)
            .await?
            .is_some())
    }

    /// Internal variant of [`Self::settle_gone_undispatched_outbox`] (`R50-P2-12`, `R51-P2-13`)
    /// returning `Ok(None)` if locked, `Ok(Some(true))` if the outbox head was removed (or no row
    /// existed at `idx`), and `Ok(Some(false))` if a row existed at `idx` but could not be
    /// removed. When `allow_malformed_head` is `true` (called for the verified outbox head at
    /// position 0), prioritizes removing position 0 directly instead of targeting a later empty-ID
    /// sibling at `idx`, and requires digest/ID ownership before mutating shared `HistoryEntry`.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn settle_gone_undispatched_outbox_with_head(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        idx: u64,
        att_id: Option<[u8; 16]>,
        expected_digest: Option<&[u8]>,
        allow_malformed_head: bool,
    ) -> Result<Option<bool>, String> {
        let (
            changed,
            marked_entry_gone,
            entry_missing,
            removed,
            had_row_at_idx,
            has_other_live_outbox,
            has_cross_peer_live,
            peer_has_live_waiting_upload,
            has_in_memory_relay_cancel,
            keep_upload_for_durable_delete,
            did_forget_upload,
            started_for_rescue,
        ) = inner
            .with_contact_tx(peer, async |inner| {
                let mut hist = Vec::new();
                let mut marked_entry_gone = false;
                let mut entry_missing = false;
                let mut has_remaining_outbox_at_idx = false;
                let mut removed = false;
                let mut had_row_at_idx = false;
                let mut removed_digest: Option<Vec<u8>> = expected_digest.map(|d| d.to_vec());
                if let Some(contact) = inner.contact(peer) {
                    had_row_at_idx = contact.state.outbox.iter().any(|o| o.history_index == idx);
                    // R49-P2-3 + R50-P2-12 + R51-P2-13: Remove ONLY the single matched
                    // undispatched attachment row at `idx` (preserving any colliding sibling row
                    // and its `OutgoingRecord`). When called for the verified head at position 0
                    // (`allow_malformed_head == true`), check position 0 FIRST so an expired
                    // malformed-ID head removes itself rather than a healthy empty-ID sibling.
                    let head_matches = allow_malformed_head
                        && contact.state.outbox.first().is_some_and(|o| {
                            o.history_index == idx
                                && !o.dispatched
                                && !o.non_attachment
                                && !o.awaits_upload
                                && (att_id
                                    .is_some_and(|id| o.attachment_id.as_slice() == id.as_slice())
                                    || o.attachment_id.is_empty()
                                    || o.attachment_id.len() != 16)
                                && expected_digest.is_none_or(|d| {
                                    d.len() != 32 || o.content_digest.as_slice() == d
                                })
                        });
                    let remove_pos = if head_matches {
                        Some(0)
                    } else {
                        att_id
                            .and_then(|id| {
                                contact.state.outbox.iter().position(|o| {
                                    o.history_index == idx
                                        && !o.dispatched
                                        && !o.non_attachment
                                        && !o.awaits_upload
                                        && o.attachment_id.as_slice() == id.as_slice()
                                })
                            })
                            .or_else(|| {
                                contact.state.outbox.iter().position(|o| {
                                    o.history_index == idx
                                        && !o.dispatched
                                        && !o.non_attachment
                                        && !o.awaits_upload
                                        && o.attachment_id.len() != 16
                                })
                            })
                    };
                    if let Some(pos) = remove_pos {
                        let removed_row = contact.state.outbox.remove(pos);
                        if removed_digest.as_ref().is_none_or(|d| d.len() != 32)
                            && removed_row.content_digest.len() == 32
                        {
                            removed_digest = Some(removed_row.content_digest);
                        }
                        removed = true;
                    }
                    has_remaining_outbox_at_idx =
                        contact.state.outbox.iter().any(|o| o.history_index == idx);
                }
                match inner.vault.entry(peer, idx).await {
                    Ok(Some(entry)) => {
                        let mut entry_guard = crate::vault::ZeroizingHistoryEntry::new(entry);
                        let entry = entry_guard.as_mut().unwrap();
                        // R43-P2-8 + R45-P2-4 + R46-P2-11 + R51-P2-13: Only mark `HistoryEntry`
                        // refused + gone if it positively belongs to this outgoing attachment
                        // (never overwriting a sibling's attachment/kindless row when `att_id` is
                        // `None` or digest disagrees).
                        let entry_belongs = entry.outgoing
                            && match entry.content.as_ref().and_then(|c| c.kind.as_ref()) {
                                Some(kind @ Kind::Attachment(ptr)) => match att_id {
                                    Some(id) => {
                                        // R60-P2-9: Always require 32-byte digest agreement when
                                        // present, even if this was the last outbox row at `idx`,
                                        // so per-row local expiry never marks a distinct same-ID
                                        // delivered/sibling history entry gone.
                                        ptr.id.as_slice() == id.as_slice()
                                            && removed_digest.as_deref().is_none_or(|d| {
                                                d.len() != 32
                                                    || crate::vault::content_kind_digest_of(kind)
                                                        == d
                                            })
                                    }
                                    None => removed_digest.as_deref().is_some_and(|d| {
                                        d.len() == 32
                                            && crate::vault::content_kind_digest_of(kind) == d
                                    }),
                                },
                                None => att_id.is_none() && !has_remaining_outbox_at_idx,
                                Some(_) => false,
                            };
                        if entry_belongs {
                            entry.set_delivery(entry.delivery().after(Step::Refused));
                            entry.gone = true;
                            if let Some(taken) = entry_guard.take() {
                                hist.push((idx, taken));
                            }
                            marked_entry_gone = true;
                        }
                    }
                    Ok(None) => {
                        entry_missing = true;
                    }
                    Err(crate::vault::Error::Corrupt(_)) => {
                        // R32-P2-3 + R51-P2-13: Overwrite a corrupt history row with a minimal
                        // failed+gone tombstone only when no colliding sibling remains at `idx`.
                        if !has_remaining_outbox_at_idx {
                            let mut entry = HistoryEntry {
                                outgoing: true,
                                at: crate::util::now(),
                                gone: true,
                                ..HistoryEntry::default()
                            };
                            entry.set_delivery(Delivery::Failed);
                            hist.push((idx, entry));
                            marked_entry_gone = true;
                        }
                    }
                    Err(e) => return Err(describe(&e)),
                }
                let outbox_deletes: Vec<(PublicKey, u64, Option<OutgoingRecord>)> =
                    if has_remaining_outbox_at_idx {
                        Vec::new()
                    } else {
                        vec![(*peer, idx, None)]
                    };
                // R67-P1-3: Never erase a live same-peer `UPLOAD_STATE_WAITING` `PendingUpload`
                // (explicit OR legacy empty-ID) when settling an expired/tombstoned non-waiting
                // outbox row sharing `id`.
                let (peer_has_live_waiting_upload, started_for_rescue) = if let Some(id) = att_id {
                    let has_any_waiting = inner.contact(peer).is_some_and(|c| {
                        c.state
                            .outbox
                            .iter()
                            .any(|o| !o.non_attachment && o.awaits_upload)
                    }) || inner.isolated_contacts.iter().any(|iso| {
                        iso.peer.as_slice() == peer.as_slice()
                            && iso
                                .outbox
                                .iter()
                                .any(|o| !o.non_attachment && o.awaits_upload)
                    });
                    match inner.vault.upload(peer, &id).await {
                        _ if !self.is_live(vgen) => return Err("locked".into()),
                        Ok(Some(pending)) => (
                            has_any_waiting
                                && !pending.has_started_state()
                                && inner.has_live_waiting_owner_for_upload(peer, &id, &pending),
                            pending.has_started_state().then_some(pending),
                        ),
                        Ok(None) | Err(crate::vault::Error::Corrupt(_)) => (
                            has_any_waiting
                                && inner
                                    .vault
                                    .tracked_upload_checkpoints(Some(peer))
                                    .iter()
                                    .any(|cp| {
                                        cp.id.as_slice() == id.as_slice()
                                            && inner.has_live_waiting_owner_for_checkpoint(
                                                peer, cp, &id,
                                            )
                                    }),
                            None,
                        ),
                        Err(e) => {
                            if has_any_waiting {
                                return Err(describe(&e));
                            }
                            (false, None)
                        }
                    }
                } else {
                    (false, None)
                };
                // R59-P2-3 + R60-P1-2: When settling a per-row expired outbox row while ANY live
                // same-peer reference (surviving unexpired outbox row OR live `!gone` outgoing
                // `HistoryEntry`, e.g., streaming upload or delivered message) still owns `id`
                // (and neither confirmed relay deletion nor explicit durable delete intent applies),
                // keep `PendingUpload` and skip `mark_peer_cancelled` / cache eviction so surviving
                // uploads and sender `keep_chunk_for_gen` reads stay intact.
                let (has_same_peer_live, has_cross_peer_live) = if let Some(id) = att_id
                    && !self.uploads.is_confirmed_deleted(&id)
                {
                    let durable_delete = inner.has_durable_delete_intent(peer, &id);
                    if !durable_delete || self.uploads.is_server_completed(&id) {
                        let exclude_hist: &[u64] = if marked_entry_gone { &[idx] } else { &[] };
                        let prot = Box::pin(inner.classify_attachment_sibling_protection(
                            peer,
                            exclude_hist,
                            &[],
                            &id,
                        ))
                        .await
                        .map_err(|e| describe(&e))?;
                        (
                            !durable_delete
                                && matches!(prot, super::AttachmentSiblingProtection::SamePeerLive),
                            matches!(prot, super::AttachmentSiblingProtection::CrossPeerLive),
                        )
                    } else {
                        (false, false)
                    }
                } else {
                    (false, false)
                };
                // R81-P1-3: Compute active in-memory relay cancel strictly AFTER all IDB reads
                // before deciding whether to erase `PendingUpload`.
                let has_in_memory_relay_cancel = att_id.is_some_and(|id| {
                    self.has_active_in_memory_relay_cancel_for_upload(inner, peer, &id)
                });
                let keep_upload_for_durable_delete = att_id.is_some_and(|id| {
                    !self.uploads.is_confirmed_deleted(&id)
                        && inner.has_any_durable_pending_attachment_delete(peer, &id)
                }) || has_in_memory_relay_cancel;
                let did_forget_upload = if let Some(id) = att_id
                    && !keep_upload_for_durable_delete
                    && !has_same_peer_live
                    && !peer_has_live_waiting_upload
                {
                    inner
                        .promote_upload_with(
                            peer,
                            &id,
                            None,
                            &records(peer, &hist),
                            &outbox_deletes,
                        )
                        .await
                        .map_err(|e| describe(&e))?;
                    true
                } else {
                    inner
                        .save_with(&records(peer, &hist), &outbox_deletes)
                        .await
                        .map_err(|e| describe(&e))?;
                    false
                };
                Ok((
                    hist,
                    marked_entry_gone,
                    entry_missing,
                    removed,
                    had_row_at_idx,
                    has_same_peer_live,
                    has_cross_peer_live,
                    peer_has_live_waiting_upload,
                    has_in_memory_relay_cancel,
                    keep_upload_for_durable_delete,
                    did_forget_upload,
                    started_for_rescue,
                ))
            })
            .await?;
        if !self.is_live(vgen) {
            return Ok(None);
        }
        let mut rescued_mid_forget = false;
        if let Some(id) = att_id
            && did_forget_upload
            && let Some(ref erased) = started_for_rescue
            && self
                .rescue_mid_forget_cancel_for_started(
                    vgen,
                    inner,
                    peer,
                    id,
                    erased,
                    self.uploads.is_server_completed(&id),
                    has_cross_peer_live || has_other_live_outbox,
                    false,
                )
                .await
        {
            if !self.is_live(vgen) {
                return Ok(None);
            }
            rescued_mid_forget = true;
        }
        if has_in_memory_relay_cancel {
            self.uploads.set_restore_needed(true);
        }
        self.release_if_unheld(inner, peer, idx);
        // R23-P3-1 + R43-P2-8: Mirror newly persisted `entry.gone = true` into reactive
        // `self.ui.gone` only when `entry` actually belonged to this attachment and was marked.
        if marked_entry_gone {
            self.ui.gone.update(|gone| {
                gone.insert((*peer, idx));
            });
        }
        let settled = removed || !had_row_at_idx;
        if let Some(id) = att_id
            && settled
            && !has_other_live_outbox
        {
            // R24-P2-2 + R50-P2-12 + R57-P2-1 + R66-P1-2 + R67-P1-3: Mark cancelled only when the
            // targeted outbox row was actually removed (or no row existed at `idx`), preserve
            // surviving client-local `UPLOAD_STATE_WAITING` uploads (both explicit and legacy
            // empty-ID) on `peer` and other peers, and scope cancellation, server-completion
            // clearing, and UI eviction to `(peer, id)` unless confirmed global relay deletion
            // already occurred.
            let peer_has_live_waiting = peer_has_live_waiting_upload
                || self.peer_has_any_live_waiting_owner(inner, peer, &id);
            if self.uploads.is_confirmed_deleted(&id) {
                self.uploads.mark_non_waiting_cancelled(id);
                self.uploads.clear_server_completed(&id);
                self.ui.uploads.update(|uploads| {
                    uploads.retain(|u| u.id != id || u.waiting_history_index.is_some())
                });
            } else {
                if peer_has_live_waiting {
                    self.uploads.mark_peer_non_waiting_cancelled(*peer, id);
                } else {
                    self.uploads.mark_peer_cancelled(*peer, id);
                }
                let keep_peer_completion = rescued_mid_forget
                    || has_in_memory_relay_cancel
                    || self.has_active_in_memory_relay_cancel_for_upload(inner, peer, &id)
                    || (!did_forget_upload
                        && keep_upload_for_durable_delete
                        && !self.uploads.is_confirmed_deleted(&id)
                        && inner.has_conditional_attachment_delete(&id));
                if keep_peer_completion {
                    self.uploads.set_restore_needed(true);
                } else {
                    self.retire_server_completed_for_peer_with_preserve(
                        inner,
                        peer,
                        &id,
                        u64::MAX,
                        has_cross_peer_live,
                    );
                }
                self.uploads.clear_paused_for_sign_in(peer, &id);
                self.ui.uploads.update(|uploads| {
                    uploads.retain(|u| {
                        !(u.peer == *peer
                            && u.id == id
                            && (!peer_has_live_waiting || u.waiting_history_index.is_none()))
                    })
                });
            }
            if peer_has_live_waiting {
                self.remove_non_waiting_attachment_caches(peer, &id);
            } else {
                self.remove_attachment_caches(peer, &id);
            }
        }
        if !changed.is_empty() {
            self.show_changes(inner, peer, &changed);
        } else if entry_missing && settled && self.ui.open.get_untracked() == Some(*peer) {
            self.ui.messages.with_untracked(|messages| {
                if let Some(sig) = messages
                    .iter()
                    .find(|m| m.index == idx)
                    .and_then(|m| m.delivery_signal)
                {
                    sig.set(Delivery::Failed);
                }
            });
        }
        self.reconcile_waiting_upload_flags(inner);
        self.refresh_contacts(inner);
        Ok(Some(settled))
    }

    /// Map a `session::Error` from `claim_peer_bundle_v2` or `finish_prepare_start_again_v2`
    /// during outbox rekey into [`RekeyOutcome`] while holding `inner` (after rolling back any
    /// in-memory mutations).
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn handle_rekey_session_error(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        clock: &session::ServerClock,
        error: session::Error,
        server_deletes: &mut Vec<ServerDeleteJob>,
        background: bool,
    ) -> Result<RekeyOutcome, String> {
        let kind = error.kind();
        if matches!(kind, ErrorKind::NotFound | ErrorKind::InvalidKeys) {
            let (
                reason,
                released_indices,
                cleanup_indices,
                cleanup_entries,
                extra_att_ids,
                extra_waiting_att_ids,
                expected_by_idx,
                expected_waiting_by_idx,
            ) = inner
                .fail_waiting_with_cleanup_full(peer, describe(&error))
                .await?;
            if !self.is_live(vgen) {
                return Ok(RekeyOutcome::Aborted);
            }
            for idx in &released_indices {
                self.release_if_unheld(inner, peer, *idx);
            }
            server_deletes.extend(
                self.prepare_cancel_uploads_for_failed_with_entries_and_multi_expected_and_waiting_map(
                    inner,
                    peer,
                    &cleanup_indices,
                    &cleanup_entries,
                    &extra_att_ids,
                    &extra_waiting_att_ids,
                    &expected_by_idx,
                    &expected_waiting_by_idx,
                )
                .await,
            );
            if !self.is_live(vgen) {
                return Ok(RekeyOutcome::Aborted);
            }
            self.reconcile_waiting_upload_flags(inner);
            if !released_indices.is_empty() {
                self.ui
                    .notify(format!("messages could not be sent: {reason}"));
            } else {
                self.ui.log(format!(
                    "could not establish a new session with {}: {reason}",
                    short(peer)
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
        server_deletes: &mut Vec<ServerDeleteJob>,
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
                        .handle_rekey_session_error(
                            vgen,
                            inner,
                            peer,
                            &clock,
                            e,
                            server_deletes,
                            background,
                        )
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
                        .handle_rekey_session_error(
                            vgen,
                            inner,
                            peer,
                            &clock,
                            e,
                            server_deletes,
                            background,
                        )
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

    /// Fail the message at `index`, to `peer`, which never went, as it was cancelled: it leaves
    /// the outbox, so that what was sent after it goes. Returns the committed `HistoryEntry`
    /// change(s) and any 16-byte `Outgoing.attachment_id`s (`R38-P2-2`, `R38-P2-4`).
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) async fn fail_waiting(
        &self,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        index: u64,
    ) -> Result<(Vec<(u64, HistoryEntry)>, Vec<[u8; 16]>), String> {
        let (changed, _, _, extra_att_ids, _) =
            self.fail_waiting_with_cleanup(inner, peer, index).await?;
        Ok((changed, extra_att_ids))
    }

    /// Variant of [`Self::fail_waiting`] also returning the scoped cleanup indices, in-memory
    /// cleanup entries (carrying recovered pointers for mismatched indices without overwriting
    /// unrelated readable `HistoryEntry` rows on disk or in UI), and per-index expected attachment
    /// IDs for `prepare_cancel_uploads_for_failed_with_entries_and_expected` (`R45-P2-1`,
    /// `R45-P2-2`).
    #[cfg_attr(not(test), allow(dead_code))]
    #[allow(clippy::type_complexity)]
    pub(super) async fn fail_waiting_with_cleanup(
        &self,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        index: u64,
    ) -> Result<
        (
            Vec<(u64, HistoryEntry)>,
            Vec<u64>,
            Vec<(u64, HistoryEntry)>,
            Vec<[u8; 16]>,
            BTreeMap<u64, [u8; 16]>,
        ),
        String,
    > {
        self.fail_waiting_with_cleanup_matching(inner, peer, index, None)
            .await
    }

    #[allow(clippy::type_complexity)]
    pub(super) async fn fail_waiting_with_cleanup_matching(
        &self,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        index: u64,
        require_awaits_upload: Option<bool>,
    ) -> Result<
        (
            Vec<(u64, HistoryEntry)>,
            Vec<u64>,
            Vec<(u64, HistoryEntry)>,
            Vec<[u8; 16]>,
            BTreeMap<u64, [u8; 16]>,
        ),
        String,
    > {
        let (
            _,
            changed,
            cleanup_indices,
            cleanup_entries,
            extra_att_ids,
            _extra_waiting_att_ids,
            expected_by_idx,
            _expected_waiting_by_idx,
        ) = self
            .fail_waiting_with_cleanup_matching_with_status(
                inner,
                peer,
                index,
                require_awaits_upload,
            )
            .await?;
        Ok((
            changed,
            cleanup_indices,
            cleanup_entries,
            extra_att_ids,
            expected_by_idx,
        ))
    }

    #[allow(clippy::type_complexity)]
    pub(super) async fn fail_waiting_with_cleanup_matching_with_status(
        &self,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        index: u64,
        require_awaits_upload: Option<bool>,
    ) -> Result<
        (
            bool,
            Vec<(u64, HistoryEntry)>,
            Vec<u64>,
            Vec<(u64, HistoryEntry)>,
            Vec<[u8; 16]>,
            Vec<[u8; 16]>,
            BTreeMap<u64, [u8; 16]>,
            BTreeMap<u64, Vec<[u8; 16]>>,
        ),
        String,
    > {
        self.fail_waiting_with_cleanup_matching_with_role_and_status(
            inner,
            peer,
            index,
            require_awaits_upload,
            false,
        )
        .await
    }

    #[allow(clippy::type_complexity)]
    pub(super) async fn fail_waiting_with_cleanup_matching_with_role_and_status(
        &self,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        index: u64,
        require_awaits_upload: Option<bool>,
        require_attachment: bool,
    ) -> Result<
        (
            bool,
            Vec<(u64, HistoryEntry)>,
            Vec<u64>,
            Vec<(u64, HistoryEntry)>,
            Vec<[u8; 16]>,
            Vec<[u8; 16]>,
            BTreeMap<u64, [u8; 16]>,
            BTreeMap<u64, Vec<[u8; 16]>>,
        ),
        String,
    > {
        let (
            removed_row,
            changed,
            cleanup_indices,
            cleanup_entries,
            extra_att_ids,
            extra_waiting_att_ids,
            expected_by_idx,
            expected_waiting_by_idx,
        ) = inner
            .with_contact_tx(peer, async |inner| {
                let contact = inner
                    .contact(peer)
                    .ok_or_else(|| "no such chat".to_string())?;
                // R48-P2-11 + R49-P2-3 + R79-P2-3: Retire ONLY the single targeted outbox row at
                // `index` (honoring `require_awaits_upload` and `require_attachment`, preferring
                // undispatched rows over colliding siblings sharing `index`), and only delete
                // `OutgoingRecord` when no other outbox row remains at `index`.
                let match_pos = match require_awaits_upload {
                    Some(want_awaits) => contact
                        .state
                        .outbox
                        .iter()
                        .position(|o| {
                            o.history_index == index
                                && !o.dispatched
                                && o.awaits_upload == want_awaits
                                && (!want_awaits || !o.non_attachment)
                                && (!require_attachment || !o.non_attachment)
                        })
                        .or_else(|| {
                            contact.state.outbox.iter().position(|o| {
                                o.history_index == index
                                    && o.awaits_upload == want_awaits
                                    && (!want_awaits || !o.non_attachment)
                                    && (!require_attachment || !o.non_attachment)
                            })
                        }),
                    None => contact
                        .state
                        .outbox
                        .iter()
                        .position(|o| {
                            o.history_index == index
                                && !o.dispatched
                                && (!require_attachment || !o.non_attachment)
                        })
                        .or_else(|| {
                            contact.state.outbox.iter().position(|o| {
                                o.history_index == index
                                    && (!require_attachment || !o.non_attachment)
                            })
                        }),
                };
                if (require_awaits_upload.is_some() || require_attachment) && match_pos.is_none() {
                    return Ok::<_, String>((
                        false,
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        BTreeMap::new(),
                        BTreeMap::new(),
                    ));
                }
                let removed = match_pos.map(|pos| contact.state.outbox.remove(pos));
                let removed_row = removed.is_some();
                let has_remaining_outbox_at_index = contact
                    .state
                    .outbox
                    .iter()
                    .any(|outgoing| outgoing.history_index == index);
                let (
                    was_sealed,
                    was_awaits_upload,
                    was_non_attachment,
                    raw_att_id_vec,
                    expected_digest_vec,
                ) = removed
                    .map(|o| {
                        (
                            o.sealed,
                            o.awaits_upload,
                            o.non_attachment,
                            o.attachment_id,
                            o.content_digest,
                        )
                    })
                    .unwrap_or((true, false, false, Vec::new(), Vec::new()));
                let raw_att_id = raw_att_id_vec.as_slice();
                let expected_digest = expected_digest_vec.as_slice();
                let expected_att_id = (!was_awaits_upload && !was_non_attachment)
                    .then(|| <[u8; 16]>::try_from(raw_att_id).ok())
                    .flatten();
                let mut expected_by_idx: BTreeMap<u64, [u8; 16]> = BTreeMap::new();
                let mut expected_waiting_by_idx: BTreeMap<u64, Vec<[u8; 16]>> = BTreeMap::new();
                // R46-P2-4 + R47-P2-10 + R63-P1-5 + R64-P2-3: Keep started (`!was_awaits_upload`)
                // and waiting (`was_awaits_upload`) expected IDs strictly separate so a waiting row
                // never cancels a started upload while still guarding against cancelling a
                // competing waiting upload at `index` (and recording an empty wildcard `Vec::new()`
                // for legacy empty-ID waiting rows).
                if !was_non_attachment {
                    if let Ok(att_id) = <[u8; 16]>::try_from(raw_att_id) {
                        if was_awaits_upload {
                            expected_waiting_by_idx.insert(index, vec![att_id]);
                        } else {
                            expected_by_idx.insert(index, att_id);
                        }
                    } else if was_awaits_upload {
                        expected_waiting_by_idx.insert(index, Vec::new());
                    }
                }
                let mut entry_opt = match inner.vault.entry(peer, index).await {
                    Ok(entry) => entry.map(crate::vault::ZeroizingHistoryEntry::new),
                    Err(crate::vault::Error::Corrupt(_)) => None,
                    Err(e) => return Err(describe(&e)),
                };
                let mut persisted = Vec::new();
                let mut cleanup_entries = Vec::new();
                let mut cleanup_indices = Vec::new();
                let mut stayed_delivered = false;
                let mut entry_matches = match entry_opt.as_ref().and_then(|g| g.as_ref()) {
                    Some(entry) => inner
                        .entry_matches_outbox_item(
                            peer,
                            index,
                            entry,
                            raw_att_id,
                            was_awaits_upload,
                            was_non_attachment,
                            expected_digest,
                            true,
                        )
                        .await
                        .map_err(|e| describe(&e))?,
                    None => false,
                };
                if !entry_matches && let Some(entry) = entry_opt.as_mut().and_then(|g| g.as_mut()) {
                    entry_matches = inner
                        .try_heal_damaged_pending_attachment_key(
                            peer,
                            index,
                            was_sealed,
                            was_awaits_upload,
                            was_non_attachment,
                            raw_att_id,
                            expected_digest,
                            entry,
                        )
                        .await
                        .map_err(|e| describe(&e))?;
                }
                // R63-P1-5: Do not allow a retiring `awaits_upload == true` row to claim a
                // concrete `ptr.id` history entry owned by a surviving non-waiting outbox row at
                // `index` (mirroring `R62-P2-3`).
                if entry_matches
                    && was_awaits_upload
                    && let Some(entry) = entry_opt.as_ref().and_then(|g| g.as_ref())
                    && let Some(Kind::Attachment(ptr)) =
                        entry.content.as_ref().and_then(|c| c.kind.as_ref())
                    && !ptr.id.is_empty()
                    && inner.contacts.iter().any(|c| {
                        c.peer == *peer
                            && c.state.outbox.iter().any(|o| {
                                o.history_index == index
                                    && !o.non_attachment
                                    && !o.awaits_upload
                                    && (o.attachment_id.as_slice() == ptr.id.as_slice()
                                        || o.attachment_id.len() != 16)
                            })
                    })
                {
                    entry_matches = false;
                }
                if entry_matches && let Some(mut entry) = entry_opt.as_mut().and_then(|g| g.take())
                {
                    entry.set_delivery(entry.delivery().after(Step::Refused));
                    inner
                        .heal_missing_attachment_key_from_outgoing(
                            peer,
                            index,
                            was_sealed,
                            was_awaits_upload,
                            raw_att_id,
                            expected_digest,
                            &mut entry,
                        )
                        .await
                        .map_err(|e| describe(&e))?;
                    stayed_delivered = !entry.gone
                        && matches!(
                            entry.delivery(),
                            Delivery::Sent | Delivery::Read | Delivery::Downloaded
                        );
                    persisted.push((index, entry.clone()));
                    let is_concrete_att = matches!(
                        entry.content.as_ref().and_then(|c| c.kind.as_ref()),
                        Some(Kind::Attachment(ptr)) if !ptr.id.is_empty()
                    );
                    // R63-P1-5: Never push a concrete `ptr.id` entry matched by a waiting row
                    // into `cleanup_entries`, which would bypass `extra_waiting_att_ids` and
                    // cancel an independent `STARTED`/`ANNOUNCED` upload.
                    if !stayed_delivered && (!was_awaits_upload || !is_concrete_att) {
                        cleanup_entries.push((index, entry));
                        cleanup_indices.push(index);
                    }
                } else {
                    let entry_present_mismatch = entry_opt.is_some();
                    let unflagged_tampered_attachment = !was_non_attachment
                        && !was_awaits_upload
                        && expected_att_id.is_none()
                        && entry_opt
                            .as_ref()
                            .and_then(|g| g.as_ref())
                            .is_some_and(|e| {
                                e.outgoing
                                    && (e.gone
                                        || !matches!(
                                            e.delivery(),
                                            Delivery::Sent | Delivery::Read | Delivery::Downloaded
                                        ))
                                    && matches!(
                                        e.content.as_ref().and_then(|c| c.kind.as_ref()),
                                        Some(Kind::Attachment(ptr)) if !ptr.id.is_empty()
                                    )
                            });
                    if (!entry_present_mismatch && !has_remaining_outbox_at_index)
                        || unflagged_tampered_attachment
                    {
                        let tombstone = inner
                            .build_failed_tombstone_entry(
                                peer,
                                index,
                                was_sealed,
                                was_awaits_upload,
                                was_non_attachment,
                                raw_att_id,
                                expected_digest,
                            )
                            .await
                            .map_err(|e| describe(&e))?;
                        persisted.push((index, tombstone.clone()));
                        let is_concrete_att = matches!(
                            tombstone.content.as_ref().and_then(|c| c.kind.as_ref()),
                            Some(Kind::Attachment(ptr)) if !ptr.id.is_empty()
                        );
                        if !was_non_attachment && (!was_awaits_upload || !is_concrete_att) {
                            cleanup_entries.push((index, tombstone));
                            cleanup_indices.push(index);
                        }
                    } else if !was_non_attachment && !was_awaits_upload {
                        // R45-P2-1 + R45-P2-2 + R46-P2-4: Preserve unrelated readable
                        // `HistoryEntry` on disk and in UI while recovering this outbox item's own
                        // pointer in memory solely when it carries a concrete 16-byte attachment
                        // ID (never cancelling an unrelated waiting upload via empty `ptr.id`).
                        let tombstone = inner
                            .build_failed_tombstone_entry(
                                peer,
                                index,
                                was_sealed,
                                was_awaits_upload,
                                was_non_attachment,
                                raw_att_id,
                                expected_digest,
                            )
                            .await
                            .map_err(|e| describe(&e))?;
                        let has_concrete_att_id = matches!(
                            tombstone.content.as_ref().and_then(|c| c.kind.as_ref()),
                            Some(Kind::Attachment(ptr)) if ptr.id.len() == 16
                        );
                        if has_concrete_att_id {
                            cleanup_entries.push((index, tombstone));
                            cleanup_indices.push(index);
                        }
                    } else if !was_non_attachment && was_awaits_upload && raw_att_id.len() != 16 {
                        // R64-P2-3: Legacy/empty-ID waiting row colliding with a mismatched
                        // history entry or surviving sibling at `index` has no explicit ID for
                        // `extra_waiting_att_ids`, so export `index` in `cleanup_indices` paired
                        // with the wildcard entry in `expected_waiting_by_idx[index]`.
                        cleanup_indices.push(index);
                    }
                }
                // R62-P1-3: Preserve originating row kind (`awaits_upload` vs non-waiting) so
                // cancelling a stale held `awaits_upload` row never feeds its ID into the
                // non-waiting `extra_att_ids` list that cancels independent `STARTED` allocations.
                let extra_att_ids: Vec<[u8; 16]> =
                    if !was_awaits_upload && !was_non_attachment && !stayed_delivered {
                        <[u8; 16]>::try_from(raw_att_id).into_iter().collect()
                    } else {
                        Vec::new()
                    };
                let extra_waiting_att_ids: Vec<[u8; 16]> =
                    if was_awaits_upload && !was_non_attachment && !stayed_delivered {
                        <[u8; 16]>::try_from(raw_att_id).into_iter().collect()
                    } else {
                        Vec::new()
                    };
                if let Some(contact) = inner.contact(peer)
                    && !persisted.is_empty()
                {
                    contact.state.history_len =
                        contact.state.history_len.max(index.saturating_add(1));
                }
                // R47-P2-4 + R60-P1-2: Pre-read surviving `PendingUpload` credentials for every
                // non-`awaits_upload`, non-`non_attachment`, non-delivered concrete 16-byte ID so
                // durable tag 25 is staged atomically even when `HistoryEntry` is
                // mismatched/missing/keyless, without cancelling or staging already-delivered rows.
                type PreReadUploadCreds = (
                    [u8; 16],
                    zeroize::Zeroizing<Vec<u8>>,
                    zeroize::Zeroizing<Vec<u8>>,
                );
                let mut upload_creds: Vec<PreReadUploadCreds> = Vec::new();
                if !was_awaits_upload && !was_non_attachment && !stayed_delivered {
                    let mut att_ids_to_read: Vec<[u8; 16]> = Vec::new();
                    if let Some(id) = expected_att_id {
                        att_ids_to_read.push(id);
                    }
                    for (_, entry) in &cleanup_entries {
                        if !entry.gone
                            && let Some(Kind::Attachment(ptr)) =
                                entry.content.as_ref().and_then(|c| c.kind.as_ref())
                            && let Ok(id) = <[u8; 16]>::try_from(ptr.id.as_slice())
                            && expected_att_id.is_none_or(|want| want == id)
                            && !att_ids_to_read.contains(&id)
                        {
                            att_ids_to_read.push(id);
                        }
                    }
                    for att_id in att_ids_to_read {
                        match inner.vault.upload(peer, &att_id).await {
                            Ok(Some(pending)) if pending.has_started_state() => {
                                upload_creds.push((
                                    att_id,
                                    zeroize::Zeroizing::new(pending.key.clone()),
                                    zeroize::Zeroizing::new(pending.token.clone()),
                                ));
                            }
                            Ok(_) | Err(crate::vault::Error::Corrupt(_)) => {}
                            Err(e) => return Err(describe(&e)),
                        }
                    }
                }
                let mut sibling_prot_by_id: HashMap<[u8; 16], super::AttachmentSiblingProtection> =
                    HashMap::new();
                {
                    let mut stage_ids: Vec<[u8; 16]> = Vec::new();
                    for (_, entry) in &cleanup_entries {
                        if !entry.gone
                            && let Some(Kind::Attachment(ptr)) =
                                entry.content.as_ref().and_then(|c| c.kind.as_ref())
                            && let Ok(id) = <[u8; 16]>::try_from(ptr.id.as_slice())
                            && expected_att_id.is_none_or(|want| want == id)
                            && !stage_ids.contains(&id)
                        {
                            stage_ids.push(id);
                        }
                    }
                    for (att_id, _, _) in &upload_creds {
                        if !stage_ids.contains(att_id) {
                            stage_ids.push(*att_id);
                        }
                    }
                    let history_became_failed = persisted.iter().any(|(_, e)| {
                        !matches!(
                            e.delivery(),
                            Delivery::Sent | Delivery::Read | Delivery::Downloaded
                        )
                    });
                    let exclude_history: &[u64] =
                        if history_became_failed { &[index] } else { &[] };
                    for id in stage_ids {
                        let prot = Box::pin(inner.classify_attachment_sibling_protection(
                            peer,
                            exclude_history,
                            &[],
                            &id,
                        ))
                        .await
                        .map_err(|e| describe(&e))?;
                        sibling_prot_by_id.insert(id, prot);
                    }
                }
                let saved_pending_deletes = inner.state.pending_attachment_deletes.clone();
                let mut unretained_cleanup: Vec<([u8; 16], zeroize::Zeroizing<Vec<u8>>)> =
                    Vec::new();
                for (idx, entry) in &cleanup_entries {
                    let entry_id = entry
                        .content
                        .as_ref()
                        .and_then(|c| c.kind.as_ref())
                        .and_then(|k| match k {
                            Kind::Attachment(ptr) => <[u8; 16]>::try_from(ptr.id.as_slice()).ok(),
                            _ => None,
                        });
                    let prot = entry_id
                        .and_then(|id| sibling_prot_by_id.get(&id).copied())
                        .unwrap_or(super::AttachmentSiblingProtection::None);
                    if prot == super::AttachmentSiblingProtection::SamePeerLive {
                        continue;
                    }
                    if !inner.stage_pending_attachment_delete_for_entry_mode(
                        peer,
                        *idx,
                        entry,
                        expected_att_id.as_ref(),
                        prot == super::AttachmentSiblingProtection::CrossPeerLive,
                    ) && let Some(Kind::Attachment(ptr)) =
                        entry.content.as_ref().and_then(|c| c.kind.as_ref())
                        && let Ok(id) = <[u8; 16]>::try_from(ptr.id.as_slice())
                        && ptr.key.len() == session::attachment::KEY_LENGTH
                    {
                        unretained_cleanup.push((id, zeroize::Zeroizing::new(ptr.key.clone())));
                    }
                }
                let upload_creds_ref: Vec<([u8; 16], zeroize::Zeroizing<Vec<u8>>)> = upload_creds
                    .iter()
                    .map(|(id, k, _)| (*id, k.clone()))
                    .collect();
                for (att_id, mut key, mut token) in upload_creds {
                    let prot = sibling_prot_by_id
                        .get(&att_id)
                        .copied()
                        .unwrap_or(super::AttachmentSiblingProtection::None);
                    if prot == super::AttachmentSiblingProtection::SamePeerLive {
                        continue;
                    }
                    let _ = inner.stage_pending_attachment_delete_with_token_mode(
                        peer,
                        att_id,
                        std::mem::take(&mut *key),
                        Some(std::mem::take(&mut *token)),
                        Some(index),
                        prot == super::AttachmentSiblingProtection::CrossPeerLive,
                    );
                }
                let lost_key = unretained_cleanup.iter().any(|(id, key)| {
                    !inner.has_staged_delete_key(peer, id, key)
                        && !persisted.iter().any(|(_, e)| {
                            !e.gone
                                && matches!(
                                    e.content.as_ref().and_then(|c| c.kind.as_ref()),
                                    Some(Kind::Attachment(hp))
                                        if hp.id.as_slice() == id.as_slice()
                                            && hp.key.as_slice() == key.as_slice()
                                )
                        })
                        && !upload_creds_ref
                            .iter()
                            .any(|(uid, uk)| uid == id && uk.as_slice() == key.as_slice())
                });
                if lost_key {
                    inner.state.pending_attachment_deletes = saved_pending_deletes;
                    return Err(
                        "too many pending attachment delete credentials; sync and retry.".into(),
                    );
                }
                let outbox_deletes: Vec<(PublicKey, u64, Option<OutgoingRecord>)> =
                    if has_remaining_outbox_at_index {
                        Vec::new()
                    } else {
                        vec![(*peer, index, None)]
                    };
                if let Err(e) = inner
                    .save_with(&records(peer, &persisted), &outbox_deletes)
                    .await
                {
                    inner.state.pending_attachment_deletes = saved_pending_deletes;
                    return Err(describe(&e));
                }
                if !has_remaining_outbox_at_index
                    && inner
                        .in_flight_push
                        .get(peer)
                        .is_some_and(|f| f.history_index == index)
                {
                    inner.in_flight_push.remove(peer);
                }
                Ok::<_, String>((
                    removed_row,
                    persisted,
                    cleanup_indices,
                    cleanup_entries,
                    extra_att_ids,
                    extra_waiting_att_ids,
                    expected_by_idx,
                    expected_waiting_by_idx,
                ))
            })
            .await?;
        if removed_row || !changed.is_empty() {
            self.release_if_unheld(inner, peer, index);
            self.reconcile_waiting_upload_flags(inner);
            self.show_changes(inner, peer, &changed);
        }
        Ok((
            removed_row,
            changed,
            cleanup_indices,
            cleanup_entries,
            extra_att_ids,
            extra_waiting_att_ids,
            expected_by_idx,
            expected_waiting_by_idx,
        ))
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

    /// Atomically persist an unstarted sign-in-waiting upload (`UPLOAD_STATE_WAITING`), its
    /// placeholder `HistoryEntry` (`AttachmentPointer.id == []`), its `OutgoingRecord`, and its
    /// `Outgoing` row bound to `waiting.id` (`R17-P2-7`) in ONE single vault transaction so a
    /// storage failure can never leave two waiting uploads claiming the same `history_index`.
    pub(super) async fn add_waiting_upload(
        &mut self,
        peer: &PublicKey,
        pointer: crate::content::AttachmentPointer,
        waiting: &crate::vault::PendingUpload,
    ) -> Result<MessageView, String> {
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
        self.with_contact_tx(peer, async |inner| {
            let server_now = inner.client.clock().now();
            let contact = inner
                .contact(peer)
                .ok_or_else(|| "no such chat".to_string())?;
            let index = contact.next_history_index().map_err(str::to_string)?;
            debug_assert_eq!(index, waiting.history_index);
            contact.mark_index_acked(index);
            let content = Kind::Attachment(pointer);
            let content_bytes = content.to_bytes();
            let content_digest = crate::vault::content_kind_digest(&content_bytes);
            let record = OutgoingRecord::unsealed(content_bytes);
            contact.state.last_activity = now();
            contact.state.outbox.push(Outgoing {
                history_index: index,
                sealed: false,
                clock: 0,
                awaits_upload: true,
                content_digest,
                dispatched: false,
                attachment_id: waiting.id.clone(),
                non_attachment: false,
                attachment_expires: None,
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
                .promote_upload_with(
                    peer,
                    &waiting.id,
                    Some(waiting),
                    &[(*peer, index, entry)],
                    &[(*peer, index, Some(record))],
                )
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
                        ..
                    } => {
                        return Ok(LocalSealOutcome::CorruptDropped {
                            index,
                            history,
                            attachment_id,
                            unconfirmed_digest_reject,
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
                        ..
                    } => {
                        return Ok(LocalSealOutcome::CorruptDropped {
                            index,
                            history,
                            attachment_id,
                            unconfirmed_digest_reject,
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

    /// Select the exact non-waiting, undispatched outbox row positions at `idx` owned by `id`
    /// (`R48-P2-11`, `R49-P2-2`, `R60-P2-5`): explicit `o.attachment_id == id` rows take strict
    /// priority; otherwise each legacy empty-ID candidate is validated against `OutgoingRecord` /
    /// `HistoryEntry` + `content_digest`, guaranteeing identical positions across pre-removal
    /// sibling classification and atomic settlement.
    pub(super) async fn select_non_waiting_outbox_removal_positions(
        &self,
        peer: &PublicKey,
        idx: u64,
        id: &[u8; 16],
        entry_mismatched: bool,
        hist_entry_digest: Option<&[u8]>,
    ) -> crate::vault::Result<Vec<usize>> {
        let mut explicit_positions: Vec<usize> = Vec::new();
        let mut empty_id_candidates: Vec<(usize, bool, Vec<u8>)> = Vec::new();
        if let Some(contact) = self.contacts.iter().find(|c| c.peer == *peer) {
            for (pos, o) in contact.state.outbox.iter().enumerate() {
                if o.history_index != idx || o.non_attachment || o.awaits_upload || o.dispatched {
                    continue;
                }
                if o.attachment_id.as_slice() == id.as_slice() {
                    explicit_positions.push(pos);
                } else if o.attachment_id.len() != 16 {
                    // R61-P1-4: Treat both legacy empty-ID rows and malformed non-16-byte ID rows
                    // (whose real ID was recovered from `OutgoingRecord` / `HistoryEntry` via
                    // `content_digest`) as payload-verified candidates so a malformed head never
                    // spins forever in `flush_with_mode_inner`.
                    empty_id_candidates.push((pos, o.sealed, o.content_digest.clone()));
                }
            }
        }
        if !explicit_positions.is_empty() || empty_id_candidates.is_empty() {
            return Ok(explicit_positions);
        }
        let mut cached_unsealed_rec: Option<Option<(bool, Vec<u8>)>> = None;
        let mut matched: Vec<usize> = Vec::new();
        for (pos, sealed, expected_digest) in empty_id_candidates {
            let mut decided: Option<bool> = None;
            let mut outgoing_digest_mismatch = false;
            if !sealed {
                if cached_unsealed_rec.is_none() {
                    match self.vault.outgoing(peer, idx).await {
                        Ok(rec) => {
                            let rec_digest = crate::vault::content_kind_digest(&rec.content);
                            let kind = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                            let parsed = match kind.as_ref().and_then(|k| k.as_ref()) {
                                Some(Kind::Attachment(ptr)) => {
                                    Some((ptr.id.as_slice() == id.as_slice(), rec_digest))
                                }
                                Some(_) => Some((false, rec_digest)),
                                None => None,
                            };
                            cached_unsealed_rec = Some(parsed);
                        }
                        Err(crate::vault::Error::Corrupt(_)) => {
                            cached_unsealed_rec = Some(None);
                        }
                        Err(e) => return Err(e),
                    }
                }
                if let Some(Some((id_ok, ref rec_digest))) = cached_unsealed_rec {
                    if expected_digest.len() != 32
                        || rec_digest.as_slice() == expected_digest.as_slice()
                    {
                        decided = Some(id_ok);
                    } else {
                        outgoing_digest_mismatch = true;
                    }
                }
            }
            let owned = match decided {
                Some(ok) => ok,
                None if outgoing_digest_mismatch => {
                    !entry_mismatched && hist_entry_digest == Some(expected_digest.as_slice())
                }
                None => {
                    !entry_mismatched
                        && (expected_digest.len() != 32
                            || hist_entry_digest.is_none_or(|hd| hd == expected_digest.as_slice()))
                }
            };
            if owned {
                matched.push(pos);
            }
        }
        Ok(matched)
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
    async fn build_failed_tombstone_entry(
        &self,
        peer: &PublicKey,
        index: u64,
        sealed: bool,
        awaits_upload: bool,
        non_attachment: bool,
        raw_att_id: &[u8],
        expected_digest: &[u8],
    ) -> crate::vault::Result<HistoryEntry> {
        let mut recovered_ptr: Option<crate::content::AttachmentPointer> = None;
        if !non_attachment && !sealed {
            match self.vault.outgoing(peer, index).await {
                Ok(rec) => {
                    let mut decoded = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                    if let Some(Kind::Attachment(ptr)) = decoded.as_mut().and_then(|k| k.as_mut()) {
                        if awaits_upload {
                            if ptr.id.is_empty()
                                || (raw_att_id.len() == 16 && ptr.id.as_slice() == raw_att_id)
                            {
                                ptr.id.clear();
                                zeroize::Zeroize::zeroize(&mut ptr.key);
                                ptr.expires = 0;
                                recovered_ptr = Some(std::mem::take(ptr));
                            }
                        } else if raw_att_id.len() == 16 {
                            if ptr.id.as_slice() == raw_att_id {
                                recovered_ptr = Some(std::mem::take(ptr));
                            }
                        } else if expected_digest.len() == 32
                            && crate::vault::content_kind_digest(&rec.content) == expected_digest
                        {
                            recovered_ptr = Some(std::mem::take(ptr));
                        }
                    }
                }
                Err(crate::vault::Error::Corrupt(_)) => {}
                Err(e) => return Err(e),
            }
        }
        let mut fabricated_placeholder = false;
        if !non_attachment && recovered_ptr.is_none() {
            if awaits_upload {
                fabricated_placeholder = true;
                recovered_ptr = Some(crate::content::AttachmentPointer {
                    id: Vec::new(),
                    key: Vec::new(),
                    size: 0,
                    name: String::new(),
                    mime: String::new(),
                    expires: 0,
                });
            } else if let Ok(id) = <[u8; 16]>::try_from(raw_att_id) {
                fabricated_placeholder = true;
                recovered_ptr = Some(crate::content::AttachmentPointer {
                    id: id.to_vec(),
                    key: Vec::new(),
                    size: 0,
                    name: String::new(),
                    mime: String::new(),
                    expires: 0,
                });
            }
        }
        let mut entry = HistoryEntry {
            outgoing: true,
            at: now(),
            synthetic_attachment_placeholder: fabricated_placeholder,
            content: recovered_ptr.map(|ptr| Content {
                clock: 0,
                kind: Some(Kind::Attachment(ptr)),
                events: None,
            }),
            ..HistoryEntry::default()
        };
        entry.set_delivery(Delivery::Failed);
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
        let (
            expected_digest,
            was_sealed,
            was_dispatched,
            was_awaits_upload,
            was_non_attachment,
            outgoing_clock,
            outgoing_att_id,
        ) = self
            .contact(peer)
            .and_then(|c| c.state.outbox.iter().find(|o| o.history_index == index))
            .map(|o| {
                (
                    o.content_digest.clone(),
                    o.sealed,
                    o.dispatched,
                    o.awaits_upload,
                    o.non_attachment,
                    o.clock,
                    o.attachment_id.clone(),
                )
            })
            .unwrap_or_default();
        let entry = match self.vault.entry(peer, index).await {
            Ok(entry) => entry.map(crate::vault::ZeroizingHistoryEntry::new),
            Err(crate::vault::Error::Corrupt(_)) => None,
            Err(e) => return Err(describe(&e)),
        };
        let verified_bytes = if was_dispatched {
            // Never rebuild plaintext and re-encrypt under a fresh `client_message_id` when the
            // damaged sealed ciphertext may already have been accepted by the relay.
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
                // R41-P2-5 + R45-P2-2: Reaching `verified_bytes == None` when `!was_dispatched`
                // means any `HistoryEntry` content failed `content_kind_digest`. If the outbox
                // item had no independent `attachment_id` (and was not `awaits_upload`), a
                // mismatched `AttachmentPointer` in history must NEVER authorize tag-25 staging or
                // upload cancellation. When `was_non_attachment` proves the slot held text,
                // preserve the unrelated readable attachment row untouched instead of overwriting
                // it with a contentless tombstone; only write a contentless `Delivery::Failed`
                // tombstone for unflagged (`!was_non_attachment`) outgoing rows.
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
                            // Delivery status is unknown: keep `Delivery::Pending` (never mark
                            // `Failed` or delete attachments) and record `Awaiting` if `clock > 0`
                            // so a late peer receipt can still settle history.
                            let was_pending = entry.delivery() == Delivery::Pending;
                            if outgoing_clock > 0 {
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
                                    new_awaiting = Some(Awaiting {
                                        place: outgoing_clock,
                                        history_index: index,
                                        read: false,
                                        attachment,
                                        content_digest: expected_digest.clone(),
                                    });
                                }
                            }
                        } else {
                            entry.set_delivery(entry.delivery().after(Step::Refused));
                        }
                        vec![(index, entry)]
                    }
                    // R44-P2-9 + R45-P2-1 + R45-P2-2: Preserve an unrelated readable `HistoryEntry`
                    // at `index` (including when `was_non_attachment` proves the slot held text,
                    // or `was_dispatched` mismatches direction/ID/digest), only writing a
                    // contentless `Delivery::Failed` tombstone when the row was missing/corrupt
                    // (`None`) or an unflagged outgoing row carried an unconfirmed tampered
                    // attachment pointer (`!was_non_attachment && unconfirmed_digest_reject`).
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
                        // R38-P2-4 + R39-P2-2 + R40-P2-5 + R41-P2-5: Persist a `Delivery::Failed`
                        // outgoing tombstone on missing or corrupt history, keeping `ptr.id` empty
                        // for unstarted `awaits_upload` placeholders and `content: None` for
                        // unconfirmed empty-ID rows.
                        let content = if was_awaits_upload {
                            Some(Content {
                                clock: 0,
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
                                clock: 0,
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
                            synthetic_attachment_placeholder: content.is_some(),
                            content,
                            ..HistoryEntry::default()
                        };
                        tombstone.set_delivery(Delivery::Failed);
                        vec![(index, tombstone)]
                    }
                    None => vec![],
                };
                // R48-P2-7: When dropping an undispatched, unsealed outbox item that explicitly
                // binds `expected_att_id` (`!was_awaits_upload && !was_non_attachment`), harvest
                // any valid 32-byte delete key from the unsealed `OutgoingRecord` even if its
                // `content_digest` failed (e.g. modified filename) so staging into tag 25 preserves
                // relay-deletion capability while still rejecting delivery.
                let entry_stayed_delivered = !was_dispatched
                    && history.iter().any(|(_, e)| {
                        !e.gone
                            && matches!(
                                e.delivery(),
                                Delivery::Sent | Delivery::Read | Delivery::Downloaded
                            )
                    });
                let history_became_failed = !was_dispatched
                    && history.iter().any(|(_, e)| {
                        !matches!(
                            e.delivery(),
                            Delivery::Sent | Delivery::Read | Delivery::Downloaded
                        )
                    });
                let mut recovered_outgoing_key: Option<([u8; 16], zeroize::Zeroizing<Vec<u8>>)> =
                    None;
                if !was_dispatched
                    && !entry_stayed_delivered
                    && !was_sealed
                    && !was_awaits_upload
                    && !was_non_attachment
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
                                recovered_outgoing_key =
                                    Some((att_id, zeroize::Zeroizing::new(ptr.key.clone())));
                            }
                        }
                        Err(crate::vault::Error::Corrupt(_)) => {}
                        Err(e) => return Err(describe(&e)),
                    }
                }
                // R47-P2-4: Pre-read surviving `PendingUpload` credentials BEFORE mutating contact
                // state when dropping a non-dispatched attachment outbox item so durable tag 25 is
                // staged atomically even when `HistoryEntry` is mismatched, missing/corrupt, or
                // keyless.
                type PreReadUploadCreds = (
                    [u8; 16],
                    zeroize::Zeroizing<Vec<u8>>,
                    zeroize::Zeroizing<Vec<u8>>,
                );
                let mut upload_creds: Vec<PreReadUploadCreds> = Vec::new();
                if !was_dispatched
                    && !entry_stayed_delivered
                    && !unconfirmed_digest_reject
                    && !was_awaits_upload
                    && !was_non_attachment
                {
                    let mut att_ids_to_read: Vec<[u8; 16]> = Vec::new();
                    if let Some(id) = expected_att_id {
                        att_ids_to_read.push(id);
                    }
                    for (_, entry) in &history {
                        if !entry.gone
                            && !matches!(
                                entry.delivery(),
                                Delivery::Sent | Delivery::Read | Delivery::Downloaded
                            )
                            && let Some(Kind::Attachment(ptr)) =
                                entry.content.as_ref().and_then(|c| c.kind.as_ref())
                            && let Ok(id) = <[u8; 16]>::try_from(ptr.id.as_slice())
                            && expected_att_id.is_none_or(|want| want == id)
                            && !att_ids_to_read.contains(&id)
                        {
                            att_ids_to_read.push(id);
                        }
                    }
                    for att_id in att_ids_to_read {
                        match self.vault.upload(peer, &att_id).await {
                            Ok(Some(pending)) if pending.has_started_state() => {
                                upload_creds.push((
                                    att_id,
                                    zeroize::Zeroizing::new(pending.key.clone()),
                                    zeroize::Zeroizing::new(pending.token.clone()),
                                ));
                            }
                            Ok(_) | Err(crate::vault::Error::Corrupt(_)) => {}
                            Err(e) => return Err(describe(&e)),
                        }
                    }
                }
                // R58-P1-1 + R59-P1-2: Pre-classify sibling protection before mutating contact
                // state or staging durable tag-25 rows when dropping an undispatched corrupt
                // outbox item (excluding `index` from history ONLY when `history_became_failed`).
                let mut sibling_prot_by_id: HashMap<[u8; 16], super::AttachmentSiblingProtection> =
                    HashMap::new();
                if !was_dispatched && !entry_stayed_delivered && !unconfirmed_digest_reject {
                    let remove_positions: Vec<usize> = self
                        .contacts
                        .iter()
                        .find(|c| c.peer == *peer)
                        .and_then(|c| c.state.outbox.iter().position(|o| o.history_index == index))
                        .into_iter()
                        .collect();
                    let mut stage_ids: Vec<[u8; 16]> = Vec::new();
                    for (_, entry) in &history {
                        if !entry.gone
                            && !matches!(
                                entry.delivery(),
                                Delivery::Sent | Delivery::Read | Delivery::Downloaded
                            )
                            && let Some(Kind::Attachment(ptr)) =
                                entry.content.as_ref().and_then(|c| c.kind.as_ref())
                            && let Ok(id) = <[u8; 16]>::try_from(ptr.id.as_slice())
                            && expected_att_id.is_none_or(|want| want == id)
                            && !stage_ids.contains(&id)
                        {
                            stage_ids.push(id);
                        }
                    }
                    if let Some((att_id, _)) = &recovered_outgoing_key
                        && !stage_ids.contains(att_id)
                    {
                        stage_ids.push(*att_id);
                    }
                    for (att_id, _, _) in &upload_creds {
                        if !stage_ids.contains(att_id) {
                            stage_ids.push(*att_id);
                        }
                    }
                    let exclude_history: &[u64] =
                        if history_became_failed { &[index] } else { &[] };
                    for id in stage_ids {
                        let prot = Box::pin(self.classify_attachment_sibling_protection(
                            peer,
                            exclude_history,
                            &remove_positions,
                            &id,
                        ))
                        .await
                        .map_err(|e| describe(&e))?;
                        sibling_prot_by_id.insert(id, prot);
                    }
                }
                self.with_contact_tx(peer, async |inner| {
                    let contact = inner
                        .contact(peer)
                        .ok_or_else(|| "no such chat".to_string())?;
                    // R48-P2-11: Remove ONLY the single matched outbox row at `index` and preserve
                    // `OutgoingRecord` whenever another outbox row still shares `index`.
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
                    let saved_pending_deletes = if !was_dispatched
                        && !entry_stayed_delivered
                        && !unconfirmed_digest_reject
                    {
                        let prev = inner.state.pending_attachment_deletes.clone();
                        for (idx, entry) in &history {
                            let entry_id = entry
                                .content
                                .as_ref()
                                .and_then(|c| c.kind.as_ref())
                                .and_then(|k| match k {
                                    Kind::Attachment(ptr) => {
                                        <[u8; 16]>::try_from(ptr.id.as_slice()).ok()
                                    }
                                    _ => None,
                                });
                            let prot = entry_id
                                .and_then(|id| sibling_prot_by_id.get(&id).copied())
                                .unwrap_or(super::AttachmentSiblingProtection::None);
                            if prot != super::AttachmentSiblingProtection::SamePeerLive {
                                let _ = inner.stage_pending_attachment_delete_for_entry_mode(
                                    peer,
                                    *idx,
                                    entry,
                                    expected_att_id.as_ref(),
                                    prot == super::AttachmentSiblingProtection::CrossPeerLive,
                                );
                            }
                        }
                        let upload_creds_ref: Vec<([u8; 16], zeroize::Zeroizing<Vec<u8>>)> =
                            upload_creds
                                .iter()
                                .map(|(id, k, _)| (*id, k.clone()))
                                .collect();
                        let mut unretained_outgoing_key: Option<(
                            [u8; 16],
                            zeroize::Zeroizing<Vec<u8>>,
                        )> = None;
                        if let Some((att_id, mut key)) = recovered_outgoing_key.take() {
                            let prot = sibling_prot_by_id
                                .get(&att_id)
                                .copied()
                                .unwrap_or(super::AttachmentSiblingProtection::None);
                            if prot != super::AttachmentSiblingProtection::SamePeerLive {
                                let retained = inner
                                    .stage_pending_attachment_delete_with_token_mode(
                                        peer,
                                        att_id,
                                        key.to_vec(),
                                        None,
                                        Some(index),
                                        prot == super::AttachmentSiblingProtection::CrossPeerLive,
                                    );
                                if !retained {
                                    unretained_outgoing_key = Some((
                                        att_id,
                                        zeroize::Zeroizing::new(std::mem::take(&mut *key)),
                                    ));
                                }
                            }
                        }
                        for (att_id, mut key, mut token) in upload_creds {
                            let prot = sibling_prot_by_id
                                .get(&att_id)
                                .copied()
                                .unwrap_or(super::AttachmentSiblingProtection::None);
                            if prot == super::AttachmentSiblingProtection::SamePeerLive {
                                continue;
                            }
                            let _ = inner.stage_pending_attachment_delete_with_token_mode(
                                peer,
                                att_id,
                                std::mem::take(&mut *key),
                                Some(std::mem::take(&mut *token)),
                                Some(index),
                                prot == super::AttachmentSiblingProtection::CrossPeerLive,
                            );
                        }
                        if let Some((att_id, key)) = unretained_outgoing_key {
                            let preserved = inner.has_staged_delete_key(peer, &att_id, &key)
                                || history.iter().any(|(_, e)| {
                                    !e.gone
                                        && matches!(
                                            e.content.as_ref().and_then(|c| c.kind.as_ref()),
                                            Some(Kind::Attachment(hp))
                                                if hp.id.as_slice() == att_id.as_slice()
                                                    && hp.key.as_slice() == key.as_slice()
                                        )
                                })
                                || upload_creds_ref
                                    .iter()
                                    .any(|(uid, uk)| *uid == att_id && uk.as_slice() == key.as_slice());
                            if !preserved {
                                inner.state.pending_attachment_deletes = prev;
                                return Err(
                                    "too many pending attachment delete credentials; sync and retry."
                                        .into(),
                                );
                            }
                        }
                        Some(prev)
                    } else {
                        None
                    };
                    let outbox_deletes: Vec<(PublicKey, u64, Option<OutgoingRecord>)> =
                        if has_remaining_outbox_at_index {
                            Vec::new()
                        } else {
                            vec![(*peer, index, None)]
                        };
                    if let Err(e) = inner
                        .save_with(&records(peer, &history), &outbox_deletes)
                        .await
                    {
                        if let Some(prev) = saved_pending_deletes {
                            inner.state.pending_attachment_deletes = prev;
                        }
                        return Err(describe(&e));
                    }
                    Ok(())
                })
                .await?;
                Ok(CorruptOutboxRecovery::Dropped {
                    history,
                    was_dispatched,
                    unconfirmed_digest_reject,
                })
            }
        }
    }
    /// Fail the messages waiting to `peer`, as they cannot go, for `reason`, returning `reason`,
    /// the failed history indices, their committed `HistoryEntry` rows, and any 16-byte
    /// `Outgoing.attachment_id`s (`R38-P2-2`, `R38-P2-4`).
    #[cfg(test)]
    #[allow(clippy::type_complexity)]
    pub(super) async fn fail_waiting(
        &mut self,
        peer: &PublicKey,
        reason: String,
    ) -> Result<(String, Vec<u64>, Vec<(u64, HistoryEntry)>, Vec<[u8; 16]>), String> {
        let (reason, waiting, _, cleanup_entries, extra_att_ids, _) =
            self.fail_waiting_with_cleanup(peer, reason).await?;
        Ok((reason, waiting, cleanup_entries, extra_att_ids))
    }

    /// Variant of [`Self::fail_waiting`] preserving unrelated readable `HistoryEntry` rows on
    /// disk while returning scoped cleanup indices, in-memory cleanup entries (including recovered
    /// pointers for mismatched attachment rows), and per-index expected attachment IDs (`R45-P2-1`,
    /// `R45-P2-2`).
    #[cfg(test)]
    #[allow(clippy::type_complexity)]
    pub(super) async fn fail_waiting_with_cleanup(
        &mut self,
        peer: &PublicKey,
        reason: String,
    ) -> Result<
        (
            String,
            Vec<u64>,
            Vec<u64>,
            Vec<(u64, HistoryEntry)>,
            Vec<[u8; 16]>,
            BTreeMap<u64, Vec<[u8; 16]>>,
        ),
        String,
    > {
        let (
            reason,
            waiting,
            cleanup_indices,
            cleanup_vec,
            extra_att_ids,
            _extra_waiting_att_ids,
            expected_by_idx,
            _expected_waiting_by_idx,
        ) = self.fail_waiting_with_cleanup_full(peer, reason).await?;
        Ok((
            reason,
            waiting,
            cleanup_indices,
            cleanup_vec,
            extra_att_ids,
            expected_by_idx,
        ))
    }

    #[allow(clippy::type_complexity)]
    pub(super) async fn fail_waiting_with_cleanup_full(
        &mut self,
        peer: &PublicKey,
        reason: String,
    ) -> Result<
        (
            String,
            Vec<u64>,
            Vec<u64>,
            Vec<(u64, HistoryEntry)>,
            Vec<[u8; 16]>,
            Vec<[u8; 16]>,
            BTreeMap<u64, Vec<[u8; 16]>>,
            BTreeMap<u64, Vec<[u8; 16]>>,
        ),
        String,
    > {
        let contact = self.contact(peer).ok_or("no such chat")?;
        let waiting_items: Vec<(u64, bool, bool, Vec<u8>, Vec<u8>)> = contact
            .state
            .outbox
            .iter()
            .filter(|outgoing| !outgoing.sealed)
            .map(|outgoing| {
                (
                    outgoing.history_index,
                    outgoing.awaits_upload,
                    outgoing.non_attachment,
                    outgoing.attachment_id.clone(),
                    outgoing.content_digest.clone(),
                )
            })
            .collect();
        let sealed_non_waiting_by_idx: BTreeMap<u64, Vec<Vec<u8>>> = {
            let mut m: BTreeMap<u64, Vec<Vec<u8>>> = BTreeMap::new();
            for o in contact.state.outbox.iter().filter(|o| o.sealed) {
                if !o.non_attachment && !o.awaits_upload {
                    m.entry(o.history_index)
                        .or_default()
                        .push(o.attachment_id.clone());
                }
            }
            m
        };
        let sealed_indices: std::collections::HashSet<u64> = contact
            .state
            .outbox
            .iter()
            .filter(|o| o.sealed)
            .map(|o| o.history_index)
            .collect();
        let waiting: Vec<u64> = waiting_items.iter().map(|(idx, _, _, _, _)| *idx).collect();
        let mut extra_att_ids: Vec<[u8; 16]> = Vec::new();
        let mut extra_waiting_att_ids: Vec<[u8; 16]> = Vec::new();
        let mut persisted_entries: BTreeMap<u64, HistoryEntry> = BTreeMap::new();
        let mut cleanup_entries: Vec<(u64, HistoryEntry)> = Vec::new();
        let mut cleanup_indices: Vec<u64> = Vec::new();
        let mut expected_by_idx: BTreeMap<u64, Vec<[u8; 16]>> = BTreeMap::new();
        let mut expected_waiting_by_idx: BTreeMap<u64, Vec<[u8; 16]>> = BTreeMap::new();
        let mut wildcard_waiting_indices: std::collections::HashSet<u64> =
            std::collections::HashSet::new();
        let mut started_att_ids_to_read: Vec<([u8; 16], Option<u64>)> = Vec::new();
        let is_genuine_history_entry = |e: &HistoryEntry| {
            !e.synthetic_attachment_placeholder
                && e.content.as_ref().and_then(|c| c.kind.as_ref()).is_some()
        };
        let record_verified_att_id =
            |expected_by_idx: &mut BTreeMap<u64, Vec<[u8; 16]>>,
             started_att_ids_to_read: &mut Vec<([u8; 16], Option<u64>)>,
             idx: u64,
             awaits_upload: bool,
             stayed_delivered: bool,
             entry: &HistoryEntry| {
                if awaits_upload {
                    return;
                }
                if let Some(Kind::Attachment(ptr)) =
                    entry.content.as_ref().and_then(|c| c.kind.as_ref())
                    && let Ok(att_id) = <[u8; 16]>::try_from(ptr.id.as_slice())
                {
                    let ids = expected_by_idx.entry(idx).or_default();
                    if !ids.contains(&att_id) {
                        ids.push(att_id);
                    }
                    if !stayed_delivered
                        && !started_att_ids_to_read
                            .iter()
                            .any(|(existing, _)| *existing == att_id)
                    {
                        started_att_ids_to_read.push((att_id, Some(idx)));
                    }
                }
            };
        for (idx, awaits_upload, non_attachment, raw_att_id, expected_digest) in &waiting_items {
            let expected_att_id = (!*awaits_upload && !*non_attachment)
                .then(|| <[u8; 16]>::try_from(raw_att_id.as_slice()).ok())
                .flatten();
            // R46-P2-4 + R47-P2-10 + R61-P2-6 + R63-P1-5 + R64-P2-3: Keep started
            // (`!*awaits_upload`) and waiting (`*awaits_upload`) expected IDs strictly separated
            // per index so a mixed-index batch never lets a waiting ID match an independent
            // `ANNOUNCED`/`STARTED` upload, while recording an empty wildcard (`Vec::new()`) for
            // legacy/empty-ID waiting rows so a colliding started ID never suppresses waiting
            // cleanup.
            let raw_att_id_arr = (!*non_attachment)
                .then(|| <[u8; 16]>::try_from(raw_att_id.as_slice()).ok())
                .flatten();
            if !*non_attachment {
                if let Some(att_id) = raw_att_id_arr {
                    if *awaits_upload {
                        if !wildcard_waiting_indices.contains(idx) {
                            let ids = expected_waiting_by_idx.entry(*idx).or_default();
                            if !ids.contains(&att_id) {
                                ids.push(att_id);
                            }
                        }
                    } else {
                        let ids = expected_by_idx.entry(*idx).or_default();
                        if !ids.contains(&att_id) {
                            ids.push(att_id);
                        }
                    }
                } else if *awaits_upload {
                    wildcard_waiting_indices.insert(*idx);
                    expected_waiting_by_idx.insert(*idx, Vec::new());
                }
            }
            // R62-P2-4: Check already-recovered genuine entries in `persisted_entries` BEFORE
            // reading disk so a second colliding item at `*idx` never overwrites an earlier item's
            // genuine recovered `HistoryEntry` with a synthetic or contentless tombstone.
            let mut entry_opt = if let Some(existing) = persisted_entries
                .get(idx)
                .filter(|e| is_genuine_history_entry(e))
            {
                Some(crate::vault::ZeroizingHistoryEntry::new(existing.clone()))
            } else {
                match self.vault.entry(peer, *idx).await {
                    Ok(entry) => entry.map(crate::vault::ZeroizingHistoryEntry::new),
                    Err(crate::vault::Error::Corrupt(_)) => None,
                    Err(e) => return Err(describe(&e)),
                }
            };
            let mut stayed_delivered = false;
            let mut entry_matches = match entry_opt.as_ref().and_then(|g| g.as_ref()) {
                Some(entry) => self
                    .entry_matches_outbox_item(
                        peer,
                        *idx,
                        entry,
                        raw_att_id,
                        *awaits_upload,
                        *non_attachment,
                        expected_digest,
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
                        *idx,
                        false,
                        *awaits_upload,
                        *non_attachment,
                        raw_att_id,
                        expected_digest,
                        entry,
                    )
                    .await
                    .map_err(|e| describe(&e))?;
            }
            // R63-P1-5: Prevent a retiring `awaits_upload == true` row from claiming a concrete
            // `ptr.id` history entry owned by a surviving sealed non-waiting row at `*idx`.
            if entry_matches
                && *awaits_upload
                && let Some(entry) = entry_opt.as_ref().and_then(|g| g.as_ref())
                && let Some(Kind::Attachment(ptr)) =
                    entry.content.as_ref().and_then(|c| c.kind.as_ref())
                && !ptr.id.is_empty()
                && sealed_non_waiting_by_idx.get(idx).is_some_and(|ids| {
                    ids.iter()
                        .any(|oid| oid.as_slice() == ptr.id.as_slice() || oid.len() != 16)
                })
            {
                entry_matches = false;
            }
            if entry_matches && let Some(mut entry) = entry_opt.as_mut().and_then(|g| g.take()) {
                entry.set_delivery(entry.delivery().after(Step::Refused));
                self.heal_missing_attachment_key_from_outgoing(
                    peer,
                    *idx,
                    false,
                    *awaits_upload,
                    raw_att_id,
                    expected_digest,
                    &mut entry,
                )
                .await
                .map_err(|e| describe(&e))?;
                stayed_delivered = !entry.gone
                    && matches!(
                        entry.delivery(),
                        Delivery::Sent | Delivery::Read | Delivery::Downloaded
                    );
                if !*non_attachment {
                    record_verified_att_id(
                        &mut expected_by_idx,
                        &mut started_att_ids_to_read,
                        *idx,
                        *awaits_upload,
                        stayed_delivered,
                        &entry,
                    );
                }
                persisted_entries.insert(*idx, entry.clone());
                let is_concrete_att = matches!(
                    entry.content.as_ref().and_then(|c| c.kind.as_ref()),
                    Some(Kind::Attachment(ptr)) if !ptr.id.is_empty()
                );
                // R63-P1-5: Never push a concrete `ptr.id` entry matched by a waiting row into
                // `cleanup_entries` (which feeds `started_att_ids_to_read` and `by_id`).
                if !stayed_delivered && (!*awaits_upload || !is_concrete_att) {
                    cleanup_entries.push((*idx, entry));
                    if !cleanup_indices.contains(idx) {
                        cleanup_indices.push(*idx);
                    }
                }
            } else {
                let entry_present_mismatch = entry_opt.is_some();
                let unflagged_tampered_attachment = !*non_attachment
                    && !*awaits_upload
                    && expected_att_id.is_none()
                    && entry_opt
                        .as_ref()
                        .and_then(|g| g.as_ref())
                        .is_some_and(|e| {
                            e.outgoing
                                && (e.gone
                                    || !matches!(
                                        e.delivery(),
                                        Delivery::Sent | Delivery::Read | Delivery::Downloaded
                                    ))
                                && matches!(
                                    e.content.as_ref().and_then(|c| c.kind.as_ref()),
                                    Some(Kind::Attachment(ptr)) if !ptr.id.is_empty()
                                )
                        });
                if (!entry_present_mismatch && !sealed_indices.contains(idx))
                    || unflagged_tampered_attachment
                {
                    let tombstone = self
                        .build_failed_tombstone_entry(
                            peer,
                            *idx,
                            false,
                            *awaits_upload,
                            *non_attachment,
                            raw_att_id,
                            expected_digest,
                        )
                        .await
                        .map_err(|e| describe(&e))?;
                    if !persisted_entries
                        .get(idx)
                        .is_some_and(is_genuine_history_entry)
                        || is_genuine_history_entry(&tombstone)
                    {
                        persisted_entries.insert(*idx, tombstone.clone());
                    }
                    let is_concrete_att = matches!(
                        tombstone.content.as_ref().and_then(|c| c.kind.as_ref()),
                        Some(Kind::Attachment(ptr)) if !ptr.id.is_empty()
                    );
                    if !*non_attachment && (!*awaits_upload || !is_concrete_att) {
                        record_verified_att_id(
                            &mut expected_by_idx,
                            &mut started_att_ids_to_read,
                            *idx,
                            *awaits_upload,
                            false,
                            &tombstone,
                        );
                        cleanup_entries.push((*idx, tombstone));
                        if !cleanup_indices.contains(idx) {
                            cleanup_indices.push(*idx);
                        }
                    }
                } else if !*non_attachment && !*awaits_upload {
                    // R46-P2-4 + R62-P2-4: On `entry_present_mismatch`, only stage/cancel by
                    // `*idx` when the recovered tombstone carries a concrete 16-byte
                    // `AttachmentPointer.id`, and add that verified ID to `expected_by_idx` so a
                    // colliding legacy empty-ID row's delete key is never dropped.
                    let tombstone = self
                        .build_failed_tombstone_entry(
                            peer,
                            *idx,
                            false,
                            *awaits_upload,
                            *non_attachment,
                            raw_att_id,
                            expected_digest,
                        )
                        .await
                        .map_err(|e| describe(&e))?;
                    let has_concrete_att_id = matches!(
                        tombstone.content.as_ref().and_then(|c| c.kind.as_ref()),
                        Some(Kind::Attachment(ptr)) if ptr.id.len() == 16
                    );
                    if has_concrete_att_id {
                        record_verified_att_id(
                            &mut expected_by_idx,
                            &mut started_att_ids_to_read,
                            *idx,
                            *awaits_upload,
                            false,
                            &tombstone,
                        );
                        cleanup_entries.push((*idx, tombstone));
                        if !cleanup_indices.contains(idx) {
                            cleanup_indices.push(*idx);
                        }
                    }
                } else if !*non_attachment && *awaits_upload && raw_att_id_arr.is_none() {
                    // R64-P2-3: Legacy/empty-ID waiting row colliding with a mismatched history
                    // entry or surviving sealed sibling at `*idx` has no explicit ID for
                    // `extra_waiting_att_ids`, so export `*idx` in `cleanup_indices` paired with
                    // the wildcard entry in `expected_waiting_by_idx[*idx]`.
                    if !cleanup_indices.contains(idx) {
                        cleanup_indices.push(*idx);
                    }
                }
            }
            if !stayed_delivered && let Some(att_id) = raw_att_id_arr {
                if *awaits_upload {
                    if !extra_waiting_att_ids.contains(&att_id) {
                        extra_waiting_att_ids.push(att_id);
                    }
                } else {
                    if !extra_att_ids.contains(&att_id) {
                        extra_att_ids.push(att_id);
                    }
                    if !started_att_ids_to_read
                        .iter()
                        .any(|(existing, _)| *existing == att_id)
                    {
                        started_att_ids_to_read.push((att_id, Some(*idx)));
                    }
                }
            }
        }
        let persisted_vec: Vec<_> = persisted_entries.into_iter().collect();
        let cleanup_vec = cleanup_entries;
        let max_idx = persisted_vec.iter().map(|(idx, _)| *idx).max();
        // R47-P2-4: Pre-read surviving `PendingUpload` credentials BEFORE mutating contact state
        // so durable tag 25 is staged atomically even when `HistoryEntry` is mismatched, missing,
        // corrupt, or keyless, and refuse to delete `OutgoingRecord` if tag-25 overflow rejects a
        // key not preserved in `persisted_vec` or a surviving `PendingUpload`.
        for (idx, entry) in &cleanup_vec {
            if !entry.gone
                && let Some(Kind::Attachment(ptr)) =
                    entry.content.as_ref().and_then(|c| c.kind.as_ref())
                && let Ok(att_id) = <[u8; 16]>::try_from(ptr.id.as_slice())
                && expected_by_idx
                    .get(idx)
                    .is_none_or(|wants| wants.contains(&att_id))
                && !started_att_ids_to_read
                    .iter()
                    .any(|(existing, _)| *existing == att_id)
            {
                started_att_ids_to_read.push((att_id, Some(*idx)));
            }
        }
        type PreReadUploadCreds = (
            [u8; 16],
            Option<u64>,
            zeroize::Zeroizing<Vec<u8>>,
            zeroize::Zeroizing<Vec<u8>>,
        );
        let mut upload_creds: Vec<PreReadUploadCreds> = Vec::new();
        for (att_id, opt_idx) in started_att_ids_to_read {
            match self.vault.upload(peer, &att_id).await {
                Ok(Some(pending)) if pending.has_started_state() => {
                    upload_creds.push((
                        att_id,
                        opt_idx,
                        zeroize::Zeroizing::new(pending.key.clone()),
                        zeroize::Zeroizing::new(pending.token.clone()),
                    ));
                }
                Ok(_) | Err(crate::vault::Error::Corrupt(_)) => {}
                Err(e) => return Err(describe(&e)),
            }
        }
        // R58-P1-1: Pre-classify sibling protection before mutating contact state or staging
        // durable tag-25 rows for failed waiting outbox items.
        let mut sibling_prot_by_id: HashMap<[u8; 16], super::AttachmentSiblingProtection> =
            HashMap::new();
        {
            let remove_positions: Vec<usize> = self
                .contacts
                .iter()
                .find(|c| c.peer == *peer)
                .map(|c| {
                    c.state
                        .outbox
                        .iter()
                        .enumerate()
                        .filter(|(_, o)| !o.sealed)
                        .map(|(pos, _)| pos)
                        .collect()
                })
                .unwrap_or_default();
            let mut stage_ids: Vec<[u8; 16]> = Vec::new();
            for (idx, entry) in &cleanup_vec {
                if !entry.gone
                    && let Some(Kind::Attachment(ptr)) =
                        entry.content.as_ref().and_then(|c| c.kind.as_ref())
                    && let Ok(id) = <[u8; 16]>::try_from(ptr.id.as_slice())
                    && expected_by_idx
                        .get(idx)
                        .is_none_or(|wants| wants.contains(&id))
                    && !stage_ids.contains(&id)
                {
                    stage_ids.push(id);
                }
            }
            for (att_id, _, _, _) in &upload_creds {
                if !stage_ids.contains(att_id) {
                    stage_ids.push(*att_id);
                }
            }
            let failed_history_indices: Vec<u64> = persisted_vec
                .iter()
                .filter(|(_, e)| {
                    !matches!(
                        e.delivery(),
                        Delivery::Sent | Delivery::Read | Delivery::Downloaded
                    )
                })
                .map(|(idx, _)| *idx)
                .collect();
            for id in stage_ids {
                let prot = Box::pin(self.classify_attachment_sibling_protection(
                    peer,
                    &failed_history_indices,
                    &remove_positions,
                    &id,
                ))
                .await
                .map_err(|e| describe(&e))?;
                sibling_prot_by_id.insert(id, prot);
            }
        }
        self.with_contact_tx(peer, async |inner| {
            let contact = inner
                .contact(peer)
                .ok_or_else(|| "no such chat".to_string())?;
            contact.state.outbox.retain(|outgoing| outgoing.sealed);
            // R48-P2-11: Only delete `OutgoingRecord` for indices with no surviving sealed sibling
            // remaining in `contact.state.outbox`.
            let gone: Vec<_> = waiting
                .iter()
                .filter(|&&idx| !contact.state.outbox.iter().any(|o| o.history_index == idx))
                .map(|&index| (*peer, index, None))
                .collect();
            if let Some(max_idx) = max_idx {
                contact.state.history_len =
                    contact.state.history_len.max(max_idx.saturating_add(1));
            }
            let saved_pending_deletes = inner.state.pending_attachment_deletes.clone();
            let mut unretained_cleanup: Vec<([u8; 16], zeroize::Zeroizing<Vec<u8>>)> = Vec::new();
            for (idx, entry) in &cleanup_vec {
                let entry_id = entry
                    .content
                    .as_ref()
                    .and_then(|c| c.kind.as_ref())
                    .and_then(|k| match k {
                        Kind::Attachment(ptr) => <[u8; 16]>::try_from(ptr.id.as_slice()).ok(),
                        _ => None,
                    });
                if let Some(id) = entry_id
                    && expected_by_idx
                        .get(idx)
                        .is_some_and(|wants| !wants.contains(&id))
                {
                    continue;
                }
                let prot = entry_id
                    .and_then(|id| sibling_prot_by_id.get(&id).copied())
                    .unwrap_or(super::AttachmentSiblingProtection::None);
                if prot == super::AttachmentSiblingProtection::SamePeerLive {
                    continue;
                }
                if !inner.stage_pending_attachment_delete_for_entry_mode(
                    peer,
                    *idx,
                    entry,
                    entry_id.as_ref(),
                    prot == super::AttachmentSiblingProtection::CrossPeerLive,
                ) && let Some(Kind::Attachment(ptr)) =
                    entry.content.as_ref().and_then(|c| c.kind.as_ref())
                    && let Ok(id) = <[u8; 16]>::try_from(ptr.id.as_slice())
                    && ptr.key.len() == session::attachment::KEY_LENGTH
                {
                    unretained_cleanup.push((id, zeroize::Zeroizing::new(ptr.key.clone())));
                }
            }
            let upload_creds_ref: Vec<([u8; 16], zeroize::Zeroizing<Vec<u8>>)> = upload_creds
                .iter()
                .map(|(id, _, k, _)| (*id, k.clone()))
                .collect();
            for (att_id, opt_idx, mut key, mut token) in upload_creds {
                let prot = sibling_prot_by_id
                    .get(&att_id)
                    .copied()
                    .unwrap_or(super::AttachmentSiblingProtection::None);
                if prot == super::AttachmentSiblingProtection::SamePeerLive {
                    continue;
                }
                let _ = inner.stage_pending_attachment_delete_with_token_mode(
                    peer,
                    att_id,
                    std::mem::take(&mut *key),
                    Some(std::mem::take(&mut *token)),
                    opt_idx,
                    prot == super::AttachmentSiblingProtection::CrossPeerLive,
                );
            }
            let lost_key = unretained_cleanup.iter().any(|(id, key)| {
                !inner.has_staged_delete_key(peer, id, key)
                    && !persisted_vec.iter().any(|(_, e)| {
                        !e.gone
                            && matches!(
                                e.content.as_ref().and_then(|c| c.kind.as_ref()),
                                Some(Kind::Attachment(hp))
                                    if hp.id.as_slice() == id.as_slice()
                                        && hp.key.as_slice() == key.as_slice()
                            )
                    })
                    && !upload_creds_ref
                        .iter()
                        .any(|(uid, uk)| uid == id && uk.as_slice() == key.as_slice())
            });
            if lost_key {
                inner.state.pending_attachment_deletes = saved_pending_deletes;
                return Err(
                    "too many pending attachment delete credentials; sync and retry.".into(),
                );
            }
            if let Err(e) = inner.save_with(&records(peer, &persisted_vec), &gone).await {
                inner.state.pending_attachment_deletes = saved_pending_deletes;
                return Err(describe(&e));
            }
            Ok(())
        })
        .await?;
        Ok((
            reason,
            waiting,
            cleanup_indices,
            cleanup_vec,
            extra_att_ids,
            extra_waiting_att_ids,
            expected_by_idx,
            expected_waiting_by_idx,
        ))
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
        // R48-P2-15: Reject receipts whose known message clock disagrees with an already-stamped
        // history row (`entry.place > 0`), while allowing unstamped (`entry.place == 0`) rows.
        if receipt.clock > 0 && entry.place > 0 && entry.place != receipt.clock {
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
        self.requeue_excluding_gone(peer, deleted, entries, &std::collections::HashSet::new())
            .await
    }

    /// Variant of [`Inner::requeue`] that also excludes any server-deleted attachment IDs in
    /// `pending_gone_ids` whose local `HistoryEntry.gone = true` save failed transiently
    /// (`R20-P2-8`).
    pub(super) async fn requeue_excluding_gone(
        &mut self,
        peer: &PublicKey,
        deleted: bool,
        entries: &BTreeMap<u64, HistoryEntry>,
        pending_gone_ids: &std::collections::HashSet<[u8; 16]>,
    ) -> Result<RequeueOutcome, String> {
        let contact = self.contact(peer).ok_or("no such chat")?;
        let again = if deleted {
            contact
                .state
                .awaiting
                .iter()
                .filter(|a| !a.read)
                .map(|a| a.history_index)
                .collect()
        } else {
            BTreeSet::new()
        };
        let all_sealed = contact.state.needs_requeue_sealed || contact.session.needs_new_session();
        let outcome = self
            .rebuild_outbox(peer, again, all_sealed, entries, pending_gone_ids)
            .await?;
        if deleted {
            let contact = self.contact(peer).ok_or("no such chat")?;
            contact.state.awaiting.clear();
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
        self.rebuild_outbox(
            peer,
            BTreeSet::new(),
            true,
            &BTreeMap::new(),
            &std::collections::HashSet::new(),
        )
        .await
    }

    async fn rebuild_outbox(
        &mut self,
        peer: &PublicKey,
        again: BTreeSet<u64>,
        all_sealed: bool,
        entries: &BTreeMap<u64, HistoryEntry>,
        pending_gone_ids: &std::collections::HashSet<[u8; 16]>,
    ) -> Result<RequeueOutcome, String> {
        let in_flight = self.in_flight_push.get(peer).copied();
        let vault_history_upper = self.history_scan_bound(peer);
        let contact = self.contact(peer).ok_or("no such chat")?;
        let conversation_gen = contact.state.conversation_gen;
        // R21-P2-10 + R22-P2-12: Always union durably recorded `deleted_attachments` with
        // `pending_gone_ids` directly inside `rebuild_outbox` so BOTH `requeue_excluding_gone`
        // AND `requeue_sealed` exclude dead attachment pointers even if `HistoryEntry.gone`
        // failed to persist earlier.
        let mut effective_gone = pending_gone_ids.clone();
        for deleted in &contact.state.deleted_attachments {
            if let Ok(id) = <[u8; 16]>::try_from(deleted.id.as_slice()) {
                effective_gone.insert(id);
            }
        }
        // R47-P2-7 + R48-P2-14 + R49-P2-4 + R50-P2-7 + R50-P2-8: Build unread ownership evidence
        // STRICTLY from unread (`!a.read`) `Awaiting` rows, initialize fresh-slot allocation
        // against the authenticated `history_scan_bound(peer)` with checked overflow handling, and
        // track colliding rows individually by position + per-index occupancy counts.
        let mut unread_candidates: BTreeMap<u64, Vec<(bool, Vec<u8>)>> = BTreeMap::new();
        for a in &contact.state.awaiting {
            if !a.read && again.contains(&a.history_index) {
                unread_candidates
                    .entry(a.history_index)
                    .or_default()
                    .push((a.attachment, a.content_digest.clone()));
            }
        }
        struct ExistingRowSnap {
            pos: usize,
            history_index: u64,
            sealed: bool,
            dispatched: bool,
            awaits_upload: bool,
            non_attachment: bool,
            attachment_id: Option<[u8; 16]>,
            attachment_expires: Option<u64>,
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
                awaits_upload: o.awaits_upload,
                non_attachment: o.non_attachment,
                attachment_id: att_id,
                attachment_expires: att_exp,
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
        let mut outcome = RequeueOutcome::default();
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
            let (resolved_unread_att, resolved_unread_digest) = if let Some(cands) =
                unread_candidates.get(&index)
            {
                if cands.len() == 1 {
                    (Some(cands[0].0), Some(cands[0].1.clone()))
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
                                    .find(|(cand_att, cand_digest)| {
                                        let kind_ok =
                                            if *cand_att { *concrete_att } else { !*is_att };
                                        kind_ok
                                            && cand_digest.len() == 32
                                            && cand_digest.as_slice() == digest.as_slice()
                                    })
                                    .or_else(|| {
                                        cands.iter().find(|(cand_att, cand_digest)| {
                                            let kind_ok =
                                                if *cand_att { *concrete_att } else { !*is_att };
                                            kind_ok && cand_digest.len() != 32
                                        })
                                    })
                            });
                    if let Some((cand_att, cand_digest)) = matched {
                        (Some(*cand_att), Some(cand_digest.clone()))
                    } else {
                        let all_same_att = cands.iter().all(|(att, _)| *att == cands[0].0);
                        let fallback_digest = cands
                            .iter()
                            .find(|(_, d)| d.len() == 32)
                            .map(|(_, d)| d.clone())
                            .unwrap_or_else(|| cands[0].1.clone());
                        (all_same_att.then_some(cands[0].0), Some(fallback_digest))
                    }
                }
            } else {
                (None, None)
            };
            let expected = resolved_unread_digest.as_deref().unwrap_or(&[]);
            let idx_non_attachment = resolved_unread_att == Some(false);
            let idx_awaiting_attachment = resolved_unread_att == Some(true);
            // Only treat `HistoryEntry` content as verified metadata for THIS unread resend when
            // `entry.outgoing` is true and its digest matches `expected` (`R50-P2-7`).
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
                    Some((digest, att_id, is_non_att))
                })
            } else {
                None
            };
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
            for &pos in &matching_existing_positions {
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
                if let Some((att_id, ptr_exp)) = preserved_unsealed_att {
                    preserved_attachment_ids.insert(att_id);
                    // R56-P3-1 + R58-P2-9: Backfill `attachment_id` / `ptr.expires` AND write any
                    // folded positive authenticated deadline onto the retained row before removing
                    // duplicates.
                    if existing_rows[keep_pos].attachment_id.is_none() {
                        outcome
                            .legacy_id_backfills
                            .insert(keep_pos, (att_id.to_vec(), ptr_exp));
                    }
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
                } => {
                    claimed_outbox_indices.insert(out_idx);
                    outcome.spliced_again.push(Outgoing {
                        history_index: out_idx,
                        content_digest: resolved_unread_digest.unwrap_or_default(),
                        attachment_id: att_id.unwrap_or_default(),
                        non_attachment,
                        attachment_expires: att_expires,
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
                } => {
                    claimed_outbox_indices.insert(out_idx);
                    outcome.sealed_updates.insert(
                        row.pos,
                        SealedRowUpdate {
                            new_history_index: out_idx,
                            attachment_id: att_id,
                            non_attachment,
                            attachment_expires: att_expires,
                        },
                    );
                }
                StagedItemResult::Dropped => {
                    outcome.removed_positions.insert(row.pos);
                    delete_candidate_indices.insert(index);
                }
            }
        }
        // R51-P2-15 + R52-P2-14 + R52-P2-15 + R53-P2-4 + R53-P2-5: Collect every attachment ID
        // still referenced by any surviving or requeued outbox row (including Phase-1 preserved
        // rows, untouched legacy empty-ID unsealed rows via their verified `OutgoingRecord`, AND
        // surviving legacy empty-ID sealed rows such as deferred dispatched/in-flight rows via
        // digest-verified `HistoryEntry`), and exclude those IDs from dropped relay cleanup and
        // `gone` tombstones while canceling a dropped row's `Delivery::Failed` history write ONLY
        // when a surviving or requeued row still owns that exact `history_index`.
        let mut surviving_attachment_ids: std::collections::HashSet<[u8; 16]> =
            preserved_attachment_ids;
        let mut legacy_unsealed_candidates: Vec<(usize, u64, Vec<u8>)> = Vec::new();
        let mut legacy_sealed_candidates: Vec<(usize, u64, Vec<u8>)> = Vec::new();
        {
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
                } else if !row.non_attachment {
                    if let Some(id) = row.attachment_id.or_else(|| {
                        contact_outbox
                            .get(row.pos)
                            .and_then(|o| <[u8; 16]>::try_from(o.attachment_id.as_slice()).ok())
                    }) {
                        surviving_attachment_ids.insert(id);
                    } else if !row.awaits_upload {
                        if !row.sealed {
                            legacy_unsealed_candidates.push((
                                row.pos,
                                row.history_index,
                                row.content_digest.clone(),
                            ));
                        } else {
                            legacy_sealed_candidates.push((
                                row.pos,
                                row.history_index,
                                row.content_digest.clone(),
                            ));
                        }
                    }
                }
            }
            for o in &outcome.spliced_again {
                if !o.non_attachment
                    && let Ok(id) = <[u8; 16]>::try_from(o.attachment_id.as_slice())
                {
                    surviving_attachment_ids.insert(id);
                }
            }
        }
        // R56-P3-1: Always scan surviving legacy empty-ID rows (even when no other row was dropped
        // in this rebuild) so `attachment_id` and `attachment_expires` backfill consistently.
        if !legacy_unsealed_candidates.is_empty() {
            for (row_pos, h_idx, expected_digest) in legacy_unsealed_candidates {
                match self.vault.outgoing(peer, h_idx).await {
                    Ok(rec) => {
                        let digest_ok = expected_digest.len() != 32
                            || crate::vault::content_kind_digest(&rec.content) == expected_digest;
                        if digest_ok {
                            let kind = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                            if let Some(Kind::Attachment(ptr)) =
                                kind.as_ref().and_then(|k| k.as_ref())
                                && let Ok(id) = <[u8; 16]>::try_from(ptr.id.as_slice())
                            {
                                surviving_attachment_ids.insert(id);
                                // R54-P2-1 + R55-P2-8: Backfill BOTH `outgoing.attachment_id` and
                                // verified `ptr.expires` on surviving legacy empty-ID rows so
                                // reload/restore and cross-peer tombstone scans retain full expiry.
                                outcome
                                    .legacy_id_backfills
                                    .insert(row_pos, (id.to_vec(), ptr.expires));
                            }
                        }
                    }
                    Err(crate::vault::Error::Corrupt(_)) => {}
                    Err(e) => return Err(describe(&e)),
                }
            }
        }
        if !legacy_sealed_candidates.is_empty() {
            for (row_pos, h_idx, expected_digest) in legacy_sealed_candidates {
                let entry_guard = match entries.get(&h_idx) {
                    Some(e) => Some(crate::vault::ZeroizingHistoryEntry::new(e.clone())),
                    None => match self.vault.entry(peer, h_idx).await {
                        Ok(e) => e.map(crate::vault::ZeroizingHistoryEntry::new),
                        Err(crate::vault::Error::Corrupt(_)) => None,
                        Err(e) => return Err(describe(&e)),
                    },
                };
                if let Some(entry) = entry_guard.as_ref().and_then(|g| g.as_ref())
                    && entry.outgoing
                    && let Some(kind @ Kind::Attachment(ptr)) =
                        entry.content.as_ref().and_then(|c| c.kind.as_ref())
                    && let Ok(id) = <[u8; 16]>::try_from(ptr.id.as_slice())
                {
                    let digest_ok = expected_digest.len() != 32
                        || crate::vault::content_kind_digest_of(kind) == expected_digest;
                    if digest_ok {
                        surviving_attachment_ids.insert(id);
                        // R54-P2-1 + R55-P2-8: Backfill BOTH `outgoing.attachment_id` and verified
                        // `ptr.expires` on surviving legacy sealed rows as well.
                        outcome
                            .legacy_id_backfills
                            .insert(row_pos, (id.to_vec(), ptr.expires));
                    }
                }
            }
        }
        if !surviving_attachment_ids.is_empty() {
            outcome
                .dropped_attachment_ids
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
        // R46-P2-6: Pre-read surviving `PendingUpload` credentials BEFORE mutating contact state
        // for every non-gone dropped attachment ID (including mismatched-history and missing/
        // corrupt-history rows) so durable tag 25 is staged in the exact transaction that retires
        // the outbox item, preventing reload before `sync()` from treating the upload as active.
        type DroppedUploadCreds = (
            [u8; 16],
            zeroize::Zeroizing<Vec<u8>>,
            zeroize::Zeroizing<Vec<u8>>,
        );
        let mut dropped_upload_creds: Vec<DroppedUploadCreds> = Vec::new();
        for &att_id in &outcome.dropped_attachment_ids {
            if outcome.gone_attachment_ids.contains(&att_id) {
                continue;
            }
            match self.vault.upload(peer, &att_id).await {
                Ok(Some(pending)) if pending.has_started_state() => {
                    dropped_upload_creds.push((
                        att_id,
                        zeroize::Zeroizing::new(pending.key.clone()),
                        zeroize::Zeroizing::new(pending.token.clone()),
                    ));
                }
                Ok(_) | Err(crate::vault::Error::Corrupt(_)) => {}
                Err(e) => return Err(describe(&e)),
            }
        }
        // R58-P1-1: Pre-classify sibling protection BEFORE mutating contact state or staging
        // durable tag-25 rows for dropped non-gone attachments so a live same-peer or cross-peer
        // outgoing sibling never receives an unconditional relay delete.
        let mut sibling_prot_by_id: HashMap<[u8; 16], super::AttachmentSiblingProtection> =
            HashMap::new();
        {
            let removed_positions_vec: Vec<usize> =
                outcome.removed_positions.iter().copied().collect();
            let dropped_history_indices: Vec<u64> = outcome
                .dropped_history_writes
                .iter()
                .map(|(_, idx, _, _)| *idx)
                .collect();
            let mut stage_ids: Vec<[u8; 16]> = Vec::new();
            for cleanup in &outcome.dropped_non_gone_attachments {
                if let Some(hpos) = cleanup.history_pos
                    && let Some((_, entry)) = outcome.history.get(hpos)
                    && !entry.gone
                    && let Some(Kind::Attachment(ptr)) =
                        entry.content.as_ref().and_then(|c| c.kind.as_ref())
                    && let Ok(id) = <[u8; 16]>::try_from(ptr.id.as_slice())
                    && cleanup.expected_att_id.is_none_or(|want| want == id)
                    && !stage_ids.contains(&id)
                {
                    stage_ids.push(id);
                }
            }
            for (att_id, _, _) in &dropped_upload_creds {
                if !stage_ids.contains(att_id) {
                    stage_ids.push(*att_id);
                }
            }
            for id in stage_ids {
                let prot = if outcome.spliced_again.iter().any(|o| {
                    !o.non_attachment && !o.awaits_upload && o.attachment_id.as_slice() == id
                }) {
                    super::AttachmentSiblingProtection::SamePeerLive
                } else {
                    Box::pin(self.classify_attachment_sibling_protection(
                        peer,
                        &dropped_history_indices,
                        &removed_positions_vec,
                        &id,
                    ))
                    .await
                    .map_err(|e| describe(&e))?
                };
                sibling_prot_by_id.insert(id, prot);
            }
        }
        // No contact state changes until every fallible history, file, and upload read has
        // completed.
        let state = &mut self.contact(peer).ok_or("no such chat")?.state;
        outcome.apply(state);
        if all_sealed {
            state.needs_requeue_sealed = deferred_in_flight;
        }
        // R39-P2-9 + R40-P2-2 + R49-P2-4 + R50-P2-8 + R58-P1-1: Stage durable
        // `pending_attachment_deletes` per dropped non-gone attachment row directly from
        // `dropped_non_gone_attachments` while honoring same-peer / cross-peer live sibling
        // protection.
        for cleanup in &outcome.dropped_non_gone_attachments {
            if let Some(hpos) = cleanup.history_pos
                && let Some((drop_idx, entry)) = outcome.history.get(hpos)
            {
                let entry_id = entry
                    .content
                    .as_ref()
                    .and_then(|c| c.kind.as_ref())
                    .and_then(|k| match k {
                        Kind::Attachment(ptr) => <[u8; 16]>::try_from(ptr.id.as_slice()).ok(),
                        _ => None,
                    });
                let prot = entry_id
                    .and_then(|id| sibling_prot_by_id.get(&id).copied())
                    .unwrap_or(super::AttachmentSiblingProtection::None);
                if prot != super::AttachmentSiblingProtection::SamePeerLive {
                    self.stage_pending_attachment_delete_for_entry_mode(
                        peer,
                        *drop_idx,
                        entry,
                        cleanup.expected_att_id.as_ref(),
                        prot == super::AttachmentSiblingProtection::CrossPeerLive,
                    );
                }
            }
        }
        for (att_id, mut key, mut token) in dropped_upload_creds {
            let prot = sibling_prot_by_id
                .get(&att_id)
                .copied()
                .unwrap_or(super::AttachmentSiblingProtection::None);
            if prot == super::AttachmentSiblingProtection::SamePeerLive {
                continue;
            }
            self.stage_pending_attachment_delete_with_token_mode(
                peer,
                att_id,
                std::mem::take(&mut *key),
                Some(std::mem::take(&mut *token)),
                None,
                prot == super::AttachmentSiblingProtection::CrossPeerLive,
            );
        }
        Ok(outcome)
    }

    #[allow(clippy::too_many_arguments)]
    async fn entry_matches_outbox_item(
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

struct SealedRowUpdate {
    new_history_index: u64,
    attachment_id: Option<Vec<u8>>,
    non_attachment: bool,
    attachment_expires: Option<u64>,
}

enum StagedItemResult {
    Requeued {
        target_idx: u64,
        att_id: Option<Vec<u8>>,
        non_attachment: bool,
        att_expires: Option<u64>,
    },
    Dropped,
}

struct DroppedAttachmentCleanup {
    history_index: u64,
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
    pub(super) gone_indices: BTreeSet<u64>,
    pub(super) gone_attachment_ids: Vec<[u8; 16]>,
    sealed_updates: BTreeMap<usize, SealedRowUpdate>,
    legacy_id_backfills: BTreeMap<usize, (Vec<u8>, u64)>,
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
                    taken_entry.set_delivery(Delivery::Failed);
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
                    && !self.dropped_attachment_ids.contains(&att_id)
                {
                    self.dropped_attachment_ids.push(att_id);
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
                && (outbox_att_id.is_some() || entry_was_corrupt)
            {
                // R39-P2-9 + R44-P2-9 + R50-P2-8: Overwrite a corrupt or missing history row of an
                // attachment outbox item with a `Delivery::Failed` outgoing tombstone ONLY when no
                // surviving sibling owns `index` and no unrelated readable `HistoryEntry` sits at
                // `index`.
                let content = outbox_att_id.map(|att_id| Content {
                    clock: 0,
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
                    gone: is_gone_attachment,
                    synthetic_attachment_placeholder: content.is_some(),
                    content,
                    ..HistoryEntry::default()
                };
                tombstone.set_delivery(Delivery::Failed);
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
                if let Some(att_id) = outbox_att_id
                    && !self.dropped_attachment_ids.contains(&att_id)
                {
                    self.dropped_attachment_ids.push(att_id);
                }
                if !unconfirmed_digest_reject && !entry_present_mismatch {
                    self.dropped_non_gone_attachments
                        .push(DroppedAttachmentCleanup {
                            history_index: index,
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
            if let Some(upd) = self.sealed_updates.get(&cur_pos) {
                outgoing.history_index = upd.new_history_index;
                outgoing.sealed = false;
                outgoing.clock = 0;
                outgoing.dispatched = false;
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
            } else if !outgoing.awaits_upload
                && outgoing.attachment_id.len() != 16
                && let Some((id, ptr_exp)) = self.legacy_id_backfills.get(&cur_pos)
            {
                outgoing.attachment_id = id.clone();
                // R56-P2-13: Preserve an existing authenticated `Some(T)` on
                // `outgoing.attachment_expires` (matching `sealed_updates` above) so a zero
                // pointer expiry can never overwrite `Some(T)` to `Some(0)` and disable
                // dispatch-time expiry enforcement.
                if outgoing.attachment_expires.is_none() {
                    outgoing.attachment_expires = Some(*ptr_exp);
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
    /// Complete post-commit cleanup for any expired, `deleted_attachments`-tombstoned, or
    /// missing/corrupt/digest-mismatched outbox items dropped during requeue (`R24-P2-5`,
    /// `R39-P2-9`): release sign-in holds, update reactive `self.ui.gone`, mark surviving uploads
    /// cancelled, forget gone `PendingUpload` records, and queue relay delete jobs for dropped
    /// non-gone attachments without holding `Engine::inner` across any RPC.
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
                && outcome.dropped_attachment_ids.is_empty())
        {
            return;
        }
        for &idx in &outcome.dropped_missing {
            self.release_if_unheld(inner, peer, idx);
        }
        for &idx in &outcome.gone_indices {
            self.release_if_unheld(inner, peer, idx);
        }
        if !outcome.gone_indices.is_empty() {
            self.ui.gone.update(|gone| {
                for &idx in &outcome.gone_indices {
                    gone.insert((*peer, idx));
                }
            });
        }
        let mut queued_any_job = false;
        for &att_id in &outcome.gone_attachment_ids {
            // R59-P2-3 + R60-P1-2: When dropping a per-row expired outbox row while ANY live
            // same-peer reference (surviving unexpired outbox row OR live `!gone` outgoing
            // `HistoryEntry`, e.g., streaming upload or delivered message) still owns `att_id`
            // (and neither confirmed relay deletion nor explicit durable delete intent applies),
            // keep `PendingUpload` and skip `mark_peer_cancelled` / cache eviction so surviving
            // uploads and sender `keep_chunk_for_gen` reads stay intact.
            let mut cross_peer_live = false;
            if !self.uploads.is_confirmed_deleted(&att_id) {
                let durable_delete = inner.has_durable_delete_intent(peer, &att_id);
                if !durable_delete {
                    match Box::pin(inner.classify_attachment_sibling_protection(
                        peer,
                        &[],
                        &[],
                        &att_id,
                    ))
                    .await
                    {
                        Ok(super::AttachmentSiblingProtection::None) => {}
                        Ok(super::AttachmentSiblingProtection::CrossPeerLive) => {
                            cross_peer_live = true;
                        }
                        _ => continue,
                    }
                } else if self.uploads.is_server_completed(&att_id) {
                    cross_peer_live =
                        Box::pin(inner.has_cross_peer_live_outgoing_attachment(peer, &att_id))
                            .await
                            .unwrap_or(true);
                }
            }
            // R57-P2-1 + R66-P1-2 + R67-P1-3: Scope gone-attachment requeue cleanup to
            // `(peer, att_id)` unless confirmed global relay deletion already occurred, and
            // preserve any live client-local `UPLOAD_STATE_WAITING` upload (explicit OR legacy
            // empty-ID) sharing `att_id` on `peer` or other peers.
            let has_any_waiting = inner.contact(peer).is_some_and(|c| {
                c.state
                    .outbox
                    .iter()
                    .any(|o| !o.non_attachment && o.awaits_upload)
            }) || inner.isolated_contacts.iter().any(|iso| {
                iso.peer.as_slice() == peer.as_slice()
                    && iso
                        .outbox
                        .iter()
                        .any(|o| !o.non_attachment && o.awaits_upload)
            });
            let (peer_has_live_waiting_upload, waiting_upload_read_err, started_for_rescue) =
                match inner.vault.upload(peer, &att_id).await {
                    _ if !self.is_live(vgen) => break,
                    Ok(Some(pending)) => (
                        has_any_waiting
                            && !pending.has_started_state()
                            && inner.has_live_waiting_owner_for_upload(peer, &att_id, &pending),
                        false,
                        pending.has_started_state().then_some(pending),
                    ),
                    Ok(None) | Err(crate::vault::Error::Corrupt(_)) => (
                        has_any_waiting
                            && inner
                                .vault
                                .tracked_upload_checkpoints(Some(peer))
                                .iter()
                                .any(|cp| {
                                    cp.id.as_slice() == att_id.as_slice()
                                        && inner.has_live_waiting_owner_for_checkpoint(
                                            peer, cp, &att_id,
                                        )
                                }),
                        false,
                        None,
                    ),
                    Err(_) => {
                        if has_any_waiting {
                            self.uploads.set_restore_needed(true);
                            (true, true, None)
                        } else {
                            (false, false, None)
                        }
                    }
                };
            let peer_has_live_waiting = peer_has_live_waiting_upload
                || self.peer_has_any_live_waiting_owner(inner, peer, &att_id);
            let has_in_memory_relay_cancel =
                self.has_active_in_memory_relay_cancel_for_upload(inner, peer, &att_id);
            let keep_upload_for_durable_delete = (!self.uploads.is_confirmed_deleted(&att_id)
                && inner.has_any_durable_pending_attachment_delete(peer, &att_id))
                || has_in_memory_relay_cancel;
            if has_in_memory_relay_cancel && self.is_live(vgen) {
                self.uploads.set_restore_needed(true);
            }
            let mut rescued_mid_forget = false;
            let mut needs_forget_retry = false;
            if self.is_live(vgen) && !keep_upload_for_durable_delete {
                if waiting_upload_read_err {
                    needs_forget_retry = true;
                } else if !peer_has_live_waiting_upload {
                    match inner.vault.forget_upload(peer, &att_id).await {
                        Ok(()) => {
                            if let Some(ref erased) = started_for_rescue {
                                rescued_mid_forget = self
                                    .rescue_mid_forget_cancel_for_started(
                                        vgen,
                                        inner,
                                        peer,
                                        att_id,
                                        erased,
                                        self.uploads.is_server_completed(&att_id),
                                        cross_peer_live,
                                        false,
                                    )
                                    .await;
                                if !self.is_live(vgen) {
                                    break;
                                }
                            }
                        }
                        Err(_) => {
                            needs_forget_retry = true;
                        }
                    }
                }
            }
            let has_in_memory_now = has_in_memory_relay_cancel
                || rescued_mid_forget
                || self.has_active_in_memory_relay_cancel_for_upload(inner, peer, &att_id);
            if self.uploads.is_confirmed_deleted(&att_id) {
                self.uploads.mark_non_waiting_cancelled(att_id);
                self.uploads.clear_server_completed(&att_id);
                self.ui.uploads.update(|uploads| {
                    uploads.retain(|u| u.id != att_id || u.waiting_history_index.is_some())
                });
            } else {
                if peer_has_live_waiting {
                    self.uploads.mark_peer_non_waiting_cancelled(*peer, att_id);
                } else {
                    self.uploads.mark_peer_cancelled(*peer, att_id);
                }
                if has_in_memory_now {
                    self.uploads.set_restore_needed(true);
                } else {
                    self.retire_server_completed_for_peer_with_preserve(
                        inner,
                        peer,
                        &att_id,
                        u64::MAX,
                        cross_peer_live,
                    );
                }
                self.uploads.clear_paused_for_sign_in(peer, &att_id);
                self.ui.uploads.update(|uploads| {
                    uploads.retain(|u| {
                        !(u.peer == *peer
                            && u.id == att_id
                            && (!peer_has_live_waiting || u.waiting_history_index.is_none()))
                    })
                });
            }
            if peer_has_live_waiting {
                self.remove_non_waiting_attachment_caches(peer, &att_id);
            } else {
                self.remove_attachment_caches(peer, &att_id);
            }
            if needs_forget_retry && self.is_live(vgen) {
                self.uploads.insert_pending_server_delete(
                    *peer,
                    ServerDeleteJob::for_forget_only(
                        inner.server.clone(),
                        att_id,
                        inner.delete_job_target(peer),
                    ),
                );
                queued_any_job = true;
            }
        }
        // R50-P2-8: Drive per-row attachment upload cancellation/delete staging directly from
        // `outcome.dropped_non_gone_attachments` (each with its own `history_pos` and
        // `expected_att_id`) plus any remaining `outcome.dropped_attachment_ids` so colliding
        // siblings sharing `history_index` never suppress or overwrite each other's cleanup.
        let mut handled_cleanup_ids: std::collections::HashSet<[u8; 16]> =
            std::collections::HashSet::new();
        for cleanup in &outcome.dropped_non_gone_attachments {
            if !self.is_live(vgen) {
                break;
            }
            let known_slice: &[(u64, HistoryEntry)] = cleanup
                .history_pos
                .and_then(|pos| outcome.history.get(pos..=pos))
                .unwrap_or(&[]);
            // R51-P2-6: Pass `cleanup.expected_att_id` via `extra_attachment_ids` as well as
            // `single_expected` so STARTED, relocated, or upload-list-error colliding dropped
            // attachments are always cancelled and queued for server deletion.
            let mut single_expected = BTreeMap::new();
            let extra_slice: &[[u8; 16]] = match cleanup.expected_att_id {
                Some(ref id) => {
                    single_expected.insert(cleanup.history_index, *id);
                    handled_cleanup_ids.insert(*id);
                    std::slice::from_ref(id)
                }
                None => &[],
            };
            let jobs = self
                .prepare_cancel_uploads_for_failed_with_entries_and_expected(
                    inner,
                    peer,
                    &[cleanup.history_index],
                    known_slice,
                    extra_slice,
                    &single_expected,
                )
                .await;
            if !jobs.is_empty() && self.is_live(vgen) {
                for job in jobs {
                    handled_cleanup_ids.insert(job.id);
                    self.uploads.insert_pending_server_delete(*peer, job);
                    queued_any_job = true;
                }
            }
        }
        let extra_att_ids: Vec<[u8; 16]> = outcome
            .dropped_attachment_ids
            .iter()
            .copied()
            .filter(|id| !handled_cleanup_ids.contains(id))
            .collect();
        if self.is_live(vgen) && !extra_att_ids.is_empty() {
            let jobs = self
                .prepare_cancel_uploads_for_failed_with_entries_and_expected(
                    inner,
                    peer,
                    &[],
                    &[],
                    &extra_att_ids,
                    &BTreeMap::new(),
                )
                .await;
            if !jobs.is_empty() && self.is_live(vgen) {
                for job in jobs {
                    self.uploads.insert_pending_server_delete(*peer, job);
                    queued_any_job = true;
                }
            }
        }
        if queued_any_job && self.is_live(vgen) {
            self.wake();
        }
        self.reconcile_waiting_upload_flags(inner);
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
