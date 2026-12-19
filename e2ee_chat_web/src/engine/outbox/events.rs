//! Outgoing delivery/read/download receipt batching and inbound receipt settlement.

use crate::content::{Events, Kind};
use crate::engine::contact::forget_told;
use crate::engine::{Engine, Inner, ProtocolRpcScope, VaultStore, origin, same_server};
use crate::state::{Delivery, Step};
use crate::transport::Fetch;
use crate::util::{describe, now};
use crate::vault::{
    GREETING_DELIVERY_UNCERTAIN, GREETING_DELIVERY_UNSENT, HistoryEntry, OutgoingRecord,
    SealedEvents,
};
use pq_identity::AccountId;
use session::ErrorKind;
use session::protocol::mailbox_v3::LocalMailboxV3;
use std::collections::BTreeMap;

impl<V: VaultStore> Engine<V> {
    /// Tell `peer` what this client did with its messages, all in one message, once what waits
    /// for it went: on the session, never starting one for it, and never in a request or
    /// quarantined chat, whose sender learns nothing until it is accepted/approved. Encrypted and
    /// saved once under `self.inner`, then pushed outside `self.inner` so slow RTTs never stall
    /// UI or other peers. Once pushed, clearing `sealed_events` is persisted immediately to the
    /// vault after validating `is_live(vgen)`, contact existence, and matching `session_id`.
    pub(in crate::engine) async fn push_events(
        &self,
        vgen: u64,
        peer: &AccountId,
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
            let Some(contact) = inner.contact(peer) else {
                return Ok(false);
            };
            if contact.state.request
                || contact.state.provisional
                || !contact.state.outbox.is_empty()
                || contact.session.needs_new_session()
                || contact.is_handshake_in_progress()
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
            let active = contact.session.active_handshake_id().map(|id| id.to_vec());
            let expected_conversation_gen = contact.state.conversation_gen;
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
                            message
                                .validate_push_v3_limits()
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
                if self.is_live(vgen) {
                    self.wake();
                }
                return Ok(false);
            };
            let push_req = match message.try_push_v3_request(peer) {
                Ok(req) => req,
                Err(_) => {
                    if let Some(contact) = inner.contact(peer) {
                        contact.state.sealed_events = None;
                    }
                    let _ = inner.save_state().await;
                    if self.is_live(vgen) {
                        self.wake();
                    }
                    return Ok(false);
                }
            };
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
        let push_sign_out_gen = self.startup.sign_out_gen();
        let push_res: session::Result<_> = Fetch::client_without_refused_hook(&server)
            .push_v3(push_req)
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
            self.on_origin_auth_proven_locked(vgen, push_sign_out_gen, inner);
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
                            .active_handshake_id()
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
                self.check_protocol_error(ProtocolRpcScope::CoreV3, &e);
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

impl<V: VaultStore> Inner<V> {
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
    pub(in crate::engine) async fn step(
        &self,
        peer: &AccountId,
        entries: &mut BTreeMap<u64, HistoryEntry>,
        steps: impl IntoIterator<Item = crate::engine::contact::ReceiptStep>,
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
        peer: &AccountId,
        index: u64,
        entry: &HistoryEntry,
        receipt: &crate::engine::contact::ReceiptStep,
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
    pub(in crate::engine) async fn entry_matches_settled_outbox(
        &self,
        peer: &AccountId,
        entry: &HistoryEntry,
        settled: &crate::engine::contact::SettledOutbox,
    ) -> crate::vault::Result<bool> {
        let receipt = crate::engine::contact::ReceiptStep {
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
}
