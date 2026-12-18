//! Replacement session establishment and stale-version retirement for the outbox.

use super::{RekeyOutcome, is_post_auth_claim_error};
use crate::content::{Kind, stamp};
use crate::engine::contact::Contact;
use crate::engine::{
    Engine, Inner, ProtocolRpcScope, VaultStore, origin, records, same_server,
    should_require_update_for_rpc,
};
use crate::transport::Fetch;
use crate::util::{describe, now, short};
use crate::vault::{
    GREETING_DELIVERY_UNCERTAIN, GREETING_DELIVERY_UNSENT, SECURITY_ALERT_NONE, UploadMutation,
};
use leptos::prelude::*;
use pq_identity::AccountId;
use session::ErrorKind;
use session::protocol::handshake_v3::LocalHandshakeV3;

impl<V: VaultStore> Engine<V> {
    pub(in crate::engine) async fn handle_rekey_session_error(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: &AccountId,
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
                self.on_outbox_index_settled(inner, peer, *idx);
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
        if should_require_update_for_rpc(ProtocolRpcScope::CoreV3, &error) {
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
        let paused = inner
            .contact(peer)
            .is_some_and(|contact| contact.record_policy_error(kind));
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
            return Err(crate::engine::CLOCK_SKEW_MESSAGE.to_string());
        }
        Err(describe(&error))
    }

    /// Establish a replacement session for `peer` under `peer_flush_locks`, releasing
    /// `Engine::inner` across cert renewal, `ClaimBundleV3`, `RegisterWriteTokenV3`, and
    /// `SendInitialV3`.
    ///
    /// If an inbound session arrives from `peer` while `ClaimBundleV3` is suspended, the stale
    /// claimed bundle is discarded cleanly without corrupting the inbound ratchet!
    pub(in crate::engine) async fn ensure_session_for_outbox(
        &self,
        vgen: u64,
        peer: &AccountId,
        background: bool,
    ) -> Result<RekeyOutcome, String> {
        // §3.3 / §5.2: Force operational signing key renewal when `< 31 days` runway remains
        // strictly BEFORE claiming a bundle or originating a new `InitialBodyV3`.
        if let Err(err) = self.ensure_cert_runway_for_initial(vgen).await {
            if !self.is_live(vgen) {
                return Ok(RekeyOutcome::Aborted);
            }
            return Err(err);
        }

        let mut retried_claim_after_auth = false;

        let (server, expected_conversation_gen, new_session_id, outgoing_req) = loop {
            if !self.is_live(vgen) {
                return Ok(RekeyOutcome::Aborted);
            }
            // Snapshot immutable inputs under `self.inner`, then drop `guard` before `ClaimBundleV3`.
            let (server, ticket, clock, expected_conversation_gen) = {
                let guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    return Ok(RekeyOutcome::Aborted);
                }
                let Some(inner) = guard.as_ref() else {
                    return Ok(RekeyOutcome::Aborted);
                };
                let Some(contact) = inner.contacts.iter().find(|c| c.peer == *peer) else {
                    return Ok(RekeyOutcome::ContactGone);
                };
                if !contact.session.needs_new_session() {
                    return Ok(RekeyOutcome::Ready);
                }
                if contact.state.security_alert != SECURITY_ALERT_NONE {
                    return Ok(RekeyOutcome::Paused);
                }
                (
                    inner.server.clone(),
                    inner
                        .client
                        .claim_ticket(&inner.audience, &contact.root_pk)
                        .map_err(|e| e.to_string())?,
                    inner.client.clock().clone(),
                    contact.state.conversation_gen,
                )
            };

            let claim_auth_epoch = self.startup.origin_auth_epoch();
            let claim_sign_out_gen = self.startup.sign_out_gen();
            let claim_res = session::claim_peer_bundle_v3(
                &Fetch::client_without_refused_hook(&server),
                ticket,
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
            if same_server(&inner.server, &origin())
                && (claim_res.is_ok() || claim_res.as_ref().is_err_and(is_post_auth_claim_error))
            {
                self.on_origin_auth_proven_locked(vgen, claim_sign_out_gen, inner);
            }
            let Some(index) = inner.contacts.iter().position(|c| c.peer == *peer) else {
                return Ok(RekeyOutcome::ContactGone);
            };
            if inner.contacts[index].state.conversation_gen != expected_conversation_gen {
                drop(claim_res);
                return Ok(RekeyOutcome::ContactGone);
            }
            if !inner.contacts[index].session.needs_new_session() {
                drop(claim_res);
                return Ok(RekeyOutcome::Ready);
            }
            if inner.contacts[index].state.security_alert != SECURITY_ALERT_NONE {
                drop(claim_res);
                return Ok(RekeyOutcome::Paused);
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
            let greeting = Kind::Hello(crate::engine::handshake::make_v3_hello(
                inner.state.name.clone(),
                session_seq,
            ));
            inner.contacts[index].state.clock = inner.contacts[index].state.clock.saturating_add(1);
            let mut hello = greeting.to_bytes();
            stamp(&mut hello, inner.contacts[index].state.clock);

            let target_prekey_generation = claimed.bundle().raw().generation;
            let prepared = {
                let client = &mut inner.client;
                let contact = &mut inner.contacts[index];
                client.finish_prepare_start_again_v3(claimed, &mut contact.session, &hello)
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
                    contact.state.security_alert = SECURITY_ALERT_NONE;
                    contact.state.greeting_delivery = GREETING_DELIVERY_UNCERTAIN;
                    contact.state.greeting_target_generation = target_prekey_generation;
                    contact.state.greeting_sent_at = now();
                    contact.state.greeting_delivery_verified = false;
                    (
                        contact.session.active_handshake_id().copied(),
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
        // re-initiation `SendInitialV3`.
        let _ = self.flush_pending_grants_for_peer(peer).await;
        if !self.is_live(vgen) {
            return Ok(RekeyOutcome::Aborted);
        }
        {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Ok(RekeyOutcome::Aborted);
            }
            let Some(inner) = guard.as_mut() else {
                return Ok(RekeyOutcome::Aborted);
            };
            let Some(contact) = inner.contacts.iter().find(|c| c.peer == *peer) else {
                return Ok(RekeyOutcome::ContactGone);
            };
            if contact.state.conversation_gen != expected_conversation_gen {
                return Ok(RekeyOutcome::ContactGone);
            }
            if contact.session.active_handshake_id() != new_session_id.as_ref() {
                return Ok(RekeyOutcome::Ready);
            }
            if contact.session.has_pending_active_grant() {
                let mut changed = false;
                if let Some(contact) = inner.contact(peer)
                    && contact.state.greeting_delivery == GREETING_DELIVERY_UNCERTAIN
                {
                    contact.state.greeting_delivery = GREETING_DELIVERY_UNSENT;
                    contact.state.greeting_sent_at = 0;
                    changed = true;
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
        let send_auth_epoch = self.startup.origin_auth_epoch();
        let send_sign_out_gen = self.startup.sign_out_gen();
        let send_res: session::Result<()> = Fetch::client_without_refused_hook(&server)
            .send_initial_v3(outgoing_req)
            .await
            .map(|_| ())
            .map_err(session::Error::from);
        if !self.is_live(vgen) {
            return Ok(RekeyOutcome::Aborted);
        }

        // Phase 4: Re-acquire `self.inner`, validate `is_live(vgen)`, contact existence, exact
        // `conversation_gen`, and matching `active_handshake_id` before updating `greeting_delivery`.
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Ok(RekeyOutcome::Aborted);
        }
        let Some(inner) = guard.as_mut() else {
            return Ok(RekeyOutcome::Aborted);
        };
        if signs_in_here
            && (send_res.is_ok()
                || send_res
                    .as_ref()
                    .is_err_and(|e| e.is_server_refusal() && e.kind() != ErrorKind::SignInRequired))
        {
            self.on_origin_auth_proven_locked(vgen, send_sign_out_gen, inner);
        }
        let Some(contact_cur) = inner.contacts.iter().find(|c| c.peer == *peer) else {
            return Ok(RekeyOutcome::ContactGone);
        };
        if contact_cur.state.conversation_gen != expected_conversation_gen {
            return Ok(RekeyOutcome::ContactGone);
        }
        let matches_session = contact_cur.session.active_handshake_id() == new_session_id.as_ref();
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
                self.check_protocol_error(ProtocolRpcScope::CoreV3, &e);
                if should_require_update_for_rpc(ProtocolRpcScope::CoreV3, &e) {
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
}

impl<V: VaultStore> Inner<V> {
    /// Atomically retire an unreceived (`!is_known_by_peer()`) active session after
    /// `SendInitialV2` returned `StaleVersion` within the delivery-tombstone window (`R8-P1-3`).
    ///
    /// Because `StaleVersion` proves the recipient never received this session's initial or
    /// registered its write token (and `PushV2` enforces auth-before-dedup), any sealed outbox
    /// items belonging strictly to this retired session could never have been accepted by the
    /// relay: clearing `dispatched = false` on those exact items lets `requeue_sealed` re-encrypt
    /// and deliver them on the replacement session instead of dropping them as `Step::Unknown`.
    pub(in crate::engine) async fn retire_unreceived_session_on_stale_version(
        &mut self,
        peer: &AccountId,
        expected_session_id: Option<&[u8]>,
    ) -> Result<bool, String> {
        let Some(contact) = self.contact(peer) else {
            return Ok(false);
        };
        if contact.session.needs_new_session() || contact.session.is_known_by_peer() {
            return Ok(false);
        }
        let active_id = contact.session.active_handshake_id().copied();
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
}
