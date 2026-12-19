//! Mailbox and DataChannel call signaling transport and outbound delivery helpers.

use super::*;

impl<V: VaultStore> Engine<V> {
    /// Transmit an ephemeral [`CallSignal`] to `peer` over `mailbox.v3` (`PushV3`) sealed under
    /// `peer`'s Pure-PQC double-ratchet session without creating any `HistoryEntry` or bumping
    /// unread counts or Lamport clocks.
    #[allow(dead_code)] // Public signaling façade retained alongside bound internal helpers (`P1-3`).
    pub async fn push_call_signal(
        &self,
        peer: AccountId,
        signal: CallSignal,
    ) -> Result<(), String> {
        self.push_call_signal_bound(self.vault_gen(), peer, None, signal, true, None)
            .await
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(in crate::engine) async fn push_call_signal_inner(
        &self,
        peer: AccountId,
        signal: CallSignal,
        prompt_sign_in: bool,
        expected_handshake_id: Option<[u8; session::HANDSHAKE_ID_LENGTH]>,
    ) -> Result<(), String> {
        self.push_call_signal_bound(
            self.vault_gen(),
            peer,
            None,
            signal,
            prompt_sign_in,
            expected_handshake_id,
        )
        .await
    }

    /// Transmit an ephemeral [`CallSignal`] bound to `(vgen, expected_conversation_gen)` so a
    /// delayed sender waiting on `peer_flush_lock` can NEVER seal or push a signal into a
    /// deleted-and-recreated conversation (`P1-3`) or across vault teardown (`P3-2`).
    pub(in crate::engine) async fn push_call_signal_bound(
        &self,
        vgen: u64,
        peer: AccountId,
        expected_conversation_gen: Option<u64>,
        signal: CallSignal,
        prompt_sign_in: bool,
        expected_handshake_id: Option<[u8; session::HANDSHAKE_ID_LENGTH]>,
    ) -> Result<(), String> {
        self.push_call_signal_bound_with_options(
            vgen,
            peer,
            expected_conversation_gen,
            signal,
            prompt_sign_in,
            expected_handshake_id,
            None,
            None,
        )
        .await
    }

    /// Granularly cancellable, sequence-validated variant of [`Self::push_call_signal_bound`]:
    /// - `P1 #1`: Allows cooperative cancellation while waiting for `peer_flush_lock` and during
    ///   external HTTP `PushV3` I/O, while NEVER cancelling mid-`with_contact_tx` / `inner.save()`
    ///   so an ordinary hangup can never drop an in-progress IndexedDB transaction or invalidate
    ///   the vault.
    /// - `P2 #5`: When `dispatch_gate = Some((seq, mark_dispatching))`, revalidates `seq` after
    ///   acquiring locks (before encrypting/saving) and immediately before HTTP transport handoff,
    ///   transitioning `OfferDeliveryState::Dispatching` ONLY at that handoff.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::engine) async fn push_call_signal_bound_with_options(
        &self,
        vgen: u64,
        peer: AccountId,
        expected_conversation_gen: Option<u64>,
        signal: CallSignal,
        prompt_sign_in: bool,
        expected_handshake_id: Option<[u8; session::HANDSHAKE_ID_LENGTH]>,
        dispatch_gate: Option<(u64, bool)>,
        cancel: Option<&CancelSignal>,
    ) -> Result<(), String> {
        signal.validate().map_err(|e| describe(&e))?;
        // Round 8f P1-3 + P2-10: Revalidate negotiation ownership for outbound renegotiation
        // offers (and current epoch for responder rekey answers) BEFORE lock acquisition, AFTER
        // `peer_flush_lock` & `Engine::inner`, and IMMEDIATELY before HTTP handoff so rolled-back
        // offers or stale rekey retries can never reach mailbox transport.
        let expected_offer_gen = match &signal.payload {
            Some(CallPayload::Renegotiate(r)) if !r.is_answer => r.offer_gen,
            _ => None,
        };
        let expected_rekey_answer_epoch = match &signal.payload {
            Some(CallPayload::RekeyAnswer(ans)) => Some(ans.epoch),
            _ => None,
        };
        let seq_still_live = || {
            if !self.is_live(vgen)
                || dispatch_gate.is_some_and(|(seq, _)| !self.call.is_active_seq(seq))
                || cancel.is_some_and(CancelSignal::is_cancelled)
            {
                return false;
            }
            if expected_offer_gen.is_some() || expected_rekey_answer_epoch.is_some() {
                let state = self.call.inner.borrow();
                let Some(active) = state.active.as_ref() else {
                    return false;
                };
                if dispatch_gate.is_some_and(|(seq, _)| active.seq != seq)
                    || active.peer != peer
                    || active.call_id.as_slice() != signal.call_id.as_slice()
                {
                    return false;
                }
                if let Some(og) = expected_offer_gen
                    && active.coord.negotiation_owner_gen != Some(og)
                {
                    return false;
                }
                if let Some(ans_ep) = expected_rekey_answer_epoch
                    && active.epoch != ans_ep
                    && active.coord.responder_rekey_pending_delivery_epoch != Some(ans_ep)
                    && active.coord.responder_rekey_retry_epoch != Some(ans_ep)
                {
                    return false;
                }
            }
            true
        };
        if !seq_still_live() {
            return Err("Call ended before signaling.".into());
        }

        // Lock DAG: Rank 1 (`peer_flush_lock`) -> Rank 5 (`Engine::inner`), drop `Engine::inner`
        // BEFORE awaiting `PushV3`. Waiting for `peer_flush_lock` is safely cancellable before
        // any state mutation begins (`P1 #1`).
        let peer_lock = self.queue.peer_flush_lock(&peer);
        let _peer_guard = if let Some(sig) = cancel {
            let Some(g) = race_cancel(sig, peer_lock.lock()).await else {
                return Err("Call ended before signaling.".into());
            };
            g
        } else {
            peer_lock.lock().await
        };
        if !seq_still_live() {
            return Err("Call ended before signaling.".into());
        }

        // Once we enter `with_contact_tx`, NEVER wrap encryption + `inner.save()` in `race_cancel`:
        // the ratchet + IndexedDB commit must complete atomically (`P1 #1`).
        let (server, signs_in_here, push_req) = {
            let mut guard = self.lock_inner().await;
            if !seq_still_live() {
                return Err("Call ended before signaling.".into());
            }
            let inner = guard.as_mut().ok_or("locked")?;
            let (server, push_req) = inner
                .with_contact_tx(&peer, async |inner| {
                    let server = inner.server.clone();
                    let contact = inner
                        .contact(&peer)
                        .ok_or_else(|| "no such chat".to_string())?;
                    if let Some(expected_cgen) = expected_conversation_gen
                        && contact.state.conversation_gen != expected_cgen
                    {
                        return Err(
                            "Conversation was replaced while sending call signal.".to_string()
                        );
                    }
                    if contact.state.request {
                        return Err("Accept the chat request before calling.".to_string());
                    }
                    if contact.state.provisional {
                        return Err("Chat is still starting; please wait.".to_string());
                    }
                    if contact.session.needs_new_session() {
                        return Err("No active encrypted session with this contact.".to_string());
                    }
                    if contact.is_handshake_in_progress() {
                        return Err(
                            "Waiting for peer handshake confirmation; try again in a moment."
                                .to_string(),
                        );
                    }
                    if contact.session.has_pending_active_grant() {
                        return Err(
                            "Waiting for session write-token registration; try again in a moment."
                                .to_string(),
                        );
                    }
                    if let Some(expected_hid) = expected_handshake_id
                        && contact.session.handshake_id() != Some(expected_hid)
                    {
                        return Err(
                            "Encrypted chat session was replaced while starting the call; \
                             please try again."
                                .to_string(),
                        );
                    }
                    let plaintext = Zeroizing::new(signal.to_content_bytes());
                    let sealed = contact
                        .session
                        .encrypt(&plaintext)
                        .map_err(|e| describe(&e))?;
                    let push_req = sealed.push_v3_request(&peer);
                    inner.save(&[]).await.map_err(|e| describe(&e))?;
                    Ok((server, push_req))
                })
                .await?;
            let signs_in_here = same_server(&server, &origin());
            (server, signs_in_here, push_req)
        };

        // P2 #5 + P3-2: Recheck vault generation, active call sequence, and cancellation RIGHT
        // BEFORE starting external HTTP transport, and enter `OfferDeliveryState::Dispatching`
        // ONLY at this exact transport handoff.
        if !seq_still_live() {
            return Err("Call ended before signaling.".into());
        }
        if let Some((seq, true)) = dispatch_gate {
            let mut state = self.call.inner.borrow_mut();
            let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) else {
                return Err("Call ended before signaling.".into());
            };
            active.set_offer_delivery(OfferDeliveryState::Dispatching);
        }
        let push_sign_out_gen = self.startup.sign_out_gen();
        let client = Fetch::client_without_refused_hook(&server);
        let push_fut = client.push_v3(push_req);
        let res: session::Result<_> = if let Some(sig) = cancel {
            let Some(r) = race_cancel(sig, push_fut).await else {
                return Err("Call ended during signaling.".into());
            };
            r.map_err(session::Error::from)
        } else {
            push_fut.await.map_err(session::Error::from)
        };
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        match res {
            Ok(_) => {
                if signs_in_here {
                    self.on_origin_auth_proven_async(vgen, push_sign_out_gen)
                        .await;
                }
                self.clear_approval_backoff(&peer);
                Ok(())
            }
            Err(e) if e.kind() == ErrorKind::SignInRequired => {
                if prompt_sign_in && signs_in_here {
                    self.ask_sign_in();
                }
                Err("Sign in to the server to place or answer calls.".to_string())
            }
            Err(e) => {
                self.check_protocol_error(ProtocolRpcScope::CoreV3, &e);
                Err(describe(&e))
            }
        }
    }

    pub(super) async fn send_reject_signal_bound(
        &self,
        vgen: u64,
        conversation_gen: Option<u64>,
        peer: AccountId,
        call_id: [u8; CALL_ID_LENGTH],
        reason: CallEndReason,
    ) -> Result<(), String> {
        let signal = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: now(),
            payload: Some(CallPayload::Reject(CallReject {
                reason: reason.into(),
            })),
        };
        self.push_call_signal_bound(vgen, peer, conversation_gen, signal, false, None)
            .await
    }

    /// Send an in-call signal encrypted over the ordered E2EE `RTCDataChannel` when open, falling
    /// back transparently to `mailbox.v3` (`push_call_signal_bound`) otherwise.
    ///
    /// Enforces:
    /// - `P1-3`: Non-terminal signals for a call that is no longer active fail closed instead of
    ///   leaking onto mailbox; mailbox sends stay bound to `(vgen, conversation_gen)`.
    /// - `P1-4`: After responder rekey mailbox fallback, keeps control traffic on mailbox until
    ///   peer epoch confirmation arrives.
    /// - `P2-10`: Coalesces obsolete `MediaState` and returns an explicit overflow error when
    ///   `pending_outbound_control` cannot accept an indispensable control frame.
    /// - `P3-5`: Zeroizes serialized control plaintext buffers.
    pub(in crate::engine) async fn send_in_call_signal(
        &self,
        peer: AccountId,
        signal: CallSignal,
    ) -> Result<(), String> {
        enum SendPlan {
            DcFrame(Rc<CallBridge>, Vec<u8>, Option<u64>),
            Queued,
            Mailbox(Option<u64>),
            Stale,
        }
        let vgen = self.vault_gen();
        let is_hangup = matches!(signal.payload, Some(CallPayload::Hangup(_)));
        let plan = {
            let mut state = self.call.inner.borrow_mut();
            if let Some(active) = state.active.as_mut()
                && active.peer == peer
                && active.call_id.as_slice() == signal.call_id.as_slice()
            {
                let cgen = Some(active.conversation_gen);
                if active.dc_send_gated {
                    if is_hangup {
                        // Never defer a Hangup behind an in-flight rekey gate: the caller is about
                        // to tear down the active call, so deliver immediately over `mailbox.v3`.
                        SendPlan::Mailbox(cgen)
                    } else {
                        active.enqueue_pending_outbound_control(signal.clone())?;
                        SendPlan::Queued
                    }
                } else if active.coord.prefer_mailbox_until_peer_epoch.is_some() {
                    // P1-4: Responder fell back to mailbox for `CallRekeyAnswer(N)`; keep
                    // subsequent outbound control traffic on mailbox until authenticated peer
                    // evidence confirms the peer has advanced to epoch `>= N`.
                    SendPlan::Mailbox(cgen)
                } else if active.control_open
                    && let (Some(bridge), Some(ks)) =
                        (active.bridge.clone(), active.key_session.as_mut())
                {
                    let encoded = Zeroizing::new(signal.to_bytes());
                    match ks.encrypt_control(&encoded) {
                        Ok(frame) => SendPlan::DcFrame(bridge, frame, cgen),
                        Err(_) => SendPlan::Mailbox(cgen),
                    }
                } else {
                    SendPlan::Mailbox(cgen)
                }
            } else if is_hangup {
                SendPlan::Mailbox(None)
            } else {
                SendPlan::Stale
            }
        };
        match plan {
            SendPlan::Queued => Ok(()),
            SendPlan::Stale => Err("Call is no longer active.".to_string()),
            SendPlan::DcFrame(bridge, frame, cgen) => {
                if bridge.send_control_bytes(&frame).is_ok() {
                    Ok(())
                } else {
                    self.push_call_signal_bound(vgen, peer, cgen, signal, true, None)
                        .await
                }
            }
            SendPlan::Mailbox(cgen) => {
                self.push_call_signal_bound(vgen, peer, cgen, signal, true, None)
                    .await
            }
        }
    }

    pub(super) fn spawn_media_state_signal(
        &self,
        peer: AccountId,
        call_id: [u8; CALL_ID_LENGTH],
        audio_muted: bool,
        video_enabled: bool,
        screen_sharing: bool,
    ) {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return;
        }
        let signal = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: now(),
            payload: Some(CallPayload::MediaState(CallMediaState {
                audio_muted,
                video_enabled,
                screen_sharing,
            })),
        };
        // Fast synchronous path: when the ordered E2EE DataChannel is open and ungated (or when
        // `dc_send_gated` buffers control frames during a rekey), deliver/coalesce immediately
        // without spawning an async task or awaiting network I/O (`P2-11`).
        enum SyncResult {
            SentOrQueued,
            NeedsMailbox,
            Stale,
        }
        let sync_res = {
            let mut state = self.call.inner.borrow_mut();
            if let Some(active) = state.active.as_mut()
                && active.peer == peer
                && active.call_id == call_id
            {
                if active.dc_send_gated {
                    let _ = active.enqueue_pending_outbound_control(signal.clone());
                    SyncResult::SentOrQueued
                } else if active.coord.prefer_mailbox_until_peer_epoch.is_none()
                    && active.control_open
                    && let (Some(bridge), Some(ks)) =
                        (active.bridge.as_ref(), active.key_session.as_mut())
                {
                    let encoded = Zeroizing::new(signal.to_bytes());
                    if let Ok(frame) = ks.encrypt_control(&encoded)
                        && bridge.send_control_bytes(&frame).is_ok()
                    {
                        SyncResult::SentOrQueued
                    } else {
                        SyncResult::NeedsMailbox
                    }
                } else {
                    SyncResult::NeedsMailbox
                }
            } else {
                SyncResult::Stale
            }
        };
        if !matches!(sync_res, SyncResult::NeedsMailbox) {
            return;
        }
        #[cfg(any(target_arch = "wasm32", not(test)))]
        {
            let Some(engine) = self.handle.upgrade() else {
                return;
            };
            spawn_local(async move {
                if !engine.is_live(vgen) {
                    return;
                }
                let _ = engine.send_in_call_signal(peer, signal).await;
            });
        }
        #[cfg(all(test, not(target_arch = "wasm32")))]
        {
            let _ = signal;
        }
    }
}
