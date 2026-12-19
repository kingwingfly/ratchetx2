//! FIFO inbound call-signal queue dispatch, sequential control decryption, and routing.

use super::*;

impl<V: VaultStore> Engine<V> {
    /// Enqueue validated incoming `CallSignal`s delivered via `mailbox.v3` (live or deferred
    /// replay) together with decrypting session provenance, draining them strictly in FIFO order.
    pub(in crate::engine) fn dispatch_received_mailbox_call_signals(
        &self,
        signals: Vec<ReceivedMailboxCallSignal>,
    ) {
        if signals.is_empty() || self.shutting_down.get() || crate::glue::lock_released() {
            return;
        }
        if !self.call.enqueue_mailbox_signals(signals) {
            return;
        }
        self.schedule_signal_drain();
    }

    /// Enqueue validated active-session incoming `CallSignal`s (convenience helper for native tests).
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(in crate::engine) fn dispatch_received_call_signals(
        &self,
        signals: Vec<(AccountId, CallSignal)>,
    ) {
        let cgens: Vec<u64> = {
            let guard = self.inner.try_lock();
            signals
                .iter()
                .map(|(peer, _)| {
                    guard
                        .as_ref()
                        .and_then(|g| g.as_ref())
                        .and_then(|inner| {
                            inner
                                .contacts
                                .iter()
                                .find(|c| c.peer == *peer)
                                .map(|c| c.state.conversation_gen)
                        })
                        .unwrap_or(0)
                })
                .collect()
        };
        self.dispatch_received_mailbox_call_signals(
            signals
                .into_iter()
                .zip(cgens)
                .map(
                    |((peer, signal), conversation_gen)| ReceivedMailboxCallSignal {
                        peer,
                        conversation_gen,
                        signal,
                        earlier_session: false,
                        handshake_id: None,
                    },
                )
                .collect(),
        );
    }

    /// Enqueue a raw encrypted binary frame received over the ordered in-call `RTCDataChannel`
    /// into the same FIFO queue so `ks.decrypt_control` executes sequentially after any prior
    /// `CallRekeyAnswer(N)` advances the key epoch.
    pub(in crate::engine) fn dispatch_received_control_frame(
        &self,
        seq: u64,
        peer: AccountId,
        bytes: Vec<u8>,
    ) {
        if bytes.is_empty() || self.shutting_down.get() || crate::glue::lock_released() {
            return;
        }
        if !self.call.enqueue_control_frame(seq, peer, bytes) {
            return;
        }
        self.schedule_signal_drain();
    }

    pub(super) fn schedule_signal_drain(&self) {
        let vgen = self.vault_gen();
        #[cfg(any(target_arch = "wasm32", not(test)))]
        {
            if let Some(engine) = self.handle.upgrade() {
                spawn_local(async move {
                    engine.drain_incoming_call_signals(vgen).await;
                });
            } else {
                self.call.finish_draining_signals();
            }
        }
        #[cfg(all(test, not(target_arch = "wasm32")))]
        {
            let _ = vgen;
            self.call.finish_draining_signals();
        }
    }

    #[must_use]
    pub(super) fn enqueue_call_side_effect(&self, effect: CallSideEffect) -> bool {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return false;
        }
        match self.call.enqueue_side_effect(effect) {
            crate::call::manager::SideEffectEnqueueResult::Enqueued { start_drain }
            | crate::call::manager::SideEffectEnqueueResult::Coalesced { start_drain } => {
                if start_drain {
                    self.schedule_side_effect_drain();
                }
                true
            }
            crate::call::manager::SideEffectEnqueueResult::QueueFull => false,
        }
    }

    pub(super) fn schedule_side_effect_drain(&self) {
        #[cfg(any(target_arch = "wasm32", not(test)))]
        {
            if let Some(engine) = self.handle.upgrade() {
                spawn_local(async move {
                    engine.drain_call_side_effects().await;
                });
            } else {
                self.call.finish_draining_side_effects();
            }
        }
        #[cfg(all(test, not(target_arch = "wasm32")))]
        {
            self.call.finish_draining_side_effects();
        }
    }

    /// Execute queued non-blocking call side effects (`CallRinging`, `CallReject(Busy/Unsupported)`,
    /// and stale/busy call logs) independently of the inbound signal drain loop (`P2-1`).
    pub(in crate::engine) async fn drain_call_side_effects(&self) {
        let _guard = scopeguard::guard((), |()| {
            self.call.finish_draining_side_effects();
        });
        while let Some(effect) = self.call.pop_side_effect() {
            match effect {
                CallSideEffect::SendRinging {
                    vgen,
                    conversation_gen,
                    seq,
                    peer,
                    call_id,
                    video,
                } => {
                    if !self.is_live(vgen) || !self.call.is_incoming_seq(seq) {
                        continue;
                    }
                    let ringing = CallSignal {
                        call_id: call_id.to_vec(),
                        sent_at_ms: now(),
                        payload: Some(CallPayload::Ringing(CallRinging { video })),
                    };
                    let _ = self
                        .push_call_signal_bound(
                            vgen,
                            peer,
                            Some(conversation_gen),
                            ringing,
                            false,
                            None,
                        )
                        .await;
                }
                CallSideEffect::SendRejectAndLog {
                    vgen,
                    conversation_gen,
                    peer,
                    call_id,
                    reason,
                    video,
                    outcome,
                    at_ms,
                } => {
                    if !self.is_live(vgen) {
                        continue;
                    }
                    // Persist local call history independently before best-effort reject push (`P2-14`).
                    self.record_call_log_bound(
                        vgen,
                        Some(conversation_gen),
                        peer,
                        CallLogEntry {
                            video,
                            outgoing: false,
                            outcome: outcome.into(),
                            duration_secs: None,
                        },
                        at_ms,
                    )
                    .await;
                    let _ = self
                        .send_reject_signal_bound(
                            vgen,
                            Some(conversation_gen),
                            peer,
                            call_id,
                            reason,
                        )
                        .await;
                }
                CallSideEffect::RecordLog {
                    vgen,
                    conversation_gen,
                    peer,
                    video,
                    outgoing,
                    outcome,
                    duration_secs,
                    at_ms,
                } => {
                    if !self.is_live(vgen) {
                        continue;
                    }
                    self.record_call_log_bound(
                        vgen,
                        Some(conversation_gen),
                        peer,
                        CallLogEntry {
                            video,
                            outgoing,
                            outcome: outcome.into(),
                            duration_secs,
                        },
                        at_ms,
                    )
                    .await;
                }
                CallSideEffect::SendRenegotiateAnswer {
                    vgen,
                    conversation_gen,
                    seq,
                    peer,
                    signal,
                    force_mailbox,
                    run_followup_after,
                } => {
                    if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                        continue;
                    }
                    let send_res = if force_mailbox {
                        match self
                            .push_call_signal_bound(
                                vgen,
                                peer,
                                Some(conversation_gen),
                                signal.clone(),
                                false,
                                None,
                            )
                            .await
                        {
                            Ok(()) => Ok(()),
                            Err(first_err) => {
                                self.log_if_live(
                                    vgen,
                                    format!(
                                        "call renegotiation answer push failed ({first_err}); retrying once"
                                    ),
                                );
                                if self.is_live(vgen) && self.call.is_active_seq(seq) {
                                    self.push_call_signal_bound(
                                        vgen,
                                        peer,
                                        Some(conversation_gen),
                                        signal,
                                        false,
                                        None,
                                    )
                                    .await
                                } else {
                                    Ok(())
                                }
                            }
                        }
                    } else {
                        match self.send_in_call_signal(peer, signal.clone()).await {
                            Ok(()) => Ok(()),
                            Err(first_err) => {
                                self.log_if_live(
                                    vgen,
                                    format!(
                                        "call renegotiation answer send failed ({first_err}); retrying once via mailbox"
                                    ),
                                );
                                if self.is_live(vgen) && self.call.is_active_seq(seq) {
                                    self.push_call_signal_bound(
                                        vgen,
                                        peer,
                                        Some(conversation_gen),
                                        signal,
                                        false,
                                        None,
                                    )
                                    .await
                                } else {
                                    Ok(())
                                }
                            }
                        }
                    };
                    if let Err(err) = send_res {
                        self.log_if_live(
                            vgen,
                            format!("call renegotiation answer retry failed: {err}"),
                        );
                    }
                    if run_followup_after && self.is_live(vgen) && self.call.is_active_seq(seq) {
                        let bridge = self
                            .call
                            .inner
                            .borrow()
                            .active
                            .as_ref()
                            .filter(|a| a.seq == seq)
                            .and_then(|a| a.bridge.clone());
                        if let Some(bridge) = bridge {
                            self.drain_pending_renegotiation_if_stable_inner(
                                vgen,
                                seq,
                                &bridge,
                                force_mailbox,
                                false,
                            )
                            .await;
                        }
                    }
                }
                CallSideEffect::SendResponderRekeyAnswer {
                    vgen,
                    conversation_gen,
                    seq,
                    peer,
                    epoch,
                    answer_payload,
                    signal,
                } => {
                    self.execute_responder_rekey_mailbox_fallback(
                        vgen,
                        conversation_gen,
                        seq,
                        peer,
                        epoch,
                        answer_payload,
                        signal,
                    )
                    .await;
                }
                CallSideEffect::ReplayResponderRekeyAnswer {
                    vgen,
                    conversation_gen,
                    seq,
                    peer,
                    epoch,
                    signal,
                } => {
                    // Round 8f M5: Execute duplicate-offer mailbox replay asynchronously outside
                    // the inbound signal drain loop, cancellable immediately on call teardown.
                    let cancel = {
                        let state = self.call.inner.borrow();
                        state
                            .active
                            .as_ref()
                            .filter(|a| a.seq == seq && a.epoch == epoch)
                            .map(|a| a.coord.cancel.clone())
                    };
                    let Some(cancel) = cancel else {
                        continue;
                    };
                    match self
                        .push_call_signal_bound_with_options(
                            vgen,
                            peer,
                            Some(conversation_gen),
                            signal,
                            false,
                            None,
                            Some((seq, false)),
                            Some(&cancel),
                        )
                        .await
                    {
                        Ok(()) => {
                            self.finish_responder_mailbox_rekey_delivery(
                                vgen,
                                conversation_gen,
                                seq,
                                peer,
                                epoch,
                            )
                            .await;
                        }
                        Err(err) => {
                            if !cancel.is_cancelled()
                                && self.is_live(vgen)
                                && self.call.is_active_seq(seq)
                            {
                                self.log_if_live(
                                    vgen,
                                    format!("failed to replay mid-call rekey answer: {err}"),
                                );
                            }
                        }
                    }
                }
                CallSideEffect::FlushQueuedControlMailbox {
                    vgen,
                    conversation_gen,
                    seq,
                    peer,
                    signals,
                } => {
                    for sig in signals {
                        if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                            break;
                        }
                        // Round 8f M1: Revalidate negotiation ownership right before mailbox
                        // dispatch so a rolled-back or timed-out offer can never be transmitted.
                        let still_valid =
                            self.call.inner.borrow().active.as_ref().is_some_and(|a| {
                                a.seq == seq && a.is_queued_signal_still_valid(&sig)
                            });
                        if !still_valid {
                            continue;
                        }
                        if let Some(CallPayload::Renegotiate(ref r)) = sig.payload
                            && !r.is_answer
                            && let Some(og) = r.offer_gen
                        {
                            let timeout = self.make_negotiation_timeout(vgen, seq, og);
                            if let Some(active) =
                                self.call.inner.borrow_mut().active.as_mut().filter(|a| {
                                    a.seq == seq && a.coord.negotiation_owner_gen == Some(og)
                                })
                            {
                                active.coord.negotiation_timeout = Some(timeout);
                            }
                        }
                        if let Err(err) = self
                            .push_call_signal_bound_with_options(
                                vgen,
                                peer,
                                Some(conversation_gen),
                                sig,
                                false,
                                None,
                                Some((seq, false)),
                                None,
                            )
                            .await
                        {
                            self.log_if_live(
                                vgen,
                                format!("queued call control fallback push failed: {err}"),
                            );
                        }
                    }
                }
            }
        }
    }

    /// Sequentially process all queued incoming call signaling messages and encrypted in-call
    /// DataChannel control frames in arrival order.
    pub(in crate::engine) async fn drain_incoming_call_signals(&self, vgen: u64) {
        let _guard = scopeguard::guard((), |()| {
            self.call.finish_draining_signals();
        });
        loop {
            if !self.is_live(vgen) {
                break;
            }
            let Some(item) = self.call.pop_inbound() else {
                break;
            };
            match item {
                InboundCallItem::MailboxSignal {
                    peer,
                    conversation_gen,
                    signal,
                    earlier_session,
                    handshake_id,
                } => {
                    self.handle_call_signal_inner(
                        vgen,
                        Some(conversation_gen),
                        peer,
                        signal,
                        true,
                        earlier_session,
                        handshake_id,
                    )
                    .await;
                }
                InboundCallItem::ControlFrame { seq, peer, bytes } => {
                    let frame_epoch = (bytes.len() >= 5)
                        .then(|| u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]));
                    let decoded = {
                        let mut state = self.call.inner.borrow_mut();
                        state
                            .active
                            .as_mut()
                            .filter(|a| a.seq == seq && a.peer == peer)
                            .and_then(|active| {
                                let ks = active.key_session.as_mut()?;
                                let plain = Zeroizing::new(ks.decrypt_control(&bytes).ok()?);
                                let sig = CallSignal::from_bytes(&plain).ok()?;
                                if sig.call_id_bytes().ok() != Some(active.call_id) {
                                    return None;
                                }
                                // P1-4 + P2 #4: Once an authenticated DataChannel control frame
                                // proves the peer has advanced to epoch >= `needed`, clear the
                                // mailbox-only preference AND signal completion of any pending or
                                // retrying responder rekey delivery so stale retries cannot tear
                                // down a synchronized call.
                                if let (Some(needed), Some(ep)) =
                                    (active.coord.prefer_mailbox_until_peer_epoch, frame_epoch)
                                    && ep >= needed
                                {
                                    active.coord.prefer_mailbox_until_peer_epoch = None;
                                }
                                let confirmed_responder_epoch = frame_epoch.filter(|&ep| {
                                    active
                                        .coord
                                        .responder_rekey_pending_delivery_epoch
                                        .is_some_and(|e| ep >= e)
                                        || active
                                            .coord
                                            .responder_rekey_retry_epoch
                                            .is_some_and(|e| ep >= e)
                                });
                                Some((
                                    active.peer,
                                    active.conversation_gen,
                                    sig,
                                    confirmed_responder_epoch,
                                ))
                            })
                    };
                    if let Some((peer, conversation_gen, sig, confirmed_responder_epoch)) = decoded
                    {
                        if let Some(ep) = confirmed_responder_epoch {
                            self.complete_responder_rekey_from_peer_epoch_confirmation(
                                vgen, seq, peer, ep,
                            )
                            .await;
                        }
                        self.handle_call_signal_inner(
                            vgen,
                            Some(conversation_gen),
                            peer,
                            sig,
                            false,
                            false,
                            None,
                        )
                        .await;
                    }
                }
                InboundCallItem::ControlOverflow { seq, peer } => {
                    self.log_if_live(
                        vgen,
                        format!(
                            "call control channel overflowed for {}; tearing down active call to avoid epoch desync",
                            crate::util::short(&peer)
                        ),
                    );
                    self.fail_active_call(
                        vgen,
                        seq,
                        CallEndReason::Failed,
                        Some(
                            "Call control channel overflowed; ended call to keep encryption in sync."
                                .to_string(),
                        ),
                    )
                    .await;
                }
            }
        }
        #[cfg(all(test, not(target_arch = "wasm32")))]
        {
            let defer = self.call.inner.borrow().defer_side_effects_in_tests;
            if !defer {
                self.drain_call_side_effects().await;
            }
        }
    }

    /// Process a single validated incoming [`CallSignal`] from `peer` (defaults to `mailbox.v3`
    /// origin for direct native test dispatch).
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(in crate::engine) async fn handle_call_signal(
        &self,
        vgen: u64,
        peer: AccountId,
        signal: CallSignal,
    ) {
        self.handle_call_signal_inner(vgen, None, peer, signal, true, false, None)
            .await;
        if !self.call.inner.borrow().defer_side_effects_in_tests {
            self.drain_call_side_effects().await;
        }
    }

    /// Process a single validated incoming [`CallSignal`] from `peer`, preserving whether it was
    /// delivered over `mailbox.v3` (`via_mailbox == true`) or the in-call `RTCDataChannel`
    /// (`via_mailbox == false`).
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(in crate::engine) async fn handle_call_signal_with_origin(
        &self,
        vgen: u64,
        peer: AccountId,
        signal: CallSignal,
        via_mailbox: bool,
    ) {
        self.handle_call_signal_inner(vgen, None, peer, signal, via_mailbox, false, None)
            .await;
        if !self.call.inner.borrow().defer_side_effects_in_tests {
            self.drain_call_side_effects().await;
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn handle_call_signal_inner(
        &self,
        vgen: u64,
        conversation_gen: Option<u64>,
        peer: AccountId,
        mut signal: CallSignal,
        via_mailbox: bool,
        earlier_session: bool,
        decrypted_handshake_id: Option<[u8; session::HANDSHAKE_ID_LENGTH]>,
    ) {
        if !self.is_live(vgen) || signal.validate().is_err() {
            return;
        }
        let Ok(call_id) = signal.call_id_bytes() else {
            return;
        };
        let sent_at_ms = signal.sent_at_ms;
        let Some(payload) = signal.payload.take() else {
            return;
        };
        match payload {
            CallPayload::Offer(offer) => {
                self.handle_incoming_offer(
                    vgen,
                    conversation_gen,
                    peer,
                    call_id,
                    sent_at_ms,
                    offer,
                    earlier_session,
                    decrypted_handshake_id,
                )
                .await;
            }
            CallPayload::Ringing(_) => {
                let updated = {
                    let mut state = self.call.inner.borrow_mut();
                    if let Some(active) = state.active.as_mut()
                        && active.peer == peer
                        && active.call_id == call_id
                        && conversation_gen.is_none_or(|cgen| active.conversation_gen == cgen)
                        && active.phase == CallPhase::Calling
                    {
                        active.phase = CallPhase::Ringing;
                        true
                    } else {
                        false
                    }
                };
                if updated {
                    self.call.sync_active_ui(&self.ui);
                }
            }
            CallPayload::Answer(answer) => {
                self.handle_incoming_answer(vgen, conversation_gen, peer, call_id, answer)
                    .await;
            }
            CallPayload::Ice(ice) => {
                self.handle_incoming_ice(vgen, conversation_gen, peer, call_id, ice)
                    .await;
            }
            CallPayload::Reject(reject) => {
                let reason =
                    CallEndReason::try_from(reject.reason).unwrap_or(CallEndReason::Unspecified);
                self.handle_remote_end(vgen, conversation_gen, peer, call_id, reason, true)
                    .await;
            }
            CallPayload::Hangup(hangup) => {
                let reason =
                    CallEndReason::try_from(hangup.reason).unwrap_or(CallEndReason::Normal);
                self.handle_remote_end(vgen, conversation_gen, peer, call_id, reason, false)
                    .await;
            }
            CallPayload::MediaState(media) => {
                let updated = {
                    let mut state = self.call.inner.borrow_mut();
                    if let Some(active) = state.active.as_mut()
                        && active.peer == peer
                        && active.call_id == call_id
                        && conversation_gen.is_none_or(|cgen| active.conversation_gen == cgen)
                    {
                        active.remote_audio_muted = media.audio_muted;
                        active.remote_video_enabled = media.video_enabled;
                        active.remote_screen_sharing = media.screen_sharing;
                        true
                    } else {
                        false
                    }
                };
                if updated {
                    self.call.sync_active_ui(&self.ui);
                }
            }
            CallPayload::Renegotiate(reneg) => {
                self.handle_incoming_renegotiate(
                    vgen,
                    conversation_gen,
                    peer,
                    call_id,
                    reneg,
                    via_mailbox,
                )
                .await;
            }
            CallPayload::RekeyOffer(rekey) => {
                self.handle_incoming_rekey_offer(vgen, conversation_gen, peer, call_id, rekey)
                    .await;
            }
            CallPayload::RekeyAnswer(rekey) => {
                self.handle_incoming_rekey_answer(vgen, conversation_gen, peer, call_id, rekey)
                    .await;
            }
        }
    }
}
