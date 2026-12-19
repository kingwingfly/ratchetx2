//! Mid-call ML-KEM-1024 rekey initiation, glare resolution, responder answers, and epoch activation.

use super::*;

impl<V: VaultStore> Engine<V> {
    /// Trigger an immediate mid-call `ML-KEM-1024` rekey (`epoch -> epoch + 1`), sending
    /// `CallRekeyOffer` over the encrypted control DataChannel (or `mailbox.v3` fallback).
    /// Returns the target `next_epoch` once the rekey offer has been transmitted; the completion
    /// toast is emitted only once the peer's matching `CallRekeyAnswer` finishes and installs keys.
    pub async fn rekey_call_now(&self) -> Result<u32, String> {
        self.rekey_call_inner(true).await
    }

    pub(super) async fn rekey_call_inner(&self, manual: bool) -> Result<u32, String> {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let (_seq, peer, call_id, next_epoch, ek, offer_nonce) = {
            let mut state = self.call.inner.borrow_mut();
            let active = state
                .active
                .as_mut()
                .ok_or_else(|| "No active call.".to_string())?;
            if active.rekey_in_flight
                || active.dc_send_gated
                || active
                    .coord
                    .responder_rekey_pending_delivery_epoch
                    .is_some()
                || active.coord.responder_rekey_retry_epoch.is_some()
            {
                return Err("A mid-call key rotation is already in progress.".to_string());
            }
            let seq = active.seq;
            let ks = active
                .key_session
                .as_mut()
                .ok_or_else(|| "Call encryption keys are not established yet.".to_string())?;
            let (next_epoch, ek, offer_nonce) = ks.start_rekey().map_err(|e| describe(&e))?;
            active.rekey_in_flight = true;
            active.manual_rekey_notify = manual;
            active.rekey_attempts = 1;
            active.rekey_timeout = Some(self.make_rekey_timeout(vgen, seq, next_epoch));
            (
                seq,
                active.peer,
                active.call_id,
                next_epoch,
                ek,
                offer_nonce,
            )
        };
        self.call.sync_active_ui(&self.ui);

        let signal = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: now(),
            payload: Some(CallPayload::RekeyOffer(CallRekeyOffer {
                epoch: next_epoch,
                kem_encapsulation_key: ek.to_vec(),
                nonce: offer_nonce.to_vec(),
            })),
        };
        if let Err(err) = self.send_in_call_signal(peer, signal).await {
            // Do NOT call `ks.cancel_rekey()`: the server or peer may already have received the
            // offer and committed `next_epoch`. Retain the pending KEM seed so the armed 20s
            // retry timer retransmits the exact same offer idempotently (or fails closed).
            self.log_if_live(
                vgen,
                format!(
                    "mid-call key rotation to epoch {next_epoch} send failed ({err}); retaining pending key for retry"
                ),
            );
            return Err(err);
        }
        Ok(next_epoch)
    }

    pub(super) async fn handle_incoming_rekey_offer(
        &self,
        vgen: u64,
        conversation_gen: Option<u64>,
        peer: AccountId,
        call_id: [u8; CALL_ID_LENGTH],
        rekey: CallRekeyOffer,
    ) {
        enum RekeyOfferPlan {
            ReplayMailbox {
                seq: u64,
                conversation_gen: u64,
                epoch: u32,
                sig: CallSignal,
            },
            Advance {
                seq: u64,
                conversation_gen: u64,
                cancel: CancelSignal,
                bridge: Rc<CallBridge>,
                next_media: session::call::MediaEpochKeys,
                answer_payload: CallRekeyAnswer,
                fallback_signal: Option<CallSignal>,
            },
        }

        let plan = {
            let mut state = self.call.inner.borrow_mut();
            let Some(active) = state.active.as_mut() else {
                return;
            };
            if active.peer != peer
                || active.call_id != call_id
                || conversation_gen.is_some_and(|cgen| active.conversation_gen != cgen)
            {
                return;
            }
            let seq = active.seq;
            let active_cgen = active.conversation_gen;
            let cancel = active.coord.cancel.clone();
            let Some(bridge) = active.bridge.clone() else {
                return;
            };
            let Some(ks) = active.key_session.as_mut() else {
                return;
            };
            // P1-4 + Round 8f M4: A peer initiating epoch `> needed` proves it has already
            // processed our earlier mailbox-delivered `CallRekeyAnswer(needed)`. Retire any
            // earlier responder retry state atomically as well.
            if let Some(needed) = active.coord.prefer_mailbox_until_peer_epoch
                && rekey.epoch > needed
                && rekey.epoch == ks.epoch().saturating_add(1)
            {
                active.coord.prefer_mailbox_until_peer_epoch = None;
            }
            if active
                .coord
                .responder_rekey_retry_epoch
                .is_some_and(|retry_ep| rekey.epoch > retry_ep)
                && rekey.epoch == ks.epoch().saturating_add(1)
            {
                active.coord.clear_responder_rekey_retry_state();
            }
            // Deterministic tie-break for simultaneous rekey glare: call Initiator wins.
            if ks.pending_rekey_epoch() == Some(rekey.epoch) && active.role == CallRole::Initiator {
                return;
            }
            // Idempotent duplicate rekey offer (`rekey.epoch == ks.epoch()`): replay the cached
            // answer over `mailbox.v3` (never over epoch-N DC, which the peer on epoch N-1 cannot
            // decrypt, and without reinstalling an already-installed epoch into the media worker).
            if rekey.epoch > 0 && rekey.epoch == ks.epoch() {
                match ks.respond_rekey(rekey.epoch, &rekey.kem_encapsulation_key, &rekey.nonce) {
                    Ok((ct, answer_nonce, _)) => {
                        let sig = CallSignal {
                            call_id: call_id.to_vec(),
                            sent_at_ms: now(),
                            payload: Some(CallPayload::RekeyAnswer(CallRekeyAnswer {
                                epoch: rekey.epoch,
                                kem_ciphertext: ct.to_vec(),
                                nonce: answer_nonce.to_vec(),
                            })),
                        };
                        Some(RekeyOfferPlan::ReplayMailbox {
                            seq,
                            conversation_gen: active_cgen,
                            epoch: rekey.epoch,
                            sig,
                        })
                    }
                    Err(e) => {
                        self.log_if_live(
                            vgen,
                            format!(
                                "ignored invalid duplicate mid-call rekey offer: {}",
                                describe(&e)
                            ),
                        );
                        None
                    }
                }
            } else {
                let control_open =
                    active.control_open && active.coord.prefer_mailbox_until_peer_epoch.is_none();
                let mut fallback_signal: Option<CallSignal> = None;
                let mut answer_payload: Option<CallRekeyAnswer> = None;
                if control_open {
                    let res = ks.respond_rekey_with_control_reply(
                        rekey.epoch,
                        &rekey.kem_encapsulation_key,
                        &rekey.nonce,
                        |ct, answer_nonce| {
                            let payload = CallRekeyAnswer {
                                epoch: rekey.epoch,
                                kem_ciphertext: ct.to_vec(),
                                nonce: answer_nonce.to_vec(),
                            };
                            let sig = CallSignal {
                                call_id: call_id.to_vec(),
                                sent_at_ms: now(),
                                payload: Some(CallPayload::RekeyAnswer(payload.clone())),
                            };
                            let raw = sig.to_bytes();
                            answer_payload = Some(payload);
                            fallback_signal = Some(sig);
                            raw
                        },
                    );
                    match res {
                        Ok((dc_frame, next_media)) => {
                            let Some(answer_payload) = answer_payload else {
                                return;
                            };
                            // Keep `rekey_in_flight = true`, defer `active.epoch` bump until
                            // `bridge.install_keys` succeeds, and defer consuming
                            // `manual_rekey_notify` until BOTH `install_keys` AND transmitting
                            // `CallRekeyAnswer` succeed.
                            active.rekey_in_flight = true;
                            active.rekey_attempts = 0;
                            active.rekey_timeout = None;
                            active.rekey_send_activate_timeout = None;
                            // P1 #2 + Round 8f M4: Record explicit responder-delivery ownership
                            // for this exact epoch and atomically retire any older epoch's retry
                            // timers/payloads so a delayed earlier retry can never interfere.
                            active.clear_responder_rekey_retry_state();
                            active.coord.responder_rekey_pending_delivery_epoch = Some(rekey.epoch);
                            // Gate outbound epoch-N DC control frames until `dc_frame` (encrypted
                            // under epoch N-1) is sent on the ordered DataChannel.
                            active.dc_send_gated = true;
                            active.pending_rekey_dc_frame = Some(dc_frame);
                            Some(RekeyOfferPlan::Advance {
                                seq,
                                conversation_gen: active_cgen,
                                cancel,
                                bridge,
                                next_media,
                                answer_payload,
                                fallback_signal,
                            })
                        }
                        Err(e) => {
                            self.log_if_live(
                                vgen,
                                format!("ignored invalid mid-call rekey offer: {}", describe(&e)),
                            );
                            None
                        }
                    }
                } else {
                    match ks.respond_rekey(rekey.epoch, &rekey.kem_encapsulation_key, &rekey.nonce)
                    {
                        Ok((ct, answer_nonce, next_media)) => {
                            active.rekey_in_flight = true;
                            active.rekey_attempts = 0;
                            active.rekey_timeout = None;
                            active.rekey_send_activate_timeout = None;
                            active.clear_responder_rekey_retry_state();
                            active.coord.responder_rekey_pending_delivery_epoch = Some(rekey.epoch);
                            // Gate outbound DC sends until `CallRekeyAnswer(N)` is transmitted so a
                            // newly opened DataChannel cannot emit epoch-N frames ahead of it.
                            active.dc_send_gated = true;
                            active.pending_rekey_dc_frame = None;
                            let answer_payload = CallRekeyAnswer {
                                epoch: rekey.epoch,
                                kem_ciphertext: ct.to_vec(),
                                nonce: answer_nonce.to_vec(),
                            };
                            let sig = CallSignal {
                                call_id: call_id.to_vec(),
                                sent_at_ms: now(),
                                payload: Some(CallPayload::RekeyAnswer(answer_payload.clone())),
                            };
                            Some(RekeyOfferPlan::Advance {
                                seq,
                                conversation_gen: active_cgen,
                                cancel,
                                bridge,
                                next_media,
                                answer_payload,
                                fallback_signal: Some(sig),
                            })
                        }
                        Err(e) => {
                            self.log_if_live(
                                vgen,
                                format!("ignored invalid mid-call rekey offer: {}", describe(&e)),
                            );
                            None
                        }
                    }
                }
            }
        };
        let Some(plan) = plan else {
            return;
        };

        let (seq, active_cgen, cancel, bridge, next_media, answer_payload, fallback_signal) =
            match plan {
                RekeyOfferPlan::ReplayMailbox {
                    seq,
                    conversation_gen: active_cgen,
                    epoch,
                    sig,
                } => {
                    // Round 8f M5: Keep the authenticated rekey decision serialized above, and
                    // offload the cached-answer mailbox replay to a prioritized, coalesced,
                    // cancellable side effect so inbound Hangup/ICE/control frames are never
                    // blocked behind mailbox I/O.
                    if !self.enqueue_call_side_effect(CallSideEffect::ReplayResponderRekeyAnswer {
                        vgen,
                        conversation_gen: active_cgen,
                        seq,
                        peer,
                        epoch,
                        signal: sig,
                    }) {
                        self.log_if_live(
                            vgen,
                            format!(
                                "call side-effect queue full; skipped duplicate rekey answer replay for epoch {epoch}"
                            ),
                        );
                    }
                    return;
                }
                RekeyOfferPlan::Advance {
                    seq,
                    conversation_gen: active_cgen,
                    cancel,
                    bridge,
                    next_media,
                    answer_payload,
                    fallback_signal,
                } => (
                    seq,
                    active_cgen,
                    cancel,
                    bridge,
                    next_media,
                    answer_payload,
                    fallback_signal,
                ),
            };

        // P1-2: Keep `MediaEpochKeys` scoped strictly around `install_keys_with_options`, dropping
        // and zeroizing it immediately before any network push awaits.
        // Responder installs epoch-N recv keys immediately while deferring outbound send-key
        // activation until the first epoch-N frame arrives from the Initiator (or the fallback
        // timer fires), eliminating the 1-RTT media drop gap during rekeys.
        let next_epoch = next_media.epoch;
        {
            let install_res = race_cancel(
                &cancel,
                bridge.install_keys_with_options(
                    next_media.epoch,
                    &next_media.send_key,
                    &next_media.send_iv,
                    &next_media.recv_key,
                    &next_media.recv_iv,
                    true,
                ),
            )
            .await;
            drop(next_media);
            let Some(install_res) = install_res else {
                return;
            };
            if let Err(err) = install_res {
                // Keep `dc_send_gated = true` with no pending DC answer frame so
                // `fail_active_call`'s hangup routes over `mailbox.v3` rather than an
                // undecryptable epoch-N DC frame.
                if let Some(active) = self
                    .call
                    .inner
                    .borrow_mut()
                    .active
                    .as_mut()
                    .filter(|a| a.seq == seq)
                {
                    active.rekey_in_flight = false;
                    active.manual_rekey_notify = false;
                    active.pending_rekey_dc_frame = None;
                    active.pending_outbound_control.clear();
                    if active.coord.responder_rekey_pending_delivery_epoch == Some(next_epoch) {
                        active.coord.responder_rekey_pending_delivery_epoch = None;
                    }
                }
                self.fail_active_call(vgen, seq, CallEndReason::Failed, Some(err))
                    .await;
                return;
            }
        }
        if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
            return;
        }

        let dc_frame = {
            let mut state = self.call.inner.borrow_mut();
            let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) else {
                return;
            };
            active.epoch = next_epoch;
            active.pending_rekey_dc_frame.take()
        };
        let sent_over_dc = dc_frame
            .as_ref()
            .is_some_and(|frame| bridge.send_control_bytes(frame).is_ok());
        if sent_over_dc {
            self.arm_rekey_send_activate_timeout(vgen, seq, next_epoch);
            // `dc_frame` (epoch N-1) is now queued on the ordered DataChannel. Release the gate,
            // finalize responder delivery, consume any pending manual-rekey toast, and
            // synchronously flush any epoch-N control signals buffered during `install_keys`.
            let (notify_manual, queued_frames, offer_gens_to_rearm) = {
                let mut state = self.call.inner.borrow_mut();
                if let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) {
                    active.dc_send_gated = false;
                    if active.coord.responder_rekey_pending_delivery_epoch == Some(next_epoch) {
                        active.coord.responder_rekey_pending_delivery_epoch = None;
                    }
                    if active
                        .key_session
                        .as_ref()
                        .is_none_or(|ks| ks.pending_rekey_epoch().is_none())
                    {
                        active.rekey_in_flight = false;
                    }
                    active.coord.prefer_mailbox_until_peer_epoch = None;
                    active.clear_responder_rekey_retry_state();
                    let notify = std::mem::take(&mut active.manual_rekey_notify);
                    let pending = std::mem::take(&mut active.pending_outbound_control);
                    let mut offer_gens_to_rearm = Vec::new();
                    let frames: Vec<(Option<Vec<u8>>, CallSignal)> = pending
                        .into_iter()
                        // Round 8f M1: Drop any queued renegotiation offer whose generation was
                        // already rolled back, timed out, or superseded while gated behind rekey.
                        .filter(|sig| active.coord.is_queued_signal_still_valid(sig))
                        .map(|sig| {
                            if let Some(CallPayload::Renegotiate(ref r)) = sig.payload
                                && !r.is_answer
                                && let Some(og) = r.offer_gen
                            {
                                offer_gens_to_rearm.push(og);
                            }
                            let frame = if active.control_open {
                                let encoded = Zeroizing::new(sig.to_bytes());
                                active
                                    .key_session
                                    .as_mut()
                                    .and_then(|ks| ks.encrypt_control(&encoded).ok())
                            } else {
                                None
                            };
                            (frame, sig)
                        })
                        .collect();
                    (notify, frames, offer_gens_to_rearm)
                } else {
                    (false, Vec::new(), Vec::new())
                }
            };
            for og in offer_gens_to_rearm {
                let timeout = self.make_negotiation_timeout(vgen, seq, og);
                if let Some(active) = self
                    .call
                    .inner
                    .borrow_mut()
                    .active
                    .as_mut()
                    .filter(|a| a.seq == seq && a.coord.negotiation_owner_gen == Some(og))
                {
                    active.coord.negotiation_timeout = Some(timeout);
                }
            }
            self.call.sync_active_ui(&self.ui);
            if notify_manual {
                self.notify_if_live(
                    vgen,
                    format!("Rotated ML-KEM-1024 call keys to epoch #{next_epoch}."),
                );
            }
            let mut mailbox_fallbacks = Vec::new();
            for (frame, sig) in queued_frames {
                let ok = frame
                    .as_ref()
                    .is_some_and(|f| bridge.send_control_bytes(f).is_ok());
                if !ok {
                    mailbox_fallbacks.push(sig);
                }
            }
            // P2 #14: Offload any mailbox-fallback queued control flushes to the decoupled
            // side-effect queue so a stalled network push never blocks a queued Hangup.
            // P2 #14 + Round 8f P2-11: Offload any mailbox-fallback queued control flushes to the
            // decoupled side-effect queue; if saturated, push directly so controls are never lost.
            if !mailbox_fallbacks.is_empty()
                && !self.enqueue_call_side_effect(CallSideEffect::FlushQueuedControlMailbox {
                    vgen,
                    conversation_gen: active_cgen,
                    seq,
                    peer,
                    signals: mailbox_fallbacks.clone(),
                })
            {
                for sig in mailbox_fallbacks {
                    if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                        break;
                    }
                    let _ = self
                        .push_call_signal_bound_with_options(
                            vgen,
                            peer,
                            Some(active_cgen),
                            sig,
                            false,
                            None,
                            Some((seq, false)),
                            None,
                        )
                        .await;
                }
            }
        } else if let Some(sig) = fallback_signal {
            // P2 #14 + Round 8f M3: Keep `dc_send_gated = true`, `rekey_in_flight = true`, and
            // `responder_rekey_pending_delivery_epoch = Some(next_epoch)` armed, arm an epoch-bound
            // delivery watchdog BEFORE enqueueing the side effect, and fall back immediately to
            // bounded retry if the critical side-effect queue is ever saturated.
            let watchdog = self.make_responder_rekey_retry_timeout(vgen, seq, next_epoch);
            {
                let mut state = self.call.inner.borrow_mut();
                if let Some(active) = state.active.as_mut().filter(|a| {
                    a.seq == seq
                        && a.coord.responder_rekey_pending_delivery_epoch == Some(next_epoch)
                }) {
                    active.coord.responder_rekey_retry_epoch = Some(next_epoch);
                    active.coord.responder_rekey_retry_attempts = 0;
                    active.coord.responder_rekey_retry_answer = Some(answer_payload.clone());
                    active.coord.responder_rekey_retry_timeout = Some(watchdog);
                }
            }
            self.call.sync_active_ui(&self.ui);
            let enqueued =
                self.enqueue_call_side_effect(CallSideEffect::SendResponderRekeyAnswer {
                    vgen,
                    conversation_gen: active_cgen,
                    seq,
                    peer,
                    epoch: next_epoch,
                    answer_payload: answer_payload.clone(),
                    signal: sig,
                });
            if !enqueued {
                self.log_if_live(
                    vgen,
                    format!(
                        "side-effect queue full for responder rekey epoch {next_epoch}; arming direct retry fallback"
                    ),
                );
                self.arm_responder_rekey_retry_state(vgen, seq, next_epoch, answer_payload);
            }
        } else {
            self.arm_responder_rekey_retry_state(vgen, seq, next_epoch, answer_payload);
        }
    }

    pub(super) fn arm_responder_rekey_retry_state(
        &self,
        vgen: u64,
        seq: u64,
        epoch: u32,
        answer_payload: CallRekeyAnswer,
    ) {
        let retry_timer = self.make_responder_rekey_retry_timeout(vgen, seq, epoch);
        {
            let mut state = self.call.inner.borrow_mut();
            if let Some(active) = state.active.as_mut().filter(|a| {
                a.seq == seq
                    && (a.coord.responder_rekey_pending_delivery_epoch == Some(epoch)
                        || a.coord.responder_rekey_retry_epoch == Some(epoch))
            }) {
                active.rekey_in_flight = true;
                active.dc_send_gated = true;
                active.coord.prefer_mailbox_until_peer_epoch = Some(epoch);
                active.coord.responder_rekey_pending_delivery_epoch = Some(epoch);
                active.coord.responder_rekey_retry_epoch = Some(epoch);
                // Round 8f P2-10: Never regress retry attempt counter backward on a late failure.
                active.coord.responder_rekey_retry_attempts =
                    active.coord.responder_rekey_retry_attempts.max(1);
                active.coord.responder_rekey_retry_answer = Some(answer_payload);
                active.coord.responder_rekey_retry_timeout = Some(retry_timer);
            }
        }
        self.call.sync_active_ui(&self.ui);
    }

    /// Execute the decoupled mailbox fallback push for a responder's `CallRekeyAnswer(epoch)`
    /// (`P2 #14`), transitioning either into `prefer_mailbox_until_peer_epoch` or bounded retry.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn execute_responder_rekey_mailbox_fallback(
        &self,
        vgen: u64,
        active_cgen: u64,
        seq: u64,
        peer: AccountId,
        epoch: u32,
        answer_payload: CallRekeyAnswer,
        sig: CallSignal,
    ) {
        // Round 8f P2-10: Claim single-flight delivery ownership `(epoch, attempt_id)` so a
        // watchdog timer cannot overlap an in-flight push for the same epoch.
        let claim = {
            let mut state = self.call.inner.borrow_mut();
            state
                .active
                .as_mut()
                .filter(|a| {
                    a.seq == seq
                        && a.coord.responder_rekey_pending_delivery_epoch == Some(epoch)
                        && a.coord
                            .responder_rekey_delivery_in_flight
                            .is_none_or(|(ep, _)| ep != epoch)
                })
                .map(|a| {
                    let aid = a.coord.next_responder_rekey_attempt_id();
                    a.coord.responder_rekey_delivery_in_flight = Some((epoch, aid));
                    (aid, a.coord.cancel.clone())
                })
        };
        let Some((attempt_id, cancel)) = claim else {
            return;
        };
        let _inflight_guard = scopeguard::guard((), |()| {
            if let Some(active) = self
                .call
                .inner
                .borrow_mut()
                .active
                .as_mut()
                .filter(|a| a.seq == seq)
                && active.coord.responder_rekey_delivery_in_flight == Some((epoch, attempt_id))
            {
                active.coord.responder_rekey_delivery_in_flight = None;
            }
        });
        let answer_sent = match self
            .push_call_signal_bound_with_options(
                vgen,
                peer,
                Some(active_cgen),
                sig,
                false,
                None,
                Some((seq, false)),
                Some(&cancel),
            )
            .await
        {
            Ok(()) => true,
            Err(err) => {
                self.log_if_live(
                    vgen,
                    format!("failed to send mid-call rekey answer via mailbox: {err}"),
                );
                false
            }
        };
        drop(_inflight_guard);
        if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
            return;
        }
        if answer_sent {
            self.finish_responder_mailbox_rekey_delivery(vgen, active_cgen, seq, peer, epoch)
                .await;
        } else {
            self.arm_responder_rekey_retry_state(vgen, seq, epoch, answer_payload);
        }
    }

    /// Complete responder rekey progression once `CallRekeyAnswer(epoch)` has been pushed via
    /// `mailbox.v3`: requires explicit responder-delivery ownership for exact `epoch` (`P1 #2`) so
    /// a delayed duplicate-offer replay can NEVER clear a newer initiator rotation!
    pub(super) async fn finish_responder_mailbox_rekey_delivery(
        &self,
        vgen: u64,
        active_cgen: u64,
        seq: u64,
        peer: AccountId,
        epoch: u32,
    ) {
        let should_finalize = {
            let state = self.call.inner.borrow();
            state.active.as_ref().is_some_and(|a| {
                a.seq == seq
                    && a.epoch == epoch
                    && (a.coord.responder_rekey_pending_delivery_epoch == Some(epoch)
                        || a.coord.responder_rekey_retry_epoch == Some(epoch))
            })
        };
        if !should_finalize {
            return;
        }
        self.arm_rekey_send_activate_timeout(vgen, seq, epoch);
        let (notify_manual, queued) = {
            let mut state = self.call.inner.borrow_mut();
            if let Some(active) = state.active.as_mut().filter(|a| {
                a.seq == seq
                    && a.epoch == epoch
                    && (a.coord.responder_rekey_pending_delivery_epoch == Some(epoch)
                        || a.coord.responder_rekey_retry_epoch == Some(epoch))
            }) {
                active.dc_send_gated = false;
                if active
                    .key_session
                    .as_ref()
                    .is_none_or(|ks| ks.pending_rekey_epoch().is_none())
                {
                    active.rekey_in_flight = false;
                }
                active.coord.prefer_mailbox_until_peer_epoch = Some(epoch);
                active.coord.responder_rekey_pending_delivery_epoch = None;
                active.clear_responder_rekey_retry_state();
                let had_manual = std::mem::take(&mut active.manual_rekey_notify);
                let pending: VecDeque<CallSignal> =
                    std::mem::take(&mut active.pending_outbound_control)
                        .into_iter()
                        // Round 8f M1: Filter out obsolete queued renegotiation offers before flush.
                        .filter(|sig| active.is_queued_signal_still_valid(sig))
                        .collect();
                (had_manual, pending)
            } else {
                (false, VecDeque::new())
            }
        };
        self.call.sync_active_ui(&self.ui);
        if notify_manual {
            self.notify_if_live(
                vgen,
                format!("Rotated ML-KEM-1024 call keys to epoch #{epoch}."),
            );
        }
        // Preserve ordering behind the `mailbox.v3` RekeyAnswer by pushing any signals buffered
        // during the gate over `mailbox.v3` as well.
        for sig in queued {
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                break;
            }
            let still_valid = self
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .is_some_and(|a| a.seq == seq && a.is_queued_signal_still_valid(&sig));
            if !still_valid {
                continue;
            }
            if let Some(CallPayload::Renegotiate(ref r)) = sig.payload
                && !r.is_answer
                && let Some(og) = r.offer_gen
            {
                let timeout = self.make_negotiation_timeout(vgen, seq, og);
                if let Some(active) = self
                    .call
                    .inner
                    .borrow_mut()
                    .active
                    .as_mut()
                    .filter(|a| a.seq == seq && a.coord.negotiation_owner_gen == Some(og))
                {
                    active.coord.negotiation_timeout = Some(timeout);
                }
            }
            if let Err(err) = self
                .push_call_signal_bound_with_options(
                    vgen,
                    peer,
                    Some(active_cgen),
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
                    format!("queued call control mailbox flush failed: {err}"),
                );
            }
        }
    }

    /// Complete a pending or retrying responder rekey delivery immediately when an authenticated
    /// DataChannel control frame proves the peer has already advanced to `confirmed_epoch >= E`
    /// (`P2 #4`). Cancels retry timers, releases the DC gate, and flushes queued control signals.
    pub(in crate::engine) async fn complete_responder_rekey_from_peer_epoch_confirmation(
        &self,
        vgen: u64,
        seq: u64,
        peer: AccountId,
        confirmed_epoch: u32,
    ) {
        let info = {
            let mut state = self.call.inner.borrow_mut();
            let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) else {
                return;
            };
            let matched_pending = active
                .coord
                .responder_rekey_pending_delivery_epoch
                .filter(|&e| confirmed_epoch >= e);
            let matched_retry = active
                .coord
                .responder_rekey_retry_epoch
                .filter(|&e| confirmed_epoch >= e);
            let Some(completed_epoch) = matched_pending.or(matched_retry) else {
                return;
            };
            // Round 8f M4: Only clear pending/retry state whose epoch is `<= confirmed_epoch`!
            // If a newer epoch's responder delivery is already pending (`> confirmed_epoch`),
            // keep gating and pending-delivery ownership intact.
            if active
                .coord
                .prefer_mailbox_until_peer_epoch
                .is_some_and(|e| confirmed_epoch >= e)
            {
                active.coord.prefer_mailbox_until_peer_epoch = None;
            }
            if matched_pending.is_some() {
                active.coord.responder_rekey_pending_delivery_epoch = None;
            }
            if matched_retry.is_some() {
                active.clear_responder_rekey_retry_state();
            }
            let newer_delivery_still_pending = active
                .coord
                .responder_rekey_pending_delivery_epoch
                .is_some()
                || active.coord.responder_rekey_retry_epoch.is_some();
            if newer_delivery_still_pending {
                return;
            }
            active.dc_send_gated = false;
            if active
                .key_session
                .as_ref()
                .is_none_or(|ks| ks.pending_rekey_epoch().is_none())
            {
                active.rekey_in_flight = false;
            }
            let notify = std::mem::take(&mut active.manual_rekey_notify);
            let pending = std::mem::take(&mut active.pending_outbound_control);
            let bridge = active.bridge.clone();
            let active_cgen = active.conversation_gen;
            let mut offer_gens_to_rearm = Vec::new();
            let frames: Vec<(Option<Vec<u8>>, CallSignal)> = pending
                .into_iter()
                // Round 8f M1: Filter out rolled-back/timed-out renegotiation offers.
                .filter(|sig| active.coord.is_queued_signal_still_valid(sig))
                .map(|sig| {
                    if let Some(CallPayload::Renegotiate(ref r)) = sig.payload
                        && !r.is_answer
                        && let Some(og) = r.offer_gen
                    {
                        offer_gens_to_rearm.push(og);
                    }
                    let frame = if active.control_open {
                        let encoded = Zeroizing::new(sig.to_bytes());
                        active
                            .key_session
                            .as_mut()
                            .and_then(|ks| ks.encrypt_control(&encoded).ok())
                    } else {
                        None
                    };
                    (frame, sig)
                })
                .collect();
            (
                completed_epoch,
                active_cgen,
                notify,
                bridge,
                frames,
                offer_gens_to_rearm,
            )
        };
        let (
            completed_epoch,
            active_cgen,
            notify_manual,
            bridge,
            queued_frames,
            offer_gens_to_rearm,
        ) = info;
        for og in offer_gens_to_rearm {
            let timeout = self.make_negotiation_timeout(vgen, seq, og);
            if let Some(active) = self
                .call
                .inner
                .borrow_mut()
                .active
                .as_mut()
                .filter(|a| a.seq == seq && a.coord.negotiation_owner_gen == Some(og))
            {
                active.coord.negotiation_timeout = Some(timeout);
            }
        }
        self.arm_rekey_send_activate_timeout(vgen, seq, completed_epoch);
        self.call.sync_active_ui(&self.ui);
        if notify_manual {
            self.notify_if_live(
                vgen,
                format!("Rotated ML-KEM-1024 call keys to epoch #{completed_epoch}."),
            );
        }
        let mut mailbox_fallbacks = Vec::new();
        for (frame, sig) in queued_frames {
            let ok = bridge
                .as_ref()
                .zip(frame.as_ref())
                .is_some_and(|(b, f)| b.send_control_bytes(f).is_ok());
            if !ok {
                mailbox_fallbacks.push(sig);
            }
        }
        if !mailbox_fallbacks.is_empty()
            && !self.enqueue_call_side_effect(CallSideEffect::FlushQueuedControlMailbox {
                vgen,
                conversation_gen: active_cgen,
                seq,
                peer,
                signals: mailbox_fallbacks.clone(),
            })
        {
            for sig in mailbox_fallbacks {
                if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                    break;
                }
                let _ = self
                    .push_call_signal_bound_with_options(
                        vgen,
                        peer,
                        Some(active_cgen),
                        sig,
                        false,
                        None,
                        Some((seq, false)),
                        None,
                    )
                    .await;
            }
        }
    }

    pub(super) fn make_responder_rekey_retry_timeout(
        &self,
        vgen: u64,
        seq: u64,
        target_epoch: u32,
    ) -> Timeout {
        let weak = self.handle.clone();
        Timeout::new(CALL_RESPONDER_REKEY_RETRY_MS, move || {
            let Some(engine) = weak.upgrade() else {
                return;
            };
            if !engine.is_live(vgen) || !engine.call.is_active_seq(seq) {
                return;
            }
            spawn_local(async move {
                engine
                    .handle_responder_rekey_retry(vgen, seq, target_epoch)
                    .await;
            });
        })
    }

    /// Retry transmitting a responder's cached `CallRekeyAnswer(target_epoch)` over `mailbox.v3`
    /// after both DataChannel and initial mailbox delivery failed, failing closed cleanly once the
    /// bounded attempt budget is exhausted (`P1-4`).
    pub(in crate::engine) async fn handle_responder_rekey_retry(
        &self,
        vgen: u64,
        seq: u64,
        target_epoch: u32,
    ) {
        if !self.is_live(vgen) {
            return;
        }
        enum Action {
            Ignore,
            DeferWait,
            Retry {
                conversation_gen: u64,
                peer: AccountId,
                call_id: [u8; CALL_ID_LENGTH],
                answer: CallRekeyAnswer,
                attempt: u8,
                attempt_id: u64,
                cancel: CancelSignal,
            },
            Exhausted,
        }
        let action = {
            let mut state = self.call.inner.borrow_mut();
            let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) else {
                return;
            };
            if active.coord.responder_rekey_retry_epoch != Some(target_epoch) {
                Action::Ignore
            } else if active.epoch != target_epoch
                || active
                    .key_session
                    .as_ref()
                    .is_some_and(|ks| ks.epoch() != target_epoch)
            {
                // Round 8f M4: Session has already advanced past `target_epoch`; retire the stale
                // retry state quietly without touching newer delivery or terminating the call!
                active.clear_responder_rekey_retry_state();
                Action::Ignore
            } else if active
                .coord
                .responder_rekey_delivery_in_flight
                .is_some_and(|(ep, _)| ep == target_epoch)
            {
                // Round 8f P2-10: An initial or prior retry push for this exact epoch is still in
                // flight; re-arm the watchdog instead of launching an overlapping duplicate push.
                Action::DeferWait
            } else if active.coord.responder_rekey_retry_attempts
                >= crate::call::manager::CALL_REKEY_MAX_ATTEMPTS
            {
                active.coord.responder_rekey_retry_timeout = None;
                Action::Exhausted
            } else if let Some(answer) = active.coord.responder_rekey_retry_answer.clone() {
                active.coord.responder_rekey_retry_attempts = active
                    .coord
                    .responder_rekey_retry_attempts
                    .saturating_add(1);
                active.coord.responder_rekey_retry_timeout = None;
                let attempt_id = active.coord.next_responder_rekey_attempt_id();
                active.coord.responder_rekey_delivery_in_flight = Some((target_epoch, attempt_id));
                Action::Retry {
                    conversation_gen: active.conversation_gen,
                    peer: active.peer,
                    call_id: active.call_id,
                    answer,
                    attempt: active.coord.responder_rekey_retry_attempts,
                    attempt_id,
                    cancel: active.coord.cancel.clone(),
                }
            } else {
                Action::Exhausted
            }
        };
        match action {
            Action::Ignore => {}
            Action::DeferWait => {
                let next_timer = self.make_responder_rekey_retry_timeout(vgen, seq, target_epoch);
                if let Some(active) = self.call.inner.borrow_mut().active.as_mut().filter(|a| {
                    a.seq == seq && a.coord.responder_rekey_retry_epoch == Some(target_epoch)
                }) {
                    active.coord.responder_rekey_retry_timeout = Some(next_timer);
                }
            }
            Action::Retry {
                conversation_gen,
                peer,
                call_id,
                answer,
                attempt,
                attempt_id,
                cancel,
            } => {
                let _inflight_guard = scopeguard::guard((), |()| {
                    if let Some(active) = self
                        .call
                        .inner
                        .borrow_mut()
                        .active
                        .as_mut()
                        .filter(|a| a.seq == seq)
                        && active.coord.responder_rekey_delivery_in_flight
                            == Some((target_epoch, attempt_id))
                    {
                        active.coord.responder_rekey_delivery_in_flight = None;
                    }
                });
                let signal = CallSignal {
                    call_id: call_id.to_vec(),
                    sent_at_ms: now(),
                    payload: Some(CallPayload::RekeyAnswer(answer)),
                };
                let push_res = self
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
                    .await;
                drop(_inflight_guard);
                match push_res {
                    Ok(()) => {
                        self.finish_responder_mailbox_rekey_delivery(
                            vgen,
                            conversation_gen,
                            seq,
                            peer,
                            target_epoch,
                        )
                        .await;
                    }
                    Err(err) => {
                        self.log_if_live(
                            vgen,
                            format!(
                                "mid-call rekey answer retry {attempt} for epoch {target_epoch} failed: {err}"
                            ),
                        );
                        // P2 #4 + Round 8f M4: Revalidate BOTH retry ownership AND current
                        // session epoch after the awaited push before terminating or re-arming!
                        let still_owns_retry = self.is_live(vgen)
                            && self.call.inner.borrow().active.as_ref().is_some_and(|a| {
                                a.seq == seq
                                    && a.epoch == target_epoch
                                    && a.key_session
                                        .as_ref()
                                        .is_none_or(|ks| ks.epoch() == target_epoch)
                                    && a.coord.responder_rekey_retry_epoch == Some(target_epoch)
                                    && a.coord.responder_rekey_retry_attempts == attempt
                            });
                        if !still_owns_retry {
                            return;
                        }
                        if attempt >= crate::call::manager::CALL_REKEY_MAX_ATTEMPTS {
                            self.fail_active_call(
                                vgen,
                                seq,
                                CallEndReason::Failed,
                                Some(
                                    "Call encryption key rotation answer could not be delivered."
                                        .to_string(),
                                ),
                            )
                            .await;
                        } else {
                            let next_timer =
                                self.make_responder_rekey_retry_timeout(vgen, seq, target_epoch);
                            if let Some(active) =
                                self.call.inner.borrow_mut().active.as_mut().filter(|a| {
                                    a.seq == seq
                                        && a.coord.responder_rekey_retry_epoch == Some(target_epoch)
                                        && a.coord.responder_rekey_retry_attempts == attempt
                                })
                            {
                                active.coord.responder_rekey_retry_timeout = Some(next_timer);
                            }
                        }
                    }
                }
            }
            Action::Exhausted => {
                self.log_if_live(
                    vgen,
                    format!(
                        "mid-call rekey answer retries for epoch {target_epoch} exhausted; terminating call"
                    ),
                );
                self.fail_active_call(
                    vgen,
                    seq,
                    CallEndReason::Failed,
                    Some("Call encryption key rotation answer could not be delivered.".to_string()),
                )
                .await;
            }
        }
    }

    pub(super) async fn handle_incoming_rekey_answer(
        &self,
        vgen: u64,
        conversation_gen: Option<u64>,
        peer: AccountId,
        call_id: [u8; CALL_ID_LENGTH],
        rekey: CallRekeyAnswer,
    ) {
        let prepared = {
            let mut state = self.call.inner.borrow_mut();
            let Some(active) = state.active.as_mut() else {
                return;
            };
            if active.peer != peer
                || active.call_id != call_id
                || conversation_gen.is_some_and(|cgen| active.conversation_gen != cgen)
            {
                return;
            }
            let Some(bridge) = active.bridge.clone() else {
                return;
            };
            let cancel = active.coord.cancel.clone();
            let Some(ks) = active.key_session.as_mut() else {
                return;
            };
            match ks.finish_rekey(rekey.epoch, &rekey.kem_ciphertext, &rekey.nonce) {
                Ok(next_media) => {
                    // Keep `rekey_in_flight = true`, `active.epoch`, and `manual_rekey_notify`
                    // untouched until `bridge.install_keys` succeeds so UI state never flips
                    // prematurely and concurrent rekeys stay blocked during worker key install.
                    active.rekey_in_flight = true;
                    active.rekey_attempts = 0;
                    active.rekey_timeout = None;
                    active.rekey_send_activate_timeout = None;
                    Some((active.seq, cancel, bridge, next_media))
                }
                Err(e) => {
                    self.log_if_live(
                        vgen,
                        format!("ignored invalid mid-call rekey answer: {}", describe(&e)),
                    );
                    None
                }
            }
        };
        let Some((seq, cancel, bridge, next_media)) = prepared else {
            return;
        };

        // P1-2: Restrict `MediaEpochKeys` ownership strictly around `install_keys`.
        let next_epoch = next_media.epoch;
        {
            let install_res = race_cancel(
                &cancel,
                bridge.install_keys(
                    next_media.epoch,
                    &next_media.send_key,
                    &next_media.send_iv,
                    &next_media.recv_key,
                    &next_media.recv_iv,
                ),
            )
            .await;
            drop(next_media);
            let Some(install_res) = install_res else {
                return;
            };
            if let Err(err) = install_res {
                if let Some(active) = self
                    .call
                    .inner
                    .borrow_mut()
                    .active
                    .as_mut()
                    .filter(|a| a.seq == seq)
                {
                    active.rekey_in_flight = false;
                    active.manual_rekey_notify = false;
                }
                self.fail_active_call(vgen, seq, CallEndReason::Failed, Some(err))
                    .await;
                return;
            }
        }
        if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
            return;
        }
        let notify_manual = {
            let mut state = self.call.inner.borrow_mut();
            let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) else {
                return;
            };
            active.rekey_in_flight = false;
            active.epoch = next_epoch;
            if active
                .coord
                .prefer_mailbox_until_peer_epoch
                .is_some_and(|needed| next_epoch >= needed)
            {
                active.coord.prefer_mailbox_until_peer_epoch = None;
            }
            std::mem::take(&mut active.manual_rekey_notify)
        };
        self.call.sync_active_ui(&self.ui);
        if notify_manual {
            self.notify_if_live(
                vgen,
                format!("Rotated ML-KEM-1024 call keys to epoch #{next_epoch}."),
            );
        }
    }

    pub(super) fn make_rekey_timeout(&self, vgen: u64, seq: u64, target_epoch: u32) -> Timeout {
        let weak = self.handle.clone();
        Timeout::new(CALL_REKEY_TIMEOUT_MS, move || {
            let Some(engine) = weak.upgrade() else {
                return;
            };
            if !engine.is_live(vgen) || !engine.call.is_active_seq(seq) {
                return;
            }
            spawn_local(async move {
                engine.handle_rekey_timeout(vgen, seq, target_epoch).await;
            });
        })
    }

    pub(in crate::engine) async fn handle_rekey_timeout(
        &self,
        vgen: u64,
        seq: u64,
        target_epoch: u32,
    ) {
        if !self.is_live(vgen) {
            return;
        }
        let active_cgen = self
            .call
            .inner
            .borrow()
            .active
            .as_ref()
            .filter(|a| a.seq == seq)
            .map(|a| a.conversation_gen);
        match self.call.advance_rekey_retry(seq, target_epoch, || {
            self.make_rekey_timeout(vgen, seq, target_epoch)
        }) {
            RekeyRetryAction::Ignore => {}
            RekeyRetryAction::Retry {
                peer,
                call_id,
                epoch,
                ek,
                nonce,
                attempt,
            } => {
                self.log_if_live(
                    vgen,
                    format!(
                        "mid-call key rotation to epoch {epoch} timed out; resending offer via mailbox (attempt {attempt})"
                    ),
                );
                let signal = CallSignal {
                    call_id: call_id.to_vec(),
                    sent_at_ms: now(),
                    payload: Some(CallPayload::RekeyOffer(CallRekeyOffer {
                        epoch,
                        kem_encapsulation_key: ek.to_vec(),
                        nonce: nonce.to_vec(),
                    })),
                };
                if let Err(err) = self
                    .push_call_signal_bound(vgen, peer, active_cgen, signal, false, None)
                    .await
                {
                    self.log_if_live(
                        vgen,
                        format!(
                            "mid-call key rotation retry {attempt} to epoch {epoch} failed: {err}"
                        ),
                    );
                }
            }
            RekeyRetryAction::Exhausted => {
                self.log_if_live(
                    vgen,
                    format!(
                        "mid-call key rotation to epoch {target_epoch} exhausted retries; terminating call"
                    ),
                );
                self.fail_active_call(
                    vgen,
                    seq,
                    CallEndReason::Failed,
                    Some("Call encryption key rotation timed out.".to_string()),
                )
                .await;
            }
        }
    }

    pub(super) fn arm_rekey_send_activate_timeout(&self, vgen: u64, seq: u64, epoch: u32) {
        let weak = self.handle.clone();
        let timer = Timeout::new(CALL_REKEY_SEND_ACTIVATE_DELAY_MS, move || {
            let Some(engine) = weak.upgrade() else {
                return;
            };
            if !engine.is_live(vgen) {
                return;
            }
            let bridge = {
                let mut state = engine.call.inner.borrow_mut();
                state
                    .active
                    .as_mut()
                    .filter(|a| a.seq == seq && a.epoch == epoch)
                    .and_then(|a| {
                        a.rekey_send_activate_timeout = None;
                        a.bridge.clone()
                    })
            };
            if let Some(bridge) = bridge {
                bridge.activate_send_epoch(epoch);
            }
        });
        if let Some(active) = self
            .call
            .inner
            .borrow_mut()
            .active
            .as_mut()
            .filter(|a| a.seq == seq && a.epoch == epoch)
        {
            active.rekey_send_activate_timeout = Some(timer);
        }
    }
}
