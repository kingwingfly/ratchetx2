//! Mid-call SDP renegotiation and polite glare rollback recovery.

use super::*;

impl<V: VaultStore> Engine<V> {
    pub(super) async fn handle_incoming_renegotiate(
        &self,
        vgen: u64,
        conversation_gen: Option<u64>,
        peer: AccountId,
        call_id: [u8; CALL_ID_LENGTH],
        reneg: CallRenegotiate,
        via_mailbox: bool,
    ) {
        // P2-9: Treat incoming `reneg.video` / `reneg.screen_sharing` strictly as proposed state;
        // commit them ONLY after the corresponding SDP operation succeeds on `bridge` so ignored
        // glare collisions or failed negotiations never corrupt remote media visibility.
        let info = {
            let state = self.call.inner.borrow();
            let Some(active) = state.active.as_ref() else {
                return;
            };
            if active.peer != peer
                || active.call_id != call_id
                || conversation_gen.is_some_and(|cgen| active.conversation_gen != cgen)
            {
                return;
            }
            // P2 #9: When an SDP answer carries an echoed `offer_gen`, reject delayed answers from
            // superseded offers BEFORE touching `RTCPeerConnection` or clearing recovery timers!
            if reneg.is_answer
                && let Some(ans_gen) = reneg.offer_gen
                && active.coord.negotiation_owner_gen != Some(ans_gen)
            {
                self.log_if_live(
                    vgen,
                    format!(
                        "ignored delayed renegotiation answer for superseded offer_gen {ans_gen}"
                    ),
                );
                return;
            }
            // Round 8f M2: Enforce per-call monotonic remote offer generation ordering
            // independently of local `negotiation_gen`. Reject superseded offers before touching
            // `RTCPeerConnection`, and handle exact duplicates idempotently via cached answer.
            if !reneg.is_answer
                && let Some(remote_gen) = reneg.offer_gen
                && let Some(last_remote_gen) = active.coord.last_accepted_remote_offer_gen
            {
                if remote_gen < last_remote_gen {
                    self.log_if_live(
                        vgen,
                        format!(
                            "ignored superseded remote renegotiation offer_gen {remote_gen} (< {last_remote_gen})"
                        ),
                    );
                    return;
                }
                if remote_gen == last_remote_gen {
                    if let Some((cached_gen, cached_sdp)) =
                        active.coord.last_accepted_remote_answer.as_ref()
                        && *cached_gen == remote_gen
                    {
                        let reply = CallSignal {
                            call_id: call_id.to_vec(),
                            sent_at_ms: now(),
                            payload: Some(CallPayload::Renegotiate(CallRenegotiate {
                                sdp: cached_sdp.clone(),
                                is_answer: true,
                                video: active.video_enabled,
                                screen_sharing: active.screen_sharing,
                                offer_gen: Some(remote_gen),
                            })),
                        };
                        let dup_seq = active.seq;
                        let dup_cgen = active.conversation_gen;
                        let dup_phase = active.phase;
                        drop(state);
                        let _ =
                            self.enqueue_call_side_effect(CallSideEffect::SendRenegotiateAnswer {
                                vgen,
                                conversation_gen: dup_cgen,
                                seq: dup_seq,
                                peer,
                                signal: reply,
                                force_mailbox: via_mailbox || dup_phase == CallPhase::Reconnecting,
                                run_followup_after: false,
                            });
                        return;
                    }
                    self.log_if_live(
                        vgen,
                        format!(
                            "ignored duplicate remote renegotiation offer_gen {remote_gen} with no cached answer"
                        ),
                    );
                    return;
                }
            }
            active.bridge.clone().map(|b| {
                (
                    active.seq,
                    active.conversation_gen,
                    active.role,
                    active.phase,
                    active.coord.negotiation_owner_gen,
                    (active.ice_restart_in_flight && active.ice_restart_offer_sent)
                        .then_some(active.ice_restart_gen),
                    active.ice_expires_at_ms,
                    active.relay_only,
                    b,
                    active.video_enabled,
                    active.screen_sharing,
                )
            })
        };
        let Some((
            seq,
            active_cgen,
            role,
            phase,
            expected_neg_gen,
            expected_answer_restart_gen,
            ice_expires_at_ms,
            call_relay_only,
            bridge,
            local_video,
            local_screen,
        )) = info
        else {
            return;
        };

        if reneg.is_answer {
            match bridge.handle_answer(&reneg.sdp).await {
                Ok(()) => {
                    let trigger_followup = if self.is_live(vgen) {
                        let mut state = self.call.inner.borrow_mut();
                        if let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) {
                            // P2 #9: Revalidate that the answered offer generation still matches
                            // before clearing watchdogs or committing proposed remote media flags.
                            let gen_matches = match (reneg.offer_gen, expected_neg_gen) {
                                (Some(ans_gen), _) => {
                                    active.coord.negotiation_owner_gen == Some(ans_gen)
                                }
                                (None, Some(exp)) => {
                                    active.coord.negotiation_owner_gen == Some(exp)
                                }
                                (None, None) => true,
                            };
                            if !gen_matches {
                                return;
                            }
                            active.remote_video_enabled = reneg.video;
                            active.remote_screen_sharing = reneg.screen_sharing;
                            if reneg.video || reneg.screen_sharing {
                                active.video = true;
                            }
                            if let Some(exp) = expected_neg_gen {
                                active.coord.clear_negotiation(exp);
                                active.prune_obsolete_queued_offers(Some(exp));
                                if active.coord.ice_restart_neg_gen == Some(exp) {
                                    active.coord.ice_restart_neg_gen = None;
                                    active.ice_restart_offer_sent = false;
                                }
                            } else {
                                active.coord.clear_any_negotiation();
                                active.prune_obsolete_queued_offers(None);
                            }
                            if let Some(expected_gen) = expected_answer_restart_gen
                                && active.ice_restart_in_flight
                                && active.ice_restart_offer_sent
                                && active.ice_restart_gen == expected_gen
                            {
                                active.clear_ice_restart_state();
                            }
                            active.coord.pending_renegotiation
                                && !active.coord.negotiation_in_flight
                                && (active.video_enabled || active.screen_sharing)
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    self.call.sync_active_ui(&self.ui);
                    // P2-8 / P2 #11: If a concurrent local media toggle deferred its SDP offer
                    // while this negotiation was in flight, emit one consolidated follow-up offer
                    // now that signaling is back to `stable`.
                    if trigger_followup && self.is_live(vgen) && self.call.is_active_seq(seq) {
                        self.drain_pending_renegotiation_if_stable(vgen, seq, &bridge, via_mailbox)
                            .await;
                    }
                }
                Err(err) => {
                    // Keep `ice_restart_in_flight` and `ice_restart_timeout` armed so a delayed
                    // or mismatched answer from a superseded offer never disarms recovery.
                    self.log_if_live(vgen, format!("call renegotiation answer failed: {err}"));
                }
            }
        } else {
            // Refresh expiring/expired TURN credentials BEFORE answering a remote offer (e.g.
            // remote ICE restart) so this side gathers fresh relay candidates; fail closed when
            // `relay_only` is enabled.
            match self
                .refresh_ice_servers_if_expiring(
                    vgen,
                    seq,
                    None,
                    &bridge,
                    ice_expires_at_ms,
                    call_relay_only,
                )
                .await
            {
                IceRefreshOutcome::FreshOrNotNeeded => {}
                IceRefreshOutcome::Aborted | IceRefreshOutcome::RelayFailed => return,
            }
            let (had_ice_restart_in_flight, expected_restart_gen) = {
                let state = self.call.inner.borrow();
                let Some(active) = state.active.as_ref().filter(|a| a.seq == seq) else {
                    return;
                };
                (active.ice_restart_in_flight, active.ice_restart_gen)
            };
            let polite = role == CallRole::Responder;
            match bridge
                .handle_offer_and_create_answer_with_glare(&reneg.sdp, polite)
                .await
            {
                Ok(answer_sdp) if answer_sdp.is_empty() => {
                    // W3C Perfect Negotiation: impolite peer ignored a colliding remote offer
                    // while making or holding its own local offer. Remote media flags stay untouched
                    // (`P2-9`).
                    self.log_if_live(
                        vgen,
                        "ignored colliding remote renegotiation offer on impolite peer",
                    );
                }
                Ok(answer_sdp) if self.is_live(vgen) && self.call.is_active_seq(seq) => {
                    let (current_phase, current_video, current_screen, had_pending_reneg) = {
                        let mut state = self.call.inner.borrow_mut();
                        if let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) {
                            active.remote_video_enabled = reneg.video;
                            active.remote_screen_sharing = reneg.screen_sharing;
                            if reneg.video || reneg.screen_sharing {
                                active.video = true;
                            }
                            if let Some(remote_gen) = reneg.offer_gen
                                && active
                                    .coord
                                    .last_accepted_remote_offer_gen
                                    .is_none_or(|prev| remote_gen >= prev)
                            {
                                active.coord.last_accepted_remote_offer_gen = Some(remote_gen);
                                active.coord.last_accepted_remote_answer =
                                    Some((remote_gen, answer_sdp.clone()));
                            }
                            if polite {
                                // Accepting the peer's offer (including polite rollback of a
                                // simultaneous responder ICE restart) clears our own in-flight
                                // ICE restart / negotiation flags and prunes any queued local
                                // offers that were rolled back (`Round 8f M1`).
                                active.clear_ice_restart_state();
                                active.coord.clear_any_negotiation();
                                active.prune_obsolete_queued_offers(None);
                            }
                            let pending = active.coord.pending_renegotiation;
                            (
                                active.phase,
                                active.video_enabled,
                                active.screen_sharing,
                                pending,
                            )
                        } else {
                            (phase, local_video, local_screen, false)
                        }
                    };
                    self.call.sync_active_ui(&self.ui);
                    let reply = CallSignal {
                        call_id: call_id.to_vec(),
                        sent_at_ms: now(),
                        payload: Some(CallPayload::Renegotiate(CallRenegotiate {
                            sdp: answer_sdp,
                            is_answer: true,
                            video: current_video,
                            screen_sharing: current_screen,
                            offer_gen: reneg.offer_gen,
                        })),
                    };
                    // After polite rollback (or a deferred local change queued in
                    // `pending_renegotiation`), re-attach any reverted local video track once, then
                    // enqueue the SDP answer FIRST and trigger any consolidated follow-up offer
                    // strictly AFTER the answer transmits (`P2-8` / `P2 #11` / `P2 #14`).
                    let mut need_followup = had_pending_reneg;
                    if polite
                        && (current_video || current_screen)
                        && self.is_live(vgen)
                        && self.call.is_active_seq(seq)
                    {
                        match bridge.recover_rolled_back_video().await {
                            Ok(true) => {
                                need_followup = true;
                            }
                            Ok(false) => {}
                            Err(err) => {
                                self.log_if_live(
                                    vgen,
                                    format!("polite rollback video recovery failed: {err}"),
                                );
                            }
                        }
                    }
                    if need_followup
                        && let Some(active) = self
                            .call
                            .inner
                            .borrow_mut()
                            .active
                            .as_mut()
                            .filter(|a| a.seq == seq)
                    {
                        active.coord.pending_renegotiation = true;
                    }
                    // P2 #14: Offload the renegotiation SDP answer push (+ 1 retry, and any
                    // follow-up offer strictly after it) to the decoupled side-effect queue so a
                    // stalled push NEVER blocks a queued `Hangup` in the inbound FIFO!
                    let _ = self.enqueue_call_side_effect(CallSideEffect::SendRenegotiateAnswer {
                        vgen,
                        conversation_gen: active_cgen,
                        seq,
                        peer,
                        signal: reply,
                        force_mailbox: via_mailbox || current_phase == CallPhase::Reconnecting,
                        run_followup_after: need_followup,
                    });
                }
                Ok(_) => {}
                Err(err) => {
                    if polite
                        && had_ice_restart_in_flight
                        && self.is_live(vgen)
                        && let Some(active) =
                            self.call.inner.borrow_mut().active.as_mut().filter(|a| {
                                a.seq == seq
                                    && a.ice_restart_in_flight
                                    && a.ice_restart_gen == expected_restart_gen
                            })
                    {
                        active.clear_ice_restart_state();
                    }
                    self.log_if_live(vgen, format!("call renegotiation offer failed: {err}"));
                    // Round 8f H3: If the browser could not roll back a failed remote offer to
                    // `stable`, fail the call with an actionable error instead of wedging forever.
                    if err.contains("unrecoverable")
                        && self.is_live(vgen)
                        && self.call.is_active_seq(seq)
                    {
                        self.fail_active_call(
                            vgen,
                            seq,
                            CallEndReason::Failed,
                            Some(
                                "Call negotiation failed and could not recover. Please call again."
                                    .to_string(),
                            ),
                        )
                        .await;
                    }
                }
            }
        }
    }

    /// Arm a generation-bound deadline for a submitted mid-call media SDP offer so an unanswered
    /// offer rolls back and releases negotiation ownership instead of permanently blocking future
    /// media toggles or ICE recovery (`P2 #8`).
    pub(super) fn make_negotiation_timeout(&self, vgen: u64, seq: u64, neg_gen: u64) -> Timeout {
        let weak = self.handle.clone();
        Timeout::new(CALL_NEGOTIATION_TIMEOUT_MS, move || {
            let Some(engine) = weak.upgrade() else {
                return;
            };
            if !engine.is_live(vgen) || !engine.call.is_active_seq(seq) {
                return;
            }
            spawn_local(async move {
                engine.handle_negotiation_timeout(vgen, seq, neg_gen).await;
            });
        })
    }

    /// Handle expiry of an unanswered local media SDP renegotiation offer (`P2 #8`).
    pub(in crate::engine) async fn handle_negotiation_timeout(
        &self,
        vgen: u64,
        seq: u64,
        neg_gen: u64,
    ) {
        if !self.is_live(vgen) {
            return;
        }
        let target = {
            let state = self.call.inner.borrow();
            state
                .active
                .as_ref()
                .filter(|a| {
                    a.seq == seq
                        && a.coord.negotiation_owner_gen == Some(neg_gen)
                        && !a.ice_restart_in_flight
                })
                .and_then(|a| a.bridge.clone().map(|b| (b, a.phase)))
        };
        let Some((bridge, _phase)) = target else {
            return;
        };
        self.log_if_live(
            vgen,
            format!("media renegotiation offer #{neg_gen} timed out; rolling back local offer"),
        );
        let _ = bridge.rollback_local_offer().await;
        let timeout_state = {
            let mut state = self.call.inner.borrow_mut();
            let Some(active) = state
                .active
                .as_mut()
                .filter(|a| a.seq == seq && a.coord.negotiation_owner_gen == Some(neg_gen))
            else {
                return;
            };
            let delta = active
                .coord
                .take_negotiation_media(neg_gen)
                .mask(active.video_enabled, active.screen_sharing);
            active.coord.clear_negotiation(neg_gen);
            active.prune_obsolete_queued_offers(Some(neg_gen));
            if active.coord.ice_restart_neg_gen == Some(neg_gen) {
                active.coord.ice_restart_neg_gen = None;
                active.ice_restart_offer_sent = false;
            }
            let will_drain_followup =
                active.phase != CallPhase::Reconnecting && active.coord.pending_renegotiation;
            let mut stop_screen = false;
            let mut stop_camera = false;
            if will_drain_followup {
                active.coord.pending_renegotiation_media.merge(delta);
            } else if active.phase != CallPhase::Reconnecting && !delta.is_empty() {
                // Round 8f H5: No follow-up renegotiation is queued, so tear down ONLY the newly
                // introduced capture(s) whose offer timed out and rolled back — preserving any
                // camera or screen share established by earlier successful negotiations.
                if delta.screen_share && active.screen_sharing {
                    active.screen_sharing = false;
                    active.screen_audio_sharing = false;
                    stop_screen = true;
                }
                if delta.camera && active.video_enabled {
                    active.video_enabled = false;
                    stop_camera = true;
                }
            }
            (
                active.phase,
                active.peer,
                active.call_id,
                active.audio_muted,
                active.video_enabled,
                active.screen_sharing,
                active.offer_delivery.is_acknowledged(),
                stop_screen,
                stop_camera,
                !delta.is_empty(),
            )
        };
        if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
            return;
        }
        let (
            next_phase,
            peer,
            call_id,
            audio_muted,
            video_enabled,
            screen_sharing,
            offer_sent,
            stop_screen,
            stop_camera,
            had_media_delta,
        ) = timeout_state;
        if next_phase == CallPhase::Reconnecting {
            if had_media_delta && let Err(err) = bridge.recover_rolled_back_video().await {
                self.log_if_live(
                    vgen,
                    format!("reconnecting negotiation timeout video recovery failed: {err}"),
                );
            }
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                return;
            }
            self.attempt_ice_restart(vgen, seq).await;
            return;
        }
        if stop_screen || stop_camera {
            self.call.sync_active_ui(&self.ui);
            if stop_screen {
                let _ = bridge.stop_screen_share().await;
            }
            if stop_camera {
                let _ = bridge.set_video_enabled(false).await;
                self.sync_active_media_session_state(seq);
            }
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                return;
            }
            if offer_sent {
                self.spawn_media_state_signal(
                    peer,
                    call_id,
                    audio_muted,
                    video_enabled,
                    screen_sharing,
                );
            }
            let notice = match (stop_screen, stop_camera) {
                (true, true) => {
                    "Media negotiation timed out; camera and screen sharing were stopped."
                }
                (true, false) => "Screen share negotiation timed out; screen sharing was stopped.",
                (false, true) => "Camera negotiation timed out; camera was turned off.",
                (false, false) => "",
            };
            if !notice.is_empty() {
                self.notify_if_live(vgen, notice);
            }
        }
        self.drain_pending_renegotiation_if_stable(vgen, seq, &bridge, false)
            .await;
    }

    /// Whenever signaling returns to `stable` (after an answer, polite rollback, cancellation,
    /// rollback, or failed offer), recover any transceiver detached by rollback and emit ONE
    /// consolidated follow-up offer if `pending_renegotiation` is set (`P2 #11`).
    pub(in crate::engine) async fn drain_pending_renegotiation_if_stable(
        &self,
        vgen: u64,
        seq: u64,
        bridge: &CallBridge,
        force_mailbox: bool,
    ) {
        self.drain_pending_renegotiation_if_stable_inner(vgen, seq, bridge, force_mailbox, true)
            .await;
    }

    pub(super) async fn drain_pending_renegotiation_if_stable_inner(
        &self,
        vgen: u64,
        seq: u64,
        bridge: &CallBridge,
        force_mailbox: bool,
        recover_video_first: bool,
    ) {
        let should_run = {
            let mut state = self.call.inner.borrow_mut();
            if let Some(active) = state.active.as_mut().filter(|a| a.seq == seq)
                && active.coord.pending_renegotiation
                && !active.coord.negotiation_in_flight
                && matches!(active.phase, CallPhase::Connected | CallPhase::Reconnecting)
            {
                active.coord.pending_renegotiation = false;
                (active.video_enabled || active.screen_sharing).then_some((
                    active.conversation_gen,
                    active.peer,
                    active.call_id,
                ))
            } else {
                None
            }
        };
        let Some((conversation_gen, peer, call_id)) = should_run else {
            return;
        };
        if recover_video_first && let Err(err) = bridge.recover_rolled_back_video().await {
            self.log_if_live(
                vgen,
                format!("deferred negotiation video recovery failed: {err}"),
            );
        }
        if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
            return;
        }
        self.send_consolidated_followup_offer(
            vgen,
            conversation_gen,
            seq,
            peer,
            call_id,
            bridge,
            force_mailbox,
        )
        .await;
    }

    /// Create and send a consolidated follow-up renegotiation offer reading authoritative media
    /// flags AFTER `create_offer_checked` resolves so a concurrent priority Stop is never undone
    /// by stale pre-await flags (`P2 #10` / `P2 #12`).
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn send_consolidated_followup_offer(
        &self,
        vgen: u64,
        conversation_gen: u64,
        seq: u64,
        peer: AccountId,
        call_id: [u8; CALL_ID_LENGTH],
        bridge: &CallBridge,
        force_mailbox: bool,
    ) {
        let neg_gen = {
            let mut state = self.call.inner.borrow_mut();
            let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) else {
                return;
            };
            if active.coord.negotiation_in_flight {
                active.coord.pending_renegotiation = true;
                return;
            }
            if !active.video_enabled && !active.screen_sharing {
                active.coord.pending_renegotiation_media =
                    crate::call::manager::NegotiationMediaDelta::default();
                return;
            }
            let delta = std::mem::take(&mut active.coord.pending_renegotiation_media)
                .mask(active.video_enabled, active.screen_sharing);
            active.coord.begin_negotiation_with_media(delta)
        };
        match bridge.create_offer_checked(false, false).await {
            Ok(bridge::OfferOutcome::Created(sdp))
                if self.is_live(vgen) && self.call.is_active_seq(seq) =>
            {
                // P2 #10 + P2 #12: Revalidate ownership AND re-read authoritative media flags
                // AFTER `create_offer_checked` settles so a concurrent priority Stop is never
                // overwritten by stale pre-await flags!
                let latest = {
                    let state = self.call.inner.borrow();
                    state
                        .active
                        .as_ref()
                        .filter(|a| a.seq == seq && a.coord.negotiation_owner_gen == Some(neg_gen))
                        .map(|a| (a.phase, a.video_enabled, a.screen_sharing))
                };
                let Some((cur_phase, cur_video, cur_screen)) = latest else {
                    return;
                };
                if !cur_video && !cur_screen {
                    let _ = bridge.rollback_local_offer().await;
                    if let Some(active) = self
                        .call
                        .inner
                        .borrow_mut()
                        .active
                        .as_mut()
                        .filter(|a| a.seq == seq)
                    {
                        active.coord.clear_negotiation(neg_gen);
                        active.prune_obsolete_queued_offers(Some(neg_gen));
                    }
                    return;
                }
                let timeout = self.make_negotiation_timeout(vgen, seq, neg_gen);
                if let Some(active) = self
                    .call
                    .inner
                    .borrow_mut()
                    .active
                    .as_mut()
                    .filter(|a| a.seq == seq && a.coord.negotiation_owner_gen == Some(neg_gen))
                {
                    active.coord.negotiation_timeout = Some(timeout);
                }
                let followup = CallSignal {
                    call_id: call_id.to_vec(),
                    sent_at_ms: now(),
                    payload: Some(CallPayload::Renegotiate(CallRenegotiate {
                        sdp,
                        is_answer: false,
                        video: cur_video,
                        screen_sharing: cur_screen,
                        offer_gen: Some(neg_gen),
                    })),
                };
                let res = if force_mailbox || cur_phase == CallPhase::Reconnecting {
                    self.push_call_signal_bound(
                        vgen,
                        peer,
                        Some(conversation_gen),
                        followup,
                        false,
                        None,
                    )
                    .await
                } else {
                    self.send_in_call_signal(peer, followup).await
                };
                if let Err(err) = res {
                    // P2 #10: Only roll back and release if `neg_gen` STILL owns negotiation!
                    let still_owns = self.is_live(vgen)
                        && self.call.inner.borrow().active.as_ref().is_some_and(|a| {
                            a.seq == seq && a.coord.negotiation_owner_gen == Some(neg_gen)
                        });
                    if still_owns {
                        let _ = bridge.rollback_local_offer().await;
                        if let Some(active) = self
                            .call
                            .inner
                            .borrow_mut()
                            .active
                            .as_mut()
                            .filter(|a| a.seq == seq)
                        {
                            active.coord.clear_negotiation(neg_gen);
                            active.prune_obsolete_queued_offers(Some(neg_gen));
                        }
                    }
                    self.log_if_live(vgen, format!("follow-up video renegotiation failed: {err}"));
                }
            }
            Ok(bridge::OfferOutcome::Superseded) => {
                if let Some(active) = self
                    .call
                    .inner
                    .borrow_mut()
                    .active
                    .as_mut()
                    .filter(|a| a.seq == seq)
                {
                    let delta = active.coord.take_negotiation_media(neg_gen);
                    active.coord.clear_negotiation(neg_gen);
                    if active.video_enabled || active.screen_sharing {
                        active.coord.pending_renegotiation = true;
                        active
                            .coord
                            .pending_renegotiation_media
                            .merge(delta.mask(active.video_enabled, active.screen_sharing));
                    }
                }
            }
            Ok(_) => {
                if let Some(active) = self
                    .call
                    .inner
                    .borrow_mut()
                    .active
                    .as_mut()
                    .filter(|a| a.seq == seq)
                {
                    active.coord.clear_negotiation(neg_gen);
                }
            }
            Err(err) => {
                if let Some(active) = self
                    .call
                    .inner
                    .borrow_mut()
                    .active
                    .as_mut()
                    .filter(|a| a.seq == seq)
                {
                    active.coord.clear_negotiation(neg_gen);
                }
                self.log_if_live(
                    vgen,
                    format!("follow-up video renegotiation offer failed: {err}"),
                );
            }
        }
    }
}
