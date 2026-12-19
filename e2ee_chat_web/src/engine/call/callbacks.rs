//! Browser `CallBridgeCallbacks` wiring into engine state transitions.

use super::*;

impl<V: VaultStore> Engine<V> {
    pub(in crate::engine) fn build_bridge_callbacks(
        &self,
        vgen: u64,
        seq: u64,
    ) -> CallBridgeCallbacks {
        let on_ice_candidate = {
            let weak = self.handle.clone();
            Rc::new(move |cand: Option<bridge::IceCandidateInfo>| {
                let Some(engine) = weak.upgrade() else {
                    return;
                };
                if !engine.is_live(vgen) || !engine.call.is_active_seq(seq) {
                    return;
                }
                let (peer, call_id, batches, arm_debounce) = {
                    let mut state = engine.call.inner.borrow_mut();
                    let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) else {
                        return;
                    };
                    match cand {
                        Some(info) if !info.candidate.is_empty() => {
                            let wire = CallIceCandidate {
                                candidate: info.candidate,
                                sdp_mid: info.sdp_mid.unwrap_or_default(),
                                sdp_mline_index: info.sdp_mline_index,
                                username_fragment: info.username_fragment,
                            };
                            if !active.offer_delivery.is_acknowledged() {
                                // Keep buffered without draining until Offer/Answer has been sent
                                // so ICE never outraces SDP on `mailbox.v3` and >=16-candidate
                                // bursts are never dropped.
                                active.ice_batcher.buffer_candidate(wire);
                                return;
                            }
                            if let Some(batch) = active.ice_batcher.push_candidate(wire) {
                                active.ice_flush_timer = None;
                                (active.peer, active.call_id, vec![batch], false)
                            } else {
                                let need_timer = active.ice_flush_timer.is_none();
                                (active.peer, active.call_id, Vec::new(), need_timer)
                            }
                        }
                        other => {
                            // Round 8f H4: Preserve explicit generation `usernameFragment` from
                            // browser end-of-candidates notifications instead of collapsing to `None`.
                            let eoc_ufrag = other.and_then(|info| info.username_fragment);
                            active.ice_flush_timer = None;
                            if !active.offer_delivery.is_acknowledged() {
                                // Mark gathering complete without draining so `drain_ready()`
                                // after `OfferDeliveryState::Acknowledged` flushes cleanly.
                                active.ice_batcher.mark_finished_with_ufrag(eoc_ufrag);
                                return;
                            }
                            let batches = active.ice_batcher.finish_with_ufrag(eoc_ufrag);
                            (active.peer, active.call_id, batches, false)
                        }
                    }
                };
                if !batches.is_empty() {
                    engine.spawn_ice_batches(vgen, seq, peer, call_id, batches);
                } else if arm_debounce {
                    let weak_t = engine.handle.clone();
                    let timer = Timeout::new(CALL_ICE_BATCH_DEBOUNCE_MS, move || {
                        let Some(eng) = weak_t.upgrade() else {
                            return;
                        };
                        if !eng.is_live(vgen) || !eng.call.is_active_seq(seq) {
                            return;
                        }
                        let drained = {
                            let mut state = eng.call.inner.borrow_mut();
                            let Some(active) = state.active.as_mut().filter(|a| a.seq == seq)
                            else {
                                return;
                            };
                            active.ice_flush_timer = None;
                            if !active.offer_delivery.is_acknowledged() {
                                return;
                            }
                            let batches = active.ice_batcher.drain_ready();
                            (active.peer, active.call_id, batches)
                        };
                        eng.spawn_ice_batches(vgen, seq, drained.0, drained.1, drained.2);
                    });
                    if let Some(active) = engine.call.inner.borrow_mut().active.as_mut()
                        && active.seq == seq
                    {
                        active.ice_flush_timer = Some(timer);
                    }
                }
            })
        };

        let on_connection_state = {
            let weak = self.handle.clone();
            Rc::new(move |conn: ConnectionState| {
                let Some(engine) = weak.upgrade() else {
                    return;
                };
                if !engine.is_live(vgen) || !engine.call.is_active_seq(seq) {
                    return;
                }
                match conn {
                    ConnectionState::Connected => {
                        let (start_loops, pending_restart_offer_gen) = {
                            let mut state = engine.call.inner.borrow_mut();
                            let Some(active) = state.active.as_mut().filter(|a| a.seq == seq)
                            else {
                                return;
                            };
                            active.ring_timeout = None;
                            active.connect_timeout = None;
                            active.disconnect_timeout = None;
                            // Round 8f H2: Preserve SDP negotiation ownership and arm the answer
                            // watchdog if a local ICE-restart offer is still awaiting its answer.
                            let pending_offer = active.clear_ice_restart_connectivity_state();
                            active.phase = CallPhase::Connected;
                            let first_connect = active.started_at_ms.is_none();
                            if first_connect {
                                active.started_at_ms = Some(now());
                                active.connected_monotonic_ms = Some(monotonic_now_ms());
                            }
                            (
                                first_connect.then_some(active.role == CallRole::Initiator),
                                pending_offer,
                            )
                        };
                        if let Some(neg_gen) = pending_restart_offer_gen {
                            let timer = engine.make_negotiation_timeout(vgen, seq, neg_gen);
                            if let Some(active) =
                                engine.call.inner.borrow_mut().active.as_mut().filter(|a| {
                                    a.seq == seq
                                        && a.coord.negotiation_owner_gen == Some(neg_gen)
                                        && a.coord.negotiation_timeout.is_none()
                                })
                            {
                                active.coord.negotiation_timeout = Some(timer);
                            }
                        }
                        bridge::stop_all_ringtones();
                        engine.call.sync_active_ui(&engine.ui);
                        if let Some(is_initiator) = start_loops {
                            engine.start_connected_loops(vgen, seq, is_initiator);
                        }
                    }
                    ConnectionState::Connecting => {
                        let changed = {
                            let mut state = engine.call.inner.borrow_mut();
                            let Some(active) = state.active.as_mut().filter(|a| a.seq == seq)
                            else {
                                return;
                            };
                            if matches!(active.phase, CallPhase::Calling | CallPhase::Ringing) {
                                active.phase = CallPhase::Connecting;
                                if active.connect_timeout.is_none()
                                    && active.started_at_ms.is_none()
                                {
                                    active.connect_timeout =
                                        Some(engine.make_connect_timeout(vgen, seq));
                                }
                                true
                            } else {
                                false
                            }
                        };
                        if changed {
                            engine.call.sync_active_ui(&engine.ui);
                        }
                    }
                    ConnectionState::Disconnected => {
                        let timer = engine.make_disconnect_timeout(vgen, seq);
                        let restart_role = {
                            let mut state = engine.call.inner.borrow_mut();
                            let Some(active) = state.active.as_mut().filter(|a| a.seq == seq)
                            else {
                                return;
                            };
                            if active.phase == CallPhase::Connected {
                                active.phase = CallPhase::Reconnecting;
                                if active.disconnect_timeout.is_none() {
                                    active.disconnect_timeout = Some(timer);
                                }
                                Some(active.role)
                            } else {
                                None
                            }
                        };
                        if let Some(role) = restart_role {
                            engine.release_push_to_talk();
                            engine.call.sync_active_ui(&engine.ui);
                            engine.schedule_disconnect_ice_restart(vgen, seq, role);
                        }
                    }
                    ConnectionState::Failed => {
                        engine.handle_transport_failed(vgen, seq, "Call connection failed.");
                    }
                    ConnectionState::Closed => {
                        spawn_local(async move {
                            if let Some(torn) = engine.take_active_call(Some(seq), false)
                                && engine.is_live(vgen)
                            {
                                let outcome = if torn.was_connected {
                                    CallLogOutcome::Completed
                                } else {
                                    CallLogOutcome::Failed
                                };
                                engine
                                    .record_call_log_bound(
                                        vgen,
                                        Some(torn.conversation_gen),
                                        torn.peer,
                                        CallLogEntry {
                                            video: torn.video,
                                            outgoing: torn.outgoing,
                                            outcome: outcome.into(),
                                            duration_secs: torn.duration_secs,
                                        },
                                        torn.ended_at_ms,
                                    )
                                    .await;
                            }
                        });
                    }
                    ConnectionState::New => {}
                }
            })
        };

        let on_ice_connection_state = {
            let weak = self.handle.clone();
            Rc::new(move |ice_state: IceConnectionState| {
                let Some(engine) = weak.upgrade() else {
                    return;
                };
                if !engine.is_live(vgen) || !engine.call.is_active_seq(seq) {
                    return;
                }
                match ice_state {
                    IceConnectionState::Connected | IceConnectionState::Completed => {
                        let (restored, pending_restart_offer_gen) = {
                            let mut state = engine.call.inner.borrow_mut();
                            if let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) {
                                // Round 8f H2: Keep SDP negotiation ownership intact while a sent
                                // ICE-restart offer still awaits its answer.
                                let pending_offer = active.clear_ice_restart_connectivity_state();
                                let restored = if active.phase == CallPhase::Reconnecting {
                                    active.disconnect_timeout = None;
                                    active.phase = CallPhase::Connected;
                                    true
                                } else {
                                    false
                                };
                                (restored, pending_offer)
                            } else {
                                (false, None)
                            }
                        };
                        if let Some(neg_gen) = pending_restart_offer_gen {
                            let timer = engine.make_negotiation_timeout(vgen, seq, neg_gen);
                            if let Some(active) =
                                engine.call.inner.borrow_mut().active.as_mut().filter(|a| {
                                    a.seq == seq
                                        && a.coord.negotiation_owner_gen == Some(neg_gen)
                                        && a.coord.negotiation_timeout.is_none()
                                })
                            {
                                active.coord.negotiation_timeout = Some(timer);
                            }
                        }
                        if restored {
                            engine.call.sync_active_ui(&engine.ui);
                        }
                    }
                    IceConnectionState::Disconnected => {
                        let timer = engine.make_disconnect_timeout(vgen, seq);
                        let restart_role = {
                            let mut state = engine.call.inner.borrow_mut();
                            if let Some(active) = state.active.as_mut().filter(|a| a.seq == seq)
                                && active.phase == CallPhase::Connected
                            {
                                active.phase = CallPhase::Reconnecting;
                                if active.disconnect_timeout.is_none() {
                                    active.disconnect_timeout = Some(timer);
                                }
                                Some(active.role)
                            } else {
                                None
                            }
                        };
                        if let Some(role) = restart_role {
                            engine.release_push_to_talk();
                            engine.call.sync_active_ui(&engine.ui);
                            engine.schedule_disconnect_ice_restart(vgen, seq, role);
                        }
                    }
                    IceConnectionState::Failed => {
                        engine.handle_transport_failed(
                            vgen,
                            seq,
                            "Could not establish peer media connection.",
                        );
                    }
                    _ => {}
                }
            })
        };

        let on_remote_track = {
            let weak = self.handle.clone();
            Rc::new(move |media| {
                if let Some(engine) = weak.upgrade()
                    && engine.is_live(vgen)
                {
                    engine.call.apply_remote_track(seq, media, &engine.ui);
                }
            })
        };

        let on_control_open = {
            let weak = self.handle.clone();
            Rc::new(move || {
                let Some(engine) = weak.upgrade() else {
                    return;
                };
                if !engine.is_live(vgen) || !engine.call.is_active_seq(seq) {
                    return;
                }
                let sync_info = {
                    let mut state = engine.call.inner.borrow_mut();
                    let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) else {
                        return;
                    };
                    active.control_open = true;
                    (
                        active.peer,
                        active.call_id,
                        active.audio_muted,
                        active.video_enabled,
                        active.screen_sharing,
                    )
                };
                engine.spawn_media_state_signal(
                    sync_info.0,
                    sync_info.1,
                    sync_info.2,
                    sync_info.3,
                    sync_info.4,
                );
            })
        };

        let on_control_close = {
            let weak = self.handle.clone();
            Rc::new(move || {
                if let Some(engine) = weak.upgrade()
                    && engine.is_live(vgen)
                    && let Some(active) = engine.call.inner.borrow_mut().active.as_mut()
                    && active.seq == seq
                {
                    active.control_open = false;
                }
            })
        };

        let on_control_message = {
            let weak = self.handle.clone();
            Rc::new(move |bytes: Vec<u8>| {
                let Some(engine) = weak.upgrade() else {
                    return;
                };
                if !engine.is_live(vgen) {
                    return;
                }
                let peer = {
                    let state = engine.call.inner.borrow();
                    state
                        .active
                        .as_ref()
                        .filter(|a| a.seq == seq)
                        .map(|a| a.peer)
                };
                if let Some(peer) = peer {
                    engine.dispatch_received_control_frame(seq, peer, bytes);
                }
            })
        };

        let on_screen_share_ended = {
            let weak = self.handle.clone();
            Rc::new(move || {
                let Some(engine) = weak.upgrade() else {
                    return;
                };
                if !engine.is_live(vgen) || !engine.call.is_active_seq(seq) {
                    return;
                }
                let info = {
                    let mut state = engine.call.inner.borrow_mut();
                    let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) else {
                        return;
                    };
                    if !active.screen_sharing && !active.screen_audio_sharing {
                        return;
                    }
                    active.screen_sharing = false;
                    active.screen_audio_sharing = false;
                    (
                        active.peer,
                        active.call_id,
                        active.audio_muted,
                        active.video_enabled,
                    )
                };
                engine.call.sync_active_ui(&engine.ui);
                engine.spawn_media_state_signal(info.0, info.1, info.2, info.3, false);
            })
        };

        let on_screen_audio_ended = {
            let weak = self.handle.clone();
            Rc::new(move || {
                if let Some(engine) = weak.upgrade()
                    && engine.is_live(vgen)
                {
                    engine.call.apply_screen_audio_ended(seq, &engine.ui);
                }
            })
        };

        let on_local_audio_ended = {
            let weak = self.handle.clone();
            Rc::new(move || {
                let Some(engine) = weak.upgrade() else {
                    return;
                };
                if !engine.is_live(vgen) || !engine.call.is_active_seq(seq) {
                    return;
                }
                if let Some((peer, call_id, video_enabled, screen_sharing)) =
                    engine.call.apply_local_audio_ended(seq, &engine.ui)
                {
                    if let Some(bridge) = engine
                        .call
                        .inner
                        .borrow()
                        .active
                        .as_ref()
                        .filter(|a| a.seq == seq)
                        .and_then(|a| a.bridge.clone())
                    {
                        let _ = bridge.set_audio_muted(true);
                    }
                    engine.sync_active_media_session_state(seq);
                    engine.spawn_media_state_signal(
                        peer,
                        call_id,
                        true,
                        video_enabled,
                        screen_sharing,
                    );
                }
                engine.notify_if_live(
                    vgen,
                    "Microphone was disconnected; select another microphone to unmute.",
                );
            })
        };

        let on_local_video_ended = {
            let weak = self.handle.clone();
            Rc::new(move || {
                let Some(engine) = weak.upgrade() else {
                    return;
                };
                if !engine.is_live(vgen) || !engine.call.is_active_seq(seq) {
                    return;
                }
                if let Some((peer, call_id, audio_muted, screen_sharing)) =
                    engine.call.apply_local_video_ended(seq, &engine.ui)
                {
                    engine.spawn_media_state_signal(
                        peer,
                        call_id,
                        audio_muted,
                        false,
                        screen_sharing,
                    );
                }
            })
        };

        let on_autoplay_blocked = {
            let weak = self.handle.clone();
            Rc::new(move |blocked: bool| {
                if let Some(engine) = weak.upgrade()
                    && engine.is_live(vgen)
                {
                    engine.call.apply_autoplay_blocked(seq, blocked, &engine.ui);
                }
            })
        };

        let on_speaking_levels = {
            let weak = self.handle.clone();
            Rc::new(move |levels| {
                if let Some(engine) = weak.upgrade()
                    && engine.is_live(vgen)
                {
                    engine.call.apply_speaking_levels(seq, levels, &engine.ui);
                }
            })
        };

        let on_media_session_action = {
            let weak = self.handle.clone();
            Rc::new(move |action: String| {
                let Some(eng) = weak.upgrade() else {
                    return;
                };
                if !eng.is_live(vgen) || !eng.call.is_active_seq(seq) {
                    return;
                }
                match action.as_str() {
                    "togglemicrophone" => {
                        let _ = eng.toggle_call_mute();
                        eng.sync_active_media_session_state(seq);
                    }
                    "togglecamera" => {
                        spawn_local(async move {
                            eng.execute_media_session_action(vgen, seq, "togglecamera")
                                .await;
                        });
                    }
                    "hangup" => {
                        spawn_local(async move {
                            eng.execute_media_session_action(vgen, seq, "hangup").await;
                        });
                    }
                    _ => {}
                }
            })
        };

        let on_pip_state_changed = {
            let weak = self.handle.clone();
            Rc::new(move |active: bool| {
                if let Some(eng) = weak.upgrade()
                    && eng.is_live(vgen)
                {
                    eng.call.apply_pip_state(seq, active, &eng.ui);
                }
            })
        };

        let on_audio_output_confirmed = {
            let weak = self.handle.clone();
            Rc::new(move |device_id: String| {
                let Some(eng) = weak.upgrade() else {
                    return;
                };
                if !eng.is_live(vgen) || !eng.call.is_active_seq(seq) {
                    return;
                }
                // Round 8h DR #5: Preserve `Some("")` when `setSinkId("")` confirms System default
                // so UI accessibility (`aria-selected`) distinguishes confirmed default routing
                // from an unconfirmed/failed route (`None`), and clear persisted preference.
                let confirmed = Some(device_id);
                if eng
                    .call
                    .apply_audio_output_confirmed(seq, confirmed.clone(), &eng.ui)
                {
                    eng.spawn_persist_preferred_device(vgen, None, None, confirmed);
                }
            })
        };

        let on_audio_output_error = {
            let weak = self.handle.clone();
            Rc::new(move |err: String| {
                let Some(eng) = weak.upgrade() else {
                    return;
                };
                if !eng.is_live(vgen) || !eng.call.is_active_seq(seq) {
                    return;
                }
                eng.log_if_live(vgen, format!("preferred speaker routing failed: {err}"));
                eng.notify_if_live(vgen, err);
            })
        };

        let on_error = {
            let weak = self.handle.clone();
            Rc::new(move |err: String| {
                let Some(engine) = weak.upgrade() else {
                    return;
                };
                if !engine.is_live(vgen) || !engine.call.is_active_seq(seq) {
                    return;
                }
                spawn_local(async move {
                    engine
                        .fail_active_call(vgen, seq, CallEndReason::Failed, Some(err))
                        .await;
                });
            })
        };

        CallBridgeCallbacks {
            on_ice_candidate,
            on_connection_state,
            on_ice_connection_state,
            on_remote_track,
            on_control_open,
            on_control_close,
            on_control_message,
            on_screen_share_ended,
            on_screen_audio_ended,
            on_local_audio_ended,
            on_local_video_ended,
            on_autoplay_blocked,
            on_speaking_levels,
            on_media_session_action,
            on_pip_state_changed,
            on_audio_output_confirmed,
            on_audio_output_error,
            on_error,
        }
    }
}
