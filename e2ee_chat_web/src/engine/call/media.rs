//! In-call mute, camera, screen sharing, PiP, MediaSession actions, and DOM stream attachment.

use super::*;

impl<V: VaultStore> Engine<V> {
    /// Toggle local microphone mute during an active call, returning the new `audio_muted` state.
    /// Explicit mute changes always cancel any active push-to-talk hold (`P1.1`).
    #[allow(dead_code)] // Consumed by Phase 2b call UI.
    pub fn toggle_call_mute(&self) -> Result<bool, String> {
        let (bridge, new_muted, peer, call_id, video_enabled, screen_sharing) = {
            let mut state = self.call.inner.borrow_mut();
            let active = state
                .active
                .as_mut()
                .ok_or_else(|| "No active call.".to_string())?;
            let bridge = active
                .bridge
                .clone()
                .ok_or_else(|| "Call media is still initializing.".to_string())?;
            let next = !active.audio_muted;
            (
                bridge,
                next,
                active.peer,
                active.call_id,
                active.video_enabled,
                active.screen_sharing,
            )
        };
        bridge.set_audio_muted(new_muted)?;
        {
            let mut state = self.call.inner.borrow_mut();
            if let Some(active) = state.active.as_mut()
                && active.call_id == call_id
            {
                active.audio_muted = new_muted;
                active.coord.ptt_active = false;
                active.coord.ptt_restore_muted = false;
            }
        }
        self.call.sync_active_ui(&self.ui);
        self.spawn_media_state_signal(peer, call_id, new_muted, video_enabled, screen_sharing);
        Ok(new_muted)
    }

    /// Begin a push-to-talk transmission while muted during a `Connected` call with ready media
    /// (`P1.1`). Preserves persistent muted intent in `coord.ptt_restore_muted` so glare,
    /// minimization, tab hiding, reconnection, or bridge unavailability never leave the microphone
    /// unmuted. Returns `Ok(true)` if PTT activated, `Ok(false)` if ineligible or already active.
    pub fn start_push_to_talk(&self) -> Result<bool, String> {
        let (bridge, peer, call_id, video_enabled, screen_sharing) = {
            let mut state = self.call.inner.borrow_mut();
            let Some(active) = state.active.as_mut() else {
                return Ok(false);
            };
            if active.phase != CallPhase::Connected
                || !active.media_ready
                || !active.audio_muted
                || active.coord.ptt_active
            {
                return Ok(false);
            }
            let Some(bridge) = active.bridge.clone() else {
                return Ok(false);
            };
            active.coord.ptt_active = true;
            active.coord.ptt_restore_muted = true;
            (
                bridge,
                active.peer,
                active.call_id,
                active.video_enabled,
                active.screen_sharing,
            )
        };
        if let Err(err) = bridge.set_audio_muted(false) {
            let mut state = self.call.inner.borrow_mut();
            if let Some(active) = state.active.as_mut()
                && active.call_id == call_id
            {
                active.coord.ptt_active = false;
                active.coord.ptt_restore_muted = false;
            }
            return Err(err);
        }
        {
            let mut state = self.call.inner.borrow_mut();
            if let Some(active) = state.active.as_mut()
                && active.call_id == call_id
            {
                active.audio_muted = false;
            }
        }
        self.call.sync_active_ui(&self.ui);
        self.spawn_media_state_signal(peer, call_id, false, video_enabled, screen_sharing);
        Ok(true)
    }

    /// Idempotently release an active push-to-talk hold and restore the muted microphone state
    /// (`P1.1`), retaining `audio_muted = true` even if the bridge is temporarily unavailable.
    pub fn release_push_to_talk(&self) {
        let restore = {
            let mut state = self.call.inner.borrow_mut();
            let Some(active) = state.active.as_mut() else {
                return;
            };
            if !active.coord.ptt_active && !active.coord.ptt_restore_muted {
                return;
            }
            active.coord.ptt_active = false;
            active.coord.ptt_restore_muted = false;
            let was_unmuted = !active.audio_muted;
            active.audio_muted = true;
            (
                active.bridge.clone(),
                was_unmuted,
                active.peer,
                active.call_id,
                active.video_enabled,
                active.screen_sharing,
            )
        };
        let (bridge, was_unmuted, peer, call_id, video_enabled, screen_sharing) = restore;
        if let Some(bridge) = bridge {
            let _ = bridge.set_audio_muted(true);
        }
        self.call.sync_active_ui(&self.ui);
        if was_unmuted {
            self.spawn_media_state_signal(peer, call_id, true, video_enabled, screen_sharing);
        }
    }

    /// Toggle local camera video during an active call, renegotiating SDP via `CallRenegotiate`
    /// if adding a video track to an audio-only call.
    ///
    /// Turning the camera **OFF** (`want == false`) takes priority independent of connection phase
    /// and any in-flight start renegotiation (`P2-11`), immediately disabling local capture and
    /// notifying the peer asynchronously. Turning the camera **ON** remains gated on
    /// `CallPhase::Connected`. Returns the new `video_enabled` state.
    #[allow(dead_code)] // Consumed by Phase 2b call UI.
    pub async fn toggle_call_video(&self) -> Result<bool, String> {
        let vgen = self.vault_gen();
        let (seq, bridge, want, peer, call_id, audio_muted, screen_sharing, offer_sent) = {
            let mut state = self.call.inner.borrow_mut();
            let active = state
                .active
                .as_mut()
                .ok_or_else(|| "No active call.".to_string())?;
            let want = !active.video_enabled;
            if !active.media_ready {
                return Err("Call media is still initializing.".to_string());
            }
            let phase_allowed = if want {
                active.phase == CallPhase::Connected
            } else {
                matches!(
                    active.phase,
                    CallPhase::Calling
                        | CallPhase::Ringing
                        | CallPhase::Connecting
                        | CallPhase::Connected
                        | CallPhase::Reconnecting
                )
            };
            if !phase_allowed {
                return Err(
                    "Wait until the call connects before turning your camera on.".to_string(),
                );
            }
            // P2-11: Only deduplicate concurrent START attempts; STOP always runs immediately even
            // while a slow start renegotiation push is still in flight.
            if want && active.video_toggle_in_flight {
                return Ok(active.video_enabled);
            }
            let bridge = active
                .bridge
                .clone()
                .ok_or_else(|| "Call media is still initializing.".to_string())?;
            if want {
                active.video_toggle_in_flight = true;
            } else {
                // Immediately mark camera OFF so any in-flight start negotiation sees the stop and
                // rolls back cleanly (`P2-11`).
                active.video_enabled = false;
            }
            (
                active.seq,
                bridge,
                want,
                active.peer,
                active.call_id,
                active.audio_muted,
                active.screen_sharing,
                active.offer_delivery.is_acknowledged(),
            )
        };

        // P2-11: Fast priority STOP path — shuts down local camera immediately without blocking on
        // network signaling or connection phase.
        if !want {
            self.call.sync_active_ui(&self.ui);
            let res = bridge.set_video_enabled(false).await;
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                return Ok(false);
            }
            if let Err(err) = res
                && !is_superseded_error(&err)
            {
                self.sync_active_media_session_state(seq);
                return Err(err);
            }
            self.sync_active_media_session_state(seq);
            let (cur_audio_muted, cur_screen_sharing, cur_offer_sent) = {
                let state = self.call.inner.borrow();
                state.active.as_ref().filter(|a| a.seq == seq).map_or(
                    (audio_muted, screen_sharing, offer_sent),
                    |a| {
                        (
                            a.audio_muted,
                            a.screen_sharing,
                            a.offer_delivery.is_acknowledged(),
                        )
                    },
                )
            };
            if cur_offer_sent {
                self.spawn_media_state_signal(
                    peer,
                    call_id,
                    cur_audio_muted,
                    false,
                    cur_screen_sharing,
                );
            }
            return Ok(false);
        }

        let _toggle_guard = scopeguard::guard((), |()| {
            if let Some(active) = self
                .call
                .inner
                .borrow_mut()
                .active
                .as_mut()
                .filter(|a| a.seq == seq)
            {
                active.video_toggle_in_flight = false;
            }
        });

        let needs_reneg = match bridge.set_video_enabled(true).await {
            Ok(v) => v,
            Err(err) => {
                if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                    return Ok(true);
                }
                if is_superseded_error(&err) {
                    let current = self
                        .call
                        .inner
                        .borrow()
                        .active
                        .as_ref()
                        .filter(|a| a.seq == seq)
                        .is_some_and(|a| a.video_enabled);
                    return Ok(current);
                }
                self.sync_active_media_session_state(seq);
                return Err(err);
            }
        };
        if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
            return Ok(true);
        }
        let (still_connected, offer_sent, current_audio_muted, current_screen_sharing) = {
            let cam_info = bridge.camera_info();
            let mut state = self.call.inner.borrow_mut();
            if let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) {
                active.video_enabled = true;
                active.video = true;
                active.camera_facing = cam_info.facing_mode;
                active.local_video_mirrored = cam_info.mirrored;
                if let Some(dev_id) = cam_info.device_id {
                    active.selected_video_in = Some(dev_id);
                }
                (
                    active.phase == CallPhase::Connected,
                    active.offer_delivery.is_acknowledged(),
                    active.audio_muted,
                    active.screen_sharing,
                )
            } else {
                (false, false, audio_muted, screen_sharing)
            }
        };
        self.call.sync_active_ui(&self.ui);

        if needs_reneg {
            if !still_connected {
                if let Some(active) = self
                    .call
                    .inner
                    .borrow_mut()
                    .active
                    .as_mut()
                    .filter(|a| a.seq == seq)
                {
                    active.video_enabled = false;
                }
                self.call.sync_active_ui(&self.ui);
                let _ = bridge.set_video_enabled(false).await;
                self.sync_active_media_session_state(seq);
                return Err(
                    "Call is no longer connected; retry camera video once reconnected.".to_string(),
                );
            }
            // P2-8 + Round 8f H5: Coordinate with any already in-flight SDP negotiation and
            // attribute newly introduced camera capture to this negotiation generation.
            let neg_gen = {
                let mut state = self.call.inner.borrow_mut();
                if let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) {
                    if !active.video_enabled {
                        return Ok(false);
                    }
                    if active.coord.negotiation_in_flight {
                        active.coord.pending_renegotiation = true;
                        active
                            .coord
                            .pending_renegotiation_media
                            .merge(crate::call::manager::NegotiationMediaDelta::camera_only());
                        None
                    } else {
                        Some(active.coord.begin_negotiation_with_media(
                            crate::call::manager::NegotiationMediaDelta::camera_only(),
                        ))
                    }
                } else {
                    return Ok(true);
                }
            };
            let Some(neg_gen) = neg_gen else {
                if self.is_live(vgen) && self.call.is_active_seq(seq) {
                    let _ = self.refresh_call_devices_for_seq(vgen, seq).await;
                }
                return Ok(true);
            };

            let sdp = match bridge.create_offer_checked(false, false).await {
                Ok(bridge::OfferOutcome::Created(sdp)) => sdp,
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
                    // P2 #5: Polite glare preempted our local offer; keep desired camera video
                    // enabled so the winning remote negotiation + polite rollback recovery
                    // preserves and negotiates our video cleanly.
                    return Ok(true);
                }
                Err(err) => {
                    if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                        return Ok(true);
                    }
                    let was_stopped = {
                        let mut state = self.call.inner.borrow_mut();
                        if let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) {
                            active.coord.clear_negotiation(neg_gen);
                            let already_off = !active.video_enabled;
                            active.video_enabled = false;
                            already_off
                        } else {
                            true
                        }
                    };
                    if was_stopped {
                        self.drain_pending_renegotiation_if_stable(vgen, seq, &bridge, false)
                            .await;
                        return Ok(false);
                    }
                    self.call.sync_active_ui(&self.ui);
                    let _ = bridge.set_video_enabled(false).await;
                    self.sync_active_media_session_state(seq);
                    self.drain_pending_renegotiation_if_stable(vgen, seq, &bridge, false)
                        .await;
                    return Err(err);
                }
            };
            if self.is_live(vgen) && self.call.is_active_seq(seq) {
                // P2 #10 + P2-11: Revalidate negotiation ownership AND whether user tapped Stop
                // Camera while `create_offer` ran; if stopped, roll back our own offer, clear
                // `neg_gen`, and drain any deferred screen-share renegotiation (`P2 #11`).
                let latest_flags = {
                    let state = self.call.inner.borrow();
                    state
                        .active
                        .as_ref()
                        .filter(|a| a.seq == seq && a.coord.negotiation_owner_gen == Some(neg_gen))
                        .map(|a| (a.video_enabled, a.screen_sharing))
                };
                let Some((still_want_video, latest_screen_sharing)) = latest_flags else {
                    return Ok(self
                        .call
                        .inner
                        .borrow()
                        .active
                        .as_ref()
                        .filter(|a| a.seq == seq)
                        .is_some_and(|a| a.video_enabled));
                };
                if !still_want_video {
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
                    self.drain_pending_renegotiation_if_stable(vgen, seq, &bridge, false)
                        .await;
                    return Ok(false);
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
                let signal = CallSignal {
                    call_id: call_id.to_vec(),
                    sent_at_ms: now(),
                    payload: Some(CallPayload::Renegotiate(CallRenegotiate {
                        sdp,
                        is_answer: false,
                        video: true,
                        screen_sharing: latest_screen_sharing,
                        offer_gen: Some(neg_gen),
                    })),
                };
                if let Err(err) = self.send_in_call_signal(peer, signal).await {
                    if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                        return Ok(true);
                    }
                    // P2 #10 + Round 8f P2-2: Only roll back AND tear down camera if `neg_gen`
                    // STILL owns negotiation! A newer camera start must never be undone by an
                    // earlier failed send.
                    let still_owns = self.call.inner.borrow().active.as_ref().is_some_and(|a| {
                        a.seq == seq && a.coord.negotiation_owner_gen == Some(neg_gen)
                    });
                    if still_owns {
                        let _ = bridge.rollback_local_offer().await;
                    }
                    let should_teardown = {
                        let mut state = self.call.inner.borrow_mut();
                        if let Some(active) = state.active.as_mut().filter(|a| {
                            a.seq == seq && a.coord.negotiation_owner_gen == Some(neg_gen)
                        }) {
                            active.coord.clear_negotiation(neg_gen);
                            active.prune_obsolete_queued_offers(Some(neg_gen));
                            let was_on = active.video_enabled;
                            active.video_enabled = false;
                            was_on
                        } else {
                            false
                        }
                    };
                    if !should_teardown {
                        self.drain_pending_renegotiation_if_stable(vgen, seq, &bridge, false)
                            .await;
                        return Ok(self
                            .call
                            .inner
                            .borrow()
                            .active
                            .as_ref()
                            .filter(|a| a.seq == seq)
                            .is_some_and(|a| a.video_enabled));
                    }
                    self.call.sync_active_ui(&self.ui);
                    let _ = bridge.set_video_enabled(false).await;
                    self.sync_active_media_session_state(seq);
                    self.drain_pending_renegotiation_if_stable(vgen, seq, &bridge, false)
                        .await;
                    return Err(err);
                }
            }
        } else if offer_sent {
            let signal = CallSignal {
                call_id: call_id.to_vec(),
                sent_at_ms: now(),
                payload: Some(CallPayload::MediaState(CallMediaState {
                    audio_muted: current_audio_muted,
                    video_enabled: true,
                    screen_sharing: current_screen_sharing,
                })),
            };
            let _ = self.send_in_call_signal(peer, signal).await;
        }
        // On iOS Safari, camera IDs/labels only populate after video permission is granted.
        if self.is_live(vgen) && self.call.is_active_seq(seq) {
            let _ = self.refresh_call_devices_for_seq(vgen, seq).await;
        }
        let final_state = self
            .call
            .inner
            .borrow()
            .active
            .as_ref()
            .filter(|a| a.seq == seq)
            .is_some_and(|a| a.video_enabled);
        Ok(final_state)
    }

    /// Start or stop screen sharing on dedicated Slot 1 during an active call (leaving camera
    /// Slot 0 and `video_enabled` untouched), renegotiating SDP if needed.
    ///
    /// Stopping screen share (`currently_sharing == true`) takes priority independent of
    /// connection phase (`Connected` or `Reconnecting`) and any in-flight start renegotiation
    /// (`P2-11`). Starting screen share remains gated on `CallPhase::Connected`. Returns the new
    /// `screen_sharing` state.
    #[allow(dead_code)] // Consumed by Phase 2b call UI.
    pub async fn toggle_screen_share(&self) -> Result<bool, String> {
        let vgen = self.vault_gen();
        let (
            seq,
            bridge,
            currently_sharing_or_starting,
            start_gen,
            peer,
            call_id,
            audio_muted,
            video_enabled,
        ) = {
            let mut state = self.call.inner.borrow_mut();
            let active = state
                .active
                .as_mut()
                .ok_or_else(|| "No active call.".to_string())?;
            if !active.media_ready {
                return Err("Call media is still initializing.".to_string());
            }
            // P1 #3: Treat both live `screen_sharing` AND in-progress `screen_share_starting`
            // (when display capture may already be live while audio-mixer setup awaits) as
            // immediately stoppable!
            let currently_sharing_or_starting =
                active.screen_sharing || active.coord.screen_share_starting;
            let phase_allowed = if currently_sharing_or_starting {
                matches!(
                    active.phase,
                    CallPhase::Calling
                        | CallPhase::Ringing
                        | CallPhase::Connecting
                        | CallPhase::Connected
                        | CallPhase::Reconnecting
                )
            } else {
                active.phase == CallPhase::Connected
            };
            if !phase_allowed {
                return Err("Wait until the call connects before sharing your screen.".to_string());
            }
            // P2-11 + Round 8f M8: Only deduplicate concurrent START attempts; STOP always runs
            // immediately and releases the logical start guard even while the browser capture
            // picker promise is still settling.
            if !currently_sharing_or_starting && active.screen_share_toggle_gen.is_some() {
                return Ok(active.screen_sharing);
            }
            let bridge = active
                .bridge
                .clone()
                .ok_or_else(|| "Call media is still initializing.".to_string())?;
            let start_gen = if currently_sharing_or_starting {
                active.coord.cancel_screen_share_start();
                active.screen_share_toggle_gen = None;
                active.screen_sharing = false;
                active.screen_audio_sharing = false;
                0
            } else {
                let start_gen = active.coord.begin_screen_share_start();
                active.screen_share_toggle_gen = Some(start_gen);
                start_gen
            };
            (
                active.seq,
                bridge,
                currently_sharing_or_starting,
                start_gen,
                active.peer,
                active.call_id,
                active.audio_muted,
                active.video_enabled,
            )
        };

        // P1 #3 + P2-11: Fast priority STOP path — cancels startup or stops live local screen
        // capture immediately without waiting on network signaling or requiring `Connected`.
        if currently_sharing_or_starting {
            self.call.sync_active_ui(&self.ui);
            if let Err(err) = bridge.stop_screen_share().await {
                if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                    return Ok(false);
                }
                if !is_superseded_error(&err) {
                    return Err(err);
                }
            }
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                return Ok(false);
            }
            let (current_audio_muted, current_video_enabled) = {
                let state = self.call.inner.borrow();
                state
                    .active
                    .as_ref()
                    .filter(|a| a.seq == seq)
                    .map_or((audio_muted, video_enabled), |a| {
                        (a.audio_muted, a.video_enabled)
                    })
            };
            self.spawn_media_state_signal(
                peer,
                call_id,
                current_audio_muted,
                current_video_enabled,
                false,
            );
            return Ok(false);
        }

        // Publish `screen_share_starting = true` to UI BEFORE awaiting `start_screen_share()` so
        // the Stop button stays immediately clickable even while audio-mixer setup awaits (`P1 #3`).
        self.call.sync_active_ui(&self.ui);

        let _toggle_guard = scopeguard::guard((), |()| {
            let changed = if let Some(active) = self
                .call
                .inner
                .borrow_mut()
                .active
                .as_mut()
                .filter(|a| a.seq == seq)
            {
                if active.screen_share_toggle_gen == Some(start_gen) {
                    active.screen_share_toggle_gen = None;
                }
                active.coord.finish_screen_share_start(start_gen)
            } else {
                false
            };
            if changed {
                self.call.sync_active_ui(&self.ui);
            }
        });

        let start_res = match bridge.start_screen_share().await {
            Ok(v) => v,
            Err(err) => {
                if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                    return Ok(false);
                }
                if is_superseded_error(&err) {
                    return Ok(false);
                }
                return Err(err);
            }
        };
        if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
            return Ok(true);
        }
        // P1 #3: Verify this start generation was NOT cancelled by priority STOP while
        // `start_screen_share()` was awaiting! If invalidated, tear down the newly started share
        // immediately and never restore `screen_sharing = true`.
        let (start_still_valid, has_newer_share) = {
            let mut state = self.call.inner.borrow_mut();
            state
                .active
                .as_mut()
                .filter(|a| a.seq == seq)
                .map_or((false, false), |a| {
                    let valid = a.coord.finish_screen_share_start(start_gen);
                    let newer = a.screen_sharing || a.coord.screen_share_starting;
                    (valid, newer)
                })
        };
        if !start_still_valid {
            self.call.sync_active_ui(&self.ui);
            if !has_newer_share {
                let _ = bridge.stop_screen_share().await;
            }
            return Ok(false);
        }
        let (still_connected, current_audio_muted, current_video_enabled) = {
            let mut state = self.call.inner.borrow_mut();
            if let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) {
                active.screen_sharing = true;
                active.screen_audio_sharing = start_res.has_audio;
                active.video = true;
                (
                    active.phase == CallPhase::Connected,
                    active.audio_muted,
                    active.video_enabled,
                )
            } else {
                (false, audio_muted, video_enabled)
            }
        };
        self.call.sync_active_ui(&self.ui);

        if start_res.needs_reneg {
            if !still_connected {
                if let Some(active) = self
                    .call
                    .inner
                    .borrow_mut()
                    .active
                    .as_mut()
                    .filter(|a| a.seq == seq)
                {
                    active.screen_sharing = false;
                    active.screen_audio_sharing = false;
                }
                self.call.sync_active_ui(&self.ui);
                let _ = bridge.stop_screen_share().await;
                return Err(
                    "Call is no longer connected; retry screen sharing once reconnected."
                        .to_string(),
                );
            }
            // P2-8 + Round 8f H5: Coordinate with any already in-flight SDP negotiation and
            // attribute newly introduced screen sharing to this negotiation generation.
            let neg_gen = {
                let mut state = self.call.inner.borrow_mut();
                if let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) {
                    if !active.screen_sharing {
                        return Ok(false);
                    }
                    if active.coord.negotiation_in_flight {
                        active.coord.pending_renegotiation = true;
                        active.coord.pending_renegotiation_media.merge(
                            crate::call::manager::NegotiationMediaDelta::screen_share_only(),
                        );
                        None
                    } else {
                        Some(active.coord.begin_negotiation_with_media(
                            crate::call::manager::NegotiationMediaDelta::screen_share_only(),
                        ))
                    }
                } else {
                    return Ok(true);
                }
            };
            let Some(neg_gen) = neg_gen else {
                return Ok(true);
            };

            let sdp = match bridge.create_offer_checked(false, false).await {
                Ok(bridge::OfferOutcome::Created(sdp)) => sdp,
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
                    // P2 #5: Polite glare preempted our local offer; keep local screen capture
                    // live so the winning remote negotiation + polite rollback recovery preserves
                    // and negotiates our screen share cleanly.
                    return Ok(true);
                }
                Err(err) => {
                    if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                        return Ok(true);
                    }
                    // Round 8f P2-2: Require `start_gen` ownership before clearing screen-share
                    // flags or stopping capture so a late failure never stops a replacement share.
                    let should_teardown = {
                        let mut state = self.call.inner.borrow_mut();
                        if let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) {
                            active.coord.clear_negotiation(neg_gen);
                            active.prune_obsolete_queued_offers(Some(neg_gen));
                            if active.coord.screen_share_start_gen == start_gen
                                && active.screen_sharing
                            {
                                active.screen_sharing = false;
                                active.screen_audio_sharing = false;
                                true
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    };
                    if !should_teardown {
                        self.drain_pending_renegotiation_if_stable(vgen, seq, &bridge, false)
                            .await;
                        return Ok(self
                            .call
                            .inner
                            .borrow()
                            .active
                            .as_ref()
                            .filter(|a| a.seq == seq)
                            .is_some_and(|a| a.screen_sharing));
                    }
                    self.call.sync_active_ui(&self.ui);
                    let _ = bridge.stop_screen_share().await;
                    self.drain_pending_renegotiation_if_stable(vgen, seq, &bridge, false)
                        .await;
                    return Err(err);
                }
            };
            if self.is_live(vgen) && self.call.is_active_seq(seq) {
                // P2 #10 + P2-11: Revalidate ownership AND whether user stopped sharing while
                // `create_offer` ran; roll back our own offer and drain any deferred camera
                // renegotiation (`P2 #11`).
                let latest_flags = {
                    let state = self.call.inner.borrow();
                    state
                        .active
                        .as_ref()
                        .filter(|a| a.seq == seq && a.coord.negotiation_owner_gen == Some(neg_gen))
                        .map(|a| (a.video_enabled, a.screen_sharing))
                };
                let Some((latest_video, still_sharing)) = latest_flags else {
                    return Ok(self
                        .call
                        .inner
                        .borrow()
                        .active
                        .as_ref()
                        .filter(|a| a.seq == seq)
                        .is_some_and(|a| a.screen_sharing));
                };
                if !still_sharing {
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
                    self.drain_pending_renegotiation_if_stable(vgen, seq, &bridge, false)
                        .await;
                    return Ok(false);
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
                let signal = CallSignal {
                    call_id: call_id.to_vec(),
                    sent_at_ms: now(),
                    payload: Some(CallPayload::Renegotiate(CallRenegotiate {
                        sdp,
                        is_answer: false,
                        video: latest_video,
                        screen_sharing: true,
                        offer_gen: Some(neg_gen),
                    })),
                };
                if let Err(err) = self.send_in_call_signal(peer, signal).await {
                    if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                        return Ok(true);
                    }
                    // P2 #10 + Round 8f P2-2: Only roll back if `neg_gen` STILL owns negotiation,
                    // AND revalidate `start_gen` + `neg_gen` AFTER rollback before stopping capture!
                    let still_owns = self.call.inner.borrow().active.as_ref().is_some_and(|a| {
                        a.seq == seq && a.coord.negotiation_owner_gen == Some(neg_gen)
                    });
                    if still_owns {
                        let _ = bridge.rollback_local_offer().await;
                    }
                    let should_teardown = {
                        let mut state = self.call.inner.borrow_mut();
                        if let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) {
                            let owned_neg = active.coord.negotiation_owner_gen == Some(neg_gen);
                            active.coord.clear_negotiation(neg_gen);
                            active.prune_obsolete_queued_offers(Some(neg_gen));
                            if owned_neg
                                && active.coord.screen_share_start_gen == start_gen
                                && active.screen_sharing
                            {
                                active.screen_sharing = false;
                                active.screen_audio_sharing = false;
                                true
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    };
                    if !should_teardown {
                        self.drain_pending_renegotiation_if_stable(vgen, seq, &bridge, false)
                            .await;
                        return Ok(self
                            .call
                            .inner
                            .borrow()
                            .active
                            .as_ref()
                            .filter(|a| a.seq == seq)
                            .is_some_and(|a| a.screen_sharing));
                    }
                    self.call.sync_active_ui(&self.ui);
                    let _ = bridge.stop_screen_share().await;
                    self.drain_pending_renegotiation_if_stable(vgen, seq, &bridge, false)
                        .await;
                    return Err(err);
                }
            }
        } else {
            let signal = CallSignal {
                call_id: call_id.to_vec(),
                sent_at_ms: now(),
                payload: Some(CallPayload::MediaState(CallMediaState {
                    audio_muted: current_audio_muted,
                    video_enabled: current_video_enabled,
                    screen_sharing: true,
                })),
            };
            let _ = self.send_in_call_signal(peer, signal).await;
        }
        let final_state = self
            .call
            .inner
            .borrow()
            .active
            .as_ref()
            .filter(|a| a.seq == seq)
            .is_some_and(|a| a.screen_sharing);
        Ok(final_state)
    }

    /// Minimize or expand the active call view (allowing chat navigation during a call).
    #[allow(dead_code)] // Consumed by Phase 2b call UI.
    pub fn set_call_minimized(&self, minimized: bool) {
        if minimized {
            self.release_push_to_talk();
        }
        let (changed, bridge) = {
            let mut state = self.call.inner.borrow_mut();
            let Some(active) = state.active.as_mut() else {
                return;
            };
            let changed = active.minimized != minimized;
            active.minimized = minimized;
            (changed, active.bridge.clone())
        };
        if changed && let Some(bridge) = bridge {
            // Minimizing unmounts `#call-remote-video`; expanding unmounts `#call-mini-video`.
            // Exit any browser PiP tied to the unmounting element before Leptos detaches it so
            // Chromium never leaves a frozen detached PiP window or blocks subsequent Auto-PiP.
            let unmounting_el = if minimized {
                "call-remote-video"
            } else {
                "call-mini-video"
            };
            bridge.exit_pip_if_detached(Some(unmounting_el));
        }
        self.call.sync_active_ui(&self.ui);
        if minimized {
            self.schedule_mark_open_chat_read();
        }
    }

    /// Synchronously unlock the shared Web Audio context and re-trigger `.play()` on attached call
    /// `<video>`/`<audio>` elements (called from a user tap when Safari/iOS blocked autoplay),
    /// clearing `ActiveCallUi::audio_playback_blocked`.
    #[allow(dead_code)] // Consumed by Wave 2 mobile call UI.
    pub fn resume_call_media(&self) {
        bridge::unlock_audio_context();
        let active_info = {
            let state = self.call.inner.borrow();
            state.active.as_ref().map(|a| (a.seq, a.bridge.clone()))
        };
        if let Some((seq, bridge)) = active_info {
            self.call.apply_autoplay_blocked(seq, false, &self.ui);
            if let Some(bridge) = bridge {
                bridge.resume_media();
            }
        }
    }

    /// Toggle browser Picture-in-Picture on `<video id=video_el_id>` during an active call via
    /// the active [`CallBridge`], returning `Ok(true)` when PiP entered and `Ok(false)` when PiP
    /// exited.
    pub async fn toggle_call_browser_pip(&self, video_el_id: &str) -> Result<bool, String> {
        let vgen = self.vault_gen();
        let (seq, bridge) = {
            let state = self.call.inner.borrow();
            let active = state
                .active
                .as_ref()
                .ok_or_else(|| "No active call.".to_string())?;
            let bridge = active
                .bridge
                .clone()
                .ok_or_else(|| "Call media is still initializing.".to_string())?;
            (active.seq, bridge)
        };
        let active_pip = bridge.toggle_picture_in_picture(video_el_id).await?;
        if self.is_live(vgen) {
            self.call.apply_pip_state(seq, active_pip, &self.ui);
        }
        Ok(active_pip)
    }

    /// Push the active call's authoritative `(audio_muted, video_enabled)` flags to
    /// `navigator.mediaSession` (no-op if call `seq` is no longer active or has no bridge).
    pub(in crate::engine) fn sync_active_media_session_state(&self, seq: u64) {
        let info = {
            let state = self.call.inner.borrow();
            state
                .active
                .as_ref()
                .filter(|a| a.seq == seq)
                .and_then(|a| {
                    a.bridge
                        .as_ref()
                        .map(|b| (Rc::clone(b), a.audio_muted, a.video_enabled))
                })
        };
        if let Some((bridge, audio_muted, video_enabled)) = info {
            bridge.sync_media_session_state(audio_muted, video_enabled);
        }
    }

    /// Execute a browser/OS `MediaSession` action (`"togglemicrophone"`, `"togglecamera"`, or
    /// `"hangup"`) strictly guarded by `(vgen, seq)`.
    pub(in crate::engine) async fn execute_media_session_action(
        &self,
        vgen: u64,
        seq: u64,
        action: &str,
    ) {
        if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
            return;
        }
        match action {
            "togglemicrophone" => {
                let _ = self.toggle_call_mute();
                self.sync_active_media_session_state(seq);
            }
            "togglecamera" => {
                if let Err(err) = self.toggle_call_video().await
                    && self.is_live(vgen)
                    && self.call.is_active_seq(seq)
                {
                    self.notify_if_live(vgen, err);
                    self.sync_active_media_session_state(seq);
                }
            }
            "hangup" => {
                let _ = self.hangup_call().await;
            }
            _ => {}
        }
    }

    #[allow(clippy::type_complexity)]
    pub(super) fn replay_attached_elements(
        bridge: &CallBridge,
        attached: (
            bool,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
        ),
    ) {
        let (multi, rem_cam, rem_scr, loc_cam, loc_scr, rem_aud) = attached;
        if multi {
            let _ = bridge.attach_media_streams(
                rem_cam.as_deref(),
                rem_scr.as_deref(),
                loc_cam.as_deref(),
                loc_scr.as_deref(),
                rem_aud.as_deref(),
            );
        } else {
            if let Some(ref id) = loc_cam {
                let _ = bridge.attach_local_video(id);
            }
            if rem_cam.is_some() || rem_aud.is_some() {
                let _ = bridge.attach_remote_media(rem_cam.as_deref(), rem_aud.as_deref());
            }
        }
    }

    /// Bind all simultaneous call media streams (remote camera, remote screen, local camera,
    /// local screen, and remote audio) to DOM elements by `id`. Safe to call before `CallBridge`
    /// finishes initializing; element IDs are remembered and applied once ready.
    #[allow(dead_code)] // Consumed by Wave 2 dual-stream call UI.
    pub fn attach_call_streams(
        &self,
        remote_camera_el: Option<&str>,
        remote_screen_el: Option<&str>,
        local_camera_el: Option<&str>,
        local_screen_el: Option<&str>,
        remote_audio_el: Option<&str>,
    ) -> Result<(), String> {
        let norm = |id: Option<&str>| id.filter(|s| !s.is_empty()).map(str::to_string);
        let bridge = {
            let mut state = self.call.inner.borrow_mut();
            let active = state
                .active
                .as_mut()
                .ok_or_else(|| "No active call.".to_string())?;
            active.using_multi_stream_attach = true;
            active.remote_camera_element_id = norm(remote_camera_el);
            active.remote_screen_element_id = norm(remote_screen_el);
            active.local_camera_element_id = norm(local_camera_el);
            active.local_screen_element_id = norm(local_screen_el);
            active.remote_audio_element_id = norm(remote_audio_el);
            active.bridge.clone()
        };
        if let Some(bridge) = bridge {
            bridge.attach_media_streams(
                remote_camera_el,
                remote_screen_el,
                local_camera_el,
                local_screen_el,
                remote_audio_el,
            )?;
            let confirmed_out = bridge.selected_audio_output_device_id();
            let mut changed_out = false;
            if let Some(active) = self.call.inner.borrow_mut().active.as_mut()
                && active.can_set_audio_output
                && active.selected_audio_out != confirmed_out
            {
                active.selected_audio_out = confirmed_out;
                changed_out = true;
            }
            if changed_out {
                self.call.sync_active_ui(&self.ui);
            }
        }
        Ok(())
    }

    /// Bind the local video stream (camera or screen share) to `<video id=element_id>`.
    /// Safe to call even while call setup is still awaiting `/ice`: the element ID is remembered
    /// and bound automatically as soon as `CallBridge` initializes.
    #[allow(dead_code)] // Consumed by Phase 2b call UI.
    pub fn attach_call_local_video(&self, element_id: &str) -> Result<(), String> {
        let bridge = {
            let mut state = self.call.inner.borrow_mut();
            let active = state
                .active
                .as_mut()
                .ok_or_else(|| "No active call.".to_string())?;
            active.using_multi_stream_attach = false;
            active.local_camera_element_id =
                (!element_id.is_empty()).then(|| element_id.to_string());
            active.local_screen_element_id = None;
            active.bridge.clone()
        };
        if let Some(bridge) = bridge {
            bridge.attach_local_video(element_id)?;
        }
        Ok(())
    }

    /// Bind remote call media streams to `<video>` and/or `<audio>` elements by DOM `id`.
    /// Safe to call while call setup is still awaiting `/ice`.
    #[allow(dead_code)] // Consumed by Phase 2b call UI.
    pub fn attach_call_remote_media(
        &self,
        video_element_id: Option<&str>,
        audio_element_id: Option<&str>,
    ) -> Result<(), String> {
        let bridge = {
            let mut state = self.call.inner.borrow_mut();
            let active = state
                .active
                .as_mut()
                .ok_or_else(|| "No active call.".to_string())?;
            active.using_multi_stream_attach = false;
            active.remote_camera_element_id = video_element_id
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            active.remote_screen_element_id = None;
            active.remote_audio_element_id = audio_element_id
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            active.bridge.clone()
        };
        if let Some(bridge) = bridge {
            bridge.attach_remote_media(video_element_id, audio_element_id)?;
        }
        Ok(())
    }
}
