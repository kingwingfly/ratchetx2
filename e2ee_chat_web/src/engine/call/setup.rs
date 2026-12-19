//! Outgoing call initiation, incoming call acceptance, glare handling, and initial key/SDP setup.

use super::*;

impl<V: VaultStore> Engine<V> {
    /// Start an outgoing 1:1 Pure-PQC E2EE voice or video call with `peer`.
    #[allow(dead_code)] // Consumed by Phase 2b call UI.
    pub async fn start_call(&self, peer: AccountId, video: bool) -> Result<(), String> {
        // Synchronously unlock the shared Web Audio context inside the user tap before any `await`
        // so outgoing ringback and speaking-level analysers work on iOS Safari.
        bridge::unlock_audio_context();
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let caps = bridge::check_capabilities();
        if !caps.supported {
            return Err(caps.reason.unwrap_or_else(|| {
                "This browser does not support end-to-end encrypted calls.".to_string()
            }));
        }
        let pip_supported = bridge::is_pip_supported();
        if self.has_active_or_ringing_call() {
            return Err("Another call is already in progress.".to_string());
        }

        let (
            conversation_gen,
            ctx,
            call_id,
            peer_label,
            server,
            relay_policy,
            pref_audio_in,
            pref_video_in,
            pref_audio_out,
        ) = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_ref().ok_or("locked")?;
            let contact = inner
                .contacts
                .iter()
                .find(|c| c.peer == peer)
                .ok_or_else(|| "no such chat".to_string())?;
            let view = contact.view_with(false, 0);
            if contact.state.request {
                return Err("Accept this chat request before starting a call.".to_string());
            }
            if contact.state.provisional {
                return Err("Chat is still starting; please wait.".to_string());
            }
            if contact.session.needs_new_session() {
                return Err(
                    "Send a message first to establish an encrypted session before calling."
                        .to_string(),
                );
            }
            if contact.is_handshake_in_progress() {
                return Err(
                    "Waiting for peer handshake confirmation; try again in a moment.".to_string(),
                );
            }
            if view.has_critical_alert() {
                return Err(
                    "Calls are disabled while a critical security alert is active for this chat."
                        .to_string(),
                );
            }
            if contact.session.has_pending_active_grant() {
                return Err(
                    "Chat session is still finalizing with the relay; please retry in a moment."
                        .to_string(),
                );
            }
            let conversation_gen = contact.state.conversation_gen;
            let call_id = session::call::generate_call_id().map_err(|e| describe(&e))?;
            let ctx = contact
                .session
                .call_context(call_id, true)
                .map_err(|e| describe(&e))?;
            let (pref_audio_in, pref_video_in, pref_audio_out) =
                Self::read_preferred_call_devices(&inner.state);
            (
                conversation_gen,
                ctx,
                call_id,
                view.label(),
                inner.server.clone(),
                CallRelayPolicy::from_flags(inner.state.relay_only, inner.state.allow_direct_p2p),
                pref_audio_in,
                pref_video_in,
                pref_audio_out,
            )
        };

        // Only interrupt active voice playback/capture once the target contact and session have
        // passed validation so a rejected outgoing call never disrupts recording (`Round 8d H1`).
        self.clear_voice_playback_for_call();

        let (seq, cancel) = {
            let mut state = self.call.inner.borrow_mut();
            if state.active.is_some() || state.incoming.is_some() {
                return Err("Another call is already in progress.".to_string());
            }
            let seq = state.alloc_seq();
            let coord = CallCoordinatorState::default();
            let cancel = coord.cancel.clone();
            state.active = Some(ActiveCallState {
                seq,
                conversation_gen,
                call_id,
                call_id_hex: call_id_hex(&call_id),
                peer,
                peer_label,
                role: CallRole::Initiator,
                outgoing: true,
                video,
                phase: CallPhase::Calling,
                bridge: None,
                initiator: None,
                key_session: None,
                control_open: false,
                rekey_in_flight: false,
                manual_rekey_notify: false,
                rekey_attempts: 0,
                rekey_timeout: None,
                rekey_send_activate_timeout: None,
                dc_send_gated: false,
                pending_rekey_dc_frame: None,
                pending_outbound_control: VecDeque::new(),
                started_at_ms: None,
                connected_monotonic_ms: None,
                elapsed_secs: 0,
                sas_digits: None,
                epoch: 0,
                media_ready: false,
                audio_muted: false,
                video_enabled: video,
                screen_sharing: false,
                screen_audio_sharing: false,
                remote_audio_muted: false,
                remote_video_enabled: false,
                remote_screen_sharing: false,
                local_speaking: false,
                remote_speaking: false,
                has_remote_video: false,
                has_remote_screen: false,
                relay_used: false,
                candidate_pair_type: String::new(),
                rtt_ms: None,
                e2ee_encrypted_frames: 0,
                e2ee_decrypted_frames: 0,
                e2ee_dropped_frames: 0,
                minimized: false,
                screen_share_supported: caps.screen_share_supported,
                pip_supported,
                pip_active: false,
                local_video_mirrored: true,
                camera_facing: "user".to_string(),
                audio_playback_blocked: false,
                can_set_audio_output: caps.can_set_audio_output,
                devices: Vec::new(),
                selected_audio_in: pref_audio_in.clone(),
                selected_video_in: pref_video_in.clone(),
                selected_audio_out: caps
                    .can_set_audio_output
                    .then(|| pref_audio_out.clone())
                    .flatten(),
                remote_camera_element_id: None,
                remote_screen_element_id: None,
                local_camera_element_id: None,
                local_screen_element_id: None,
                remote_audio_element_id: None,
                using_multi_stream_attach: false,
                error: None,
                ice_batcher: IceBatcher::default(),
                ice_flush_timer: None,
                ring_timeout: None,
                connect_timeout: None,
                disconnect_timeout: None,
                pending_remote_ice: Vec::new(),
                pending_remote_ice_end_of_candidates: false,
                pending_remote_ice_eoc_ufrag: None,
                ice_restart_in_flight: false,
                ice_restart_offer_sent: false,
                ice_restart_gen: 0,
                ice_restart_timeout: None,
                last_ice_restart_ms: 0,
                ice_expires_at_ms: None,
                relay_only: relay_policy.is_strict(),
                video_toggle_in_flight: false,
                screen_share_toggle_gen: None,
                offer_sent: false,
                offer_delivery: OfferDeliveryState::NotStarted,
                coord,
            });
            (seq, cancel)
        };
        self.call.sync_active_ui(&self.ui);

        let setup_res: Result<(), String> = async {
            let Some(ice) =
                race_cancel(&cancel, self.fetch_ice_config(&server, relay_policy)).await
            else {
                return Ok(());
            };
            let ice = ice?;
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                return Ok(());
            }
            let effective_relay_only = relay_policy.resolve_ice_relay_only(&ice)?;
            let ice_expires_at_ms = compute_ice_expires_at_ms(&ice, now());

            let (initiator, ek, caller_nonce) =
                CallInitiator::start(ctx).map_err(|e| describe(&e))?;
            self.call.dispose_draining_bridges();
            let callbacks = self.build_bridge_callbacks(vgen, seq);
            let bridge = Rc::new(CallBridge::new(
                &ice.ice_servers_json,
                effective_relay_only,
                callbacks,
            )?);

            let attached = {
                let mut state = self.call.inner.borrow_mut();
                let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) else {
                    drop(state);
                    bridge.dispose();
                    return Ok(());
                };
                active.bridge = Some(Rc::clone(&bridge));
                active.initiator = Some(initiator);
                active.ice_expires_at_ms = ice_expires_at_ms;
                active.relay_only = effective_relay_only;
                (
                    active.using_multi_stream_attach,
                    active.remote_camera_element_id.clone(),
                    active.remote_screen_element_id.clone(),
                    active.local_camera_element_id.clone(),
                    active.local_screen_element_id.clone(),
                    active.remote_audio_element_id.clone(),
                )
            };
            Self::replay_attached_elements(&bridge, attached);

            let Some(media_res) = race_cancel(
                &cancel,
                bridge.start_local_media(
                    true,
                    video,
                    pref_audio_in.as_deref(),
                    pref_video_in.as_deref(),
                    pref_audio_out.as_deref(),
                ),
            )
            .await
            else {
                bridge.dispose();
                return Ok(());
            };
            media_res?;
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                bridge.dispose();
                return Ok(());
            }
            self.call.mark_media_ready(seq, None, &self.ui);
            self.sync_selected_devices_from_bridge(
                seq,
                &bridge,
                video,
                pref_audio_in,
                pref_video_in,
                pref_audio_out,
            );
            self.spawn_refresh_call_devices_for_seq(vgen, seq);
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                bridge.dispose();
                return Ok(());
            }

            let Some(offer_res) = race_cancel(&cancel, bridge.create_offer(false, true)).await
            else {
                bridge.dispose();
                return Ok(());
            };
            let sdp = offer_res?;
            let local_offer_ufrag = extract_sdp_ice_ufrag(&sdp);
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                bridge.dispose();
                return Ok(());
            }

            let Some(sent_at_ms) = race_cancel(&cancel, self.server_now_ms()).await else {
                bridge.dispose();
                return Ok(());
            };
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                bridge.dispose();
                return Ok(());
            }

            {
                let mut state = self.call.inner.borrow_mut();
                let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) else {
                    drop(state);
                    bridge.dispose();
                    return Ok(());
                };
                active.coord.local_offer_ufrag = local_offer_ufrag;
            }

            let offer_signal = CallSignal {
                call_id: call_id.to_vec(),
                sent_at_ms,
                payload: Some(CallPayload::Offer(CallOffer {
                    video,
                    sdp,
                    kem_encapsulation_key: ek.to_vec(),
                    nonce: caller_nonce.to_vec(),
                })),
            };
            // P2 #5: Transition to `OfferDeliveryState::Dispatching` ONLY inside
            // `push_call_signal_bound_with_options` right at HTTP transport handoff AFTER
            // `peer_flush_lock`, `seq` revalidation, handshake validation, encryption, and save!
            self.push_call_signal_bound_with_options(
                vgen,
                peer,
                Some(conversation_gen),
                offer_signal,
                true,
                Some(ctx.handshake_id),
                Some((seq, true)),
                Some(&cancel),
            )
            .await?;
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                bridge.dispose();
                return Ok(());
            }

            // Mark offer acknowledged, clear any preserved competing glare offer (the peer will
            // drop theirs on receiving our winning offer), enqueue initial ICE synchronously in
            // the same borrow before opening the ICE callback gate (`P2 #13`), and arm 45s ring
            // timeout + ringback only if the peer has not already answered.
            let (still_ringing, start_ice_drain) = {
                let mut state = self.call.inner.borrow_mut();
                let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) else {
                    return Ok(());
                };
                active.set_offer_delivery(OfferDeliveryState::Acknowledged);
                active.coord.glare_competing_offer = None;
                active.ice_flush_timer = None;
                let initial_ice = active.ice_batcher.drain_ready();
                let start_drain = Self::enqueue_outbound_ice_batches_locked(active, initial_ice);
                let still_ringing = matches!(active.phase, CallPhase::Calling | CallPhase::Ringing);
                (still_ringing, start_drain)
            };
            if still_ringing {
                let timeout = self.make_outgoing_ring_timeout(vgen, seq);
                let mut armed = false;
                if let Some(active) = self.call.inner.borrow_mut().active.as_mut().filter(|a| {
                    a.seq == seq && matches!(a.phase, CallPhase::Calling | CallPhase::Ringing)
                }) {
                    active.ring_timeout = Some(timeout);
                    armed = true;
                }
                if armed {
                    bridge::play_outgoing_ringback();
                }
            }
            if start_ice_drain {
                self.start_outbound_ice_drain(vgen, seq);
            }
            self.call.sync_active_ui(&self.ui);
            Ok(())
        }
        .await;

        if let Err(err) = setup_res {
            let Some(torn) = self.take_active_call(Some(seq), false) else {
                // The call was already hung up or ended remotely while setup awaited a bridge
                // promise; exit quietly without popping a stale disposed-bridge error toast.
                return Ok(());
            };
            // P2-2: Only emit Failed call history + best-effort cancellation Hangup when the Offer
            // was actually dispatched (`Dispatching` or `Acknowledged`); unsent attempts (`NotStarted`)
            // never reached the peer.
            if torn.offer_delivery.is_sent_or_ambiguous() {
                self.record_call_log_bound(
                    vgen,
                    Some(torn.conversation_gen),
                    torn.peer,
                    CallLogEntry {
                        video: torn.video,
                        outgoing: true,
                        outcome: CallLogOutcome::Failed.into(),
                        duration_secs: None,
                    },
                    torn.ended_at_ms,
                )
                .await;
                let hangup = CallSignal {
                    call_id: torn.call_id.to_vec(),
                    sent_at_ms: now(),
                    payload: Some(CallPayload::Hangup(CallHangup {
                        reason: CallEndReason::Failed.into(),
                    })),
                };
                let _ = self
                    .push_call_signal_bound(
                        vgen,
                        torn.peer,
                        Some(torn.conversation_gen),
                        hangup,
                        false,
                        None,
                    )
                    .await;
            }
            // P2-4: If our local glare winner failed before submitting its offer, explicitly reject
            // the preserved competing incoming offer so the remote caller does not wait 45s.
            if let Some(competing) = torn.glare_competing_offer {
                let _ = self
                    .send_reject_signal_bound(
                        vgen,
                        Some(competing.conversation_gen),
                        torn.peer,
                        competing.call_id,
                        CallEndReason::Failed,
                    )
                    .await;
            }
            return Err(err);
        }
        Ok(())
    }

    /// Accept the currently ringing incoming call with audio only (`with_video == false`) or
    /// audio + camera (`with_video == true`).
    ///
    /// Transitions `incoming -> active` (`CallPhase::Connecting`, with a 30s `connect_timeout`
    /// watchdog) synchronously inside a single borrow BEFORE any async `await` so a concurrent
    /// caller `Hangup` matches `active` and a 2nd peer's `CallOffer` immediately receives `Busy`.
    #[allow(dead_code)] // Consumed by Phase 2b call UI.
    pub async fn accept_call(&self, with_video: bool) -> Result<(), String> {
        // Synchronously unlock the shared Web Audio context inside the Accept tap before awaiting.
        bridge::unlock_audio_context();
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let caps = bridge::check_capabilities();
        if !caps.supported {
            let ended_at = now();
            let incoming = {
                let mut state = self.call.inner.borrow_mut();
                let taken = state.incoming.take();
                if let Some(ref inc) = taken {
                    state.record_terminal_call(
                        inc.conversation_gen,
                        inc.peer,
                        inc.call_id,
                        ended_at,
                    );
                }
                taken
            };
            bridge::stop_all_ringtones();
            self.call.sync_incoming_ui(&self.ui);
            if let Some(mut incoming) = incoming {
                incoming.ring_timeout = None;
                self.record_call_log_bound(
                    vgen,
                    Some(incoming.conversation_gen),
                    incoming.peer,
                    CallLogEntry {
                        video: incoming.offer.video,
                        outgoing: false,
                        outcome: CallLogOutcome::Failed.into(),
                        duration_secs: None,
                    },
                    ended_at,
                )
                .await;
                let _ = self
                    .send_reject_signal_bound(
                        vgen,
                        Some(incoming.conversation_gen),
                        incoming.peer,
                        incoming.call_id,
                        CallEndReason::Unsupported,
                    )
                    .await;
            }
            return Err(caps.reason.unwrap_or_else(|| {
                "This browser does not support end-to-end encrypted calls.".to_string()
            }));
        }

        let pip_supported = bridge::is_pip_supported();
        let outcome = self.call.accept_incoming_atomically(
            with_video,
            false,
            caps.screen_share_supported,
            caps.can_set_audio_output,
            pip_supported,
            |seq| self.make_connect_timeout(vgen, seq),
        );
        bridge::stop_all_ringtones();
        self.call.sync_incoming_ui(&self.ui);

        let staged = match outcome {
            AcceptIncomingOutcome::NoIncoming => {
                return Err("No incoming call to accept.".to_string());
            }
            AcceptIncomingOutcome::Busy(mut incoming) => {
                let ended_at = now();
                incoming.ring_timeout = None;
                self.call.inner.borrow_mut().record_terminal_call(
                    incoming.conversation_gen,
                    incoming.peer,
                    incoming.call_id,
                    ended_at,
                );
                self.record_call_log_bound(
                    vgen,
                    Some(incoming.conversation_gen),
                    incoming.peer,
                    CallLogEntry {
                        video: incoming.offer.video,
                        outgoing: false,
                        outcome: CallLogOutcome::Missed.into(),
                        duration_secs: None,
                    },
                    ended_at,
                )
                .await;
                let _ = self
                    .send_reject_signal_bound(
                        vgen,
                        Some(incoming.conversation_gen),
                        incoming.peer,
                        incoming.call_id,
                        CallEndReason::Busy,
                    )
                    .await;
                return Err("Another call is already in progress.".to_string());
            }
            AcceptIncomingOutcome::Staged(staged) => staged,
        };

        self.clear_voice_playback_for_call();
        self.call.sync_active_ui(&self.ui);

        self.finish_accept_setup(vgen, staged).await
    }

    /// Complete asynchronous accept setup (`/ice`, `CallResponder::accept`, `CallBridge`,
    /// `getUserMedia`, SDP answer) for a call already atomically staged in `state.active`.
    pub(in crate::engine) async fn finish_accept_setup(
        &self,
        vgen: u64,
        staged: StagedAcceptedCall,
    ) -> Result<(), String> {
        let seq = staged.seq;
        let conversation_gen = staged.conversation_gen;
        let peer = staged.peer;
        let call_id = staged.call_id;
        let with_video = staged.with_video;
        let initial_audio_muted = staged.initial_audio_muted;
        let offer_handshake_id = staged.handshake_id;
        let Some(cancel) = self
            .call
            .inner
            .borrow()
            .active
            .as_ref()
            .filter(|a| a.seq == seq)
            .map(|a| a.coord.cancel.clone())
        else {
            return Ok(());
        };

        let setup_res: Result<(), String> = async {
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                return Ok(());
            }

            let (
                ctx,
                peer_label,
                server,
                relay_policy,
                pref_audio_in,
                pref_video_in,
                pref_audio_out,
            ) = {
                let guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    return Err("locked".into());
                }
                if !self.call.is_active_seq(seq) {
                    return Ok(());
                }
                let inner = guard.as_ref().ok_or("locked")?;
                let contact = inner
                    .contacts
                    .iter()
                    .find(|c| c.peer == peer)
                    .ok_or_else(|| "no such chat".to_string())?;
                if contact.state.conversation_gen != conversation_gen {
                    return Err("Conversation was replaced while accepting the call.".to_string());
                }
                let view = contact.view_with(false, 0);
                if contact.state.request || contact.state.provisional {
                    return Err("Chat is not accepted.".to_string());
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
                if view.has_critical_alert() {
                    return Err(
                        "Calls are disabled while a critical security alert is active for this chat."
                            .to_string(),
                    );
                }
                // Bind `CallContext` to the offer-time `handshake_id` captured when `CallOffer`
                // arrived rather than re-reading the session's current `handshake_id` at accept time.
                let ctx = session::call::CallContext {
                    call_id,
                    initiator_account_id: *peer.as_bytes(),
                    responder_account_id: *inner.client.account_id().as_bytes(),
                    handshake_id: offer_handshake_id,
                };
                let (pref_audio_in, pref_video_in, pref_audio_out) =
                    Self::read_preferred_call_devices(&inner.state);
                (
                    ctx,
                    view.label(),
                    inner.server.clone(),
                    CallRelayPolicy::from_flags(
                        inner.state.relay_only,
                        inner.state.allow_direct_p2p,
                    ),
                    pref_audio_in,
                    pref_video_in,
                    pref_audio_out,
                )
            };

            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                return Ok(());
            }
            if let Some(active) = self
                .call
                .inner
                .borrow_mut()
                .active
                .as_mut()
                .filter(|a| a.seq == seq)
            {
                active.peer_label = peer_label;
                active.relay_only = relay_policy.is_strict();
                active.selected_audio_in = pref_audio_in.clone();
                active.selected_video_in = pref_video_in.clone();
                if active.can_set_audio_output {
                    active.selected_audio_out = pref_audio_out.clone();
                }
            }

            let Some(ice_res) =
                race_cancel(&cancel, self.fetch_ice_config(&server, relay_policy)).await
            else {
                return Ok(());
            };
            let ice = ice_res?;
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                return Ok(());
            }
            let effective_relay_only = relay_policy.resolve_ice_relay_only(&ice)?;
            let ice_expires_at_ms = compute_ice_expires_at_ms(&ice, now());

            let (kem_ct, callee_nonce, key_session) = CallResponder::accept(
                ctx,
                &staged.offer.kem_encapsulation_key,
                &staged.offer.nonce,
            )
            .map_err(|e| describe(&e))?;
            let sas_digits = key_session.sas_digits();

            self.call.dispose_draining_bridges();
            let callbacks = self.build_bridge_callbacks(vgen, seq);
            let bridge = Rc::new(CallBridge::new(
                &ice.ice_servers_json,
                effective_relay_only,
                callbacks,
            )?);

            // P1-2: Publish `bridge` and `key_session` into teardown-owned `ActiveCallState`
            // IMMEDIATELY BEFORE awaiting `install_keys`, so hangup or `pagehide` while worker key
            // installation is suspended disposes the bridge and zeroizes `key_session` immediately.
            let (attached, epoch0) = {
                let mut state = self.call.inner.borrow_mut();
                let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) else {
                    drop(state);
                    drop(key_session);
                    bridge.dispose();
                    return Ok(());
                };
                let epoch0 = key_session.media_keys();
                active.bridge = Some(Rc::clone(&bridge));
                active.key_session = Some(key_session);
                active.sas_digits = Some(sas_digits);
                active.epoch = 0;
                active.ice_expires_at_ms = ice_expires_at_ms;
                active.relay_only = effective_relay_only;
                (
                    (
                        active.using_multi_stream_attach,
                        active.remote_camera_element_id.clone(),
                        active.remote_screen_element_id.clone(),
                        active.local_camera_element_id.clone(),
                        active.local_screen_element_id.clone(),
                        active.remote_audio_element_id.clone(),
                    ),
                    epoch0,
                )
            };
            self.call.sync_active_ui(&self.ui);
            Self::replay_attached_elements(&bridge, attached);

            // P1-2: Restrict temporary `MediaEpochKeys` ownership strictly to `install_keys` and
            // drop/zeroize it immediately before awaiting media permission prompts or SDP work.
            {
                let install_res = race_cancel(
                    &cancel,
                    bridge.install_keys(
                        epoch0.epoch,
                        &epoch0.send_key,
                        &epoch0.send_iv,
                        &epoch0.recv_key,
                        &epoch0.recv_iv,
                    ),
                )
                .await;
                drop(epoch0);
                let Some(install_res) = install_res else {
                    return Ok(());
                };
                install_res?;
            }
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                return Ok(());
            }

            // P3 #16: Read authoritative mute state AFTER `install_keys` (so an unmute tap while
            // installation was pending is never overwritten by a stale pre-install snapshot) and
            // apply both Boolean values before and after `start_local_media`.
            let pre_media_audio_muted = self
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .filter(|a| a.seq == seq)
                .map_or(initial_audio_muted, |a| a.audio_muted);
            let _ = bridge.set_audio_muted(pre_media_audio_muted);

            let Some(media_res) = race_cancel(
                &cancel,
                bridge.start_local_media(
                    true,
                    with_video,
                    pref_audio_in.as_deref(),
                    pref_video_in.as_deref(),
                    pref_audio_out.as_deref(),
                ),
            )
            .await
            else {
                return Ok(());
            };
            media_res?;
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                return Ok(());
            }
            let post_media_audio_muted = self
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .filter(|a| a.seq == seq)
                .map_or(pre_media_audio_muted, |a| a.audio_muted);
            let _ = bridge.set_audio_muted(post_media_audio_muted);
            // Mark local media ready and re-arm the 30s `Connecting` watchdog now that browser
            // mic/camera permission prompts have resolved so slow iOS Safari grants do not trip
            // the connection timeout prematurely.
            self.call.mark_media_ready(
                seq,
                Some(self.make_connect_timeout(vgen, seq)),
                &self.ui,
            );
            self.sync_selected_devices_from_bridge(
                seq,
                &bridge,
                with_video,
                pref_audio_in,
                pref_video_in,
                pref_audio_out,
            );
            // P3 #17: Keep device enumeration off the critical SDP setup path.
            self.spawn_refresh_call_devices_for_seq(vgen, seq);
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                return Ok(());
            }

            let Some(answer_res) = race_cancel(
                &cancel,
                bridge.handle_offer_and_create_answer(&staged.offer.sdp),
            )
            .await
            else {
                return Ok(());
            };
            let answer_sdp = answer_res?;
            if answer_sdp.is_empty() {
                return Err("failed to create SDP answer".to_string());
            }
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                return Ok(());
            }

            // P2-5: Drain all buffered pre-SDP remote ICE candidates + EOC in strict FIFO order
            // immediately after `setRemoteDescription` succeeds (and BEFORE waiting on Answer push),
            // then atomically flip `remote_sdp_applied = true` so no candidate can reorder or lose EOC.
            self.drain_pending_remote_ice_and_mark_applied(vgen, seq, &bridge)
                .await;
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                return Ok(());
            }

            let current_video_enabled = {
                let state = self.call.inner.borrow();
                let Some(active) = state.active.as_ref().filter(|a| a.seq == seq) else {
                    return Ok(());
                };
                active.video_enabled
            };
            let answer_signal = CallSignal {
                call_id: call_id.to_vec(),
                sent_at_ms: now(),
                payload: Some(CallPayload::Answer(CallAnswer {
                    video: current_video_enabled,
                    sdp: answer_sdp,
                    kem_ciphertext: kem_ct.to_vec(),
                    nonce: callee_nonce.to_vec(),
                })),
            };
            self.push_call_signal_bound_with_options(
                vgen,
                peer,
                Some(conversation_gen),
                answer_signal,
                true,
                None,
                Some((seq, true)),
                Some(&cancel),
            )
            .await?;
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                return Ok(());
            }

            // P2 #13: Enqueue initial gathered local ICE batches synchronously in the SAME borrow
            // where `OfferDeliveryState::Acknowledged` opens the ICE callback gate, BEFORE any
            // further await (like muted-mic notification), so later candidates/EOC can never jump
            // ahead of the initial batches!
            let (start_ice_drain, final_audio_muted, final_video_enabled) = {
                let mut state = self.call.inner.borrow_mut();
                let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) else {
                    return Ok(());
                };
                active.set_offer_delivery(OfferDeliveryState::Acknowledged);
                active.ice_flush_timer = None;
                let gathered = active.ice_batcher.drain_ready();
                let start_drain = Self::enqueue_outbound_ice_batches_locked(active, gathered);
                (start_drain, active.audio_muted, active.video_enabled)
            };
            if start_ice_drain {
                self.start_outbound_ice_drain(vgen, seq);
            }
            if final_audio_muted {
                // Notify the caller immediately when glare auto-accept preserves a muted mic
                // (also re-synced when the ordered control DataChannel opens).
                let media_signal = CallSignal {
                    call_id: call_id.to_vec(),
                    sent_at_ms: now(),
                    payload: Some(CallPayload::MediaState(CallMediaState {
                        audio_muted: final_audio_muted,
                        video_enabled: final_video_enabled,
                        screen_sharing: false,
                    })),
                };
                let _ = self.send_in_call_signal(peer, media_signal).await;
            }
            Ok(())
        }
        .await;

        if let Err(err) = setup_res {
            let Some(torn) = self.take_active_call(Some(seq), false) else {
                // Call was already ended locally or remotely while setup awaited media/SDP; do not
                // send a spurious `CallReject(Failed)` or surface a disposed-bridge error toast.
                return Ok(());
            };
            if self.is_live(vgen) {
                // Persist failed call history BEFORE awaiting remote reject push (`P2-14`).
                self.record_call_log_bound(
                    vgen,
                    Some(torn.conversation_gen),
                    torn.peer,
                    CallLogEntry {
                        video: torn.video,
                        outgoing: false,
                        outcome: CallLogOutcome::Failed.into(),
                        duration_secs: None,
                    },
                    torn.ended_at_ms,
                )
                .await;
                let _ = self
                    .send_reject_signal_bound(
                        vgen,
                        Some(torn.conversation_gen),
                        peer,
                        call_id,
                        CallEndReason::Failed,
                    )
                    .await;
            }
            return Err(err);
        }
        Ok(())
    }

    /// Drain all buffered pre-SDP remote ICE candidates + EOC in strict FIFO order while keeping
    /// `remote_sdp_applied == false`, atomically marking `remote_sdp_applied = true` only when the
    /// queue is completely empty (`P2-5`).
    pub(in crate::engine) async fn drain_pending_remote_ice_and_mark_applied(
        &self,
        vgen: u64,
        seq: u64,
        bridge: &CallBridge,
    ) {
        loop {
            let (batch, eoc, eoc_ufrag) = {
                let mut state = self.call.inner.borrow_mut();
                let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) else {
                    return;
                };
                if active.pending_remote_ice.is_empty()
                    && !active.pending_remote_ice_end_of_candidates
                {
                    active.coord.remote_sdp_applied = true;
                    return;
                }
                (
                    std::mem::take(&mut active.pending_remote_ice),
                    std::mem::take(&mut active.pending_remote_ice_end_of_candidates),
                    std::mem::take(&mut active.pending_remote_ice_eoc_ufrag),
                )
            };
            for cand in batch {
                if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                    return;
                }
                let mid = (!cand.sdp_mid.is_empty()).then_some(cand.sdp_mid.as_str());
                if let Err(err) = bridge
                    .add_ice_candidate_with_ufrag(
                        &cand.candidate,
                        mid,
                        cand.sdp_mline_index,
                        cand.username_fragment.as_deref(),
                    )
                    .await
                {
                    self.log_if_live(
                        vgen,
                        format!("buffered remote ICE candidate rejected: {err}"),
                    );
                }
            }
            if eoc
                && self.is_live(vgen)
                && self.call.is_active_seq(seq)
                && let Err(err) = bridge
                    .add_ice_candidate_with_ufrag("", None, None, eoc_ufrag.as_deref())
                    .await
            {
                self.log_if_live(
                    vgen,
                    format!("buffered remote ICE end-of-candidates rejected: {err}"),
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn handle_incoming_offer(
        &self,
        vgen: u64,
        conversation_gen: Option<u64>,
        peer: AccountId,
        call_id: [u8; CALL_ID_LENGTH],
        sent_at_ms: u64,
        offer: CallOffer,
        earlier_session: bool,
        decrypted_handshake_id: Option<[u8; session::HANDSHAKE_ID_LENGTH]>,
    ) {
        // Never bind a `CallOffer` decrypted under a replaced/archived chat session to the current
        // active session's `handshake_id` (both sides would derive mismatched media keys & SAS).
        if earlier_session {
            self.log_if_live(
                vgen,
                "ignored incoming CallOffer decrypted under an archived chat session",
            );
            return;
        }

        // 1. Validate accepted, non-provisional contact without critical security alerts,
        //    capture offer-time `handshake_id` and `conversation_gen`, and read server-synced clock.
        let (cgen, server_now_ms, me_id, peer_label, offer_handshake_id) = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return;
            }
            let Some(inner) = guard.as_ref() else {
                return;
            };
            let Some(contact) = inner.contacts.iter().find(|c| c.peer == peer) else {
                return;
            };
            let contact_cgen = contact.state.conversation_gen;
            if conversation_gen.is_some_and(|expected| expected != contact_cgen) {
                return;
            }
            if contact.state.request
                || contact.state.provisional
                || contact.session.needs_new_session()
            {
                return;
            }
            let Some(active_handshake_id) = contact.session.handshake_id() else {
                return;
            };
            let handshake_id = decrypted_handshake_id.unwrap_or(active_handshake_id);
            let view = contact.view_with(false, 0);
            if view.has_critical_alert() {
                return;
            }
            (
                contact_cgen,
                inner.client.clock().now(),
                inner.client.account_id(),
                view.label(),
                handshake_id,
            )
        };

        // 2. P2-3: Deduplicate against incoming, active, AND recently terminated call identities
        //    BEFORE staleness or busy checks so delayed duplicate offers or offers preceded by an
        //    out-of-order Hangup never re-ring or emit duplicate missed-call logs.
        let now_ms = now();
        let is_duplicate = {
            let mut state = self.call.inner.borrow_mut();
            state
                .incoming
                .as_ref()
                .is_some_and(|i| i.peer == peer && i.call_id == call_id)
                || state
                    .active
                    .as_ref()
                    .is_some_and(|a| a.peer == peer && a.call_id == call_id)
                || state.is_recent_terminal_call(cgen, peer, call_id, now_ms)
        };
        if is_duplicate {
            return;
        }

        // 3. Stale offer check (> 45s old) against server-synced clock: record terminal identity
        //    and enqueue non-blocking missed-call log, never ring (`P2-1` / `P2-3`).
        if is_offer_stale(sent_at_ms, server_now_ms) {
            self.call
                .inner
                .borrow_mut()
                .record_terminal_call(cgen, peer, call_id, now_ms);
            let _ = self.enqueue_call_side_effect(CallSideEffect::RecordLog {
                vgen,
                conversation_gen: cgen,
                peer,
                video: offer.video,
                outgoing: false,
                outcome: CallLogOutcome::Missed,
                duration_secs: None,
                at_ms: now_ms,
            });
            return;
        }

        // 4. Check simultaneous glare or busy state.
        enum OfferAction {
            IgnoreDuplicate,
            GlareLocalWins,
            GlareRemoteWins {
                want_video: bool,
                initial_audio_muted: bool,
                old_seq: u64,
            },
            Busy,
            Ring,
        }

        let action = {
            let mut state = self.call.inner.borrow_mut();
            if state
                .incoming
                .as_ref()
                .is_some_and(|i| i.peer == peer && i.call_id == call_id)
                || state
                    .active
                    .as_ref()
                    .is_some_and(|a| a.peer == peer && a.call_id == call_id)
            {
                OfferAction::IgnoreDuplicate
            } else if let Some(active) = state.active.as_mut() {
                if active.peer == peer
                    && active.role == CallRole::Initiator
                    && matches!(active.phase, CallPhase::Calling | CallPhase::Ringing)
                {
                    match resolve_call_glare(&me_id, &peer) {
                        GlareResolution::LocalWinsInitiator => {
                            // P2-4 / P2 #6: Preserve the competing incoming offer until our winning
                            // local offer is actually `Acknowledged` (covering BOTH `NotStarted`
                            // and `Dispatching`), so if our push fails before reaching the relay we
                            // promptly reject the competing caller instead of leaving them ringing.
                            if !active.offer_delivery.is_acknowledged() {
                                active.coord.glare_competing_offer = Some(GlareCompetingOffer {
                                    call_id,
                                    conversation_gen: cgen,
                                });
                            }
                            OfferAction::GlareLocalWins
                        }
                        GlareResolution::RemoteWinsInitiator => OfferAction::GlareRemoteWins {
                            want_video: active.video_enabled,
                            initial_audio_muted: active.effective_desired_audio_muted(),
                            old_seq: active.seq,
                        },
                    }
                } else {
                    OfferAction::Busy
                }
            } else if state.incoming.is_some() {
                OfferAction::Busy
            } else {
                OfferAction::Ring
            }
        };

        match action {
            OfferAction::IgnoreDuplicate | OfferAction::GlareLocalWins => return,
            OfferAction::Busy => {
                self.call
                    .inner
                    .borrow_mut()
                    .record_terminal_call(cgen, peer, call_id, now_ms);
                let _ = self.enqueue_call_side_effect(CallSideEffect::SendRejectAndLog {
                    vgen,
                    conversation_gen: cgen,
                    peer,
                    call_id,
                    reason: CallEndReason::Busy,
                    video: offer.video,
                    outcome: CallLogOutcome::Missed,
                    at_ms: now_ms,
                });
                return;
            }
            OfferAction::GlareRemoteWins {
                want_video,
                initial_audio_muted,
                old_seq,
            } => {
                // Silently drop our outgoing attempt, stage the winning peer's accepted call
                // synchronously in `state.active` (`CallPhase::Connecting`), and run async media/
                // `/ice` setup in a spawned task so `drain_incoming_call_signals` never blocks on
                // permission prompts or network RTT while subsequent `CallIce`/`CallHangup`/`Offer`
                // messages arrive.
                let (screen_share_supported, can_set_audio_output, pip_supported) = {
                    let state = self.call.inner.borrow();
                    state
                        .active
                        .as_ref()
                        .filter(|a| a.seq == old_seq)
                        .map(|a| {
                            (
                                a.screen_share_supported,
                                a.can_set_audio_output,
                                a.pip_supported,
                            )
                        })
                        .unwrap_or_else(|| {
                            let caps = bridge::check_capabilities();
                            (
                                caps.screen_share_supported,
                                caps.can_set_audio_output,
                                bridge::is_pip_supported(),
                            )
                        })
                };
                let _ = self.take_active_call(Some(old_seq), false);
                let incoming = IncomingCallState {
                    seq: 0,
                    conversation_gen: cgen,
                    call_id,
                    call_id_hex: call_id_hex(&call_id),
                    peer,
                    peer_label,
                    offer,
                    handshake_id: offer_handshake_id,
                    received_at_ms: now_ms,
                    pending_ice: Vec::new(),
                    pending_ice_end_of_candidates: false,
                    pending_ice_eoc_ufrag: None,
                    ring_timeout: None,
                };
                let staged = {
                    let mut state = self.call.inner.borrow_mut();
                    if state.active.is_some() {
                        None
                    } else {
                        Some(CallManager::stage_accepted_active_state(
                            &mut state,
                            incoming,
                            want_video,
                            initial_audio_muted,
                            screen_share_supported,
                            can_set_audio_output,
                            pip_supported,
                            |seq| self.make_connect_timeout(vgen, seq),
                        ))
                    }
                };
                if let Some(staged) = staged {
                    self.clear_voice_playback_for_call();
                    self.call.sync_active_ui(&self.ui);
                    self.spawn_glare_accept(vgen, staged);
                }
                return;
            }
            OfferAction::Ring => {}
        }

        // 5. Fail-closed capability check: never silently downgrade to unencrypted call.
        let caps = bridge::check_capabilities();
        if !caps.supported {
            self.call
                .inner
                .borrow_mut()
                .record_terminal_call(cgen, peer, call_id, now_ms);
            if let Some(reason) = caps.reason {
                self.notify_if_live(vgen, reason);
            }
            let _ = self.enqueue_call_side_effect(CallSideEffect::SendRejectAndLog {
                vgen,
                conversation_gen: cgen,
                peer,
                call_id,
                reason: CallEndReason::Unsupported,
                video: offer.video,
                outcome: CallLogOutcome::Failed,
                at_ms: now_ms,
            });
            return;
        }

        // 6. Stage incoming call with remaining offer ring budget (`P2-3`), start ringtone, and
        //    enqueue non-blocking `CallRinging` push (`P2-1`) so queued `Hangup` never blocks.
        let offer_video = offer.video;
        let ring_delay_ms = remaining_offer_ring_timeout_ms(sent_at_ms, server_now_ms);
        let staged = {
            let mut state = self.call.inner.borrow_mut();
            if state.active.is_some() || state.incoming.is_some() {
                None
            } else {
                let seq = state.alloc_seq();
                let timeout = self.make_incoming_ring_timeout(vgen, seq, ring_delay_ms);
                state.incoming = Some(IncomingCallState {
                    seq,
                    conversation_gen: cgen,
                    call_id,
                    call_id_hex: call_id_hex(&call_id),
                    peer,
                    peer_label,
                    offer,
                    handshake_id: offer_handshake_id,
                    received_at_ms: now_ms,
                    pending_ice: Vec::new(),
                    pending_ice_end_of_candidates: false,
                    pending_ice_eoc_ufrag: None,
                    ring_timeout: Some(timeout),
                });
                Some(seq)
            }
        };
        let Some(seq) = staged else {
            self.call
                .inner
                .borrow_mut()
                .record_terminal_call(cgen, peer, call_id, now_ms);
            let _ = self.enqueue_call_side_effect(CallSideEffect::SendRejectAndLog {
                vgen,
                conversation_gen: cgen,
                peer,
                call_id,
                reason: CallEndReason::Busy,
                video: offer_video,
                outcome: CallLogOutcome::Missed,
                at_ms: now_ms,
            });
            return;
        };
        self.call.sync_incoming_ui(&self.ui);
        bridge::play_incoming_ringtone();
        let _ = self.enqueue_call_side_effect(CallSideEffect::SendRinging {
            vgen,
            conversation_gen: cgen,
            seq,
            peer,
            call_id,
            video: offer_video,
        });
    }

    pub(super) async fn handle_incoming_answer(
        &self,
        vgen: u64,
        conversation_gen: Option<u64>,
        peer: AccountId,
        call_id: [u8; CALL_ID_LENGTH],
        answer: CallAnswer,
    ) {
        let extracted = {
            let mut state = self.call.inner.borrow_mut();
            let Some(active) = state.active.as_mut() else {
                return;
            };
            if active.peer != peer
                || active.call_id != call_id
                || active.role != CallRole::Initiator
                || conversation_gen.is_some_and(|cgen| active.conversation_gen != cgen)
            {
                return;
            }
            let Some(initiator) = active.initiator.take() else {
                return;
            };
            let Some(bridge) = active.bridge.clone() else {
                return;
            };
            active.ring_timeout = None;
            (active.seq, initiator, bridge, active.coord.cancel.clone())
        };
        let (seq, initiator, bridge, cancel) = extracted;
        bridge::stop_all_ringtones();

        let key_session = match initiator.finish(&answer.kem_ciphertext, &answer.nonce) {
            Ok(ks) => ks,
            Err(err) => {
                let msg = format!("Call key verification failed: {}", describe(&err));
                self.fail_active_call(vgen, seq, CallEndReason::Failed, Some(msg))
                    .await;
                return;
            }
        };
        let sas_digits = key_session.sas_digits();
        let epoch0 = {
            let mut state = self.call.inner.borrow_mut();
            let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) else {
                drop(key_session);
                return;
            };
            let epoch0 = key_session.media_keys();
            active.key_session = Some(key_session);
            active.sas_digits = Some(sas_digits);
            active.epoch = 0;
            active.remote_video_enabled = answer.video;
            if answer.video {
                active.video = true;
            }
            active.phase = CallPhase::Connecting;
            active.connect_timeout = Some(self.make_connect_timeout(vgen, seq));
            epoch0
        };
        self.call.sync_active_ui(&self.ui);

        // P1-2: Install epoch-0 PQC keys in a tight lexical scope and drop/zeroize `epoch0`
        // immediately before awaiting SDP answer application.
        {
            let install_res = race_cancel(
                &cancel,
                bridge.install_keys(
                    epoch0.epoch,
                    &epoch0.send_key,
                    &epoch0.send_iv,
                    &epoch0.recv_key,
                    &epoch0.recv_iv,
                ),
            )
            .await;
            drop(epoch0);
            let Some(install_res) = install_res else {
                return;
            };
            if let Err(err) = install_res {
                self.fail_active_call(vgen, seq, CallEndReason::Failed, Some(err))
                    .await;
                return;
            }
        }
        if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
            return;
        }
        let Some(answer_res) = race_cancel(&cancel, bridge.handle_answer(&answer.sdp)).await else {
            return;
        };
        if let Err(err) = answer_res {
            self.fail_active_call(vgen, seq, CallEndReason::Failed, Some(err))
                .await;
            return;
        }
        if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
            return;
        }

        // P2-5: Drain buffered pre-SDP remote ICE candidates + EOC in strict FIFO order and mark
        // `remote_sdp_applied = true` atomically once empty.
        self.drain_pending_remote_ice_and_mark_applied(vgen, seq, &bridge)
            .await;
    }

    pub(super) fn spawn_glare_accept(&self, vgen: u64, staged: StagedAcceptedCall) {
        #[cfg(any(target_arch = "wasm32", not(test)))]
        {
            if let Some(engine) = self.handle.upgrade() {
                spawn_local(async move {
                    if let Err(err) = engine.finish_accept_setup(vgen, staged).await {
                        engine.notify_if_live(vgen, err);
                    }
                });
            }
        }
        #[cfg(all(test, not(target_arch = "wasm32")))]
        {
            let _ = vgen;
            self.call.inner.borrow_mut().last_glare_staged = Some(staged);
        }
    }
}
