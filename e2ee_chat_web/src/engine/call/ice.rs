//! ICE policy, `/ice` credentials, trickle ICE batching/ingestion, foreground return, and ICE restart.

use super::*;

impl<V: VaultStore> Engine<V> {
    /// Persist the user's IP-privacy relay-only call preference (`iceTransportPolicy: "relay"`)
    /// into Vault v4 and update `ui.relay_only`.
    #[allow(dead_code)] // Consumed by Phase 2b call settings UI.
    pub async fn set_relay_only(&self, relay_only: bool) -> Result<(), String> {
        let vgen = self.vault_gen();
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let inner = guard.as_mut().ok_or("locked")?;
        let prev = inner.state.relay_only;
        inner.state.relay_only = relay_only;
        if let Err(e) = inner.save(&[]).await {
            inner.state.relay_only = prev;
            return Err(describe(&e));
        }
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        self.ui.relay_only.set(relay_only);
        Ok(())
    }

    /// Persist the user's opt-in direct P2P call preference into Vault v4 and update
    /// `ui.allow_direct_p2p` (`false` by default so calls automatically relay through TURN
    /// whenever the server advertises one).
    #[allow(dead_code)] // Consumed by call settings UI.
    pub async fn set_allow_direct_p2p(&self, allow_direct_p2p: bool) -> Result<(), String> {
        let vgen = self.vault_gen();
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let inner = guard.as_mut().ok_or("locked")?;
        let prev = inner.state.allow_direct_p2p;
        inner.state.allow_direct_p2p = allow_direct_p2p;
        if let Err(e) = inner.save(&[]).await {
            inner.state.allow_direct_p2p = prev;
            return Err(describe(&e));
        }
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        self.ui.allow_direct_p2p.set(allow_direct_p2p);
        Ok(())
    }

    /// Fetch ephemeral STUN/TURN server configuration from stateless `POST <server>/ice`,
    /// enforcing `policy` fail-closed on server/TURN outages, transport errors, and malformed
    /// responses under both `AlwaysRelay` and `PreferRelay` so a transient TURN failure never
    /// silently downgrades a relayed call to direct P2P.
    pub(in crate::engine) async fn fetch_ice_config(
        &self,
        server: &str,
        policy: CallRelayPolicy,
    ) -> Result<IceConfig, String> {
        let vgen = self.vault_gen();
        let res = transport::call(server, "POST", "/ice", None).await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let fail_closed_on_outage = !matches!(policy, CallRelayPolicy::AllowDirect);
        match res {
            Ok(resp) if resp.status == 200 => {
                let cfg = match parse_ice_response_json(&resp.body) {
                    Ok(cfg) => cfg,
                    Err(err) if !fail_closed_on_outage => {
                        self.log_if_live(
                            vgen,
                            format!(
                                "POST /ice returned malformed response ({err}); continuing direct"
                            ),
                        );
                        return Ok(IceConfig::empty());
                    }
                    Err(err) => return Err(err),
                };
                let _ = policy.resolve_ice_relay_only(&cfg)?;
                Ok(cfg)
            }
            Ok(resp) if resp.status == 401 => {
                if same_server(server, &origin()) {
                    self.ask_sign_in();
                }
                Err("Sign in to the server to place or answer calls.".to_string())
            }
            Ok(resp) if resp.status == 429 => {
                if let Some(ms) = resp.retry_after_ms.filter(|&ms| ms >= 1_000) {
                    let secs = ms.div_ceil(1_000);
                    Err(format!(
                        "Too many call requests. Please wait {secs} seconds and try again."
                    ))
                } else {
                    Err("Too many call requests. Please wait a moment and try again.".to_string())
                }
            }
            Ok(resp) if resp.status == 404 => {
                // Only HTTP 404 indicates a server that does not expose `/ice`; 403 (origin
                // refusal) and 405 (method rejected) fail closed under `PreferRelay`/`AlwaysRelay`.
                let empty = IceConfig::empty();
                let _ = policy.resolve_ice_relay_only(&empty)?;
                Ok(empty)
            }
            Ok(resp) => {
                let status = resp.status;
                if fail_closed_on_outage {
                    Err(format!(
                        "Could not obtain a TURN relay from the server (HTTP {status}). \
                         Call cancelled to protect your IP address."
                    ))
                } else {
                    self.log_if_live(
                        vgen,
                        format!("POST /ice returned HTTP {status}; continuing without TURN"),
                    );
                    Ok(IceConfig::empty())
                }
            }
            Err(err) => {
                if fail_closed_on_outage {
                    Err(format!(
                        "Could not reach /ice to verify TURN relay ({err}). \
                         Call cancelled to protect your IP address."
                    ))
                } else {
                    self.log_if_live(
                        vgen,
                        format!("POST /ice failed ({err}); continuing without TURN"),
                    );
                    Ok(IceConfig::empty())
                }
            }
        }
    }

    /// Recover active call media and transport after returning from mobile background/screen-lock
    /// (`visibilitychange` when `!document.hidden`):
    /// - Resumes `'suspended'` / `'interrupted'` shared `AudioContext`,
    /// - Re-acquires Screen Wake Lock on an active call,
    /// - Re-triggers `.play()` on paused Safari `<video>`/`<audio>`,
    /// - Initiates an ICE restart (`createOffer(true)` via `CallRenegotiate` over `mailbox.v3`) if
    ///   ICE is `disconnected` or `failed`.
    #[allow(dead_code)] // Consumed by Wave 2 `app/mod.rs` `visibilitychange` hook.
    pub fn handle_foreground_return(&self) {
        bridge::resume_audio_context();
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return;
        }
        let active_info = {
            let state = self.call.inner.borrow();
            state.active.as_ref().and_then(|a| {
                a.bridge.clone().map(|bridge| {
                    (
                        a.seq,
                        a.role,
                        a.phase,
                        a.offer_delivery.is_acknowledged(),
                        a.coord.cancel.clone(),
                        bridge,
                    )
                })
            })
        };
        let Some((seq, role, phase, offer_sent, cancel, bridge)) = active_info else {
            return;
        };
        // Immediately snap call duration up to date upon foreground return (`P2.5`).
        self.call.refresh_elapsed_secs(seq, &self.ui);
        let needs_ice_restart = bridge.on_foreground_return();
        if !offer_sent || (!needs_ice_restart && phase != CallPhase::Reconnecting) {
            return;
        }
        // Ensure `Reconnecting` + disconnect grace timeout if the OS froze JS timers while hidden.
        if phase == CallPhase::Connected {
            let timer = self.make_disconnect_timeout(vgen, seq);
            let changed = {
                let mut state = self.call.inner.borrow_mut();
                if let Some(active) = state.active.as_mut().filter(|a| a.seq == seq)
                    && active.phase == CallPhase::Connected
                {
                    active.phase = CallPhase::Reconnecting;
                    if active.disconnect_timeout.is_none() {
                        active.disconnect_timeout = Some(timer);
                    }
                    true
                } else {
                    false
                }
            };
            if changed {
                self.release_push_to_talk();
                self.call.sync_active_ui(&self.ui);
            }
        }
        if role == CallRole::Initiator {
            let Some(engine) = self.handle.upgrade() else {
                return;
            };
            spawn_local(async move {
                engine.attempt_ice_restart(vgen, seq).await;
            });
        } else {
            // Give the initiator first crack at restarting ICE to avoid glare; hold only `Weak`
            // across the cancellable delay so teardown wakes and drops immediately (`P3-3`).
            let weak = self.handle.clone();
            spawn_local(async move {
                if race_cancel(
                    &cancel,
                    sleep(CALL_RESPONDER_FOREGROUND_ICE_RESTART_DELAY_MS),
                )
                .await
                .is_none()
                {
                    return;
                }
                let Some(engine) = weak.upgrade() else {
                    return;
                };
                if !engine.is_live(vgen) || !engine.call.is_active_seq(seq) {
                    return;
                }
                let still_needs = {
                    let state = engine.call.inner.borrow();
                    state.active.as_ref().is_some_and(|a| {
                        a.seq == seq
                            && a.phase == CallPhase::Reconnecting
                            && a.bridge.as_ref().is_some_and(|b| b.needs_ice_restart())
                    })
                };
                if still_needs {
                    engine.attempt_ice_restart(vgen, seq).await;
                }
            });
        }
    }

    pub(super) fn schedule_disconnect_ice_restart(&self, vgen: u64, seq: u64, role: CallRole) {
        if role != CallRole::Initiator {
            return;
        }
        let Some(cancel) = self
            .call
            .inner
            .borrow()
            .active
            .as_ref()
            .filter(|a| a.seq == seq)
            .map(|a| a.coord.cancel.clone())
        else {
            return;
        };
        let weak = self.handle.clone();
        spawn_local(async move {
            if race_cancel(&cancel, sleep(CALL_DISCONNECT_ICE_RESTART_DELAY_MS))
                .await
                .is_none()
            {
                return;
            }
            let Some(engine) = weak.upgrade() else {
                return;
            };
            if !engine.is_live(vgen) || !engine.call.is_active_seq(seq) {
                return;
            }
            let still_reconnecting = {
                let state = engine.call.inner.borrow();
                state
                    .active
                    .as_ref()
                    .is_some_and(|a| a.seq == seq && a.phase == CallPhase::Reconnecting)
            };
            if still_reconnecting {
                engine.attempt_ice_restart(vgen, seq).await;
            }
        });
    }

    pub(super) fn is_active_ice_restart(&self, seq: u64, restart_gen: u64) -> bool {
        self.call.inner.borrow().active.as_ref().is_some_and(|a| {
            a.seq == seq && a.ice_restart_in_flight && a.ice_restart_gen == restart_gen
        })
    }

    pub(super) async fn refresh_ice_servers_if_expiring(
        &self,
        vgen: u64,
        seq: u64,
        expected_restart_gen: Option<u64>,
        bridge: &CallBridge,
        ice_expires_at_ms: Option<u64>,
        call_relay_only: bool,
    ) -> IceRefreshOutcome {
        if !should_refresh_ice_credentials(ice_expires_at_ms, now()) {
            return IceRefreshOutcome::FreshOrNotNeeded;
        }
        let still_valid = || {
            if !self.is_live(vgen) {
                return false;
            }
            match expected_restart_gen {
                Some(gen_id) => self.is_active_ice_restart(seq, gen_id),
                None => self.call.is_active_seq(seq),
            }
        };
        let refresh_ctx = {
            let guard = self.lock_inner().await;
            if !still_valid() {
                return IceRefreshOutcome::Aborted;
            }
            guard.as_ref().map(|inner| {
                (
                    inner.server.clone(),
                    CallRelayPolicy::from_flags(
                        call_relay_only || inner.state.relay_only,
                        inner.state.allow_direct_p2p,
                    ),
                )
            })
        };
        let Some((server, policy)) = refresh_ctx else {
            return IceRefreshOutcome::Aborted;
        };
        let strict_relay = policy.is_strict();
        match self.fetch_ice_config(&server, policy).await {
            Ok(ice) => {
                if !still_valid() {
                    return IceRefreshOutcome::Aborted;
                }
                let effective_relay_only = match policy.resolve_ice_relay_only(&ice) {
                    Ok(v) => v,
                    Err(_) => return IceRefreshOutcome::RelayFailed,
                };
                let trimmed = ice.ice_servers_json.trim();
                let has_servers = ice.relay_available || (!trimmed.is_empty() && trimmed != "[]");
                if effective_relay_only || has_servers {
                    match bridge.update_ice_servers(&ice.ice_servers_json, effective_relay_only) {
                        Ok(()) => {
                            let next_exp = compute_ice_expires_at_ms(&ice, now());
                            if let Some(active) =
                                self.call.inner.borrow_mut().active.as_mut().filter(|a| {
                                    a.seq == seq
                                        && expected_restart_gen.is_none_or(|g| {
                                            a.ice_restart_in_flight && a.ice_restart_gen == g
                                        })
                                })
                            {
                                active.ice_expires_at_ms = next_exp;
                                active.relay_only = effective_relay_only;
                            } else {
                                return IceRefreshOutcome::Aborted;
                            }
                        }
                        Err(err) => {
                            self.log_if_live(
                                vgen,
                                format!("failed to apply refreshed ICE servers: {err}"),
                            );
                            if strict_relay || effective_relay_only {
                                return IceRefreshOutcome::RelayFailed;
                            }
                        }
                    }
                }
                IceRefreshOutcome::FreshOrNotNeeded
            }
            Err(err) => {
                if !still_valid() {
                    return IceRefreshOutcome::Aborted;
                }
                self.log_if_live(vgen, format!("failed to refresh TURN credentials: {err}"));
                if strict_relay || call_relay_only {
                    IceRefreshOutcome::RelayFailed
                } else {
                    IceRefreshOutcome::FreshOrNotNeeded
                }
            }
        }
    }

    pub(in crate::engine) async fn attempt_ice_restart(&self, vgen: u64, seq: u64) {
        self.attempt_ice_restart_inner(vgen, seq, false).await;
    }

    pub(super) async fn attempt_ice_restart_inner(
        &self,
        vgen: u64,
        seq: u64,
        allow_supersede_offer: bool,
    ) {
        self.attempt_ice_restart_with_prior_offer(vgen, seq, allow_supersede_offer, false, false)
            .await;
    }

    async fn attempt_ice_restart_with_prior_offer(
        &self,
        vgen: u64,
        seq: u64,
        allow_supersede_offer: bool,
        preserve_installed_offer: bool,
        already_verified_needs_restart: bool,
    ) {
        if !self.is_live(vgen) {
            return;
        }
        let now_mono = monotonic_now_ms();
        let bridge = {
            let state = self.call.inner.borrow();
            let Some(active) = state.active.as_ref().filter(|a| a.seq == seq) else {
                return;
            };
            if !active.offer_delivery.is_acknowledged()
                || active.key_session.is_none()
                || active.ice_restart_in_flight
                || (!allow_supersede_offer && active.coord.negotiation_in_flight)
                || !matches!(
                    active.phase,
                    CallPhase::Reconnecting | CallPhase::Connecting
                )
                || (active.last_ice_restart_ms != 0
                    && now_mono.saturating_sub(active.last_ice_restart_ms)
                        < CALL_ICE_RESTART_COOLDOWN_MS)
            {
                return;
            }
            active.bridge.clone()
        };
        let Some(bridge) = bridge else {
            return;
        };
        // Guard against clobbering an in-flight SDP renegotiation (`signalingState !== 'stable'`)
        // or restarting after ICE has already moved to `checking`/`connected`, unless explicitly
        // superseding a timed-out unanswered ICE restart offer in `have-local-offer`.
        if !already_verified_needs_restart
            && !bridge.needs_ice_restart_with_options(allow_supersede_offer)
        {
            return;
        }
        let prepared = {
            let mut state = self.call.inner.borrow_mut();
            let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) else {
                return;
            };
            if active.ice_restart_in_flight
                || (!allow_supersede_offer && active.coord.negotiation_in_flight)
            {
                return;
            }
            let restart_gen = active.ice_restart_gen.wrapping_add(1).max(1);
            active.ice_restart_in_flight = true;
            // Round 8f P2-9: Keep `ice_restart_offer_sent` true across superseding preparation
            // whenever the browser still holds a previous `have-local-offer`, so mid-preparation
            // connectivity recovery preserves negotiation ownership and arms the answer watchdog.
            active.ice_restart_offer_sent = preserve_installed_offer;
            active.ice_restart_gen = restart_gen;
            let neg_gen = active.coord.begin_negotiation();
            active.coord.ice_restart_neg_gen = Some(neg_gen);
            active.ice_restart_timeout =
                Some(self.make_ice_restart_timeout(vgen, seq, restart_gen));
            active.last_ice_restart_ms = now_mono;
            (
                active.conversation_gen,
                active.peer,
                active.call_id,
                restart_gen,
                neg_gen,
                active.ice_expires_at_ms,
                active.relay_only,
            )
        };
        let (
            conversation_gen,
            peer,
            call_id,
            restart_gen,
            neg_gen,
            ice_expires_at_ms,
            call_relay_only,
        ) = prepared;

        match self
            .refresh_ice_servers_if_expiring(
                vgen,
                seq,
                Some(restart_gen),
                &bridge,
                ice_expires_at_ms,
                call_relay_only,
            )
            .await
        {
            IceRefreshOutcome::FreshOrNotNeeded => {}
            IceRefreshOutcome::Aborted => {
                // P2 #7: Release our negotiation ownership if this ICE restart was aborted while
                // refreshing TURN credentials (e.g. `IceConnectionState::Connected` raced in).
                if let Some(active) = self
                    .call
                    .inner
                    .borrow_mut()
                    .active
                    .as_mut()
                    .filter(|a| a.seq == seq)
                {
                    if active.coord.ice_restart_neg_gen == Some(neg_gen) {
                        active.coord.ice_restart_neg_gen = None;
                    }
                    active.coord.clear_negotiation(neg_gen);
                }
                return;
            }
            IceRefreshOutcome::RelayFailed => {
                self.rearm_ice_restart_retry_timer(vgen, seq, restart_gen);
                return;
            }
        }
        if !self.is_live(vgen) || !self.is_active_ice_restart(seq, restart_gen) {
            if let Some(active) = self
                .call
                .inner
                .borrow_mut()
                .active
                .as_mut()
                .filter(|a| a.seq == seq)
            {
                if active.coord.ice_restart_neg_gen == Some(neg_gen) {
                    active.coord.ice_restart_neg_gen = None;
                }
                active.coord.clear_negotiation(neg_gen);
            }
            return;
        }

        let sdp = match bridge.create_offer_checked(true, false).await {
            Ok(bridge::OfferOutcome::Created(sdp)) => sdp,
            Ok(bridge::OfferOutcome::Superseded) => {
                if self.is_live(vgen)
                    && let Some(active) = self.call.inner.borrow_mut().active.as_mut().filter(|a| {
                        a.seq == seq && a.ice_restart_in_flight && a.ice_restart_gen == restart_gen
                    })
                {
                    if allow_supersede_offer {
                        active.ice_restart_timeout =
                            Some(self.make_ice_restart_timeout_with_delay(
                                vgen,
                                seq,
                                restart_gen,
                                CALL_ICE_RESTART_PUSH_RETRY_MS,
                            ));
                    } else {
                        active.clear_ice_restart_state();
                    }
                }
                return;
            }
            Err(err) => {
                if self.is_live(vgen)
                    && let Some(active) = self.call.inner.borrow_mut().active.as_mut().filter(|a| {
                        a.seq == seq && a.ice_restart_in_flight && a.ice_restart_gen == restart_gen
                    })
                {
                    if allow_supersede_offer {
                        active.ice_restart_timeout =
                            Some(self.make_ice_restart_timeout_with_delay(
                                vgen,
                                seq,
                                restart_gen,
                                CALL_ICE_RESTART_PUSH_RETRY_MS,
                            ));
                    } else {
                        active.clear_ice_restart_state();
                    }
                }
                self.log_if_live(vgen, format!("call ICE restart offer failed: {err}"));
                return;
            }
        };
        let offer_ufrag = extract_sdp_ice_ufrag(&sdp);
        if !self.is_live(vgen) {
            return;
        }
        let offer_media_flags = {
            let mut state = self.call.inner.borrow_mut();
            if let Some(active) = state.active.as_mut().filter(|a| {
                a.seq == seq && a.ice_restart_in_flight && a.ice_restart_gen == restart_gen
            }) {
                active.ice_restart_offer_sent = true;
                if offer_ufrag.is_some() {
                    active.coord.local_offer_ufrag = offer_ufrag;
                }
                Some((active.video_enabled, active.screen_sharing))
            } else {
                None
            }
        };
        let Some((video_enabled, screen_sharing)) = offer_media_flags else {
            // This ICE restart was superseded/cancelled while `create_offer(true, false)` ran.
            // Release our own negotiation ownership (if nobody newer claimed it) and roll back
            // our orphaned local offer if no newer offer owns `have-local-offer`.
            let should_rollback = {
                let mut state = self.call.inner.borrow_mut();
                if let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) {
                    active.coord.clear_negotiation(neg_gen);
                    !active.ice_restart_offer_sent
                        && !active.video_toggle_in_flight
                        && active.screen_share_toggle_gen.is_none()
                        && !active.coord.negotiation_in_flight
                } else {
                    false
                }
            };
            if should_rollback {
                let _ = bridge.rollback_local_offer().await;
            }
            return;
        };

        let signal = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: now(),
            payload: Some(CallPayload::Renegotiate(CallRenegotiate {
                sdp,
                is_answer: false,
                video: video_enabled,
                screen_sharing,
                offer_gen: Some(neg_gen),
            })),
        };
        // Route ICE restart offers over HTTPS `mailbox.v3` rather than the potentially blackholed
        // in-call `RTCDataChannel` so network switches (Wi-Fi <-> 5G) deliver reliably.
        if let Err(err) = self
            .push_call_signal_bound(vgen, peer, Some(conversation_gen), signal, false, None)
            .await
        {
            // `create_offer(true, false)` already installed a local offer (`have-local-offer`).
            // Keep `ice_restart_in_flight = true` and re-arm a shorter retry timer tagged with
            // `restart_gen` so `handle_ice_restart_timeout` supersedes and re-pushes once
            // connectivity returns instead of disarming the recovery watchdog.
            self.rearm_ice_restart_retry_timer(vgen, seq, restart_gen);
            self.log_if_live(
                vgen,
                format!("call ICE restart signaling failed ({err}); keeping recovery timer armed"),
            );
        }
    }

    pub(super) fn rearm_ice_restart_retry_timer(&self, vgen: u64, seq: u64, restart_gen: u64) {
        if !self.is_live(vgen) {
            return;
        }
        if let Some(active) =
            self.call.inner.borrow_mut().active.as_mut().filter(|a| {
                a.seq == seq && a.ice_restart_gen == restart_gen && a.ice_restart_in_flight
            })
        {
            active.ice_restart_timeout = Some(self.make_ice_restart_timeout_with_delay(
                vgen,
                seq,
                restart_gen,
                CALL_ICE_RESTART_PUSH_RETRY_MS,
            ));
        }
    }

    pub(super) fn make_ice_restart_timeout(
        &self,
        vgen: u64,
        seq: u64,
        restart_gen: u64,
    ) -> Timeout {
        self.make_ice_restart_timeout_with_delay(
            vgen,
            seq,
            restart_gen,
            CALL_ICE_RESTART_TIMEOUT_MS,
        )
    }

    pub(super) fn make_ice_restart_timeout_with_delay(
        &self,
        vgen: u64,
        seq: u64,
        restart_gen: u64,
        delay_ms: i32,
    ) -> Timeout {
        let weak = self.handle.clone();
        Timeout::new(delay_ms, move || {
            let Some(engine) = weak.upgrade() else {
                return;
            };
            if !engine.is_live(vgen) || !engine.call.is_active_seq(seq) {
                return;
            }
            spawn_local(async move {
                engine
                    .handle_ice_restart_timeout(vgen, seq, restart_gen)
                    .await;
            });
        })
    }

    pub(in crate::engine) async fn handle_ice_restart_timeout(
        &self,
        vgen: u64,
        seq: u64,
        restart_gen: u64,
    ) {
        if !self.is_live(vgen) {
            return;
        }
        let info = {
            let state = self.call.inner.borrow();
            let Some(active) = state.active.as_ref().filter(|a| a.seq == seq) else {
                return;
            };
            if !active.ice_restart_in_flight || active.ice_restart_gen != restart_gen {
                return;
            }
            (
                active.bridge.clone(),
                active.ice_restart_offer_sent,
                matches!(
                    active.phase,
                    CallPhase::Reconnecting | CallPhase::Connecting
                ),
            )
        };
        let (bridge, had_offer_sent, phase_allows_retry) = info;
        // Round 8f H2: Establish whether a superseding ICE restart can actually run BEFORE
        // clearing SDP negotiation ownership; if not, roll back any installed `have-local-offer`
        // first so browser signaling state returns cleanly to `stable`.
        let can_supersede = phase_allows_retry
            && bridge
                .as_ref()
                .is_some_and(|b| b.needs_ice_restart_with_options(true));
        if !can_supersede {
            if had_offer_sent
                && let Some(ref b) = bridge
                && let Err(err) = b.rollback_local_offer().await
            {
                // Round 8f P2-9: Never clear ownership over an unrecovered `have-local-offer`;
                // terminate with an actionable error instead of wedging signaling.
                self.log_if_live(
                    vgen,
                    format!("ICE restart offer rollback failed ({err}); ending call"),
                );
                if self.is_live(vgen) && self.call.is_active_seq(seq) {
                    self.fail_active_call(
                        vgen,
                        seq,
                        CallEndReason::Failed,
                        Some(
                            "Call reconnection could not recover cleanly. Please call again."
                                .to_string(),
                        ),
                    )
                    .await;
                }
                return;
            }
            if !self.is_live(vgen) {
                return;
            }
            let cleared = {
                let mut state = self.call.inner.borrow_mut();
                if let Some(active) = state.active.as_mut().filter(|a| {
                    a.seq == seq && a.ice_restart_in_flight && a.ice_restart_gen == restart_gen
                }) {
                    active.clear_ice_restart_state();
                    active.last_ice_restart_ms = 0;
                    true
                } else {
                    false
                }
            };
            if cleared && let Some(b) = bridge {
                self.drain_pending_renegotiation_if_stable(vgen, seq, &b, false)
                    .await;
            }
            return;
        }
        let still_owned = {
            let mut state = self.call.inner.borrow_mut();
            let Some(active) = state.active.as_mut().filter(|a| {
                a.seq == seq && a.ice_restart_in_flight && a.ice_restart_gen == restart_gen
            }) else {
                return;
            };
            active.clear_ice_restart_state();
            active.last_ice_restart_ms = 0;
            true
        };
        if still_owned {
            self.log_if_live(
                vgen,
                "call ICE restart offer timed out; attempting follow-up ICE restart",
            );
            self.attempt_ice_restart_with_prior_offer(vgen, seq, true, had_offer_sent, true)
                .await;
        }
    }

    pub(super) async fn handle_incoming_ice(
        &self,
        vgen: u64,
        conversation_gen: Option<u64>,
        peer: AccountId,
        call_id: [u8; CALL_ID_LENGTH],
        mut ice: CallIce,
    ) {
        let candidates = std::mem::take(&mut ice.candidates);
        let end_of_candidates = ice.end_of_candidates;
        let eoc_ufrag = ice
            .username_fragment
            .take()
            .filter(|u| !u.is_empty())
            .or_else(|| {
                candidates
                    .iter()
                    .rev()
                    .find_map(|c| c.username_fragment.as_deref().filter(|u| !u.is_empty()))
                    .map(str::to_string)
            });
        if candidates.is_empty() && !end_of_candidates {
            return;
        }
        let bridge = {
            let mut state = self.call.inner.borrow_mut();
            if let Some(incoming) = state.incoming.as_mut()
                && incoming.peer == peer
                && incoming.call_id == call_id
                && conversation_gen.is_none_or(|cgen| incoming.conversation_gen == cgen)
            {
                let room = MAX_BUFFERED_REMOTE_ICE.saturating_sub(incoming.pending_ice.len());
                incoming
                    .pending_ice
                    .extend(candidates.into_iter().take(room));
                if end_of_candidates {
                    incoming.pending_ice_end_of_candidates = true;
                    if eoc_ufrag.is_some() {
                        incoming.pending_ice_eoc_ufrag = eoc_ufrag;
                    }
                }
                return;
            }
            let Some(active) = state.active.as_mut() else {
                return;
            };
            if active.peer != peer
                || active.call_id != call_id
                || conversation_gen.is_some_and(|cgen| active.conversation_gen != cgen)
            {
                return;
            }
            // P2-5: Gate direct bridge ICE injection on `remote_sdp_applied` so Rust's
            // `pending_remote_ice` remains the single authoritative pre-SDP FIFO queue and EOC
            // never races or gets dropped by a secondary JS cap.
            if active.coord.remote_sdp_applied
                && let Some(bridge) = active.bridge.clone()
            {
                bridge
            } else {
                let room = MAX_BUFFERED_REMOTE_ICE.saturating_sub(active.pending_remote_ice.len());
                active
                    .pending_remote_ice
                    .extend(candidates.into_iter().take(room));
                if end_of_candidates {
                    active.pending_remote_ice_end_of_candidates = true;
                    if eoc_ufrag.is_some() {
                        active.pending_remote_ice_eoc_ufrag = eoc_ufrag;
                    }
                }
                return;
            }
        };
        for cand in candidates {
            if !self.is_live(vgen) {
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
                self.log_if_live(vgen, format!("remote ICE candidate rejected: {err}"));
            }
        }
        if end_of_candidates
            && self.is_live(vgen)
            && let Err(err) = bridge
                .add_ice_candidate_with_ufrag("", None, None, eoc_ufrag.as_deref())
                .await
        {
            self.log_if_live(
                vgen,
                format!("remote ICE end-of-candidates rejected: {err}"),
            );
        }
    }

    /// Synchronously enqueue trickle ICE batches into an already-borrowed [`ActiveCallState`]'s
    /// bounded FIFO queue (`P2-6` / `P2 #13`), returning `true` when the caller should kick off
    /// the single-flight drain pump.
    pub(super) fn enqueue_outbound_ice_batches_locked(
        active: &mut ActiveCallState,
        batches: Vec<(Vec<CallIceCandidate>, bool)>,
    ) -> bool {
        if batches.is_empty() {
            return false;
        }
        // Round 8f H4: Prefer explicit browser EOC usernameFragment (captured directly on the
        // end-of-candidates notification) before falling back to batch candidates, `local_offer_ufrag`,
        // or previous gathering cycle's `last_ufrag`.
        let explicit_eoc_ufrag = active.ice_batcher.take_eoc_ufrag();
        let fallback_ufrag = active
            .coord
            .local_offer_ufrag
            .clone()
            .or_else(|| active.ice_batcher.last_ufrag().map(str::to_string));
        for (candidates, end_of_candidates) in batches {
            let batch_ufrag = if end_of_candidates {
                explicit_eoc_ufrag
                    .clone()
                    .or_else(|| {
                        candidates
                            .iter()
                            .rev()
                            .find_map(|c| c.username_fragment.clone())
                    })
                    .or_else(|| fallback_ufrag.clone())
            } else {
                None
            };
            while active.coord.outbound_ice_queue.len() >= MAX_OUTBOUND_ICE_BATCHES {
                if let Some(pos) = active
                    .coord
                    .outbound_ice_queue
                    .iter()
                    .position(|(_, eoc, _)| !*eoc)
                {
                    let _ = active.coord.outbound_ice_queue.remove(pos);
                } else {
                    let _ = active.coord.outbound_ice_queue.pop_front();
                }
            }
            active
                .coord
                .outbound_ice_queue
                .push_back((candidates, end_of_candidates, batch_ufrag));
        }
        if active.coord.outbound_ice_draining {
            false
        } else {
            active.coord.outbound_ice_draining = true;
            true
        }
    }

    /// Enqueue trickle ICE batches into the active call's single bounded FIFO outbound queue
    /// (`P2-6`), preserving final EOC under backlog saturation and returning `true` if the caller
    /// should start the single-flight drain task.
    pub(in crate::engine) fn enqueue_outbound_ice_batches(
        &self,
        seq: u64,
        batches: Vec<(Vec<CallIceCandidate>, bool)>,
    ) -> bool {
        if batches.is_empty() {
            return false;
        }
        let mut state = self.call.inner.borrow_mut();
        let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) else {
            return false;
        };
        Self::enqueue_outbound_ice_batches_locked(active, batches)
    }

    pub(super) fn start_outbound_ice_drain(&self, vgen: u64, seq: u64) {
        #[cfg(any(target_arch = "wasm32", not(test)))]
        {
            let Some(engine) = self.handle.upgrade() else {
                if let Some(active) = self
                    .call
                    .inner
                    .borrow_mut()
                    .active
                    .as_mut()
                    .filter(|a| a.seq == seq)
                {
                    active.coord.outbound_ice_draining = false;
                }
                return;
            };
            spawn_local(async move {
                engine.drain_outbound_ice_batches(vgen, seq).await;
            });
        }
        #[cfg(all(test, not(target_arch = "wasm32")))]
        {
            let _ = vgen;
            if let Some(active) = self
                .call
                .inner
                .borrow_mut()
                .active
                .as_mut()
                .filter(|a| a.seq == seq)
            {
                active.coord.outbound_ice_draining = false;
            }
        }
    }

    pub(super) fn spawn_ice_batches(
        &self,
        vgen: u64,
        seq: u64,
        _peer: AccountId,
        _call_id: [u8; CALL_ID_LENGTH],
        batches: Vec<(Vec<CallIceCandidate>, bool)>,
    ) {
        if !self.enqueue_outbound_ice_batches(seq, batches) {
            return;
        }
        self.start_outbound_ice_drain(vgen, seq);
    }

    /// Single-flight per-call FIFO outbound ICE batch drainer (`P2-6`), bound to
    /// `(vgen, conversation_gen, seq)` with granular cancellation (`P1 #1`: never cancels inside
    /// `inner.save()`).
    pub(in crate::engine) async fn drain_outbound_ice_batches(&self, vgen: u64, seq: u64) {
        let _guard = scopeguard::guard((), |()| {
            if let Some(active) = self
                .call
                .inner
                .borrow_mut()
                .active
                .as_mut()
                .filter(|a| a.seq == seq)
            {
                active.coord.outbound_ice_draining = false;
            }
        });
        loop {
            if !self.is_live(vgen) {
                return;
            }
            let next = {
                let mut state = self.call.inner.borrow_mut();
                let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) else {
                    return;
                };
                active.coord.outbound_ice_queue.pop_front().map(|batch| {
                    (
                        active.conversation_gen,
                        active.peer,
                        active.call_id,
                        active.coord.cancel.clone(),
                        batch,
                    )
                })
            };
            let Some((
                conversation_gen,
                peer,
                call_id,
                cancel,
                (candidates, end_of_candidates, batch_ufrag),
            )) = next
            else {
                return;
            };
            let signal = CallSignal {
                call_id: call_id.to_vec(),
                sent_at_ms: now(),
                payload: Some(CallPayload::Ice(CallIce {
                    candidates,
                    end_of_candidates,
                    username_fragment: batch_ufrag,
                })),
            };
            // P1 #1: Pass `Some(&cancel)` into `push_call_signal_bound_with_options` instead of
            // wrapping the entire future in `race_cancel`, so lock waits and HTTP I/O cancel
            // immediately while the `with_contact_tx` + `inner.save()` transaction ALWAYS finishes
            // atomically without invalidating the vault!
            if let Err(err) = self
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
                if cancel.is_cancelled() || !self.call.is_active_seq(seq) {
                    return;
                }
                self.log_if_live(vgen, format!("ICE candidate relay failed: {err}"));
            }
        }
    }

    /// Deliver trickle ICE candidate batches sequentially through the per-call bounded FIFO queue,
    /// continuing with remaining batches (especially the final `end_of_candidates` batch) even if
    /// an earlier batch push fails (`P2-6`).
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(in crate::engine) async fn send_ice_batches(
        &self,
        vgen: u64,
        seq: u64,
        _peer: AccountId,
        _call_id: [u8; CALL_ID_LENGTH],
        batches: Vec<(Vec<CallIceCandidate>, bool)>,
    ) {
        if self.enqueue_outbound_ice_batches(seq, batches) {
            self.drain_outbound_ice_batches(vgen, seq).await;
        }
    }
}
