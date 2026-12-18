//! Engine integration for 1:1 Pure-PQC WebRTC calls: ephemeral `mailbox.v3` signaling,
//! stateless `POST /ice` fetch with relay-only privacy enforcement, incoming/outgoing call
//! lifecycle, mid-call `ML-KEM-1024` rekeying, device switching, stats polling, and encrypted
//! Vault call-log notes.

use std::{collections::VecDeque, rc::Rc};

use leptos::prelude::*;
use leptos::task::spawn_local;
use pq_identity::AccountId;
use session::{
    ErrorKind,
    call::{CallInitiator, CallResponder, CallRole},
    protocol::mailbox_v3::LocalMailboxV3,
};
use zeroize::Zeroizing;

use super::{Engine, ProtocolRpcScope, VaultStore, origin, same_server};
use crate::{
    call::{
        bridge::{
            self, CallBridge, CallBridgeCallbacks, ConnectionState, IceConnectionState,
            MediaDeviceInfo,
        },
        manager::{
            AcceptIncomingOutcome, ActiveCallState, CALL_CONNECT_TIMEOUT_MS,
            CALL_CONNECTED_FAIL_GRACE_MS, CALL_DISCONNECT_GRACE_MS, CALL_HANGUP_FLUSH_MS,
            CALL_ICE_BATCH_DEBOUNCE_MS, CALL_ICE_RESTART_PUSH_RETRY_MS,
            CALL_ICE_RESTART_TIMEOUT_MS, CALL_REKEY_INTERVAL_MS, CALL_REKEY_SEND_ACTIVATE_DELAY_MS,
            CALL_REKEY_TIMEOUT_MS, CALL_RING_TIMEOUT_MS, CALL_STATS_INTERVAL_MS, CallManager,
            GlareResolution, IceBatcher, IceConfig, InboundCallItem, IncomingCallState,
            MAX_BUFFERED_REMOTE_ICE, MAX_PENDING_OUTBOUND_CONTROL, ReceivedMailboxCallSignal,
            RekeyRetryAction, StagedAcceptedCall, TornDownCall, call_id_hex,
            compute_ice_expires_at_ms, end_reason_to_outcome, enforce_relay_policy, is_offer_stale,
            parse_ice_response_json, resolve_call_glare, should_refresh_ice_credentials,
        },
    },
    content::{
        CALL_ID_LENGTH, CallAnswer, CallEndReason, CallHangup, CallIce, CallIceCandidate,
        CallMediaState, CallOffer, CallPayload, CallReject, CallRekeyAnswer, CallRekeyOffer,
        CallRenegotiate, CallRinging, CallSignal,
    },
    state::{CallLogOutcome, CallPhase, Delivery},
    transport::{self, Fetch},
    util::{Timeout, describe, monotonic_now_ms, now, sleep},
    vault::{CallLogEntry, HistoryEntry},
};

/// Minimum cooldown in milliseconds between consecutive ICE restart offers on the same call.
const CALL_ICE_RESTART_COOLDOWN_MS: u64 = 3_000;
/// Short debounce before the call initiator triggers an automatic ICE restart on `Disconnected`
/// so brief transient glitches self-heal without unnecessary SDP renegotiation.
const CALL_DISCONNECT_ICE_RESTART_DELAY_MS: i32 = 1_500;
/// Fallback delay before the call responder initiates an ICE restart after returning to foreground
/// while still `Reconnecting` (giving the initiator priority to avoid glare).
const CALL_RESPONDER_FOREGROUND_ICE_RESTART_DELAY_MS: i32 = 2_000;

/// Whether a bridge error indicates a newer camera/audio operation superseded this one (suppress
/// quietly instead of showing a raw error toast).
fn is_superseded_error(err: &str) -> bool {
    err.to_ascii_lowercase().contains("superseded")
}

/// Next action determined synchronously when `ConnectionState::Failed` or
/// `IceConnectionState::Failed` fires on an active call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TransportFailAction {
    /// Call was already connected: remain in `Reconnecting` under the 15s `disconnect_timeout`
    /// window and attempt ICE restart rather than aborting after 250ms.
    Recover { role: CallRole, ui_changed: bool },
    /// Call never connected yet: tear down as failed unless it already connected before execution.
    FailPreConnect,
    /// Stale, inactive, or already recovered call: do nothing.
    Ignore,
}

/// Outcome of attempting to refresh expiring/expired ephemeral ICE/TURN credentials from `POST /ice`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IceRefreshOutcome {
    /// Credentials were already fresh, refreshed successfully, or non-relay-only best-effort failed.
    FreshOrNotNeeded,
    /// Call ended, vault locked, or this ICE restart generation was superseded mid-await.
    Aborted,
    /// Fail-closed `relay_only` refresh failed (`/ice` error or `update_ice_servers` error).
    RelayFailed,
}

impl<V: VaultStore> Engine<V> {
    /// Whether an outgoing, incoming (ringing), connecting, connected, or reconnecting call is
    /// currently in progress. Used by `Engine::present()` to keep `/notifications` WS alive and
    /// by the composer to lock out simultaneous voice-message recording.
    pub fn has_active_or_ringing_call(&self) -> bool {
        self.call.has_active_or_ringing()
    }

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

    /// Fetch ephemeral STUN/TURN server configuration from stateless `POST <server>/ice`,
    /// strictly enforcing `relay_only` fail-closed so IP addresses are never leaked.
    pub(super) async fn fetch_ice_config(
        &self,
        server: &str,
        relay_only: bool,
    ) -> Result<IceConfig, String> {
        let vgen = self.vault_gen();
        let res = transport::call(server, "POST", "/ice", None).await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        match res {
            Ok(resp) if resp.status == 200 => {
                let cfg = parse_ice_response_json(&resp.body)?;
                enforce_relay_policy(relay_only, &cfg)?;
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
            Ok(resp) if (403..=405).contains(&resp.status) => {
                let empty = IceConfig::empty();
                enforce_relay_policy(relay_only, &empty)?;
                Ok(empty)
            }
            Ok(resp) => {
                let status = resp.status;
                if relay_only {
                    Err(format!(
                        "Could not obtain a TURN relay from the server (HTTP {status}). \
                         Call cancelled to protect your IP address."
                    ))
                } else {
                    self.ui.log(format!(
                        "POST /ice returned HTTP {status}; continuing without TURN"
                    ));
                    Ok(IceConfig::empty())
                }
            }
            Err(err) => {
                if relay_only {
                    Err(format!(
                        "Could not reach /ice to verify TURN relay ({err}). \
                         Call cancelled to protect your IP address."
                    ))
                } else {
                    self.ui
                        .log(format!("POST /ice failed ({err}); continuing without TURN"));
                    Ok(IceConfig::empty())
                }
            }
        }
    }

    /// Transmit an ephemeral [`CallSignal`] to `peer` over `mailbox.v3` (`PushV3`) sealed under
    /// `peer`'s Pure-PQC double-ratchet session without creating any `HistoryEntry` or bumping
    /// unread counts or Lamport clocks.
    pub async fn push_call_signal(
        &self,
        peer: AccountId,
        signal: CallSignal,
    ) -> Result<(), String> {
        self.push_call_signal_inner(peer, signal, true, None).await
    }

    pub(super) async fn push_call_signal_inner(
        &self,
        peer: AccountId,
        signal: CallSignal,
        prompt_sign_in: bool,
        expected_handshake_id: Option<[u8; session::HANDSHAKE_ID_LENGTH]>,
    ) -> Result<(), String> {
        signal.validate().map_err(|e| describe(&e))?;
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return Err("locked".into());
        }

        // Lock DAG: Rank 1 (`peer_flush_lock`) -> Rank 5 (`Engine::inner`), drop `Engine::inner`
        // BEFORE awaiting `PushV3`.
        let peer_lock = self.queue.peer_flush_lock(&peer);
        let _peer_guard = peer_lock.lock().await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }

        let (server, signs_in_here, push_req) = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_mut().ok_or("locked")?;
            let (server, push_req) = inner
                .with_contact_tx(&peer, async |inner| {
                    let server = inner.server.clone();
                    let contact = inner
                        .contact(&peer)
                        .ok_or_else(|| "no such chat".to_string())?;
                    if contact.state.request {
                        return Err("Accept the chat request before calling.".to_string());
                    }
                    if contact.state.provisional {
                        return Err("Chat is still starting; please wait.".to_string());
                    }
                    if contact.session.needs_new_session() {
                        return Err("No active encrypted session with this contact.".to_string());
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

        let push_sign_out_gen = self.startup.sign_out_gen();
        let res: session::Result<_> = Fetch::client_without_refused_hook(&server)
            .push_v3(push_req)
            .await
            .map_err(session::Error::from);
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

    /// Enforce mutual exclusion with voice recording and inline voice playback.
    fn clear_voice_playback_for_call(&self) {
        crate::voice::cancel_active();
        let _ = self.ui.active_voice_id.try_set(None);
        let _ = self.ui.voice_autoplay_next.try_set(None);
    }

    /// Read non-empty persisted call device preferences from Vault state.
    pub(super) fn read_preferred_call_devices(
        state: &crate::vault::AppState,
    ) -> (Option<String>, Option<String>, Option<String>) {
        let non_empty = |s: &str| (!s.is_empty()).then(|| s.to_string());
        (
            non_empty(&state.preferred_audio_in),
            non_empty(&state.preferred_video_in),
            non_empty(&state.preferred_audio_out),
        )
    }

    /// Best-effort persistence of a newly selected non-empty call device ID into Vault v4.
    /// Never fails an active device switch if Vault persistence returns an error.
    async fn persist_preferred_device(
        &self,
        vgen: u64,
        audio_in: Option<&str>,
        video_in: Option<&str>,
        audio_out: Option<&str>,
    ) {
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return;
        }
        let Some(inner) = guard.as_mut() else {
            return;
        };
        let prev_in = Zeroizing::new(inner.state.preferred_audio_in.clone());
        let prev_vid = Zeroizing::new(inner.state.preferred_video_in.clone());
        let prev_out = Zeroizing::new(inner.state.preferred_audio_out.clone());
        let mut changed = false;
        if let Some(id) = audio_in
            && !id.is_empty()
            && inner.state.preferred_audio_in != id
        {
            inner.state.preferred_audio_in = id.to_string();
            changed = true;
        }
        if let Some(id) = video_in
            && !id.is_empty()
            && inner.state.preferred_video_in != id
        {
            inner.state.preferred_video_in = id.to_string();
            changed = true;
        }
        if let Some(id) = audio_out
            && !id.is_empty()
            && inner.state.preferred_audio_out != id
        {
            inner.state.preferred_audio_out = id.to_string();
            changed = true;
        }
        if !changed {
            return;
        }
        if let Err(err) = inner.save(&[]).await {
            inner.state.preferred_audio_in = (*prev_in).clone();
            inner.state.preferred_video_in = (*prev_vid).clone();
            inner.state.preferred_audio_out = (*prev_out).clone();
            self.ui.log(format!(
                "could not persist preferred call device: {}",
                describe(&err)
            ));
        }
    }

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

        self.clear_voice_playback_for_call();

        let (
            ctx,
            call_id,
            peer_label,
            server,
            relay_only,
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
            let call_id = session::call::generate_call_id().map_err(|e| describe(&e))?;
            let ctx = contact
                .session
                .call_context(call_id, true)
                .map_err(|e| describe(&e))?;
            let (pref_audio_in, pref_video_in, pref_audio_out) =
                Self::read_preferred_call_devices(&inner.state);
            (
                ctx,
                call_id,
                view.label(),
                inner.server.clone(),
                inner.state.relay_only,
                pref_audio_in,
                pref_video_in,
                pref_audio_out,
            )
        };

        let seq = {
            let mut state = self.call.inner.borrow_mut();
            if state.active.is_some() || state.incoming.is_some() {
                return Err("Another call is already in progress.".to_string());
            }
            let seq = state.alloc_seq();
            state.active = Some(ActiveCallState {
                seq,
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
                relay_only,
                video_toggle_in_flight: false,
                screen_share_toggle_in_flight: false,
                offer_sent: false,
            });
            seq
        };
        self.call.sync_active_ui(&self.ui);

        let setup_res: Result<(), String> = async {
            let ice = self.fetch_ice_config(&server, relay_only).await?;
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                return Ok(());
            }
            let ice_expires_at_ms = compute_ice_expires_at_ms(&ice, now());

            let (initiator, ek, caller_nonce) =
                CallInitiator::start(ctx).map_err(|e| describe(&e))?;
            self.call.dispose_draining_bridges();
            let callbacks = self.build_bridge_callbacks(vgen, seq);
            let bridge = Rc::new(CallBridge::new(
                &ice.ice_servers_json,
                relay_only,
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
                active.relay_only = relay_only;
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

            bridge
                .start_local_media(
                    true,
                    video,
                    pref_audio_in.as_deref(),
                    pref_video_in.as_deref(),
                    pref_audio_out.as_deref(),
                )
                .await?;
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
            if let Ok(devices) = bridge::enumerate_devices().await
                && self.is_live(vgen)
                && self.call.is_active_seq(seq)
            {
                if let Some(active) = self.call.inner.borrow_mut().active.as_mut()
                    && active.seq == seq
                {
                    active.devices = devices;
                }
                self.call.sync_active_ui(&self.ui);
            }

            let sdp = bridge.create_offer(false, true).await?;
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                bridge.dispose();
                return Ok(());
            }

            let sent_at_ms = self.server_now_ms().await;
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                bridge.dispose();
                return Ok(());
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
            self.push_call_signal_inner(peer, offer_signal, true, Some(ctx.handshake_id))
                .await?;
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                bridge.dispose();
                return Ok(());
            }

            // Mark offer sent, arm 45s outgoing ring timeout + ringback only if the peer has not
            // already answered while `push_call_signal` settled, and flush any trickle ICE
            // candidates gathered during `setLocalDescription`.
            let (still_ringing, initial_ice) = {
                let mut state = self.call.inner.borrow_mut();
                let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) else {
                    return Ok(());
                };
                active.offer_sent = true;
                active.ice_flush_timer = None;
                let still_ringing = matches!(active.phase, CallPhase::Calling | CallPhase::Ringing);
                (still_ringing, active.ice_batcher.drain_ready())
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
            self.spawn_ice_batches(vgen, seq, peer, call_id, initial_ice);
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
            if torn.offer_sent {
                let _ = self
                    .record_call_log(
                        torn.peer,
                        CallLogEntry {
                            video: torn.video,
                            outgoing: true,
                            outcome: CallLogOutcome::Failed.into(),
                            duration_secs: None,
                        },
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
            let incoming = self.call.inner.borrow_mut().incoming.take();
            bridge::stop_all_ringtones();
            self.call.sync_incoming_ui(&self.ui);
            if let Some(mut incoming) = incoming {
                incoming.ring_timeout = None;
                let _ = self
                    .send_reject_signal(incoming.peer, incoming.call_id, CallEndReason::Unsupported)
                    .await;
                self.record_call_log(
                    incoming.peer,
                    CallLogEntry {
                        video: incoming.offer.video,
                        outgoing: false,
                        outcome: CallLogOutcome::Failed.into(),
                        duration_secs: None,
                    },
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
                incoming.ring_timeout = None;
                let _ = self
                    .send_reject_signal(incoming.peer, incoming.call_id, CallEndReason::Busy)
                    .await;
                self.record_call_log(
                    incoming.peer,
                    CallLogEntry {
                        video: incoming.offer.video,
                        outgoing: false,
                        outcome: CallLogOutcome::Missed.into(),
                        duration_secs: None,
                    },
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
    pub(super) async fn finish_accept_setup(
        &self,
        vgen: u64,
        staged: StagedAcceptedCall,
    ) -> Result<(), String> {
        let seq = staged.seq;
        let peer = staged.peer;
        let call_id = staged.call_id;
        let with_video = staged.with_video;
        let initial_audio_muted = staged.initial_audio_muted;
        let offer_handshake_id = staged.handshake_id;

        let setup_res: Result<(), String> = async {
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                return Ok(());
            }

            let (ctx, peer_label, server, relay_only, pref_audio_in, pref_video_in, pref_audio_out) = {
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
                let view = contact.view_with(false, 0);
                if contact.state.request || contact.state.provisional {
                    return Err("Chat is not accepted.".to_string());
                }
                if contact.session.needs_new_session() {
                    return Err("No active encrypted session with this contact.".to_string());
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
                    inner.state.relay_only,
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
                active.relay_only = relay_only;
                active.selected_audio_in = pref_audio_in.clone();
                active.selected_video_in = pref_video_in.clone();
                if active.can_set_audio_output {
                    active.selected_audio_out = pref_audio_out.clone();
                }
            }

            let ice = self.fetch_ice_config(&server, relay_only).await?;
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                return Ok(());
            }
            let ice_expires_at_ms = compute_ice_expires_at_ms(&ice, now());

            let (kem_ct, callee_nonce, key_session) = CallResponder::accept(
                ctx,
                &staged.offer.kem_encapsulation_key,
                &staged.offer.nonce,
            )
            .map_err(|e| describe(&e))?;
            let epoch0 = key_session.media_keys();
            let sas_digits = key_session.sas_digits();

            self.call.dispose_draining_bridges();
            let callbacks = self.build_bridge_callbacks(vgen, seq);
            let bridge = Rc::new(CallBridge::new(
                &ice.ice_servers_json,
                relay_only,
                callbacks,
            )?);

            // Install epoch-0 PQC media keys BEFORE creating SDP answer or starting media.
            bridge
                .install_keys(
                    epoch0.epoch,
                    &epoch0.send_key,
                    &epoch0.send_iv,
                    &epoch0.recv_key,
                    &epoch0.recv_iv,
                )
                .await?;
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                bridge.dispose();
                return Ok(());
            }

            let (attached, pre_media_audio_muted) = {
                let mut state = self.call.inner.borrow_mut();
                let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) else {
                    drop(state);
                    bridge.dispose();
                    return Ok(());
                };
                active.bridge = Some(Rc::clone(&bridge));
                active.key_session = Some(key_session);
                active.sas_digits = Some(sas_digits);
                active.epoch = 0;
                active.ice_expires_at_ms = ice_expires_at_ms;
                active.relay_only = relay_only;
                (
                    (
                        active.using_multi_stream_attach,
                        active.remote_camera_element_id.clone(),
                        active.remote_screen_element_id.clone(),
                        active.local_camera_element_id.clone(),
                        active.local_screen_element_id.clone(),
                        active.remote_audio_element_id.clone(),
                    ),
                    active.audio_muted || initial_audio_muted,
                )
            };
            self.call.sync_active_ui(&self.ui);
            Self::replay_attached_elements(&bridge, attached);
            // Apply preserved glare mute state BEFORE acquiring microphone tracks so `startLocalMedia`
            // creates the audio track disabled from the very first frame.
            if pre_media_audio_muted {
                let _ = bridge.set_audio_muted(true);
            }

            bridge
                .start_local_media(
                    true,
                    with_video,
                    pref_audio_in.as_deref(),
                    pref_video_in.as_deref(),
                    pref_audio_out.as_deref(),
                )
                .await?;
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                bridge.dispose();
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
            if post_media_audio_muted {
                let _ = bridge.set_audio_muted(true);
            }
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
            if let Ok(devices) = bridge::enumerate_devices().await
                && self.is_live(vgen)
                && self.call.is_active_seq(seq)
            {
                if let Some(active) = self.call.inner.borrow_mut().active.as_mut()
                    && active.seq == seq
                {
                    active.devices = devices;
                }
                self.call.sync_active_ui(&self.ui);
            }

            let answer_sdp = bridge
                .handle_offer_and_create_answer(&staged.offer.sdp)
                .await?;
            if answer_sdp.is_empty() {
                return Err("failed to create SDP answer".to_string());
            }
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                bridge.dispose();
                return Ok(());
            }

            let current_video_enabled = self
                .call
                .inner
                .borrow()
                .active
                .as_ref()
                .filter(|a| a.seq == seq)
                .map_or(with_video, |a| a.video_enabled);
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
            self.push_call_signal(peer, answer_signal).await?;
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                bridge.dispose();
                return Ok(());
            }

            let (
                buffered_remote_ice,
                buffered_remote_eoc,
                buffered_remote_eoc_ufrag,
                gathered_local_ice,
                final_audio_muted,
                final_video_enabled,
            ) = {
                let mut state = self.call.inner.borrow_mut();
                let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) else {
                    return Ok(());
                };
                active.offer_sent = true;
                active.ice_flush_timer = None;
                (
                    std::mem::take(&mut active.pending_remote_ice),
                    std::mem::take(&mut active.pending_remote_ice_end_of_candidates),
                    std::mem::take(&mut active.pending_remote_ice_eoc_ufrag),
                    active.ice_batcher.drain_ready(),
                    active.audio_muted,
                    active.video_enabled,
                )
            };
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
            for cand in buffered_remote_ice {
                let mid = (!cand.sdp_mid.is_empty()).then_some(cand.sdp_mid.as_str());
                let _ = bridge
                    .add_ice_candidate_with_ufrag(
                        &cand.candidate,
                        mid,
                        cand.sdp_mline_index,
                        cand.username_fragment.as_deref(),
                    )
                    .await;
            }
            if buffered_remote_eoc && self.is_live(vgen) && self.call.is_active_seq(seq) {
                let _ = bridge
                    .add_ice_candidate_with_ufrag(
                        "",
                        None,
                        None,
                        buffered_remote_eoc_ufrag.as_deref(),
                    )
                    .await;
            }
            self.spawn_ice_batches(vgen, seq, peer, call_id, gathered_local_ice);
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
                let _ = self
                    .send_reject_signal(peer, call_id, CallEndReason::Failed)
                    .await;
                self.record_call_log(
                    torn.peer,
                    CallLogEntry {
                        video: torn.video,
                        outgoing: false,
                        outcome: CallLogOutcome::Failed.into(),
                        duration_secs: None,
                    },
                )
                .await;
            }
            return Err(err);
        }
        Ok(())
    }

    /// Decline the currently ringing incoming call.
    #[allow(dead_code)] // Consumed by Phase 2b call UI.
    pub async fn decline_call(&self) -> Result<(), String> {
        let incoming = {
            let mut state = self.call.inner.borrow_mut();
            state.incoming.take()
        };
        bridge::stop_all_ringtones();
        self.call.sync_incoming_ui(&self.ui);
        let Some(mut incoming) = incoming else {
            return Ok(());
        };
        incoming.ring_timeout = None;
        let _ = self
            .send_reject_signal(incoming.peer, incoming.call_id, CallEndReason::Declined)
            .await;
        self.record_call_log(
            incoming.peer,
            CallLogEntry {
                video: incoming.offer.video,
                outgoing: false,
                outcome: CallLogOutcome::Declined.into(),
                duration_secs: None,
            },
        )
        .await;
        Ok(())
    }

    /// End the currently active call cleanly (never implicitly declining an unrelated incoming
    /// call).
    #[allow(dead_code)] // Consumed by Phase 2b call UI.
    pub async fn hangup_call(&self) -> Result<(), String> {
        let vgen = self.vault_gen();
        let seq = self.call.inner.borrow().active.as_ref().map(|a| a.seq);
        let Some(seq) = seq else {
            return Ok(());
        };
        if let Some(torn) = self
            .send_hangup_and_teardown(vgen, seq, CallEndReason::Normal)
            .await
            && self.is_live(vgen)
        {
            let outcome = if torn.was_connected {
                CallLogOutcome::Completed
            } else {
                CallLogOutcome::Missed
            };
            self.record_call_log(
                torn.peer,
                CallLogEntry {
                    video: torn.video,
                    outgoing: torn.outgoing,
                    outcome: outcome.into(),
                    duration_secs: torn.duration_secs,
                },
            )
            .await;
        }
        Ok(())
    }

    /// Toggle local microphone mute during an active call, returning the new `audio_muted` state.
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
            if let Some(active) = state.active.as_mut() {
                active.audio_muted = new_muted;
            }
        }
        self.call.sync_active_ui(&self.ui);
        self.spawn_media_state_signal(peer, call_id, new_muted, video_enabled, screen_sharing);
        Ok(new_muted)
    }

    /// Toggle local camera video during an active call, renegotiating SDP via `CallRenegotiate`
    /// if adding a video track to an audio-only call.
    ///
    /// Turning the camera **OFF** requires no SDP renegotiation and is permitted during
    /// `Calling`/`Ringing`/`Connecting`/`Connected`/`Reconnecting` once initial local media is
    /// ready (`media_ready == true`). Turning the camera **ON** remains strictly gated on
    /// `CallPhase::Connected`. Returns the new `video_enabled` state.
    #[allow(dead_code)] // Consumed by Phase 2b call UI.
    pub async fn toggle_call_video(&self) -> Result<bool, String> {
        let vgen = self.vault_gen();
        let (seq, bridge, want, peer, call_id, audio_muted, screen_sharing) = {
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
            if active.video_toggle_in_flight {
                return Ok(active.video_enabled);
            }
            let bridge = active
                .bridge
                .clone()
                .ok_or_else(|| "Call media is still initializing.".to_string())?;
            active.video_toggle_in_flight = true;
            (
                active.seq,
                bridge,
                want,
                active.peer,
                active.call_id,
                active.audio_muted,
                active.screen_sharing,
            )
        };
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

        let needs_reneg = match bridge.set_video_enabled(want).await {
            Ok(v) => v,
            Err(err) => {
                if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                    return Ok(want);
                }
                if is_superseded_error(&err) {
                    let current = self
                        .call
                        .inner
                        .borrow()
                        .active
                        .as_ref()
                        .filter(|a| a.seq == seq)
                        .map_or(!want, |a| a.video_enabled);
                    return Ok(current);
                }
                self.sync_active_media_session_state(seq);
                return Err(err);
            }
        };
        if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
            return Ok(want);
        }
        let (still_connected, offer_sent, current_audio_muted, current_screen_sharing) = {
            let cam_info = want.then(|| bridge.camera_info());
            let mut state = self.call.inner.borrow_mut();
            if let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) {
                active.video_enabled = want;
                if want {
                    active.video = true;
                    if let Some(info) = cam_info {
                        active.camera_facing = info.facing_mode;
                        active.local_video_mirrored = info.mirrored;
                        if let Some(dev_id) = info.device_id {
                            active.selected_video_in = Some(dev_id);
                        }
                    }
                }
                (
                    active.phase == CallPhase::Connected,
                    active.offer_sent,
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
            let sdp = match bridge.create_offer_checked(false, false).await {
                Ok(bridge::OfferOutcome::Created(sdp)) => sdp,
                Ok(bridge::OfferOutcome::Superseded) => {
                    // P2 #5: Polite glare preempted our local offer; keep desired camera video
                    // enabled so the winning remote negotiation + polite rollback recovery
                    // preserves and negotiates our video cleanly.
                    return Ok(want);
                }
                Err(err) => {
                    if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                        return Ok(want);
                    }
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
                    return Err(err);
                }
            };
            if self.is_live(vgen) && self.call.is_active_seq(seq) {
                let latest_screen_sharing = self
                    .call
                    .inner
                    .borrow()
                    .active
                    .as_ref()
                    .filter(|a| a.seq == seq)
                    .map_or(current_screen_sharing, |a| a.screen_sharing);
                let signal = CallSignal {
                    call_id: call_id.to_vec(),
                    sent_at_ms: now(),
                    payload: Some(CallPayload::Renegotiate(CallRenegotiate {
                        sdp,
                        is_answer: false,
                        video: want,
                        screen_sharing: latest_screen_sharing,
                    })),
                };
                if let Err(err) = self.send_in_call_signal(peer, signal).await {
                    if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                        return Ok(want);
                    }
                    let _ = bridge.rollback_local_offer().await;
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
                    return Err(err);
                }
            }
        } else if offer_sent {
            let signal = CallSignal {
                call_id: call_id.to_vec(),
                sent_at_ms: now(),
                payload: Some(CallPayload::MediaState(CallMediaState {
                    audio_muted: current_audio_muted,
                    video_enabled: want,
                    screen_sharing: current_screen_sharing,
                })),
            };
            let _ = self.send_in_call_signal(peer, signal).await;
        }
        // On iOS Safari, camera IDs/labels only populate after video permission is granted.
        if want && self.is_live(vgen) && self.call.is_active_seq(seq) {
            let _ = self.refresh_call_devices().await;
        }
        Ok(want)
    }

    /// Start or stop screen sharing on dedicated Slot 1 during a connected call (leaving camera
    /// Slot 0 and `video_enabled` untouched), renegotiating SDP if needed. Returns the new
    /// `screen_sharing` state.
    #[allow(dead_code)] // Consumed by Phase 2b call UI.
    pub async fn toggle_screen_share(&self) -> Result<bool, String> {
        let vgen = self.vault_gen();
        let (seq, bridge, currently_sharing, peer, call_id, audio_muted, video_enabled) = {
            let mut state = self.call.inner.borrow_mut();
            let active = state
                .active
                .as_mut()
                .ok_or_else(|| "No active call.".to_string())?;
            if !active.media_ready {
                return Err("Call media is still initializing.".to_string());
            }
            if active.phase != CallPhase::Connected {
                return Err("Wait until the call connects before sharing your screen.".to_string());
            }
            if active.screen_share_toggle_in_flight {
                return Ok(active.screen_sharing);
            }
            let bridge = active
                .bridge
                .clone()
                .ok_or_else(|| "Call media is still initializing.".to_string())?;
            active.screen_share_toggle_in_flight = true;
            (
                active.seq,
                bridge,
                active.screen_sharing,
                active.peer,
                active.call_id,
                active.audio_muted,
                active.video_enabled,
            )
        };
        let _toggle_guard = scopeguard::guard((), |()| {
            if let Some(active) = self
                .call
                .inner
                .borrow_mut()
                .active
                .as_mut()
                .filter(|a| a.seq == seq)
            {
                active.screen_share_toggle_in_flight = false;
            }
        });

        if currently_sharing {
            if let Err(err) = bridge.stop_screen_share().await {
                if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                    return Ok(false);
                }
                if is_superseded_error(&err) {
                    return Ok(currently_sharing);
                }
                return Err(err);
            }
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                return Ok(false);
            }
            let (current_audio_muted, current_video_enabled) = {
                let mut state = self.call.inner.borrow_mut();
                if let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) {
                    active.screen_sharing = false;
                    active.screen_audio_sharing = false;
                    (active.audio_muted, active.video_enabled)
                } else {
                    (audio_muted, video_enabled)
                }
            };
            self.call.sync_active_ui(&self.ui);
            let signal = CallSignal {
                call_id: call_id.to_vec(),
                sent_at_ms: now(),
                payload: Some(CallPayload::MediaState(CallMediaState {
                    audio_muted: current_audio_muted,
                    video_enabled: current_video_enabled,
                    screen_sharing: false,
                })),
            };
            let _ = self.send_in_call_signal(peer, signal).await;
            return Ok(false);
        }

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
            let sdp = match bridge.create_offer_checked(false, false).await {
                Ok(bridge::OfferOutcome::Created(sdp)) => sdp,
                Ok(bridge::OfferOutcome::Superseded) => {
                    // P2 #5: Polite glare preempted our local offer; keep local screen capture
                    // live so the winning remote negotiation + polite rollback recovery preserves
                    // and negotiates our screen share cleanly.
                    return Ok(true);
                }
                Err(err) => {
                    if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                        return Ok(true);
                    }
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
                    return Err(err);
                }
            };
            if self.is_live(vgen) && self.call.is_active_seq(seq) {
                let latest_video = self
                    .call
                    .inner
                    .borrow()
                    .active
                    .as_ref()
                    .filter(|a| a.seq == seq)
                    .map_or(current_video_enabled, |a| a.video_enabled);
                let signal = CallSignal {
                    call_id: call_id.to_vec(),
                    sent_at_ms: now(),
                    payload: Some(CallPayload::Renegotiate(CallRenegotiate {
                        sdp,
                        is_answer: false,
                        video: latest_video,
                        screen_sharing: true,
                    })),
                };
                if let Err(err) = self.send_in_call_signal(peer, signal).await {
                    if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                        return Ok(true);
                    }
                    let _ = bridge.rollback_local_offer().await;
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
        Ok(true)
    }

    /// Minimize or expand the active call view (allowing chat navigation during a call).
    #[allow(dead_code)] // Consumed by Phase 2b call UI.
    pub fn set_call_minimized(&self, minimized: bool) {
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

    fn take_active_call(
        &self,
        expected_seq: Option<u64>,
        defer_bridge_dispose: bool,
    ) -> Option<TornDownCall> {
        let torn = if defer_bridge_dispose {
            self.call
                .take_active_with_options(expected_seq, true, &self.ui)
        } else {
            self.call.take_active(expected_seq, &self.ui)
        };
        if torn.is_some() {
            self.schedule_mark_open_chat_read();
        }
        torn
    }

    /// Enumerate available microphones, cameras, and speakers and update `ui.call.devices`.
    #[allow(dead_code)] // Consumed by Phase 2b call UI.
    pub async fn refresh_call_devices(&self) -> Result<Vec<MediaDeviceInfo>, String> {
        let vgen = self.vault_gen();
        let devices = bridge::enumerate_devices().await?;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let changed = {
            let mut state = self.call.inner.borrow_mut();
            if let Some(active) = state.active.as_mut() {
                active.devices = devices.clone();
                true
            } else {
                false
            }
        };
        if changed {
            self.call.sync_active_ui(&self.ui);
        }
        Ok(devices)
    }

    /// Switch the active microphone during a call and best-effort persist it to Vault v4.
    #[allow(dead_code)] // Consumed by Phase 2b call UI.
    pub async fn switch_call_audio_input(&self, device_id: String) -> Result<(), String> {
        let vgen = self.vault_gen();
        let (seq, bridge) = self.active_seq_and_bridge()?;
        if let Err(err) = bridge.switch_audio_device(&device_id).await {
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) || is_superseded_error(&err) {
                return Ok(());
            }
            return Err(err);
        }
        if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
            return Ok(());
        }
        if let Some(active) = self.call.inner.borrow_mut().active.as_mut()
            && active.seq == seq
        {
            active.selected_audio_in = Some(device_id.clone());
        }
        self.call.sync_active_ui(&self.ui);
        if !device_id.is_empty() {
            self.persist_preferred_device(vgen, Some(&device_id), None, None)
                .await;
        }
        Ok(())
    }

    /// Switch the active camera during a call and best-effort persist it to Vault v4.
    #[allow(dead_code)] // Consumed by Phase 2b call UI.
    pub async fn switch_call_video_input(&self, device_id: String) -> Result<(), String> {
        let vgen = self.vault_gen();
        let (seq, bridge) = self.active_seq_and_bridge()?;
        if let Err(err) = bridge.switch_video_device(&device_id).await {
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) || is_superseded_error(&err) {
                return Ok(());
            }
            return Err(err);
        }
        if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
            return Ok(());
        }
        let info = bridge.camera_info();
        self.call
            .apply_camera_info(seq, &info, Some(device_id.clone()), &self.ui);
        if !device_id.is_empty() {
            self.persist_preferred_device(vgen, None, Some(&device_id), None)
                .await;
        }
        Ok(())
    }

    /// Flip between front (`"user"`) and rear (`"environment"`) cameras during an active video
    /// call (with desktop multi-cam fallback), updating `ActiveCallUi` mirroring/facing state and
    /// refreshing enumerated devices. Returns the new `local_video_mirrored` value.
    #[allow(dead_code)] // Consumed by Wave 2 mobile call UI.
    pub async fn flip_call_camera(&self) -> Result<bool, String> {
        let vgen = self.vault_gen();
        let (seq, bridge, current_mirrored) = {
            let state = self.call.inner.borrow();
            let active = state
                .active
                .as_ref()
                .ok_or_else(|| "No active call.".to_string())?;
            if !active.video_enabled {
                return Err("Enable your camera before flipping cameras.".to_string());
            }
            if !active.media_ready {
                return Err("Call media is still initializing.".to_string());
            }
            let bridge = active
                .bridge
                .clone()
                .ok_or_else(|| "Call media is still initializing.".to_string())?;
            (active.seq, bridge, active.local_video_mirrored)
        };
        let info = match bridge.flip_camera().await {
            Ok(info) => info,
            Err(err) => {
                if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                    return Ok(current_mirrored);
                }
                if is_superseded_error(&err) {
                    let mirrored = self
                        .call
                        .inner
                        .borrow()
                        .active
                        .as_ref()
                        .filter(|a| a.seq == seq)
                        .map_or(current_mirrored, |a| a.local_video_mirrored);
                    return Ok(mirrored);
                }
                return Err(err);
            }
        };
        if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
            return Ok(info.mirrored);
        }
        let mirrored = info.mirrored;
        self.call.apply_camera_info(seq, &info, None, &self.ui);
        let _ = self.refresh_call_devices().await;
        Ok(mirrored)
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
                a.bridge
                    .clone()
                    .map(|bridge| (a.seq, a.role, a.phase, a.offer_sent, bridge))
            })
        };
        let Some((seq, role, phase, offer_sent, bridge)) = active_info else {
            return;
        };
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
                self.call.sync_active_ui(&self.ui);
            }
        }
        let Some(engine) = self.handle.upgrade() else {
            return;
        };
        if role == CallRole::Initiator {
            spawn_local(async move {
                engine.attempt_ice_restart(vgen, seq).await;
            });
        } else {
            // Give the initiator first crack at restarting ICE to avoid glare; if the responder's
            // phone switched networks and the connection is still down after 2s, recover cleanly.
            spawn_local(async move {
                sleep(CALL_RESPONDER_FOREGROUND_ICE_RESTART_DELAY_MS).await;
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

    fn schedule_disconnect_ice_restart(&self, vgen: u64, seq: u64, role: CallRole) {
        if role != CallRole::Initiator {
            return;
        }
        let Some(engine) = self.handle.upgrade() else {
            return;
        };
        spawn_local(async move {
            sleep(CALL_DISCONNECT_ICE_RESTART_DELAY_MS).await;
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

    fn is_active_ice_restart(&self, seq: u64, restart_gen: u64) -> bool {
        self.call.inner.borrow().active.as_ref().is_some_and(|a| {
            a.seq == seq && a.ice_restart_in_flight && a.ice_restart_gen == restart_gen
        })
    }

    async fn refresh_ice_servers_if_expiring(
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
                    call_relay_only || inner.state.relay_only,
                )
            })
        };
        let Some((server, effective_relay_only)) = refresh_ctx else {
            return IceRefreshOutcome::Aborted;
        };
        match self.fetch_ice_config(&server, effective_relay_only).await {
            Ok(ice) => {
                if !still_valid() {
                    return IceRefreshOutcome::Aborted;
                }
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
                            self.ui
                                .log(format!("failed to apply refreshed ICE servers: {err}"));
                            if effective_relay_only {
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
                self.ui
                    .log(format!("failed to refresh TURN credentials: {err}"));
                if effective_relay_only {
                    IceRefreshOutcome::RelayFailed
                } else {
                    IceRefreshOutcome::FreshOrNotNeeded
                }
            }
        }
    }

    pub(super) async fn attempt_ice_restart(&self, vgen: u64, seq: u64) {
        self.attempt_ice_restart_inner(vgen, seq, false).await;
    }

    async fn attempt_ice_restart_inner(&self, vgen: u64, seq: u64, allow_supersede_offer: bool) {
        if !self.is_live(vgen) {
            return;
        }
        let now_mono = monotonic_now_ms();
        let bridge = {
            let state = self.call.inner.borrow();
            let Some(active) = state.active.as_ref().filter(|a| a.seq == seq) else {
                return;
            };
            if !active.offer_sent
                || active.key_session.is_none()
                || active.ice_restart_in_flight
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
        if !bridge.needs_ice_restart_with_options(allow_supersede_offer) {
            return;
        }
        let prepared = {
            let mut state = self.call.inner.borrow_mut();
            let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) else {
                return;
            };
            if active.ice_restart_in_flight {
                return;
            }
            let restart_gen = active.ice_restart_gen.wrapping_add(1).max(1);
            active.ice_restart_in_flight = true;
            active.ice_restart_offer_sent = false;
            active.ice_restart_gen = restart_gen;
            active.ice_restart_timeout =
                Some(self.make_ice_restart_timeout(vgen, seq, restart_gen));
            active.last_ice_restart_ms = now_mono;
            (
                active.peer,
                active.call_id,
                restart_gen,
                active.ice_expires_at_ms,
                active.relay_only,
            )
        };
        let (peer, call_id, restart_gen, ice_expires_at_ms, call_relay_only) = prepared;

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
            IceRefreshOutcome::Aborted => return,
            IceRefreshOutcome::RelayFailed => {
                self.rearm_ice_restart_retry_timer(vgen, seq, restart_gen);
                return;
            }
        }
        if !self.is_live(vgen) || !self.is_active_ice_restart(seq, restart_gen) {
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
                        active.ice_restart_in_flight = false;
                        active.ice_restart_offer_sent = false;
                        active.ice_restart_timeout = None;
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
                        active.ice_restart_in_flight = false;
                        active.ice_restart_offer_sent = false;
                        active.ice_restart_timeout = None;
                    }
                }
                self.ui.log(format!("call ICE restart offer failed: {err}"));
                return;
            }
        };
        if !self.is_live(vgen) {
            return;
        }
        let offer_media_flags = {
            let mut state = self.call.inner.borrow_mut();
            if let Some(active) = state.active.as_mut().filter(|a| {
                a.seq == seq && a.ice_restart_in_flight && a.ice_restart_gen == restart_gen
            }) {
                active.ice_restart_offer_sent = true;
                Some((active.video_enabled, active.screen_sharing))
            } else {
                None
            }
        };
        let Some((video_enabled, screen_sharing)) = offer_media_flags else {
            // This ICE restart was superseded/cancelled while `create_offer(true, false)` ran.
            // Roll back our orphaned local offer if no newer offer owns `have-local-offer`.
            let should_rollback = self.call.inner.borrow().active.as_ref().is_some_and(|a| {
                a.seq == seq
                    && !a.ice_restart_offer_sent
                    && !a.video_toggle_in_flight
                    && !a.screen_share_toggle_in_flight
            });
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
            })),
        };
        // Route ICE restart offers over HTTPS `mailbox.v3` rather than the potentially blackholed
        // in-call `RTCDataChannel` so network switches (Wi-Fi <-> 5G) deliver reliably.
        if let Err(err) = self.push_call_signal_inner(peer, signal, false, None).await {
            // `create_offer(true, false)` already installed a local offer (`have-local-offer`).
            // Keep `ice_restart_in_flight = true` and re-arm a shorter retry timer tagged with
            // `restart_gen` so `handle_ice_restart_timeout` supersedes and re-pushes once
            // connectivity returns instead of disarming the recovery watchdog.
            self.rearm_ice_restart_retry_timer(vgen, seq, restart_gen);
            self.ui.log(format!(
                "call ICE restart signaling failed ({err}); keeping recovery timer armed"
            ));
        }
    }

    fn rearm_ice_restart_retry_timer(&self, vgen: u64, seq: u64, restart_gen: u64) {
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

    fn make_ice_restart_timeout(&self, vgen: u64, seq: u64, restart_gen: u64) -> Timeout {
        self.make_ice_restart_timeout_with_delay(
            vgen,
            seq,
            restart_gen,
            CALL_ICE_RESTART_TIMEOUT_MS,
        )
    }

    fn make_ice_restart_timeout_with_delay(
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

    pub(super) async fn handle_ice_restart_timeout(&self, vgen: u64, seq: u64, restart_gen: u64) {
        if !self.is_live(vgen) {
            return;
        }
        let should_retry = {
            let mut state = self.call.inner.borrow_mut();
            let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) else {
                return;
            };
            if !active.ice_restart_in_flight || active.ice_restart_gen != restart_gen {
                return;
            }
            active.ice_restart_in_flight = false;
            active.ice_restart_offer_sent = false;
            active.ice_restart_timeout = None;
            active.last_ice_restart_ms = 0;
            matches!(
                active.phase,
                CallPhase::Reconnecting | CallPhase::Connecting
            )
        };
        if should_retry {
            self.ui
                .log("call ICE restart offer timed out; attempting follow-up ICE restart");
            self.attempt_ice_restart_inner(vgen, seq, true).await;
        }
    }

    /// Route remote call audio output to `device_id` on browsers supporting `setSinkId` and
    /// best-effort persist it to Vault v4.
    #[allow(dead_code)] // Consumed by Phase 2b call UI.
    pub async fn switch_call_audio_output(&self, device_id: String) -> Result<(), String> {
        let vgen = self.vault_gen();
        let (seq, bridge) = self.active_seq_and_bridge()?;
        if let Err(err) = bridge.set_audio_output_device(&device_id).await {
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                return Ok(());
            }
            return Err(err);
        }
        if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
            return Ok(());
        }
        if let Some(active) = self.call.inner.borrow_mut().active.as_mut()
            && active.seq == seq
        {
            active.selected_audio_out = Some(device_id.clone());
        }
        self.call.sync_active_ui(&self.ui);
        if !device_id.is_empty() {
            self.persist_preferred_device(vgen, None, None, Some(&device_id))
                .await;
        }
        Ok(())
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
    pub(super) fn sync_active_media_session_state(&self, seq: u64) {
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
    pub(super) async fn execute_media_session_action(&self, vgen: u64, seq: u64, action: &str) {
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
                    self.ui.notify(err);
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
    fn replay_attached_elements(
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

    fn sync_selected_devices_from_bridge(
        &self,
        seq: u64,
        bridge: &CallBridge,
        video: bool,
        pref_audio_in: Option<String>,
        pref_video_in: Option<String>,
        pref_audio_out: Option<String>,
    ) {
        let actual_audio_in = bridge.selected_audio_device_id().or(pref_audio_in);
        let actual_audio_out = bridge.selected_audio_output_device_id().or(pref_audio_out);
        let cam_info = video.then(|| bridge.camera_info());
        {
            let mut state = self.call.inner.borrow_mut();
            if let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) {
                if let Some(id) = actual_audio_in {
                    active.selected_audio_in = Some(id);
                }
                if active.can_set_audio_output
                    && let Some(id) = actual_audio_out
                {
                    active.selected_audio_out = Some(id);
                }
                if let Some(info) = cam_info {
                    active.camera_facing = info.facing_mode;
                    active.local_video_mirrored = info.mirrored;
                    if let Some(id) = info.device_id.or(pref_video_in) {
                        active.selected_video_in = Some(id);
                    }
                } else if let Some(id) = pref_video_in {
                    active.selected_video_in = Some(id);
                }
            }
        }
        self.call.sync_active_ui(&self.ui);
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

    /// Trigger an immediate mid-call `ML-KEM-1024` rekey (`epoch -> epoch + 1`), sending
    /// `CallRekeyOffer` over the encrypted control DataChannel (or `mailbox.v3` fallback).
    /// Returns the target `next_epoch` once the rekey offer has been transmitted; the completion
    /// toast is emitted only once the peer's matching `CallRekeyAnswer` finishes and installs keys.
    pub async fn rekey_call_now(&self) -> Result<u32, String> {
        self.rekey_call_inner(true).await
    }

    async fn rekey_call_inner(&self, manual: bool) -> Result<u32, String> {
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
            if active.rekey_in_flight || active.dc_send_gated {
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
            self.ui.log(format!(
                "mid-call key rotation to epoch {next_epoch} send failed ({err}); retaining pending key for retry"
            ));
            return Err(err);
        }
        Ok(next_epoch)
    }

    /// Current server-synced Unix timestamp in milliseconds from `inner.client.clock().now()`,
    /// falling back gracefully to local wall-clock [`now()`] if `Inner` is unavailable.
    #[allow(dead_code)] // Called by Engine::start_call (Phase 2b UI entrypoint) and tests.
    pub(super) async fn server_now_ms(&self) -> u64 {
        let guard = self.lock_inner().await;
        guard
            .as_ref()
            .map_or_else(now, |inner| inner.client.clock().now())
    }

    /// Enqueue validated incoming `CallSignal`s delivered via `mailbox.v3` (live or deferred
    /// replay) together with decrypting session provenance, draining them strictly in FIFO order.
    pub(super) fn dispatch_received_mailbox_call_signals(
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
    pub(super) fn dispatch_received_call_signals(&self, signals: Vec<(AccountId, CallSignal)>) {
        self.dispatch_received_mailbox_call_signals(
            signals
                .into_iter()
                .map(|(peer, signal)| ReceivedMailboxCallSignal {
                    peer,
                    signal,
                    earlier_session: false,
                    handshake_id: None,
                })
                .collect(),
        );
    }

    /// Enqueue a raw encrypted binary frame received over the ordered in-call `RTCDataChannel`
    /// into the same FIFO queue so `ks.decrypt_control` executes sequentially after any prior
    /// `CallRekeyAnswer(N)` advances the key epoch.
    pub(super) fn dispatch_received_control_frame(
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

    fn schedule_signal_drain(&self) {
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

    /// Sequentially process all queued incoming call signaling messages and encrypted in-call
    /// DataChannel control frames in arrival order.
    pub(super) async fn drain_incoming_call_signals(&self, vgen: u64) {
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
                    signal,
                    earlier_session,
                    handshake_id,
                } => {
                    self.handle_call_signal_inner(
                        vgen,
                        peer,
                        signal,
                        true,
                        earlier_session,
                        handshake_id,
                    )
                    .await;
                }
                InboundCallItem::ControlFrame { seq, peer, bytes } => {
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
                                (sig.call_id_bytes().ok() == Some(active.call_id))
                                    .then_some((active.peer, sig))
                            })
                    };
                    if let Some((peer, sig)) = decoded {
                        self.handle_call_signal_inner(vgen, peer, sig, false, false, None)
                            .await;
                    }
                }
                InboundCallItem::ControlOverflow { seq, peer } => {
                    self.ui.log(format!(
                        "call control channel overflowed for {}; tearing down active call to avoid epoch desync",
                        crate::util::short(&peer)
                    ));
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
    }

    /// Process a single validated incoming [`CallSignal`] from `peer` (defaults to `mailbox.v3`
    /// origin for direct native test dispatch).
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) async fn handle_call_signal(&self, vgen: u64, peer: AccountId, signal: CallSignal) {
        self.handle_call_signal_inner(vgen, peer, signal, true, false, None)
            .await;
    }

    /// Process a single validated incoming [`CallSignal`] from `peer`, preserving whether it was
    /// delivered over `mailbox.v3` (`via_mailbox == true`) or the in-call `RTCDataChannel`
    /// (`via_mailbox == false`).
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) async fn handle_call_signal_with_origin(
        &self,
        vgen: u64,
        peer: AccountId,
        signal: CallSignal,
        via_mailbox: bool,
    ) {
        self.handle_call_signal_inner(vgen, peer, signal, via_mailbox, false, None)
            .await;
    }

    async fn handle_call_signal_inner(
        &self,
        vgen: u64,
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
                self.handle_incoming_answer(vgen, peer, call_id, answer)
                    .await;
            }
            CallPayload::Ice(ice) => {
                self.handle_incoming_ice(vgen, peer, call_id, ice).await;
            }
            CallPayload::Reject(reject) => {
                let reason =
                    CallEndReason::try_from(reject.reason).unwrap_or(CallEndReason::Unspecified);
                self.handle_remote_end(vgen, peer, call_id, reason, true)
                    .await;
            }
            CallPayload::Hangup(hangup) => {
                let reason =
                    CallEndReason::try_from(hangup.reason).unwrap_or(CallEndReason::Normal);
                self.handle_remote_end(vgen, peer, call_id, reason, false)
                    .await;
            }
            CallPayload::MediaState(media) => {
                let updated = {
                    let mut state = self.call.inner.borrow_mut();
                    if let Some(active) = state.active.as_mut()
                        && active.peer == peer
                        && active.call_id == call_id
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
                self.handle_incoming_renegotiate(vgen, peer, call_id, reneg, via_mailbox)
                    .await;
            }
            CallPayload::RekeyOffer(rekey) => {
                self.handle_incoming_rekey_offer(vgen, peer, call_id, rekey)
                    .await;
            }
            CallPayload::RekeyAnswer(rekey) => {
                self.handle_incoming_rekey_answer(vgen, peer, call_id, rekey)
                    .await;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_incoming_offer(
        &self,
        vgen: u64,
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
            self.ui
                .log("ignored incoming CallOffer decrypted under an archived chat session");
            return;
        }

        // 1. Validate accepted, non-provisional contact without critical security alerts,
        //    capture offer-time `handshake_id`, and read server-synced `inner.client.clock().now()`.
        let (server_now_ms, me_id, peer_label, offer_handshake_id) = {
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
                inner.client.clock().now(),
                inner.client.account_id(),
                view.label(),
                handshake_id,
            )
        };

        // 2. Stale offer check (> 45s old) against server-synced clock: log missed call locally,
        //    never ring.
        if is_offer_stale(sent_at_ms, server_now_ms) {
            self.record_call_log(
                peer,
                CallLogEntry {
                    video: offer.video,
                    outgoing: false,
                    outcome: CallLogOutcome::Missed.into(),
                    duration_secs: None,
                },
            )
            .await;
            return;
        }

        // 3. Check duplicate, simultaneous glare, or busy state.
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
            let state = self.call.inner.borrow();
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
            } else if let Some(active) = state.active.as_ref() {
                if active.peer == peer
                    && active.role == CallRole::Initiator
                    && matches!(active.phase, CallPhase::Calling | CallPhase::Ringing)
                {
                    match resolve_call_glare(&me_id, &peer) {
                        GlareResolution::LocalWinsInitiator => OfferAction::GlareLocalWins,
                        GlareResolution::RemoteWinsInitiator => OfferAction::GlareRemoteWins {
                            want_video: active.video_enabled,
                            initial_audio_muted: active.audio_muted,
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
                let _ = self
                    .send_reject_signal(peer, call_id, CallEndReason::Busy)
                    .await;
                self.record_call_log(
                    peer,
                    CallLogEntry {
                        video: offer.video,
                        outgoing: false,
                        outcome: CallLogOutcome::Missed.into(),
                        duration_secs: None,
                    },
                )
                .await;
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
                    call_id,
                    call_id_hex: call_id_hex(&call_id),
                    peer,
                    peer_label,
                    offer,
                    handshake_id: offer_handshake_id,
                    received_at_ms: now(),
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

        // 4. Fail-closed capability check: never silently downgrade to unencrypted call.
        let caps = bridge::check_capabilities();
        if !caps.supported {
            let _ = self
                .send_reject_signal(peer, call_id, CallEndReason::Unsupported)
                .await;
            if let Some(reason) = caps.reason {
                self.ui.notify(reason);
            }
            self.record_call_log(
                peer,
                CallLogEntry {
                    video: offer.video,
                    outgoing: false,
                    outcome: CallLogOutcome::Failed.into(),
                    duration_secs: None,
                },
            )
            .await;
            return;
        }

        // 5. Stage incoming call, start ringtone & 45s auto-miss timer, and notify caller `CallRinging`.
        let offer_video = offer.video;
        let staged = {
            let mut state = self.call.inner.borrow_mut();
            if state.active.is_some() || state.incoming.is_some() {
                None
            } else {
                let seq = state.alloc_seq();
                let timeout = self.make_incoming_ring_timeout(vgen, seq);
                state.incoming = Some(IncomingCallState {
                    seq,
                    call_id,
                    call_id_hex: call_id_hex(&call_id),
                    peer,
                    peer_label,
                    offer,
                    handshake_id: offer_handshake_id,
                    received_at_ms: now(),
                    pending_ice: Vec::new(),
                    pending_ice_end_of_candidates: false,
                    pending_ice_eoc_ufrag: None,
                    ring_timeout: Some(timeout),
                });
                Some(seq)
            }
        };
        let Some(_seq) = staged else {
            let _ = self
                .send_reject_signal(peer, call_id, CallEndReason::Busy)
                .await;
            self.record_call_log(
                peer,
                CallLogEntry {
                    video: offer_video,
                    outgoing: false,
                    outcome: CallLogOutcome::Missed.into(),
                    duration_secs: None,
                },
            )
            .await;
            return;
        };
        self.call.sync_incoming_ui(&self.ui);
        bridge::play_incoming_ringtone();

        let ringing = CallSignal {
            call_id: call_id.to_vec(),
            sent_at_ms: now(),
            payload: Some(CallPayload::Ringing(CallRinging { video: offer_video })),
        };
        let _ = self.push_call_signal(peer, ringing).await;
    }

    async fn handle_incoming_answer(
        &self,
        vgen: u64,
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
            (active.seq, initiator, bridge)
        };
        let (seq, initiator, bridge) = extracted;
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
        let epoch0 = key_session.media_keys();
        let sas_digits = key_session.sas_digits();

        {
            let mut state = self.call.inner.borrow_mut();
            let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) else {
                return;
            };
            active.key_session = Some(key_session);
            active.sas_digits = Some(sas_digits);
            active.epoch = 0;
            active.remote_video_enabled = answer.video;
            if answer.video {
                active.video = true;
            }
            active.phase = CallPhase::Connecting;
            active.connect_timeout = Some(self.make_connect_timeout(vgen, seq));
        }
        self.call.sync_active_ui(&self.ui);

        // Install epoch-0 PQC keys BEFORE applying the remote SDP answer.
        if let Err(err) = bridge
            .install_keys(
                epoch0.epoch,
                &epoch0.send_key,
                &epoch0.send_iv,
                &epoch0.recv_key,
                &epoch0.recv_iv,
            )
            .await
        {
            self.fail_active_call(vgen, seq, CallEndReason::Failed, Some(err))
                .await;
            return;
        }
        if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
            return;
        }
        if let Err(err) = bridge.handle_answer(&answer.sdp).await {
            self.fail_active_call(vgen, seq, CallEndReason::Failed, Some(err))
                .await;
            return;
        }
        if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
            return;
        }

        let (buffered_ice, buffered_eoc, buffered_eoc_ufrag) = {
            let mut state = self.call.inner.borrow_mut();
            state
                .active
                .as_mut()
                .filter(|a| a.seq == seq)
                .map(|a| {
                    (
                        std::mem::take(&mut a.pending_remote_ice),
                        std::mem::take(&mut a.pending_remote_ice_end_of_candidates),
                        std::mem::take(&mut a.pending_remote_ice_eoc_ufrag),
                    )
                })
                .unwrap_or_default()
        };
        for cand in buffered_ice {
            let mid = (!cand.sdp_mid.is_empty()).then_some(cand.sdp_mid.as_str());
            let _ = bridge
                .add_ice_candidate_with_ufrag(
                    &cand.candidate,
                    mid,
                    cand.sdp_mline_index,
                    cand.username_fragment.as_deref(),
                )
                .await;
        }
        if buffered_eoc && self.is_live(vgen) && self.call.is_active_seq(seq) {
            let _ = bridge
                .add_ice_candidate_with_ufrag("", None, None, buffered_eoc_ufrag.as_deref())
                .await;
        }
    }

    async fn handle_incoming_ice(
        &self,
        vgen: u64,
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
            if active.peer != peer || active.call_id != call_id {
                return;
            }
            if let Some(bridge) = active.bridge.clone() {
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
            let _ = bridge
                .add_ice_candidate_with_ufrag(
                    &cand.candidate,
                    mid,
                    cand.sdp_mline_index,
                    cand.username_fragment.as_deref(),
                )
                .await;
        }
        if end_of_candidates && self.is_live(vgen) {
            let _ = bridge
                .add_ice_candidate_with_ufrag("", None, None, eoc_ufrag.as_deref())
                .await;
        }
    }

    async fn handle_incoming_renegotiate(
        &self,
        vgen: u64,
        peer: AccountId,
        call_id: [u8; CALL_ID_LENGTH],
        reneg: CallRenegotiate,
        via_mailbox: bool,
    ) {
        let info = {
            let mut state = self.call.inner.borrow_mut();
            let Some(active) = state.active.as_mut() else {
                return;
            };
            if active.peer != peer || active.call_id != call_id {
                return;
            }
            active.remote_video_enabled = reneg.video;
            active.remote_screen_sharing = reneg.screen_sharing;
            if reneg.video || reneg.screen_sharing {
                active.video = true;
            }
            active.bridge.clone().map(|b| {
                (
                    active.seq,
                    active.role,
                    active.phase,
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
        self.call.sync_active_ui(&self.ui);
        let Some((
            seq,
            role,
            phase,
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
                    if let Some(expected_gen) = expected_answer_restart_gen
                        && self.is_live(vgen)
                        && let Some(active) =
                            self.call.inner.borrow_mut().active.as_mut().filter(|a| {
                                a.seq == seq
                                    && a.ice_restart_in_flight
                                    && a.ice_restart_offer_sent
                                    && a.ice_restart_gen == expected_gen
                            })
                    {
                        active.ice_restart_in_flight = false;
                        active.ice_restart_offer_sent = false;
                        active.ice_restart_timeout = None;
                    }
                }
                Err(err) => {
                    // Keep `ice_restart_in_flight` and `ice_restart_timeout` armed so a delayed
                    // or mismatched answer from a superseded offer never disarms recovery.
                    self.ui
                        .log(format!("call renegotiation answer failed: {err}"));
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
                    // while making or holding its own local offer.
                    self.ui
                        .log("ignored colliding remote renegotiation offer on impolite peer");
                }
                Ok(answer_sdp) if self.is_live(vgen) && self.call.is_active_seq(seq) => {
                    let (current_phase, current_video, current_screen) = {
                        let mut state = self.call.inner.borrow_mut();
                        if let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) {
                            if polite {
                                // Accepting the peer's offer (including polite rollback of a
                                // simultaneous responder ICE restart) clears our own in-flight
                                // ICE restart flag/timer so future responder retries stay unlocked.
                                active.ice_restart_in_flight = false;
                                active.ice_restart_offer_sent = false;
                                active.ice_restart_timeout = None;
                            }
                            (active.phase, active.video_enabled, active.screen_sharing)
                        } else {
                            (phase, local_video, local_screen)
                        }
                    };
                    let reply = CallSignal {
                        call_id: call_id.to_vec(),
                        sent_at_ms: now(),
                        payload: Some(CallPayload::Renegotiate(CallRenegotiate {
                            sdp: answer_sdp,
                            is_answer: true,
                            video: current_video,
                            screen_sharing: current_screen,
                        })),
                    };
                    // Route the SDP answer over HTTPS `mailbox.v3` whenever the offer arrived via
                    // `mailbox.v3` (e.g. a peer's ICE restart while our side hasn't timed out ICE
                    // yet and still appears `Connected` with `control_open == true`) OR while
                    // locally `Reconnecting`, so answers are never swallowed by a dead SCTP buffer.
                    // Retry once over `mailbox.v3` if the initial send fails transiently.
                    let send_res = if via_mailbox || current_phase == CallPhase::Reconnecting {
                        match self
                            .push_call_signal_inner(peer, reply.clone(), false, None)
                            .await
                        {
                            Ok(()) => Ok(()),
                            Err(first_err) => {
                                self.ui.log(format!(
                                    "call renegotiation answer push failed ({first_err}); retrying once"
                                ));
                                if self.is_live(vgen) && self.call.is_active_seq(seq) {
                                    self.push_call_signal_inner(peer, reply, false, None).await
                                } else {
                                    Ok(())
                                }
                            }
                        }
                    } else {
                        match self.send_in_call_signal(peer, reply.clone()).await {
                            Ok(()) => Ok(()),
                            Err(first_err) => {
                                self.ui.log(format!(
                                    "call renegotiation answer send failed ({first_err}); retrying once via mailbox"
                                ));
                                if self.is_live(vgen) && self.call.is_active_seq(seq) {
                                    self.push_call_signal_inner(peer, reply, false, None).await
                                } else {
                                    Ok(())
                                }
                            }
                        }
                    };
                    if let Err(err) = send_res {
                        self.ui
                            .log(format!("call renegotiation answer retry failed: {err}"));
                    }

                    // After polite rollback, if local camera or screen share was active and its
                    // transceiver/track was reverted, re-attach and send a follow-up offer now
                    // that signaling has returned to `stable`.
                    if polite
                        && (current_video || current_screen)
                        && self.is_live(vgen)
                        && self.call.is_active_seq(seq)
                    {
                        match bridge.recover_rolled_back_video().await {
                            Ok(true) if self.is_live(vgen) && self.call.is_active_seq(seq) => {
                                let followup_state = {
                                    let state = self.call.inner.borrow();
                                    state
                                        .active
                                        .as_ref()
                                        .filter(|a| a.seq == seq)
                                        .map(|a| (a.phase, a.video_enabled, a.screen_sharing))
                                };
                                if let Some((f_phase, f_video, f_screen)) = followup_state
                                    && (f_video || f_screen)
                                {
                                    match bridge.create_offer_checked(false, false).await {
                                        Ok(bridge::OfferOutcome::Created(sdp))
                                            if self.is_live(vgen)
                                                && self.call.is_active_seq(seq) =>
                                        {
                                            let followup = CallSignal {
                                                call_id: call_id.to_vec(),
                                                sent_at_ms: now(),
                                                payload: Some(CallPayload::Renegotiate(
                                                    CallRenegotiate {
                                                        sdp,
                                                        is_answer: false,
                                                        video: f_video,
                                                        screen_sharing: f_screen,
                                                    },
                                                )),
                                            };
                                            let res = if via_mailbox
                                                || f_phase == CallPhase::Reconnecting
                                            {
                                                self.push_call_signal_inner(
                                                    peer, followup, false, None,
                                                )
                                                .await
                                            } else {
                                                self.send_in_call_signal(peer, followup).await
                                            };
                                            if let Err(err) = res {
                                                if self.is_live(vgen)
                                                    && self.call.is_active_seq(seq)
                                                {
                                                    let _ = bridge.rollback_local_offer().await;
                                                }
                                                self.ui.log(format!(
                                                    "follow-up video renegotiation failed: {err}"
                                                ));
                                            }
                                        }
                                        Ok(_) => {}
                                        Err(err) => {
                                            self.ui.log(format!(
                                                "follow-up video renegotiation offer failed: {err}"
                                            ));
                                        }
                                    }
                                }
                            }
                            Ok(_) => {}
                            Err(err) => {
                                self.ui
                                    .log(format!("polite rollback video recovery failed: {err}"));
                            }
                        }
                    }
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
                        active.ice_restart_in_flight = false;
                        active.ice_restart_offer_sent = false;
                        active.ice_restart_timeout = None;
                    }
                    self.ui
                        .log(format!("call renegotiation offer failed: {err}"));
                }
            }
        }
    }

    async fn handle_incoming_rekey_offer(
        &self,
        vgen: u64,
        peer: AccountId,
        call_id: [u8; CALL_ID_LENGTH],
        rekey: CallRekeyOffer,
    ) {
        enum RekeyOfferPlan {
            ReplayMailbox(CallSignal),
            Advance {
                seq: u64,
                bridge: Rc<CallBridge>,
                next_media: session::call::MediaEpochKeys,
                fallback_signal: Option<CallSignal>,
            },
        }

        let plan = {
            let mut state = self.call.inner.borrow_mut();
            let Some(active) = state.active.as_mut() else {
                return;
            };
            if active.peer != peer || active.call_id != call_id {
                return;
            }
            let Some(bridge) = active.bridge.clone() else {
                return;
            };
            let Some(ks) = active.key_session.as_mut() else {
                return;
            };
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
                        Some(RekeyOfferPlan::ReplayMailbox(sig))
                    }
                    Err(e) => {
                        self.ui.log(format!(
                            "ignored invalid duplicate mid-call rekey offer: {}",
                            describe(&e)
                        ));
                        None
                    }
                }
            } else {
                let seq = active.seq;
                let control_open = active.control_open;
                let mut fallback_signal: Option<CallSignal> = None;
                if control_open {
                    let res = ks.respond_rekey_with_control_reply(
                        rekey.epoch,
                        &rekey.kem_encapsulation_key,
                        &rekey.nonce,
                        |ct, answer_nonce| {
                            let sig = CallSignal {
                                call_id: call_id.to_vec(),
                                sent_at_ms: now(),
                                payload: Some(CallPayload::RekeyAnswer(CallRekeyAnswer {
                                    epoch: rekey.epoch,
                                    kem_ciphertext: ct.to_vec(),
                                    nonce: answer_nonce.to_vec(),
                                })),
                            };
                            let raw = sig.to_bytes();
                            fallback_signal = Some(sig);
                            raw
                        },
                    );
                    match res {
                        Ok((dc_frame, next_media)) => {
                            // Keep `rekey_in_flight = true`, defer `active.epoch` bump until
                            // `bridge.install_keys` succeeds, and defer consuming
                            // `manual_rekey_notify` until BOTH `install_keys` AND transmitting
                            // `CallRekeyAnswer` succeed.
                            active.rekey_in_flight = true;
                            active.rekey_attempts = 0;
                            active.rekey_timeout = None;
                            active.rekey_send_activate_timeout = None;
                            // Gate outbound epoch-N DC control frames until `dc_frame` (encrypted
                            // under epoch N-1) is sent on the ordered DataChannel.
                            active.dc_send_gated = true;
                            active.pending_rekey_dc_frame = Some(dc_frame);
                            Some(RekeyOfferPlan::Advance {
                                seq,
                                bridge,
                                next_media,
                                fallback_signal,
                            })
                        }
                        Err(e) => {
                            self.ui.log(format!(
                                "ignored invalid mid-call rekey offer: {}",
                                describe(&e)
                            ));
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
                            // Gate outbound DC sends until `CallRekeyAnswer(N)` is transmitted so a
                            // newly opened DataChannel cannot emit epoch-N frames ahead of it.
                            active.dc_send_gated = true;
                            active.pending_rekey_dc_frame = None;
                            let sig = CallSignal {
                                call_id: call_id.to_vec(),
                                sent_at_ms: now(),
                                payload: Some(CallPayload::RekeyAnswer(CallRekeyAnswer {
                                    epoch: rekey.epoch,
                                    kem_ciphertext: ct.to_vec(),
                                    nonce: answer_nonce.to_vec(),
                                })),
                            };
                            Some(RekeyOfferPlan::Advance {
                                seq,
                                bridge,
                                next_media,
                                fallback_signal: Some(sig),
                            })
                        }
                        Err(e) => {
                            self.ui.log(format!(
                                "ignored invalid mid-call rekey offer: {}",
                                describe(&e)
                            ));
                            None
                        }
                    }
                }
            }
        };
        let Some(plan) = plan else {
            return;
        };

        let (seq, bridge, next_media, fallback_signal) = match plan {
            RekeyOfferPlan::ReplayMailbox(sig) => {
                if let Err(err) = self.push_call_signal_inner(peer, sig, false, None).await {
                    self.ui
                        .log(format!("failed to replay mid-call rekey answer: {err}"));
                }
                return;
            }
            RekeyOfferPlan::Advance {
                seq,
                bridge,
                next_media,
                fallback_signal,
            } => (seq, bridge, next_media, fallback_signal),
        };

        // Responder installs epoch-N recv keys immediately while deferring outbound send-key
        // activation until the first epoch-N frame arrives from the Initiator (or the fallback
        // timer fires), eliminating the 1-RTT media drop gap during rekeys.
        if let Err(err) = bridge
            .install_keys_with_options(
                next_media.epoch,
                &next_media.send_key,
                &next_media.send_iv,
                &next_media.recv_key,
                &next_media.recv_iv,
                true,
            )
            .await
        {
            // Keep `dc_send_gated = true` with no pending DC answer frame so `fail_active_call`'s
            // hangup routes over `mailbox.v3` rather than an undecryptable epoch-N DC frame.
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
            }
            self.fail_active_call(vgen, seq, CallEndReason::Failed, Some(err))
                .await;
            return;
        }
        if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
            return;
        }

        let dc_frame = {
            let mut state = self.call.inner.borrow_mut();
            let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) else {
                return;
            };
            active.epoch = next_media.epoch;
            active.pending_rekey_dc_frame.take()
        };
        let sent_over_dc = dc_frame
            .as_ref()
            .is_some_and(|frame| bridge.send_control_bytes(frame).is_ok());
        if sent_over_dc {
            self.arm_rekey_send_activate_timeout(vgen, seq, next_media.epoch);
            // `dc_frame` (epoch N-1) is now queued on the ordered DataChannel. Release the gate,
            // finalize `rekey_in_flight`, consume any pending manual-rekey toast, and synchronously
            // flush any epoch-N control signals buffered during `install_keys`.
            let (notify_manual, queued_frames) = {
                let mut state = self.call.inner.borrow_mut();
                if let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) {
                    active.dc_send_gated = false;
                    active.rekey_in_flight = false;
                    let notify = std::mem::take(&mut active.manual_rekey_notify);
                    let pending = std::mem::take(&mut active.pending_outbound_control);
                    let frames: Vec<(Option<Vec<u8>>, CallSignal)> = pending
                        .into_iter()
                        .map(|sig| {
                            let frame = if active.control_open {
                                active
                                    .key_session
                                    .as_mut()
                                    .and_then(|ks| ks.encrypt_control(&sig.to_bytes()).ok())
                            } else {
                                None
                            };
                            (frame, sig)
                        })
                        .collect();
                    (notify, frames)
                } else {
                    (false, Vec::new())
                }
            };
            self.call.sync_active_ui(&self.ui);
            if notify_manual {
                self.ui.notify(format!(
                    "Rotated ML-KEM-1024 call keys to epoch #{}.",
                    next_media.epoch
                ));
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
            for sig in mailbox_fallbacks {
                if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                    break;
                }
                let _ = self.push_call_signal(peer, sig).await;
            }
        } else {
            let answer_sent = if let Some(sig) = fallback_signal {
                match self.push_call_signal(peer, sig).await {
                    Ok(()) => true,
                    Err(err) => {
                        self.ui.log(format!(
                            "failed to send mid-call rekey answer via mailbox: {err}"
                        ));
                        false
                    }
                }
            } else {
                false
            };
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                return;
            }
            self.arm_rekey_send_activate_timeout(vgen, seq, next_media.epoch);
            let (notify_manual, queued) = {
                let mut state = self.call.inner.borrow_mut();
                if let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) {
                    active.dc_send_gated = false;
                    active.rekey_in_flight = false;
                    let had_manual = std::mem::take(&mut active.manual_rekey_notify);
                    (
                        answer_sent && had_manual,
                        std::mem::take(&mut active.pending_outbound_control),
                    )
                } else {
                    (false, VecDeque::new())
                }
            };
            self.call.sync_active_ui(&self.ui);
            if notify_manual {
                self.ui.notify(format!(
                    "Rotated ML-KEM-1024 call keys to epoch #{}.",
                    next_media.epoch
                ));
            }
            // Preserve ordering behind the `mailbox.v3` RekeyAnswer by pushing any signals
            // buffered during the gate over `mailbox.v3` as well.
            for sig in queued {
                if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                    break;
                }
                let _ = self.push_call_signal(peer, sig).await;
            }
        }
    }

    async fn handle_incoming_rekey_answer(
        &self,
        vgen: u64,
        peer: AccountId,
        call_id: [u8; CALL_ID_LENGTH],
        rekey: CallRekeyAnswer,
    ) {
        let prepared = {
            let mut state = self.call.inner.borrow_mut();
            let Some(active) = state.active.as_mut() else {
                return;
            };
            if active.peer != peer || active.call_id != call_id {
                return;
            }
            let Some(bridge) = active.bridge.clone() else {
                return;
            };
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
                    Some((active.seq, bridge, next_media))
                }
                Err(e) => {
                    self.ui.log(format!(
                        "ignored invalid mid-call rekey answer: {}",
                        describe(&e)
                    ));
                    None
                }
            }
        };
        let Some((seq, bridge, next_media)) = prepared else {
            return;
        };

        if let Err(err) = bridge
            .install_keys(
                next_media.epoch,
                &next_media.send_key,
                &next_media.send_iv,
                &next_media.recv_key,
                &next_media.recv_iv,
            )
            .await
        {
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
        if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
            return;
        }
        let notify_manual = {
            let mut state = self.call.inner.borrow_mut();
            let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) else {
                return;
            };
            active.rekey_in_flight = false;
            active.epoch = next_media.epoch;
            std::mem::take(&mut active.manual_rekey_notify)
        };
        self.call.sync_active_ui(&self.ui);
        if notify_manual {
            self.ui.notify(format!(
                "Rotated ML-KEM-1024 call keys to epoch #{}.",
                next_media.epoch
            ));
        }
    }

    async fn handle_remote_end(
        &self,
        vgen: u64,
        peer: AccountId,
        call_id: [u8; CALL_ID_LENGTH],
        reason: CallEndReason,
        is_reject: bool,
    ) {
        // Check incoming ringing call first.
        let taken_incoming = {
            let mut state = self.call.inner.borrow_mut();
            if state
                .incoming
                .as_ref()
                .is_some_and(|i| i.peer == peer && i.call_id == call_id)
            {
                state.incoming.take()
            } else {
                None
            }
        };
        if let Some(mut incoming) = taken_incoming {
            incoming.ring_timeout = None;
            bridge::stop_all_ringtones();
            self.call.sync_incoming_ui(&self.ui);
            let outcome = end_reason_to_outcome(reason, false);
            self.record_call_log(
                incoming.peer,
                CallLogEntry {
                    video: incoming.offer.video,
                    outgoing: false,
                    outcome: outcome.into(),
                    duration_secs: None,
                },
            )
            .await;
            return;
        }

        // Check active call.
        let matching_seq = {
            let state = self.call.inner.borrow();
            state
                .active
                .as_ref()
                .filter(|a| a.peer == peer && a.call_id == call_id)
                .map(|a| a.seq)
        };
        let Some(seq) = matching_seq else {
            return;
        };
        let Some(torn) = self.take_active_call(Some(seq), false) else {
            return;
        };
        if !self.is_live(vgen) {
            return;
        }
        if is_reject && !torn.was_connected {
            let notice = match reason {
                CallEndReason::Busy => Some("Contact is busy on another call."),
                CallEndReason::Declined => Some("Call declined."),
                CallEndReason::Timeout => Some("No answer."),
                CallEndReason::Unsupported => {
                    Some("Contact's browser does not support encrypted calls.")
                }
                CallEndReason::Failed => Some("Call failed on peer's device."),
                CallEndReason::Normal | CallEndReason::Unspecified => None,
            };
            if let Some(msg) = notice {
                self.ui.notify(msg);
            }
        }
        let outcome = end_reason_to_outcome(reason, torn.was_connected);
        self.record_call_log(
            torn.peer,
            CallLogEntry {
                video: torn.video,
                outgoing: torn.outgoing,
                outcome: outcome.into(),
                duration_secs: torn.duration_secs,
            },
        )
        .await;
    }

    /// Send a terminal `CallHangup` signal and tear down the active call immediately.
    ///
    /// When the in-call `RTCDataChannel` is open and ungated, sends `CallHangup` over DC first,
    /// immediately stops local media/worker/UI (`stop_media_and_keys`), and lets the SCTP channel
    /// flush briefly before closing `RTCPeerConnection` (falling back to `mailbox.v3` if the peer
    /// does not close within [`CALL_HANGUP_FLUSH_MS`]). Otherwise disposes immediately and sends
    /// `CallHangup` over `mailbox.v3`.
    async fn send_hangup_and_teardown(
        &self,
        vgen: u64,
        seq: u64,
        reason: CallEndReason,
    ) -> Option<TornDownCall> {
        let prepared = {
            let mut state = self.call.inner.borrow_mut();
            let active = state.active.as_mut().filter(|a| a.seq == seq)?;
            let peer = active.peer;
            let hangup = CallSignal {
                call_id: active.call_id.to_vec(),
                sent_at_ms: now(),
                payload: Some(CallPayload::Hangup(CallHangup {
                    reason: reason.into(),
                })),
            };
            let dc_sent = if active.control_open
                && !active.dc_send_gated
                && let (Some(bridge), Some(ks)) =
                    (active.bridge.as_ref(), active.key_session.as_mut())
                && let Ok(frame) = ks.encrypt_control(&hangup.to_bytes())
            {
                bridge.send_control_bytes(&frame).is_ok()
            } else {
                false
            };
            Some((peer, hangup, dc_sent))
        }?;
        let (peer, hangup, dc_sent) = prepared;

        let torn = self.take_active_call(Some(seq), dc_sent)?;

        if dc_sent {
            if let Some(bridge) = torn.bridge.clone() {
                self.spawn_hangup_flush_and_fallback(vgen, peer, hangup, bridge);
            } else {
                let _ = self.push_call_signal_inner(peer, hangup, false, None).await;
            }
        } else {
            let _ = self.push_call_signal_inner(peer, hangup, false, None).await;
        }
        Some(torn)
    }

    fn spawn_hangup_flush_and_fallback(
        &self,
        vgen: u64,
        peer: AccountId,
        hangup: CallSignal,
        bridge: Rc<CallBridge>,
    ) {
        #[cfg(target_arch = "wasm32")]
        {
            let Some(engine) = self.handle.upgrade() else {
                self.call.finish_draining_bridge(&bridge);
                return;
            };
            spawn_local(async move {
                let peer_closed = bridge.wait_control_flush(CALL_HANGUP_FLUSH_MS).await;
                engine.call.finish_draining_bridge(&bridge);
                if !peer_closed && engine.is_live(vgen) {
                    let _ = engine
                        .push_call_signal_inner(peer, hangup, false, None)
                        .await;
                }
            });
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (vgen, peer, hangup, CALL_HANGUP_FLUSH_MS);
            self.call.finish_draining_bridge(&bridge);
        }
    }

    async fn fail_active_call(
        &self,
        vgen: u64,
        seq: u64,
        reason: CallEndReason,
        notice: Option<String>,
    ) {
        let Some(torn) = self.send_hangup_and_teardown(vgen, seq, reason).await else {
            return;
        };
        if !self.is_live(vgen) {
            return;
        }
        if let Some(msg) = notice {
            self.ui.notify(msg);
        }
        let outcome = end_reason_to_outcome(reason, torn.was_connected);
        self.record_call_log(
            torn.peer,
            CallLogEntry {
                video: torn.video,
                outgoing: torn.outgoing,
                outcome: outcome.into(),
                duration_secs: torn.duration_secs,
            },
        )
        .await;
    }

    async fn send_reject_signal(
        &self,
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
        self.push_call_signal(peer, signal).await
    }

    /// Send an in-call signal encrypted over the ordered E2EE `RTCDataChannel` when open, falling
    /// back transparently to `mailbox.v3` (`push_call_signal`) otherwise.
    pub(super) async fn send_in_call_signal(
        &self,
        peer: AccountId,
        signal: CallSignal,
    ) -> Result<(), String> {
        enum SendPlan {
            DcFrame(Rc<CallBridge>, Vec<u8>),
            Queued,
            Mailbox,
        }
        let is_hangup = matches!(signal.payload, Some(CallPayload::Hangup(_)));
        let plan = {
            let mut state = self.call.inner.borrow_mut();
            if let Some(active) = state.active.as_mut()
                && active.peer == peer
                && active.call_id.as_slice() == signal.call_id.as_slice()
            {
                if active.dc_send_gated {
                    if is_hangup {
                        // Never defer a Hangup behind an in-flight rekey gate: the caller is about
                        // to tear down the active call, so deliver immediately over `mailbox.v3`.
                        SendPlan::Mailbox
                    } else {
                        if active.pending_outbound_control.len() < MAX_PENDING_OUTBOUND_CONTROL {
                            active.pending_outbound_control.push_back(signal.clone());
                        }
                        SendPlan::Queued
                    }
                } else if active.control_open
                    && let (Some(bridge), Some(ks)) =
                        (active.bridge.clone(), active.key_session.as_mut())
                {
                    match ks.encrypt_control(&signal.to_bytes()) {
                        Ok(frame) => SendPlan::DcFrame(bridge, frame),
                        Err(_) => SendPlan::Mailbox,
                    }
                } else {
                    SendPlan::Mailbox
                }
            } else {
                SendPlan::Mailbox
            }
        };
        match plan {
            SendPlan::Queued => Ok(()),
            SendPlan::DcFrame(bridge, frame) => {
                if bridge.send_control_bytes(&frame).is_ok() {
                    Ok(())
                } else {
                    self.push_call_signal(peer, signal).await
                }
            }
            SendPlan::Mailbox => self.push_call_signal(peer, signal).await,
        }
    }

    fn spawn_media_state_signal(
        &self,
        peer: AccountId,
        call_id: [u8; CALL_ID_LENGTH],
        audio_muted: bool,
        video_enabled: bool,
        screen_sharing: bool,
    ) {
        #[cfg(any(target_arch = "wasm32", not(test)))]
        {
            let vgen = self.vault_gen();
            let Some(engine) = self.handle.upgrade() else {
                return;
            };
            spawn_local(async move {
                if !engine.is_live(vgen) {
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
                let _ = engine.send_in_call_signal(peer, signal).await;
            });
        }
        #[cfg(all(test, not(target_arch = "wasm32")))]
        {
            let _ = (peer, call_id, audio_muted, video_enabled, screen_sharing);
        }
    }

    fn spawn_glare_accept(&self, vgen: u64, staged: StagedAcceptedCall) {
        #[cfg(any(target_arch = "wasm32", not(test)))]
        {
            if let Some(engine) = self.handle.upgrade() {
                spawn_local(async move {
                    if let Err(err) = engine.finish_accept_setup(vgen, staged).await
                        && engine.is_live(vgen)
                    {
                        engine.ui.notify(err);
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

    fn spawn_ice_batches(
        &self,
        vgen: u64,
        seq: u64,
        peer: AccountId,
        call_id: [u8; CALL_ID_LENGTH],
        batches: Vec<(Vec<CallIceCandidate>, bool)>,
    ) {
        if batches.is_empty() {
            return;
        }
        let Some(engine) = self.handle.upgrade() else {
            return;
        };
        spawn_local(async move {
            engine
                .send_ice_batches(vgen, seq, peer, call_id, batches)
                .await;
        });
    }

    /// Deliver trickle ICE candidate batches sequentially, continuing with remaining batches
    /// (especially the final `end_of_candidates` batch) even if an earlier batch push fails.
    pub(super) async fn send_ice_batches(
        &self,
        vgen: u64,
        seq: u64,
        peer: AccountId,
        call_id: [u8; CALL_ID_LENGTH],
        batches: Vec<(Vec<CallIceCandidate>, bool)>,
    ) {
        for (candidates, end_of_candidates) in batches {
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                return;
            }
            let batch_ufrag = if end_of_candidates {
                candidates
                    .iter()
                    .rev()
                    .find_map(|c| c.username_fragment.clone())
                    .or_else(|| {
                        self.call
                            .inner
                            .borrow()
                            .active
                            .as_ref()
                            .filter(|a| a.seq == seq)
                            .and_then(|a| a.ice_batcher.last_ufrag().map(str::to_string))
                    })
            } else {
                None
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
            if let Err(err) = self.push_call_signal_inner(peer, signal, false, None).await {
                self.ui.log(format!("ICE candidate relay failed: {err}"));
            }
        }
    }

    #[allow(dead_code)] // Used by Phase 2b device-switching methods above.
    fn active_seq_and_bridge(&self) -> Result<(u64, Rc<CallBridge>), String> {
        let state = self.call.inner.borrow();
        let active = state
            .active
            .as_ref()
            .ok_or_else(|| "No active call.".to_string())?;
        if !active.media_ready {
            return Err("Call media is still initializing.".to_string());
        }
        let bridge = active
            .bridge
            .clone()
            .ok_or_else(|| "Call media is still initializing.".to_string())?;
        Ok((active.seq, bridge))
    }

    #[allow(dead_code)] // Used by Engine::start_call (Phase 2b UI entrypoint).
    fn make_outgoing_ring_timeout(&self, vgen: u64, seq: u64) -> Timeout {
        let weak = self.handle.clone();
        Timeout::new(CALL_RING_TIMEOUT_MS, move || {
            let Some(engine) = weak.upgrade() else {
                return;
            };
            if !engine.is_live(vgen) || !engine.call.is_active_seq(seq) {
                return;
            }
            spawn_local(async move {
                let still_ringing = {
                    let state = engine.call.inner.borrow();
                    state.active.as_ref().is_some_and(|a| {
                        a.seq == seq && matches!(a.phase, CallPhase::Calling | CallPhase::Ringing)
                    })
                };
                if still_ringing {
                    engine
                        .fail_active_call(
                            vgen,
                            seq,
                            CallEndReason::Timeout,
                            Some("No answer.".to_string()),
                        )
                        .await;
                }
            });
        })
    }

    fn make_incoming_ring_timeout(&self, vgen: u64, seq: u64) -> Timeout {
        let weak = self.handle.clone();
        Timeout::new(CALL_RING_TIMEOUT_MS, move || {
            let Some(engine) = weak.upgrade() else {
                return;
            };
            if !engine.is_live(vgen) || !engine.call.is_incoming_seq(seq) {
                return;
            }
            spawn_local(async move {
                let taken = {
                    let mut state = engine.call.inner.borrow_mut();
                    if state.incoming.as_ref().is_some_and(|i| i.seq == seq) {
                        state.incoming.take()
                    } else {
                        None
                    }
                };
                if let Some(mut incoming) = taken {
                    incoming.ring_timeout = None;
                    bridge::stop_all_ringtones();
                    engine.call.sync_incoming_ui(&engine.ui);
                    let _ = engine
                        .send_reject_signal(incoming.peer, incoming.call_id, CallEndReason::Timeout)
                        .await;
                    engine
                        .record_call_log(
                            incoming.peer,
                            CallLogEntry {
                                video: incoming.offer.video,
                                outgoing: false,
                                outcome: CallLogOutcome::Missed.into(),
                                duration_secs: None,
                            },
                        )
                        .await;
                }
            });
        })
    }

    fn make_connect_timeout(&self, vgen: u64, seq: u64) -> Timeout {
        let weak = self.handle.clone();
        Timeout::new(CALL_CONNECT_TIMEOUT_MS, move || {
            let Some(engine) = weak.upgrade() else {
                return;
            };
            if !engine.is_live(vgen) || !engine.call.is_active_seq(seq) {
                return;
            }
            spawn_local(async move {
                engine.handle_connect_timeout(vgen, seq).await;
            });
        })
    }

    pub(super) async fn handle_connect_timeout(&self, vgen: u64, seq: u64) {
        if !self.is_live(vgen) {
            return;
        }
        let still_connecting = {
            let state = self.call.inner.borrow();
            state.active.as_ref().is_some_and(|a| {
                a.seq == seq && a.phase == CallPhase::Connecting && a.started_at_ms.is_none()
            })
        };
        if still_connecting {
            self.fail_active_call(
                vgen,
                seq,
                CallEndReason::Failed,
                Some("Call connection timed out.".to_string()),
            )
            .await;
        }
    }

    fn make_rekey_timeout(&self, vgen: u64, seq: u64, target_epoch: u32) -> Timeout {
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

    pub(super) async fn handle_rekey_timeout(&self, vgen: u64, seq: u64, target_epoch: u32) {
        if !self.is_live(vgen) {
            return;
        }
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
                self.ui.log(format!(
                    "mid-call key rotation to epoch {epoch} timed out; resending offer via mailbox (attempt {attempt})"
                ));
                let signal = CallSignal {
                    call_id: call_id.to_vec(),
                    sent_at_ms: now(),
                    payload: Some(CallPayload::RekeyOffer(CallRekeyOffer {
                        epoch,
                        kem_encapsulation_key: ek.to_vec(),
                        nonce: nonce.to_vec(),
                    })),
                };
                if let Err(err) = self.push_call_signal_inner(peer, signal, false, None).await {
                    self.ui.log(format!(
                        "mid-call key rotation retry {attempt} to epoch {epoch} failed: {err}"
                    ));
                }
            }
            RekeyRetryAction::Exhausted => {
                self.ui.log(format!(
                    "mid-call key rotation to epoch {target_epoch} exhausted retries; terminating call"
                ));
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

    fn arm_rekey_send_activate_timeout(&self, vgen: u64, seq: u64, epoch: u32) {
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

    /// Synchronously transition call state when `ConnectionState::Failed` or
    /// `IceConnectionState::Failed` fires:
    /// - For already-connected calls (`started_at_ms.is_some()`), move to `Reconnecting`, arm the
    ///   15s `disconnect_timeout` if not already armed, and recover via ICE restart under that
    ///   15s grace window instead of aborting after 250ms.
    /// - For pre-connect calls, fail unless the call already reached `Connected`.
    pub(super) fn transition_on_transport_failed(
        &self,
        vgen: u64,
        seq: u64,
    ) -> TransportFailAction {
        if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
            return TransportFailAction::Ignore;
        }
        let timer = self.make_disconnect_timeout(vgen, seq);
        let action = {
            let mut state = self.call.inner.borrow_mut();
            let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) else {
                return TransportFailAction::Ignore;
            };
            if active.started_at_ms.is_some() {
                let ui_changed = active.phase != CallPhase::Reconnecting;
                active.phase = CallPhase::Reconnecting;
                if active.disconnect_timeout.is_none() {
                    active.disconnect_timeout = Some(timer);
                }
                TransportFailAction::Recover {
                    role: active.role,
                    ui_changed,
                }
            } else if active.phase == CallPhase::Connected {
                TransportFailAction::Ignore
            } else {
                TransportFailAction::FailPreConnect
            }
        };
        if let TransportFailAction::Recover {
            ui_changed: true, ..
        } = action
        {
            self.call.sync_active_ui(&self.ui);
        }
        action
    }

    pub(super) async fn execute_transport_fail_action(
        &self,
        vgen: u64,
        seq: u64,
        action: TransportFailAction,
        pre_connect_notice: &'static str,
    ) {
        match action {
            TransportFailAction::Ignore => {}
            TransportFailAction::Recover { role, .. } => {
                let delay_ms = if role == CallRole::Initiator {
                    // Brief grace so an in-flight `CallHangup(Normal)` over DC or `mailbox.v3`
                    // wins cleanly over emitting an unnecessary ICE restart offer.
                    CALL_CONNECTED_FAIL_GRACE_MS
                } else {
                    // Give the initiator priority to avoid glare; if the responder switched
                    // networks and is still `Reconnecting`, recover under the 15s grace window.
                    CALL_RESPONDER_FOREGROUND_ICE_RESTART_DELAY_MS
                };
                sleep(delay_ms).await;
                if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                    return;
                }
                let still_reconnecting = {
                    let state = self.call.inner.borrow();
                    state
                        .active
                        .as_ref()
                        .is_some_and(|a| a.seq == seq && a.phase == CallPhase::Reconnecting)
                };
                if still_reconnecting {
                    self.attempt_ice_restart(vgen, seq).await;
                }
            }
            TransportFailAction::FailPreConnect => {
                if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                    return;
                }
                // Re-check that the call has not already recovered/connected before failing.
                let already_connected = {
                    let state = self.call.inner.borrow();
                    state.active.as_ref().is_some_and(|a| {
                        a.seq == seq
                            && (a.phase == CallPhase::Connected || a.started_at_ms.is_some())
                    })
                };
                if already_connected {
                    return;
                }
                self.fail_active_call(
                    vgen,
                    seq,
                    CallEndReason::Failed,
                    Some(pre_connect_notice.to_string()),
                )
                .await;
            }
        }
    }

    fn handle_transport_failed(&self, vgen: u64, seq: u64, pre_connect_notice: &'static str) {
        let action = self.transition_on_transport_failed(vgen, seq);
        if matches!(action, TransportFailAction::Ignore) {
            return;
        }
        let Some(engine) = self.handle.upgrade() else {
            return;
        };
        spawn_local(async move {
            engine
                .execute_transport_fail_action(vgen, seq, action, pre_connect_notice)
                .await;
        });
    }

    fn make_disconnect_timeout(&self, vgen: u64, seq: u64) -> Timeout {
        let weak = self.handle.clone();
        Timeout::new(CALL_DISCONNECT_GRACE_MS, move || {
            let Some(engine) = weak.upgrade() else {
                return;
            };
            if !engine.is_live(vgen) || !engine.call.is_active_seq(seq) {
                return;
            }
            spawn_local(async move {
                let still_reconnecting = {
                    let state = engine.call.inner.borrow();
                    state
                        .active
                        .as_ref()
                        .is_some_and(|a| a.seq == seq && a.phase == CallPhase::Reconnecting)
                };
                if still_reconnecting {
                    engine
                        .fail_active_call(
                            vgen,
                            seq,
                            CallEndReason::Failed,
                            Some("Call connection lost.".to_string()),
                        )
                        .await;
                }
            });
        })
    }

    fn start_connected_loops(&self, vgen: u64, seq: u64, is_initiator: bool) {
        let Some(engine) = self.handle.upgrade() else {
            return;
        };
        // 1-second elapsed timer + WebRTC/E2EE stats refresh loop.
        let stats_engine = Rc::clone(&engine);
        spawn_local(async move {
            loop {
                if !stats_engine.is_live(vgen) || !stats_engine.call.is_active_seq(seq) {
                    return;
                }
                let bridge = {
                    let state = stats_engine.call.inner.borrow();
                    state
                        .active
                        .as_ref()
                        .filter(|a| a.seq == seq)
                        .and_then(|a| a.bridge.clone())
                };
                if let Some(bridge) = bridge
                    && let Ok(stats) = bridge.get_stats().await
                    && stats_engine.is_live(vgen)
                    && stats_engine.call.is_active_seq(seq)
                {
                    stats_engine.call.apply_stats(seq, stats, &stats_engine.ui);
                }
                sleep(CALL_STATS_INTERVAL_MS).await;
            }
        });

        // 5-minute periodic ML-KEM-1024 mid-call rekey loop (driven by initiator).
        if is_initiator {
            let rekey_engine = engine;
            spawn_local(async move {
                loop {
                    sleep(CALL_REKEY_INTERVAL_MS).await;
                    if !rekey_engine.is_live(vgen) || !rekey_engine.call.is_active_seq(seq) {
                        return;
                    }
                    let should_rekey = {
                        let state = rekey_engine.call.inner.borrow();
                        state.active.as_ref().is_some_and(|a| {
                            a.seq == seq
                                && a.phase == CallPhase::Connected
                                && a.key_session.is_some()
                                && !a.rekey_in_flight
                                && !a.dc_send_gated
                        })
                    };
                    if should_rekey && let Err(err) = rekey_engine.rekey_call_inner(false).await {
                        rekey_engine
                            .ui
                            .log(format!("periodic call rekey failed: {err}"));
                    }
                }
            });
        }
    }

    pub(super) fn build_bridge_callbacks(&self, vgen: u64, seq: u64) -> CallBridgeCallbacks {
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
                        Some(info) => {
                            let wire = CallIceCandidate {
                                candidate: info.candidate,
                                sdp_mid: info.sdp_mid.unwrap_or_default(),
                                sdp_mline_index: info.sdp_mline_index,
                                username_fragment: info.username_fragment,
                            };
                            if !active.offer_sent {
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
                        None => {
                            active.ice_flush_timer = None;
                            if !active.offer_sent {
                                // Mark gathering complete without draining so `drain_ready()`
                                // after `offer_sent = true` flushes all candidates + EOC cleanly.
                                active.ice_batcher.mark_finished();
                                return;
                            }
                            let batches = active.ice_batcher.finish();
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
                            if !active.offer_sent {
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
                        let start_loops = {
                            let mut state = engine.call.inner.borrow_mut();
                            let Some(active) = state.active.as_mut().filter(|a| a.seq == seq)
                            else {
                                return;
                            };
                            active.ring_timeout = None;
                            active.connect_timeout = None;
                            active.disconnect_timeout = None;
                            active.ice_restart_in_flight = false;
                            active.ice_restart_offer_sent = false;
                            active.ice_restart_timeout = None;
                            active.phase = CallPhase::Connected;
                            let first_connect = active.started_at_ms.is_none();
                            if first_connect {
                                active.started_at_ms = Some(now());
                                active.connected_monotonic_ms = Some(monotonic_now_ms());
                            }
                            first_connect.then_some(active.role == CallRole::Initiator)
                        };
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
                                    .record_call_log(
                                        torn.peer,
                                        CallLogEntry {
                                            video: torn.video,
                                            outgoing: torn.outgoing,
                                            outcome: outcome.into(),
                                            duration_secs: torn.duration_secs,
                                        },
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
                        let restored = {
                            let mut state = engine.call.inner.borrow_mut();
                            if let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) {
                                active.ice_restart_in_flight = false;
                                active.ice_restart_offer_sent = false;
                                active.ice_restart_timeout = None;
                                if active.phase == CallPhase::Reconnecting {
                                    active.disconnect_timeout = None;
                                    active.phase = CallPhase::Connected;
                                    true
                                } else {
                                    false
                                }
                            } else {
                                false
                            }
                        };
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
                    engine.sync_active_media_session_state(seq);
                    engine.spawn_media_state_signal(
                        peer,
                        call_id,
                        true,
                        video_enabled,
                        screen_sharing,
                    );
                }
                engine
                    .ui
                    .notify("Microphone was disconnected; select another microphone to unmute.");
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
            on_error,
        }
    }

    /// Append a compact local [`CallLogEntry`] to `peer`'s encrypted Vault history and update
    /// the open chat timeline and sidebar preview.
    pub(super) async fn record_call_log(&self, peer: AccountId, call_log: CallLogEntry) {
        let vgen = self.vault_gen();
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return;
        }
        let Some(inner) = guard.as_mut() else {
            return;
        };
        let saved = inner
            .with_contact_tx(&peer, async |inner| {
                let server_now = inner.client.clock().now();
                let contact = inner
                    .contact(&peer)
                    .ok_or_else(|| "no such chat".to_string())?;
                if contact.state.request || contact.state.provisional {
                    return Err("chat not accepted".to_string());
                }
                let at = now();
                let index = contact.next_history_index().map_err(str::to_string)?;
                contact.mark_non_unread_index_acked(index);
                let place = contact.state.clock.saturating_add(1);
                contact.state.clock = place;
                contact.state.last_activity = at;
                let entry = HistoryEntry {
                    outgoing: call_log.outgoing,
                    at,
                    content: None,
                    delivery: Delivery::Received.into(),
                    place,
                    call_log: Some(call_log),
                    ..HistoryEntry::default()
                };
                contact.record_last_message(&entry);
                let view = contact.message_at(index, entry.clone(), server_now);
                inner
                    .save(&[(peer, index, entry)])
                    .await
                    .map_err(|e| describe(&e))?;
                Ok(view)
            })
            .await;
        if let Ok(view) = saved
            && self.is_live(vgen)
        {
            self.show_new(inner, &peer, vec![view]);
            self.refresh_contacts(inner);
        }
    }
}
