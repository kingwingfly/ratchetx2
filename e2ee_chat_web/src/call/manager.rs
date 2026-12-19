//! 1:1 WebRTC + Pure-PQC (`ML-KEM-1024`) call state machine, deterministic glare resolution,
//! offer staleness checks, ICE candidate batching, `/ice` response parsing, and lifecycle teardown.

use core::fmt;
use std::{cell::RefCell, collections::VecDeque, rc::Rc};

use leptos::prelude::*;
use pq_identity::AccountId;
use session::call::{CallInitiator, CallKeySession, CallRole};
use zeroize::Zeroizing;

use crate::{
    call::bridge::{
        CallBridge, CallStats, CameraInfo, MediaDeviceInfo, RemoteMediaState, SpeakingLevels,
        stop_all_ringtones,
    },
    content::{
        CALL_ID_LENGTH, CallEndReason, CallHangup, CallIceCandidate, CallOffer, CallPayload,
        CallRekeyAnswer, CallSignal, MAX_CALL_ICE_CANDIDATE_BYTES, MAX_CALL_ICE_UFRAG_BYTES,
        MAX_CALL_SDP_MID_BYTES,
    },
    state::{ActiveCallUi, CallLogOutcome, CallPhase, IncomingCallUi, Ui},
    util::{CancelSignal, Timeout, hex, monotonic_now_ms, now},
};

/// Ringing timeout in milliseconds before unanswered outgoing/incoming calls time out (45s).
pub const CALL_RING_TIMEOUT_MS: i32 = 45_000;
/// Watchdog timeout in milliseconds while a call stays in `Connecting` before failing (30s).
pub const CALL_CONNECT_TIMEOUT_MS: i32 = 30_000;
/// Age threshold in milliseconds above which an incoming `CallOffer` is treated as stale (45s).
pub const CALL_OFFER_STALE_MS: u64 = 45_000;
/// Debounce window in milliseconds for batching local trickle ICE candidates (~150ms).
pub const CALL_ICE_BATCH_DEBOUNCE_MS: i32 = 150;
/// Maximum number of ICE candidates packed into a single `CallIce` signaling message.
pub const CALL_ICE_BATCH_MAX: usize = 16;
/// Periodic mid-call `ML-KEM-1024` rekey interval for the call initiator (5 minutes).
pub const CALL_REKEY_INTERVAL_MS: i32 = 5 * 60 * 1_000;
/// Timeout in milliseconds for an in-flight mid-call `ML-KEM-1024` rekey attempt before
/// retransmitting the exact same pending `CallRekeyOffer` over `mailbox.v3` (20s).
pub const CALL_REKEY_TIMEOUT_MS: i32 = 20_000;
/// Maximum number of transmission attempts for a single mid-call `ML-KEM-1024` rekey epoch
/// (initial send + 2 retries over 60s) before failing closed.
pub const CALL_REKEY_MAX_ATTEMPTS: u8 = 3;
/// Fallback delay in milliseconds before a rekey Responder promotes deferred epoch-`N` send keys
/// if no epoch-`N` media frame has arrived from the Initiator yet (65s: exceeds the full
/// Initiator rekey retry budget so a lost `CallRekeyAnswer` never triggers a premature send-key
/// switch and one-way undecryptable audio, while normal calls still promote within ~0.5 RTT on the
/// first authenticated inbound epoch-`N` frame).
pub const CALL_REKEY_SEND_ACTIVATE_DELAY_MS: i32 =
    CALL_REKEY_TIMEOUT_MS * (CALL_REKEY_MAX_ATTEMPTS as i32) + 5_000;
/// Bounded timeout in milliseconds for an unanswered ICE restart offer before clearing
/// `ice_restart_in_flight` and superseding it with a fresh ICE restart offer (6s).
pub const CALL_ICE_RESTART_TIMEOUT_MS: i32 = 6_000;
/// Shorter retry timeout in milliseconds when an ICE restart offer already moved `RTCPeerConnection`
/// to `have-local-offer` but `mailbox.v3` signaling failed transiently (2.5s), so recovery retries
/// promptly once network connectivity returns instead of disarming the supersede watchdog.
pub const CALL_ICE_RESTART_PUSH_RETRY_MS: i32 = 2_500;
/// Refresh margin in milliseconds before ephemeral TURN credentials from `POST /ice` expire (60s).
pub const CALL_ICE_REFRESH_MARGIN_MS: u64 = 60_000;
/// Periodic stats and elapsed-seconds refresh interval while connected (1 second).
pub const CALL_STATS_INTERVAL_MS: i32 = 1_000;
/// Grace period in milliseconds while `Reconnecting` before failing a dropped connection (15s).
pub const CALL_DISCONNECT_GRACE_MS: i32 = 15_000;
/// Bounded flush window (ms) keeping the closed-media `RTCDataChannel` open after sending
/// `CallHangup` so the peer receives it cleanly before `RTCPeerConnection.close()` runs.
pub const CALL_HANGUP_FLUSH_MS: u32 = 300;
/// Short grace window (ms) on `ConnectionState::Failed` / `IceConnectionState::Failed` after a
/// call was already connected so an in-flight `CallHangup(Normal)` over DC or `mailbox.v3` wins
/// over DTLS/ICE teardown.
pub const CALL_CONNECTED_FAIL_GRACE_MS: i32 = 250;
/// Maximum buffered remote trickle ICE candidates before `setRemoteDescription` completes.
pub const MAX_BUFFERED_REMOTE_ICE: usize = 128;
/// Maximum buffered local trickle ICE candidates before the initial Offer/Answer is sent (`P2-6`).
pub const MAX_BUFFERED_LOCAL_ICE: usize = 128;
/// Maximum queued outbound ICE batches waiting in the per-call FIFO sender (`P2-6`).
pub const MAX_OUTBOUND_ICE_BATCHES: usize = 16;
/// Maximum queued asynchronous non-blocking call side effects (ringing/reject/log) (`P2-1`).
pub const MAX_CALL_SIDE_EFFECTS: usize = 64;
/// Reserved slots within [`MAX_CALL_SIDE_EFFECTS`] protected exclusively for indispensable
/// responder rekey and SDP renegotiation answer delivery (`Round 8f M3`).
pub const RESERVED_CRITICAL_SIDE_EFFECTS: usize = 16;
/// Maximum recently terminated call identities cached in memory for duplicate-offer suppression (`P2-3`).
pub const MAX_TERMINAL_CALL_CACHE: usize = 64;
/// Retention TTL (ms) for recently terminated call identities (2 minutes, `P2-3`).
pub const TERMINAL_CALL_CACHE_TTL_MS: u64 = 120_000;
/// Retry interval (ms) when a rekey Responder fails to transmit `CallRekeyAnswer(N)` over both DC
/// and mailbox (`P1-4`).
pub const CALL_RESPONDER_REKEY_RETRY_MS: i32 = 5_000;
/// Bounded deadline (ms) for an unanswered mid-call media SDP renegotiation offer before rolling
/// back and releasing negotiation ownership so recovery is never permanently blocked (`P2 #8`).
pub const CALL_NEGOTIATION_TIMEOUT_MS: i32 = 10_000;
/// Maximum outbound control signals buffered while an epoch-`N` rekey answer is installing.
pub const MAX_PENDING_OUTBOUND_CONTROL: usize = 64;
/// Maximum inbound call signaling items queued while the sequential drain pump runs.
pub const MAX_INBOUND_CALL_SIGNALS: usize = 256;
/// Maximum cumulative payload bytes queued in the inbound call signaling FIFO (4 MiB).
pub const MAX_INBOUND_CALL_SIGNAL_BYTES: usize = 4 * 1024 * 1024;
/// Reserved slots within [`MAX_INBOUND_CALL_SIGNALS`] protected exclusively for ordered active-call
/// DataChannel control frames (`DR-16`).
pub const RESERVED_ACTIVE_CONTROL_SLOTS: usize = 32;
/// Reserved bytes within [`MAX_INBOUND_CALL_SIGNAL_BYTES`] protected exclusively for ordered
/// active-call DataChannel control frames (`DR-16`).
pub const RESERVED_ACTIVE_CONTROL_BYTES: usize = 512 * 1024;

/// Deterministic outcome when two peers transmit `CallOffer` to each other simultaneously.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlareResolution {
    /// Local peer (`me < peer`) keeps its outgoing offer and ignores the peer's simultaneous offer.
    LocalWinsInitiator,
    /// Remote peer (`peer < me`) wins initiator; local peer drops its outgoing attempt and answers.
    RemoteWinsInitiator,
}

/// Resolve simultaneous outgoing call glare deterministically using account ID order (`me < peer`
/// wins initiator, matching [`crate::state::order`]).
pub fn resolve_call_glare(me: &AccountId, peer: &AccountId) -> GlareResolution {
    if me < peer {
        GlareResolution::LocalWinsInitiator
    } else {
        GlareResolution::RemoteWinsInitiator
    }
}

/// Whether an incoming `CallOffer` timestamped at `sent_at_ms` is too old to ring at `now_ms`.
pub fn is_offer_stale(sent_at_ms: u64, now_ms: u64) -> bool {
    now_ms.saturating_sub(sent_at_ms) > CALL_OFFER_STALE_MS
}

/// Remaining local ringing budget (ms) for an incoming `CallOffer` timestamped at `sent_at_ms`
/// relative to `now_ms`, clamped to `1s..=45s` so a nearly stale offer never gets a fresh 45s ring
/// window (`P2-3`).
pub fn remaining_offer_ring_timeout_ms(sent_at_ms: u64, now_ms: u64) -> i32 {
    let age_ms = now_ms.saturating_sub(sent_at_ms);
    let remaining = CALL_OFFER_STALE_MS.saturating_sub(age_ms);
    remaining.clamp(1_000, CALL_RING_TIMEOUT_MS as u64) as i32
}

/// Encode a 16-byte `call_id` as lowercase 32-character hex for UI correlation.
pub fn call_id_hex(call_id: &[u8; CALL_ID_LENGTH]) -> String {
    hex(call_id)
}

/// Parsed response from stateless `POST /ice`.
#[derive(Clone, PartialEq, Eq)]
pub struct IceConfig {
    /// Canonical JSON array of `RTCIceServer` entries suitable for [`CallBridge::new`],
    /// zeroized on drop so ephemeral TURN credentials are scrubbed promptly (`Round 8e DR #15`).
    pub ice_servers_json: zeroize::Zeroizing<String>,
    /// Whether at least one TURN relay server was provided by the deployment.
    pub relay_available: bool,
    /// Ephemeral credential TTL in seconds.
    pub ttl: u64,
}

impl fmt::Debug for IceConfig {
    /// Redacts `ice_servers_json` so ephemeral TURN credentials never appear in debug logs (`P3-5`).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IceConfig")
            .field("ice_servers_json_len", &self.ice_servers_json.len())
            .field("relay_available", &self.relay_available)
            .field("ttl", &self.ttl)
            .finish_non_exhaustive()
    }
}

/// Three-state outgoing/accepted signaling delivery progression (`P2-2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum OfferDeliveryState {
    /// Initial `/ice`, local capture, or SDP creation is still running; no Offer/Answer has been
    /// submitted to the relay yet.
    #[default]
    NotStarted,
    /// Offer/Answer push is in flight (delivery to server is ambiguous if cancelled or errored).
    Dispatching,
    /// Offer/Answer push was acknowledged by the relay.
    Acknowledged,
}

impl OfferDeliveryState {
    /// Whether the peer may have received our Offer/Answer (`Dispatching` or `Acknowledged`).
    pub(crate) fn is_sent_or_ambiguous(self) -> bool {
        !matches!(self, Self::NotStarted)
    }

    /// Whether our Offer/Answer push was confirmed acknowledged by the relay.
    pub(crate) fn is_acknowledged(self) -> bool {
        matches!(self, Self::Acknowledged)
    }
}

/// Preserved competing incoming offer when our local outgoing attempt won the initial glare
/// tie-break while still `OfferDeliveryState::NotStarted` (`P2-4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GlareCompetingOffer {
    pub(crate) call_id: [u8; CALL_ID_LENGTH],
    pub(crate) conversation_gen: u64,
}

/// Media capture changes newly introduced by a local SDP renegotiation generation (`Round 8f H5`).
///
/// Tracks ONLY capture starts that have not yet been negotiated with the peer so an unanswered
/// renegotiation timeout can tear down orphaned newly acquired capture/audio mixing without
/// disturbing camera or screen sharing already established by an earlier negotiation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct NegotiationMediaDelta {
    pub(crate) camera: bool,
    pub(crate) screen_share: bool,
}

impl NegotiationMediaDelta {
    pub(crate) const fn camera_only() -> Self {
        Self {
            camera: true,
            screen_share: false,
        }
    }

    pub(crate) const fn screen_share_only() -> Self {
        Self {
            camera: false,
            screen_share: true,
        }
    }

    pub(crate) const fn is_empty(self) -> bool {
        !self.camera && !self.screen_share
    }

    pub(crate) fn merge(&mut self, other: Self) {
        self.camera |= other.camera;
        self.screen_share |= other.screen_share;
    }

    pub(crate) const fn mask(self, video_enabled: bool, screen_sharing: bool) -> Self {
        Self {
            camera: self.camera && video_enabled,
            screen_share: self.screen_share && screen_sharing,
        }
    }
}

/// Consolidated coordination state owned by [`ActiveCallState`] (cancellation scope, unified remote
/// SDP gate, bounded FIFO outbound ICE sender, SDP negotiation coordinator, responder rekey
/// fallback/retry tracking, and device-enumeration request IDs).
#[derive(Default)]
pub(crate) struct CallCoordinatorState {
    /// Per-call cooperative cancellation signal fired synchronously on teardown (`P1-2` / `P3-3`).
    pub(crate) cancel: CancelSignal,
    /// `true` once `setRemoteDescription` has succeeded on `bridge`, gating direct remote ICE
    /// injection so Rust's `pending_remote_ice` remains the single authoritative pre-SDP queue (`P2-5`).
    pub(crate) remote_sdp_applied: bool,
    /// Preserved competing incoming offer from the same peer while our local winner is still
    /// preparing its offer (`P2-4`).
    pub(crate) glare_competing_offer: Option<GlareCompetingOffer>,
    /// When a rekey Responder falls back to mailbox for `CallRekeyAnswer(N)`, keep subsequent
    /// outbound control traffic on mailbox until an authenticated inbound frame proves peer epoch
    /// `>= N` (`P1-4`).
    pub(crate) prefer_mailbox_until_peer_epoch: Option<u32>,
    /// Explicit ownership of an in-progress responder rekey answer delivery for exact epoch `E`,
    /// distinct from generic initiator `rekey_in_flight` so delayed duplicate-offer replays can
    /// never disarm a newer initiator rotation (`P1 #2`).
    pub(crate) responder_rekey_pending_delivery_epoch: Option<u32>,
    /// Bounded responder rekey answer retry state when BOTH DataChannel and mailbox failed (`P1-4`).
    pub(crate) responder_rekey_retry_epoch: Option<u32>,
    pub(crate) responder_rekey_retry_attempts: u8,
    pub(crate) responder_rekey_retry_answer: Option<CallRekeyAnswer>,
    pub(crate) responder_rekey_retry_timeout: Option<Timeout>,
    /// Single-flight ownership `(epoch, attempt_id)` of an active responder mailbox delivery/retry
    /// so watchdog expiry never overlaps an in-flight push or lets an older failure reset retry
    /// counters (`Round 8f P2-10`).
    pub(crate) responder_rekey_delivery_in_flight: Option<(u32, u64)>,
    pub(crate) responder_rekey_attempt_seq: u64,
    /// Explicit screen-share startup tracking so priority Stop can cancel live display capture
    /// even while `start_screen_share().await` is still setting up its audio mixer (`P1 #3`).
    pub(crate) screen_share_starting: bool,
    pub(crate) screen_share_start_gen: u64,
    /// Single FIFO outbound ICE batch queue and single-flight drain flag (`P2-6`).
    pub(crate) outbound_ice_queue: VecDeque<(Vec<CallIceCandidate>, bool, Option<String>)>,
    pub(crate) outbound_ice_draining: bool,
    /// Single SDP negotiation coordinator flags (`P2-7` / `P2-8` / `P2 #7–#10` / `Round 8f H5`).
    pub(crate) negotiation_in_flight: bool,
    pub(crate) negotiation_gen: u64,
    pub(crate) negotiation_owner_gen: Option<u64>,
    pub(crate) negotiation_timeout: Option<Timeout>,
    pub(crate) negotiation_media: NegotiationMediaDelta,
    pub(crate) ice_restart_neg_gen: Option<u64>,
    pub(crate) pending_renegotiation: bool,
    pub(crate) pending_renegotiation_media: NegotiationMediaDelta,
    /// Highest successfully accepted remote renegotiation `offer_gen` (tracked independently of
    /// local `negotiation_gen`, `Round 8f M2`), plus its cached SDP answer for idempotent replay.
    pub(crate) last_accepted_remote_offer_gen: Option<u64>,
    pub(crate) last_accepted_remote_answer: Option<(u64, String)>,
    pub(crate) local_offer_ufrag: Option<String>,
    /// Monotonic request ID gating `refresh_call_devices` results (`P3-4`).
    pub(crate) device_enum_req_id: u64,
    /// Authoritative push-to-talk state owned by the call engine (`P1.1`).
    pub(crate) ptt_active: bool,
    /// Preserved muted intent to restore on PTT release, glare replacement, minimize, or reconnect.
    pub(crate) ptt_restore_muted: bool,
    /// Whether the most recent WebRTC/E2EE stats request failed or timed out (`P2.5`).
    pub(crate) stats_stale: bool,
}

impl CallCoordinatorState {
    pub(crate) fn begin_negotiation(&mut self) -> u64 {
        self.begin_negotiation_with_media(NegotiationMediaDelta::default())
    }

    pub(crate) fn begin_negotiation_with_media(&mut self, media: NegotiationMediaDelta) -> u64 {
        self.negotiation_gen = self.negotiation_gen.wrapping_add(1).max(1);
        self.negotiation_in_flight = true;
        self.negotiation_owner_gen = Some(self.negotiation_gen);
        self.negotiation_timeout = None;
        self.negotiation_media = media;
        self.negotiation_gen
    }

    pub(crate) fn clear_negotiation(&mut self, expected_gen: u64) {
        if self.negotiation_owner_gen == Some(expected_gen) {
            self.negotiation_in_flight = false;
            self.negotiation_owner_gen = None;
            self.negotiation_timeout = None;
            self.negotiation_media = NegotiationMediaDelta::default();
        }
    }

    pub(crate) fn take_negotiation_media(&mut self, expected_gen: u64) -> NegotiationMediaDelta {
        if self.negotiation_owner_gen == Some(expected_gen) {
            std::mem::take(&mut self.negotiation_media)
        } else {
            NegotiationMediaDelta::default()
        }
    }

    pub(crate) fn clear_any_negotiation(&mut self) {
        self.negotiation_in_flight = false;
        self.negotiation_owner_gen = None;
        self.negotiation_timeout = None;
        self.negotiation_media = NegotiationMediaDelta::default();
    }

    /// Atomically retire responder rekey retry timers and cached retry payload (`Round 8f M4`).
    pub(crate) fn clear_responder_rekey_retry_state(&mut self) {
        self.responder_rekey_retry_epoch = None;
        self.responder_rekey_retry_attempts = 0;
        self.responder_rekey_retry_answer = None;
        self.responder_rekey_retry_timeout = None;
        self.responder_rekey_delivery_in_flight = None;
    }

    pub(crate) fn next_responder_rekey_attempt_id(&mut self) -> u64 {
        self.responder_rekey_attempt_seq = self.responder_rekey_attempt_seq.wrapping_add(1).max(1);
        self.responder_rekey_attempt_seq
    }

    /// Whether a signal previously buffered in `pending_outbound_control` while `dc_send_gated`
    /// is still owned and valid to transmit (`Round 8f M1`).
    pub(crate) fn is_queued_signal_still_valid(&self, sig: &CallSignal) -> bool {
        match &sig.payload {
            Some(CallPayload::Renegotiate(r)) if !r.is_answer => match r.offer_gen {
                Some(og) => self.negotiation_owner_gen == Some(og),
                None => self.negotiation_in_flight,
            },
            _ => true,
        }
    }

    pub(crate) fn begin_screen_share_start(&mut self) -> u64 {
        self.screen_share_start_gen = self.screen_share_start_gen.wrapping_add(1).max(1);
        self.screen_share_starting = true;
        self.screen_share_start_gen
    }

    pub(crate) fn cancel_screen_share_start(&mut self) {
        self.screen_share_start_gen = self.screen_share_start_gen.wrapping_add(1).max(1);
        self.screen_share_starting = false;
    }

    pub(crate) fn finish_screen_share_start(&mut self, expected_gen: u64) -> bool {
        if self.screen_share_starting && self.screen_share_start_gen == expected_gen {
            self.screen_share_starting = false;
            true
        } else {
            false
        }
    }
}

impl IceConfig {
    /// Empty local/direct-only ICE configuration (no STUN/TURN servers configured).
    pub fn empty() -> Self {
        Self {
            ice_servers_json: zeroize::Zeroizing::new("[]".to_string()),
            relay_available: false,
            ttl: 0,
        }
    }
}

fn zeroize_json_value(val: &mut serde_json::Value) {
    use zeroize::Zeroize;
    match val {
        serde_json::Value::String(s) => s.zeroize(),
        serde_json::Value::Array(items) => {
            for item in items {
                zeroize_json_value(item);
            }
        }
        serde_json::Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                zeroize_json_value(v);
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

/// Parse the JSON contract returned by stateless `POST /ice`:
/// `{ "iceServers": [...], "relayAvailable": bool, "ttl": number }`.
/// Recursively zeroizes all parsed JSON strings on drop and stores the serialized `iceServers`
/// array inside `Zeroizing<String>` so ephemeral TURN credentials are scrubbed promptly
/// (`Round 8e DR #15`).
pub fn parse_ice_response_json(json: &str) -> Result<IceConfig, String> {
    let parsed: serde_json::Value =
        serde_json::from_str(json).map_err(|e| format!("invalid /ice response JSON: {e}"))?;
    let val = scopeguard::guard(parsed, |mut v| zeroize_json_value(&mut v));
    let obj = val
        .as_object()
        .ok_or_else(|| "invalid /ice response: expected JSON object".to_string())?;
    let servers = match obj.get("iceServers") {
        Some(v) if v.is_array() => zeroize::Zeroizing::new(
            serde_json::to_string(v).map_err(|e| format!("failed to serialize iceServers: {e}"))?,
        ),
        None => zeroize::Zeroizing::new("[]".to_string()),
        Some(_) => return Err("invalid /ice response: iceServers must be an array".to_string()),
    };
    let relay_available = obj
        .get("relayAvailable")
        .and_then(serde_json::Value::as_bool)
        .ok_or_else(|| {
            "invalid /ice response: missing or non-boolean relayAvailable".to_string()
        })?;
    let ttl = obj
        .get("ttl")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    Ok(IceConfig {
        ice_servers_json: servers,
        relay_available,
        ttl,
    })
}

/// User-configured call IP-privacy transport policy (`PreferRelay` by default).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CallRelayPolicy {
    /// Default: automatically enforce `iceTransportPolicy: "relay"` whenever the server
    /// advertises TURN (`relayAvailable: true`), falling back to direct P2P only on servers
    /// without TURN configured.
    #[default]
    PreferRelay,
    /// Strict fail-closed: always require TURN (`iceTransportPolicy: "relay"`) and cancel calls
    /// if no TURN relay is available.
    AlwaysRelay,
    /// Opt-in direct P2P (`iceTransportPolicy: "all"`) even when TURN is available.
    AllowDirect,
}

impl CallRelayPolicy {
    /// Derive policy from persisted `(relay_only, allow_direct_p2p)` Vault flags.
    pub const fn from_flags(relay_only: bool, allow_direct_p2p: bool) -> Self {
        if relay_only {
            Self::AlwaysRelay
        } else if allow_direct_p2p {
            Self::AllowDirect
        } else {
            Self::PreferRelay
        }
    }

    /// Whether missing/unavailable TURN must fail closed and cancel the call.
    pub const fn is_strict(self) -> bool {
        matches!(self, Self::AlwaysRelay)
    }

    /// Resolve the effective WebRTC `iceTransportPolicy == "relay"` flag for a fetched
    /// [`IceConfig`].
    pub fn resolve_ice_relay_only(self, config: &IceConfig) -> Result<bool, String> {
        match self {
            Self::AlwaysRelay => {
                enforce_relay_policy(true, config)?;
                Ok(true)
            }
            Self::PreferRelay => Ok(config.relay_available),
            Self::AllowDirect => Ok(false),
        }
    }
}

/// Enforce the user's IP-privacy relay-only setting fail-closed before creating a peer connection.
pub fn enforce_relay_policy(relay_only: bool, config: &IceConfig) -> Result<(), String> {
    if relay_only && !config.relay_available {
        return Err(
            "Relay-only calls are enabled in Settings, but this server has no TURN relay \
             available. Call cancelled to protect your IP address."
                .to_string(),
        );
    }
    Ok(())
}

/// Compute the local wall-clock expiration timestamp (ms) for ephemeral ICE/TURN credentials
/// returned by `POST /ice`, or `None` when no ICE servers or TTL were provided.
pub fn compute_ice_expires_at_ms(config: &IceConfig, now_ms: u64) -> Option<u64> {
    let trimmed = config.ice_servers_json.trim();
    let has_servers = config.relay_available || (!trimmed.is_empty() && trimmed != "[]");
    if has_servers && config.ttl > 0 {
        Some(now_ms.saturating_add(config.ttl.saturating_mul(1_000)))
    } else {
        None
    }
}

/// Whether cached ephemeral ICE/TURN credentials are expired or within
/// [`CALL_ICE_REFRESH_MARGIN_MS`] (60s) of expiry and should be refreshed before an ICE restart.
pub fn should_refresh_ice_credentials(expires_at_ms: Option<u64>, now_ms: u64) -> bool {
    expires_at_ms.is_some_and(|exp| now_ms.saturating_add(CALL_ICE_REFRESH_MARGIN_MS) >= exp)
}

/// Map a wire [`CallEndReason`] + whether media ever connected to a local [`CallLogOutcome`].
///
/// Once media connected (`was_connected == true`), pre-connect rejection reasons (`Declined`,
/// `Busy`, `Timeout`) cannot retroactively turn a completed conversation into a declined/missed
/// call.
pub fn end_reason_to_outcome(reason: CallEndReason, was_connected: bool) -> CallLogOutcome {
    match reason {
        CallEndReason::Failed | CallEndReason::Unsupported => CallLogOutcome::Failed,
        CallEndReason::Busy if !was_connected => CallLogOutcome::Busy,
        CallEndReason::Declined if !was_connected => CallLogOutcome::Declined,
        CallEndReason::Timeout if !was_connected => CallLogOutcome::Missed,
        CallEndReason::Busy
        | CallEndReason::Declined
        | CallEndReason::Timeout
        | CallEndReason::Normal
        | CallEndReason::Unspecified => {
            if was_connected {
                CallLogOutcome::Completed
            } else {
                CallLogOutcome::Missed
            }
        }
    }
}

/// Coalesces local trickle ICE candidates into bounded batches (at most [`CALL_ICE_BATCH_MAX`]
/// candidates per `CallIce` message) with clean end-of-candidates signaling.
#[derive(Debug, Default)]
pub struct IceBatcher {
    pending: Vec<CallIceCandidate>,
    end_of_candidates: bool,
    last_ufrag: Option<String>,
    eoc_ufrag: Option<String>,
}

impl IceBatcher {
    fn is_valid_candidate(candidate: &CallIceCandidate) -> bool {
        candidate.candidate.len() <= MAX_CALL_ICE_CANDIDATE_BYTES
            && candidate.sdp_mid.len() <= MAX_CALL_SDP_MID_BYTES
            && candidate
                .username_fragment
                .as_deref()
                .is_none_or(|u| u.len() <= MAX_CALL_ICE_UFRAG_BYTES)
    }

    /// Buffer a newly gathered candidate without draining (used while `!offer_sent` so trickle
    /// ICE candidates never outrace Offer/Answer on `mailbox.v3` and `>= 16`-candidate bursts are
    /// never dropped), bounded at [`MAX_BUFFERED_LOCAL_ICE`] (`P2-6`).
    pub fn buffer_candidate(&mut self, candidate: CallIceCandidate) {
        if !Self::is_valid_candidate(&candidate) {
            return;
        }
        if let Some(ufrag) = candidate.username_fragment.as_deref()
            && !ufrag.is_empty()
        {
            self.last_ufrag = Some(ufrag.to_string());
        }
        if self.pending.len() < MAX_BUFFERED_LOCAL_ICE {
            self.pending.push(candidate);
        }
    }

    /// Record that ICE gathering completed without draining (used when gathering finishes while
    /// `!offer_sent`; a subsequent [`drain_ready`](Self::drain_ready) emits all buffered chunks
    /// with `end_of_candidates = true` on the final chunk).
    #[cfg(test)]
    pub fn mark_finished(&mut self) {
        self.mark_finished_with_ufrag(None);
    }

    /// Record ICE gathering completion with an optional explicit `usernameFragment` from the
    /// browser's end-of-candidates callback (`Round 8f H4`), preserving its identity separately
    /// from earlier candidates' `last_ufrag`.
    pub fn mark_finished_with_ufrag(&mut self, ufrag: Option<String>) {
        self.end_of_candidates = true;
        if let Some(u) = ufrag.filter(|u| !u.is_empty() && u.len() <= MAX_CALL_ICE_UFRAG_BYTES) {
            self.eoc_ufrag = Some(u);
        }
    }

    /// Take the explicit end-of-candidates `usernameFragment`, if recorded (`Round 8f H4`).
    pub fn take_eoc_ufrag(&mut self) -> Option<String> {
        self.eoc_ufrag.take()
    }

    /// Latest non-empty ICE `usernameFragment` seen in this generation, used to scope outgoing
    /// end-of-candidates notices (`P2 #4`).
    pub fn last_ufrag(&self) -> Option<&str> {
        self.last_ufrag.as_deref()
    }

    /// Push a newly gathered candidate. Returns an immediately ready batch if [`CALL_ICE_BATCH_MAX`]
    /// was reached, otherwise `None` (caller should arm the 150ms debounce timer).
    pub fn push_candidate(
        &mut self,
        candidate: CallIceCandidate,
    ) -> Option<(Vec<CallIceCandidate>, bool)> {
        if !Self::is_valid_candidate(&candidate) {
            return None;
        }
        if let Some(ufrag) = candidate.username_fragment.as_deref()
            && !ufrag.is_empty()
        {
            self.last_ufrag = Some(ufrag.to_string());
        }
        if self.pending.len() < MAX_BUFFERED_LOCAL_ICE {
            self.pending.push(candidate);
        }
        if self.pending.len() >= CALL_ICE_BATCH_MAX {
            let batch: Vec<_> = self.pending.drain(..CALL_ICE_BATCH_MAX).collect();
            Some((batch, false))
        } else {
            None
        }
    }

    /// Mark ICE gathering complete and drain all remaining batches (the final batch carries
    /// `end_of_candidates = true`).
    #[cfg(test)]
    pub fn finish(&mut self) -> Vec<(Vec<CallIceCandidate>, bool)> {
        self.finish_with_ufrag(None)
    }

    /// Mark ICE gathering complete with an optional explicit `usernameFragment` and drain all
    /// remaining batches (`Round 8f H4`).
    pub fn finish_with_ufrag(
        &mut self,
        ufrag: Option<String>,
    ) -> Vec<(Vec<CallIceCandidate>, bool)> {
        self.mark_finished_with_ufrag(ufrag);
        self.drain_ready()
    }

    /// Drain all currently buffered candidates into bounded chunks (called when the 150ms debounce
    /// timer fires).
    pub fn drain_ready(&mut self) -> Vec<(Vec<CallIceCandidate>, bool)> {
        if self.pending.is_empty() && !self.end_of_candidates {
            return Vec::new();
        }
        let mut out = Vec::new();
        while self.pending.len() > CALL_ICE_BATCH_MAX {
            let batch: Vec<_> = self.pending.drain(..CALL_ICE_BATCH_MAX).collect();
            out.push((batch, false));
        }
        let eoc = self.end_of_candidates;
        if !self.pending.is_empty() || eoc {
            let rest = std::mem::take(&mut self.pending);
            self.end_of_candidates = false;
            out.push((rest, eoc));
        }
        out
    }

    #[cfg(test)]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }
}

/// Pending incoming call ringing locally until user Accept, Decline, remote Hangup, or 45s timeout.
pub(crate) struct IncomingCallState {
    pub(crate) seq: u64,
    pub(crate) conversation_gen: u64,
    pub(crate) call_id: [u8; CALL_ID_LENGTH],
    pub(crate) call_id_hex: String,
    pub(crate) peer: AccountId,
    pub(crate) peer_label: String,
    pub(crate) offer: CallOffer,
    /// Session `handshake_id` captured when `CallOffer` arrived so key derivation stays bound to
    /// the offer's session even if the parent chat session rotates while ringing.
    pub(crate) handshake_id: [u8; session::HANDSHAKE_ID_LENGTH],
    pub(crate) received_at_ms: u64,
    pub(crate) pending_ice: Vec<CallIceCandidate>,
    pub(crate) pending_ice_end_of_candidates: bool,
    pub(crate) pending_ice_eoc_ufrag: Option<String>,
    pub(crate) ring_timeout: Option<Timeout>,
}

/// Snapshot of an atomically staged accepted incoming call handed to async media/SDP setup.
pub(crate) struct StagedAcceptedCall {
    pub(crate) seq: u64,
    pub(crate) conversation_gen: u64,
    pub(crate) peer: AccountId,
    pub(crate) call_id: [u8; CALL_ID_LENGTH],
    pub(crate) offer: CallOffer,
    pub(crate) handshake_id: [u8; session::HANDSHAKE_ID_LENGTH],
    pub(crate) with_video: bool,
    pub(crate) initial_audio_muted: bool,
}

/// Result of attempting to atomically transition `incoming -> active` on accept tap.
pub(crate) enum AcceptIncomingOutcome {
    NoIncoming,
    Busy(IncomingCallState),
    Staged(StagedAcceptedCall),
}

/// Next action decided when an in-flight mid-call rekey attempt's 20s timer fires.
pub(crate) enum RekeyRetryAction {
    Ignore,
    Retry {
        peer: AccountId,
        call_id: [u8; CALL_ID_LENGTH],
        epoch: u32,
        ek: Box<[u8; session::call::CALL_KEM_EK_LENGTH]>,
        nonce: [u8; session::call::CALL_NONCE_LENGTH],
        attempt: u8,
    },
    Exhausted,
}

impl IncomingCallState {
    pub(crate) fn to_ui(&self) -> IncomingCallUi {
        IncomingCallUi {
            peer: self.peer,
            peer_label: self.peer_label.clone(),
            call_id_hex: self.call_id_hex.clone(),
            video: self.offer.video,
            received_at_ms: self.received_at_ms,
        }
    }
}

/// Active outgoing or accepted 1:1 E2EE call state held in memory (strictly non-persistent).
pub(crate) struct ActiveCallState {
    pub(crate) seq: u64,
    pub(crate) conversation_gen: u64,
    pub(crate) call_id: [u8; CALL_ID_LENGTH],
    pub(crate) call_id_hex: String,
    pub(crate) peer: AccountId,
    pub(crate) peer_label: String,
    pub(crate) role: CallRole,
    pub(crate) outgoing: bool,
    pub(crate) video: bool,
    pub(crate) phase: CallPhase,
    pub(crate) bridge: Option<Rc<CallBridge>>,
    pub(crate) initiator: Option<CallInitiator>,
    pub(crate) key_session: Option<CallKeySession>,
    pub(crate) control_open: bool,
    pub(crate) rekey_in_flight: bool,
    /// `true` when the in-flight rekey was triggered manually by the user ("Rekey now") so a
    /// completion toast is emitted only after `finish_rekey` + worker key installation succeed.
    pub(crate) manual_rekey_notify: bool,
    pub(crate) rekey_attempts: u8,
    pub(crate) rekey_timeout: Option<Timeout>,
    pub(crate) rekey_send_activate_timeout: Option<Timeout>,
    /// Gates outbound epoch-`N` DataChannel control frames while a peer-initiated rekey answer
    /// (`CallRekeyAnswer(N)`, encrypted under epoch `N-1`) is installing media keys and pending
    /// transmission so epoch-`N` frames can never overtake `CallRekeyAnswer(N)`.
    pub(crate) dc_send_gated: bool,
    /// Pre-encrypted epoch-`N-1` `CallRekeyAnswer(N)` frame waiting for `install_keys(N)` to
    /// finish before transmission on the ordered control DataChannel.
    pub(crate) pending_rekey_dc_frame: Option<Vec<u8>>,
    /// Outbound control signals queued while `dc_send_gated == true`, flushed in FIFO order
    /// immediately after `CallRekeyAnswer(N)` is transmitted.
    pub(crate) pending_outbound_control: VecDeque<CallSignal>,
    pub(crate) started_at_ms: Option<u64>,
    pub(crate) connected_monotonic_ms: Option<u64>,
    pub(crate) elapsed_secs: u64,
    pub(crate) sas_digits: Option<String>,
    pub(crate) epoch: u32,
    /// `true` once initial `start_local_media` acquisition has completed so device pickers and
    /// mid-call camera controls cannot race with initial track setup.
    pub(crate) media_ready: bool,
    pub(crate) audio_muted: bool,
    pub(crate) video_enabled: bool,
    pub(crate) screen_sharing: bool,
    pub(crate) screen_audio_sharing: bool,
    pub(crate) remote_audio_muted: bool,
    pub(crate) remote_video_enabled: bool,
    pub(crate) remote_screen_sharing: bool,
    pub(crate) local_speaking: bool,
    pub(crate) remote_speaking: bool,
    pub(crate) has_remote_video: bool,
    pub(crate) has_remote_screen: bool,
    pub(crate) relay_used: bool,
    pub(crate) candidate_pair_type: String,
    pub(crate) rtt_ms: Option<u32>,
    pub(crate) e2ee_encrypted_frames: u64,
    pub(crate) e2ee_decrypted_frames: u64,
    pub(crate) e2ee_dropped_frames: u64,
    pub(crate) minimized: bool,
    pub(crate) screen_share_supported: bool,
    pub(crate) pip_supported: bool,
    pub(crate) pip_active: bool,
    pub(crate) local_video_mirrored: bool,
    pub(crate) camera_facing: String,
    pub(crate) audio_playback_blocked: bool,
    pub(crate) can_set_audio_output: bool,
    pub(crate) devices: Vec<MediaDeviceInfo>,
    pub(crate) selected_audio_in: Option<String>,
    pub(crate) selected_video_in: Option<String>,
    pub(crate) selected_audio_out: Option<String>,
    pub(crate) remote_camera_element_id: Option<String>,
    pub(crate) remote_screen_element_id: Option<String>,
    pub(crate) local_camera_element_id: Option<String>,
    pub(crate) local_screen_element_id: Option<String>,
    pub(crate) remote_audio_element_id: Option<String>,
    pub(crate) using_multi_stream_attach: bool,
    pub(crate) error: Option<String>,
    pub(crate) ice_batcher: IceBatcher,
    pub(crate) ice_flush_timer: Option<Timeout>,
    pub(crate) ring_timeout: Option<Timeout>,
    pub(crate) connect_timeout: Option<Timeout>,
    pub(crate) disconnect_timeout: Option<Timeout>,
    pub(crate) pending_remote_ice: Vec<CallIceCandidate>,
    pub(crate) pending_remote_ice_end_of_candidates: bool,
    pub(crate) pending_remote_ice_eoc_ufrag: Option<String>,
    pub(crate) ice_restart_in_flight: bool,
    pub(crate) ice_restart_offer_sent: bool,
    pub(crate) ice_restart_gen: u64,
    pub(crate) ice_restart_timeout: Option<Timeout>,
    pub(crate) last_ice_restart_ms: u64,
    /// Wall-clock expiration timestamp (ms) of the ephemeral ICE/TURN credentials currently
    /// configured on `bridge`, used to refresh `/ice` before ICE restarts on long-running calls.
    pub(crate) ice_expires_at_ms: Option<u64>,
    /// Whether this call enforces `iceTransportPolicy: "relay"` fail-closed across ICE restarts.
    pub(crate) relay_only: bool,
    pub(crate) video_toggle_in_flight: bool,
    /// Generation owning an in-flight screen-share start (`Round 8f M8`), cleared immediately on
    /// priority Stop so a pending OS display picker never blocks a subsequent Share attempt.
    pub(crate) screen_share_toggle_gen: Option<u64>,
    pub(crate) offer_sent: bool,
    pub(crate) offer_delivery: OfferDeliveryState,
    pub(crate) coord: CallCoordinatorState,
}

impl ActiveCallState {
    pub(crate) fn to_ui(&self) -> ActiveCallUi {
        ActiveCallUi {
            peer: self.peer,
            peer_label: self.peer_label.clone(),
            call_id_hex: self.call_id_hex.clone(),
            video: self.video,
            phase: self.phase,
            started_at_ms: self.started_at_ms,
            elapsed_secs: self.elapsed_secs,
            sas_digits: self.sas_digits.clone(),
            epoch: self.epoch,
            rekey_in_flight: self.rekey_in_flight,
            media_ready: self.media_ready,
            audio_muted: self.audio_muted,
            ptt_active: self.coord.ptt_active,
            video_enabled: self.video_enabled,
            screen_sharing: self.screen_sharing,
            screen_share_starting: self.coord.screen_share_starting,
            screen_audio_sharing: self.screen_audio_sharing,
            remote_audio_muted: self.remote_audio_muted,
            remote_video_enabled: self.remote_video_enabled,
            remote_screen_sharing: self.remote_screen_sharing,
            local_speaking: self.local_speaking,
            remote_speaking: self.remote_speaking,
            has_remote_video: self.has_remote_video,
            has_remote_screen: self.has_remote_screen,
            relay_used: self.relay_used,
            candidate_pair_type: self.candidate_pair_type.clone(),
            rtt_ms: self.rtt_ms,
            e2ee_encrypted_frames: self.e2ee_encrypted_frames,
            e2ee_decrypted_frames: self.e2ee_decrypted_frames,
            e2ee_dropped_frames: self.e2ee_dropped_frames,
            stats_stale: self.coord.stats_stale,
            minimized: self.minimized,
            screen_share_supported: self.screen_share_supported,
            pip_supported: self.pip_supported,
            pip_active: self.pip_active,
            local_video_mirrored: self.local_video_mirrored,
            camera_facing: self.camera_facing.clone(),
            audio_playback_blocked: self.audio_playback_blocked,
            can_set_audio_output: self.can_set_audio_output,
            devices: self.devices.clone(),
            selected_audio_in: self.selected_audio_in.clone(),
            selected_video_in: self.selected_video_in.clone(),
            selected_audio_out: self.selected_audio_out.clone(),
            error: self.error.clone(),
        }
    }

    /// Best-effort synchronous hangup frame over an already-open E2EE control DataChannel before
    /// disposing the bridge (used on `pagehide`, vault lock, and chat deletion).
    fn send_sync_hangup_if_open(&mut self) {
        if !self.control_open || self.coord.prefer_mailbox_until_peer_epoch.is_some() {
            return;
        }
        let (Some(bridge), Some(ks)) = (self.bridge.as_ref(), self.key_session.as_mut()) else {
            return;
        };
        if self.dc_send_gated {
            // Flush any pending epoch-(N-1) CallRekeyAnswer first so the peer advances to epoch N
            // before decrypting this epoch-N hangup; if none is ready, avoid emitting an
            // undecryptable epoch-N frame.
            let Some(rekey_frame) = self.pending_rekey_dc_frame.take() else {
                return;
            };
            if bridge.send_control_bytes(&rekey_frame).is_err() {
                return;
            }
            self.dc_send_gated = false;
        }
        let signal = CallSignal {
            call_id: self.call_id.to_vec(),
            sent_at_ms: now(),
            payload: Some(CallPayload::Hangup(CallHangup {
                reason: CallEndReason::Normal.into(),
            })),
        };
        let encoded = Zeroizing::new(signal.to_bytes());
        if let Ok(frame) = ks.encrypt_control(&encoded) {
            let _ = bridge.send_control_bytes(&frame);
        }
    }

    pub(crate) fn set_offer_delivery(&mut self, state: OfferDeliveryState) {
        self.offer_delivery = state;
        self.offer_sent = state.is_acknowledged();
    }

    /// Effective persistent microphone mute preference (`true` if muted OR temporarily unmuted
    /// solely for an active push-to-talk hold so glare/reconnection never leaks an unmuted mic).
    pub(crate) fn effective_desired_audio_muted(&self) -> bool {
        self.audio_muted || self.coord.ptt_restore_muted
    }

    /// Unified generation-aware cleanup for ICE restart flags, watchdog, and the matching
    /// negotiation ownership token (`P2 #7`). Call ONLY when the ICE-restart SDP transaction has
    /// completed, been rolled back, or been preempted by polite glare.
    pub(crate) fn clear_ice_restart_state(&mut self) {
        self.ice_restart_in_flight = false;
        self.ice_restart_offer_sent = false;
        self.ice_restart_timeout = None;
        if let Some(neg_gen) = self.coord.ice_restart_neg_gen.take() {
            self.coord.clear_negotiation(neg_gen);
            self.prune_obsolete_queued_offers(Some(neg_gen));
        }
    }

    /// Clear ICE connectivity-recovery flags when transport returns to `Connected`/`Completed`
    /// WITHOUT abandoning an already-sent local restart SDP offer (`Round 8f H2`).
    ///
    /// Returns `Some(neg_gen)` when an outstanding local restart offer still awaits its remote
    /// answer (and has no `negotiation_timeout` armed yet) so the caller can arm the answer
    /// watchdog cleanly.
    pub(crate) fn clear_ice_restart_connectivity_state(&mut self) -> Option<u64> {
        self.ice_restart_in_flight = false;
        self.ice_restart_timeout = None;
        if !self.ice_restart_offer_sent {
            if let Some(neg_gen) = self.coord.ice_restart_neg_gen.take() {
                self.coord.clear_negotiation(neg_gen);
                self.prune_obsolete_queued_offers(Some(neg_gen));
            }
            return None;
        }
        let pending_gen = self
            .coord
            .ice_restart_neg_gen
            .filter(|&g| self.coord.negotiation_owner_gen == Some(g));
        if pending_gen.is_some() && self.coord.negotiation_timeout.is_none() {
            pending_gen
        } else {
            None
        }
    }

    /// Atomically retire responder rekey retry timers and cached retry payload (`Round 8f M4`).
    pub(crate) fn clear_responder_rekey_retry_state(&mut self) {
        self.coord.clear_responder_rekey_retry_state();
    }

    /// Prune obsolete queued outbound renegotiation offers from `pending_outbound_control`
    /// (`Round 8f M1`) on rollback, timeout, or supersession.
    pub(crate) fn prune_obsolete_queued_offers(&mut self, offer_gen: Option<u64>) {
        self.pending_outbound_control
            .retain(|sig| match &sig.payload {
                Some(CallPayload::Renegotiate(r)) if !r.is_answer => match offer_gen {
                    Some(target) => r.offer_gen != Some(target),
                    None => false,
                },
                _ => true,
            });
    }

    /// Whether a signal previously buffered in `pending_outbound_control` while `dc_send_gated`
    /// is still owned and valid to transmit (`Round 8f M1`).
    pub(crate) fn is_queued_signal_still_valid(&self, sig: &CallSignal) -> bool {
        self.coord.is_queued_signal_still_valid(sig)
    }

    /// Queue an outbound control signal while `dc_send_gated == true`, coalescing obsolete
    /// `MediaState` snapshots and superseded local renegotiation offers, and returning an explicit
    /// overflow error for indispensable controls (`P2-10` / `Round 8f M1`).
    pub(crate) fn enqueue_pending_outbound_control(
        &mut self,
        signal: CallSignal,
    ) -> Result<(), String> {
        let is_media_state = matches!(signal.payload, Some(CallPayload::MediaState(_)));
        let is_reneg_offer = matches!(
            signal.payload,
            Some(CallPayload::Renegotiate(ref r)) if !r.is_answer
        );
        if is_media_state {
            self.pending_outbound_control
                .retain(|existing| !matches!(existing.payload, Some(CallPayload::MediaState(_))));
        } else if is_reneg_offer {
            self.pending_outbound_control.retain(|existing| {
                !matches!(
                    existing.payload,
                    Some(CallPayload::Renegotiate(ref r)) if !r.is_answer
                )
            });
        }
        if self.pending_outbound_control.len() >= MAX_PENDING_OUTBOUND_CONTROL {
            if let Some(pos) = self
                .pending_outbound_control
                .iter()
                .position(|existing| matches!(existing.payload, Some(CallPayload::MediaState(_))))
            {
                let _ = self.pending_outbound_control.remove(pos);
            } else {
                return Err(
                    "Call control queue is full while key rotation is in progress; please retry."
                        .to_string(),
                );
            }
        }
        self.pending_outbound_control.push_back(signal);
        Ok(())
    }

    pub(crate) fn elapsed_secs_at(&self, now_monotonic_ms: u64) -> u64 {
        match self.connected_monotonic_ms {
            Some(since) => now_monotonic_ms.saturating_sub(since) / 1_000,
            None => self.elapsed_secs,
        }
    }

    pub(crate) fn current_elapsed_secs(&self) -> u64 {
        self.elapsed_secs_at(monotonic_now_ms())
    }
}

/// Outcome returned when taking down an active call cleanly so callers can release borrows before
/// sending signals or persisting call logs.
pub(crate) struct TornDownCall {
    pub(crate) conversation_gen: u64,
    pub(crate) call_id: [u8; CALL_ID_LENGTH],
    pub(crate) peer: AccountId,
    pub(crate) video: bool,
    pub(crate) outgoing: bool,
    pub(crate) was_connected: bool,
    pub(crate) duration_secs: Option<u64>,
    pub(crate) ended_at_ms: u64,
    #[allow(dead_code)] // Retained for legacy callers; prefer `offer_delivery`.
    pub(crate) offer_sent: bool,
    pub(crate) offer_delivery: OfferDeliveryState,
    pub(crate) glare_competing_offer: Option<GlareCompetingOffer>,
    pub(crate) bridge: Option<Rc<CallBridge>>,
}

/// Validated call signal decrypted from `mailbox.v3`, carrying the decrypting session and
/// conversation generation provenance (`P1-3`).
pub(crate) struct ReceivedMailboxCallSignal {
    pub(crate) peer: AccountId,
    pub(crate) conversation_gen: u64,
    pub(crate) signal: CallSignal,
    /// `true` when `decrypt_envelope` decrypted this signal under an archived/replaced session.
    pub(crate) earlier_session: bool,
    /// Active session `handshake_id` captured at decryption time when `!earlier_session`.
    pub(crate) handshake_id: Option<[u8; session::HANDSHAKE_ID_LENGTH]>,
}

/// Ordered inbound call-signaling item processed sequentially by
/// [`crate::engine::Engine::drain_incoming_call_signals`].
pub(crate) enum InboundCallItem {
    /// Decrypted signaling message received via `mailbox.v3`.
    MailboxSignal {
        peer: AccountId,
        conversation_gen: u64,
        signal: CallSignal,
        earlier_session: bool,
        handshake_id: Option<[u8; session::HANDSHAKE_ID_LENGTH]>,
    },
    /// Raw encrypted binary frame received over the ordered in-call `RTCDataChannel`.
    /// Decrypted inside the sequential drain pump so an epoch-`N` frame arriving right after
    /// `CallRekeyAnswer(N)` always decrypts AFTER `ks.finish_rekey(N, ...)` commits.
    ControlFrame {
        seq: u64,
        peer: AccountId,
        bytes: Vec<u8>,
    },
    /// Explicit teardown marker emitted when the active call's ordered control stream itself
    /// overflows the queue cap, preventing silent encryption-epoch desynchronization (`DR-16`).
    ControlOverflow { seq: u64, peer: AccountId },
}

impl InboundCallItem {
    pub(crate) fn peer(&self) -> &AccountId {
        match self {
            Self::MailboxSignal { peer, .. }
            | Self::ControlFrame { peer, .. }
            | Self::ControlOverflow { peer, .. } => peer,
        }
    }

    pub(crate) fn approx_bytes(&self) -> usize {
        match self {
            Self::MailboxSignal { signal, .. } => {
                use prost::Message as _;
                signal.encoded_len().max(64)
            }
            Self::ControlFrame { bytes, .. } => bytes.len().max(64),
            Self::ControlOverflow { .. } => 64,
        }
    }

    pub(crate) fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::MailboxSignal {
                signal: CallSignal {
                    payload: Some(
                        crate::content::CallPayload::Hangup(_)
                            | crate::content::CallPayload::Reject(_)
                    ),
                    ..
                },
                ..
            } | Self::ControlOverflow { .. }
        )
    }

    fn is_protected_control(&self, active: Option<&ActiveCallState>) -> bool {
        match self {
            // P2-10: Never treat old queued control frames as protected once `active` is absent.
            Self::ControlFrame { seq, peer, .. } | Self::ControlOverflow { seq, peer } => {
                active.is_some_and(|a| a.seq == *seq && a.peer == *peer)
            }
            Self::MailboxSignal { .. } => false,
        }
    }

    fn is_obsolete_control(&self, active: Option<&ActiveCallState>) -> bool {
        matches!(
            self,
            Self::ControlFrame { .. } | Self::ControlOverflow { .. }
        ) && !self.is_protected_control(active)
    }
}

/// Non-blocking outbound side effect enqueued by inbound call signal handlers so slow network
/// pushes (`CallRinging`, `CallReject(Busy/Unsupported)`) or storage writes never stall queued
/// terminal `Hangup` or active-call `ControlFrame` processing (`P2-1`).
pub(crate) enum CallSideEffect {
    SendRinging {
        vgen: u64,
        conversation_gen: u64,
        seq: u64,
        peer: AccountId,
        call_id: [u8; CALL_ID_LENGTH],
        video: bool,
    },
    SendRejectAndLog {
        vgen: u64,
        conversation_gen: u64,
        peer: AccountId,
        call_id: [u8; CALL_ID_LENGTH],
        reason: CallEndReason,
        video: bool,
        outcome: CallLogOutcome,
        at_ms: u64,
    },
    RecordLog {
        vgen: u64,
        conversation_gen: u64,
        peer: AccountId,
        video: bool,
        outgoing: bool,
        outcome: CallLogOutcome,
        duration_secs: Option<u64>,
        at_ms: u64,
    },
    /// Decoupled renegotiation SDP answer push + 1 retry (`P2 #14`), optionally followed by
    /// draining a consolidated follow-up offer strictly AFTER the answer is sent.
    SendRenegotiateAnswer {
        vgen: u64,
        conversation_gen: u64,
        seq: u64,
        peer: AccountId,
        signal: CallSignal,
        force_mailbox: bool,
        run_followup_after: bool,
    },
    /// Decoupled responder rekey mailbox fallback delivery (`P2 #14`).
    SendResponderRekeyAnswer {
        vgen: u64,
        conversation_gen: u64,
        seq: u64,
        peer: AccountId,
        epoch: u32,
        answer_payload: CallRekeyAnswer,
        signal: CallSignal,
    },
    /// Decoupled, cancellable mailbox replay of a cached responder rekey answer on duplicate peer
    /// rekey offers (`Round 8f M5`), so mailbox I/O never stalls the inbound signal drain loop.
    ReplayResponderRekeyAnswer {
        vgen: u64,
        conversation_gen: u64,
        seq: u64,
        peer: AccountId,
        epoch: u32,
        signal: CallSignal,
    },
    /// Decoupled mailbox flush of control frames queued during responder rekey gate (`P2 #14`).
    FlushQueuedControlMailbox {
        vgen: u64,
        conversation_gen: u64,
        seq: u64,
        peer: AccountId,
        signals: Vec<CallSignal>,
    },
}

/// Observable result of enqueueing a [`CallSideEffect`] (`Round 8f M3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SideEffectEnqueueResult {
    Enqueued { start_drain: bool },
    Coalesced { start_drain: bool },
    QueueFull,
}

impl CallSideEffect {
    pub(crate) fn peer(&self) -> &AccountId {
        match self {
            Self::SendRinging { peer, .. }
            | Self::SendRejectAndLog { peer, .. }
            | Self::RecordLog { peer, .. }
            | Self::SendRenegotiateAnswer { peer, .. }
            | Self::SendResponderRekeyAnswer { peer, .. }
            | Self::ReplayResponderRekeyAnswer { peer, .. }
            | Self::FlushQueuedControlMailbox { peer, .. } => peer,
        }
    }

    pub(crate) fn is_critical(&self) -> bool {
        matches!(
            self,
            Self::SendRenegotiateAnswer { .. }
                | Self::SendResponderRekeyAnswer { .. }
                | Self::ReplayResponderRekeyAnswer { .. }
                | Self::FlushQueuedControlMailbox { .. }
        )
    }
}

/// Bounded in-memory record of a recently terminated call identity (`P2-3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TerminalCallEntry {
    pub(crate) conversation_gen: u64,
    pub(crate) peer: AccountId,
    pub(crate) call_id: [u8; CALL_ID_LENGTH],
    pub(crate) recorded_at_ms: u64,
}

#[derive(Default)]
pub(crate) struct CallManagerInner {
    pub(crate) next_seq: u64,
    pub(crate) active: Option<ActiveCallState>,
    pub(crate) incoming: Option<IncomingCallState>,
    pub(crate) signal_queue: VecDeque<InboundCallItem>,
    pub(crate) signal_queue_bytes: usize,
    pub(crate) draining_signals: bool,
    /// Bounded queue of non-blocking outbound side effects drained independently of
    /// `signal_queue` so slow `Ringing`/`Busy` pushes never block queued `Hangup` or active
    /// control frames (`P2-1`).
    pub(crate) side_effect_queue: VecDeque<CallSideEffect>,
    pub(crate) draining_side_effects: bool,
    /// Bounded, expiring cache of recently terminated call IDs so delayed duplicate offers or
    /// pre-offer hangups cannot re-ring or emit duplicate missed-call logs (`P2-3`).
    pub(crate) recent_terminal_calls: VecDeque<TerminalCallEntry>,
    /// Bridges whose media/worker/UI are already stopped while briefly flushing a queued
    /// `CallHangup` over `RTCDataChannel` before final `dispose()`, tagged by peer so
    /// [`CallManager::teardown_peer`] never disposes an unrelated peer's draining bridge.
    pub(crate) draining_bridges: Vec<(AccountId, Rc<CallBridge>)>,
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(crate) last_glare_staged: Option<StagedAcceptedCall>,
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(crate) defer_side_effects_in_tests: bool,
}

impl CallManagerInner {
    pub(crate) fn alloc_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        self.next_seq
    }

    fn prune_expired_terminal_calls(&mut self, now_ms: u64) {
        while let Some(front) = self.recent_terminal_calls.front() {
            if now_ms.saturating_sub(front.recorded_at_ms) > TERMINAL_CALL_CACHE_TTL_MS {
                self.recent_terminal_calls.pop_front();
            } else {
                break;
            }
        }
    }

    pub(crate) fn record_terminal_call(
        &mut self,
        conversation_gen: u64,
        peer: AccountId,
        call_id: [u8; CALL_ID_LENGTH],
        now_ms: u64,
    ) {
        self.prune_expired_terminal_calls(now_ms);
        self.recent_terminal_calls.retain(|e| {
            !(e.conversation_gen == conversation_gen && e.peer == peer && e.call_id == call_id)
        });
        while self.recent_terminal_calls.len() >= MAX_TERMINAL_CALL_CACHE {
            self.recent_terminal_calls.pop_front();
        }
        self.recent_terminal_calls.push_back(TerminalCallEntry {
            conversation_gen,
            peer,
            call_id,
            recorded_at_ms: now_ms,
        });
    }

    pub(crate) fn is_recent_terminal_call(
        &mut self,
        conversation_gen: u64,
        peer: AccountId,
        call_id: [u8; CALL_ID_LENGTH],
        now_ms: u64,
    ) -> bool {
        self.prune_expired_terminal_calls(now_ms);
        self.recent_terminal_calls.iter().any(|e| {
            e.conversation_gen == conversation_gen && e.peer == peer && e.call_id == call_id
        })
    }

    pub(crate) fn prune_control_frames_for_seq(&mut self, seq: u64) {
        let before = self.signal_queue.len();
        self.signal_queue.retain(|item| {
            !matches!(
                item,
                InboundCallItem::ControlFrame { seq: eseq, .. }
                    | InboundCallItem::ControlOverflow { seq: eseq, .. }
                    if *eseq == seq
            )
        });
        if self.signal_queue.len() != before {
            self.signal_queue_bytes = self
                .signal_queue
                .iter()
                .map(InboundCallItem::approx_bytes)
                .sum();
        }
    }
}

/// Interior-mutable runtime manager for 1:1 E2EE calls owned by [`crate::engine::Engine`].
#[derive(Default)]
pub struct CallManager {
    pub(crate) inner: RefCell<CallManagerInner>,
}

impl CallManager {
    /// Whether any call is currently outgoing, ringing (incoming), connecting, connected, or
    /// reconnecting.
    pub fn has_active_or_ringing(&self) -> bool {
        let state = self.inner.borrow();
        state.active.is_some() || state.incoming.is_some()
    }

    /// Whether `seq` still matches the active call's sequence number.
    pub(crate) fn is_active_seq(&self, seq: u64) -> bool {
        self.inner
            .borrow()
            .active
            .as_ref()
            .is_some_and(|a| a.seq == seq)
    }

    /// Whether `seq` still matches the incoming call's sequence number.
    pub(crate) fn is_incoming_seq(&self, seq: u64) -> bool {
        self.inner
            .borrow()
            .incoming
            .as_ref()
            .is_some_and(|i| i.seq == seq)
    }

    fn remove_queued_at(state: &mut CallManagerInner, pos: usize) {
        if let Some(removed) = state.signal_queue.remove(pos) {
            state.signal_queue_bytes = state
                .signal_queue_bytes
                .saturating_sub(removed.approx_bytes());
        }
    }

    fn push_bounded_signal(state: &mut CallManagerInner, item: InboundCallItem) {
        let active_peer = state.active.as_ref().map(|a| a.peer);
        let active_seq = state.active.as_ref().map(|a| a.seq);
        let incoming_peer = state.incoming.as_ref().map(|i| i.peer);

        // Drop control frames belonging to an already-replaced/ended call immediately.
        if let InboundCallItem::ControlFrame { seq, peer, .. } = &item {
            if let (Some(aseq), Some(apeer)) = (active_seq, active_peer)
                && (*seq != aseq || *peer != apeer)
            {
                return;
            }
            // If this call already recorded an explicit control-stream overflow, ignore further
            // ordered frames until teardown executes.
            if state.signal_queue.iter().any(|existing| {
                matches!(
                    existing,
                    InboundCallItem::ControlOverflow { seq: eseq, peer: epeer }
                        if *eseq == *seq && *epeer == *peer
                )
            }) {
                return;
            }
        }

        let item_bytes = item.approx_bytes();
        let is_control = matches!(item, InboundCallItem::ControlFrame { .. });
        let is_terminal = item.is_terminal();

        // P2-10: Account for mailbox occupancy independently of protected active-call control
        // frames while enforcing the overall queue limits, so 224 protected DataChannel frames can
        // NEVER block a matching mailbox Hangup when physical queue capacity remains.
        let mailbox_max_slots =
            MAX_INBOUND_CALL_SIGNALS.saturating_sub(RESERVED_ACTIVE_CONTROL_SLOTS);
        let mailbox_max_bytes =
            MAX_INBOUND_CALL_SIGNAL_BYTES.saturating_sub(RESERVED_ACTIVE_CONTROL_BYTES);
        let exceeds_limits = |state: &CallManagerInner| -> bool {
            let total_exceeded = state.signal_queue.len() >= MAX_INBOUND_CALL_SIGNALS
                || state.signal_queue_bytes.saturating_add(item_bytes)
                    > MAX_INBOUND_CALL_SIGNAL_BYTES;
            if is_control || state.active.is_none() {
                return total_exceeded;
            }
            if is_terminal {
                // Terminal mailbox signals (Hangup/Reject) may use any remaining non-full physical
                // capacity even when protected controls occupy >224 slots.
                return total_exceeded;
            }
            let (mut mailbox_slots, mut mailbox_bytes) = (0usize, 0usize);
            for existing in &state.signal_queue {
                if matches!(existing, InboundCallItem::MailboxSignal { .. }) {
                    mailbox_slots += 1;
                    mailbox_bytes = mailbox_bytes.saturating_add(existing.approx_bytes());
                }
            }
            total_exceeded
                || mailbox_slots >= mailbox_max_slots
                || mailbox_bytes.saturating_add(item_bytes) > mailbox_max_bytes
        };

        let mut overflowed_control: Option<(u64, AccountId)> = None;
        let single_item_cap = if !is_control && !is_terminal && state.active.is_some() {
            mailbox_max_bytes
        } else {
            MAX_INBOUND_CALL_SIGNAL_BYTES
        };
        if item_bytes > single_item_cap {
            if let InboundCallItem::ControlFrame { seq, peer, .. } = item {
                overflowed_control = Some((seq, peer));
            } else {
                return;
            }
        } else {
            while exceeds_limits(state) {
                let active = state.active.as_ref();
                let is_unrelated_mailbox = |existing: &InboundCallItem| -> bool {
                    matches!(existing, InboundCallItem::MailboxSignal { .. })
                        && !existing.is_terminal()
                        && Some(*existing.peer()) != active_peer
                        && Some(*existing.peer()) != incoming_peer
                };
                // Eviction priority:
                // 1. Obsolete control frames from ended calls.
                // 2. Non-terminal mailbox signals from unrelated peers.
                // 3. Any non-terminal mailbox signal.
                // 4. For active control frames or terminal mailbox signals, any non-protected
                //    mailbox signal (never evicting active-call ordered control frames).
                let drop_pos = state
                    .signal_queue
                    .iter()
                    .position(|existing| existing.is_obsolete_control(active))
                    .or_else(|| state.signal_queue.iter().position(is_unrelated_mailbox))
                    .or_else(|| {
                        state.signal_queue.iter().position(|existing| {
                            matches!(existing, InboundCallItem::MailboxSignal { .. })
                                && !existing.is_terminal()
                        })
                    })
                    .or_else(|| {
                        (is_control || is_terminal).then(|| {
                            state.signal_queue.iter().position(|existing| {
                                matches!(existing, InboundCallItem::MailboxSignal { .. })
                            })
                        })?
                    });
                match drop_pos {
                    Some(pos) => Self::remove_queued_at(state, pos),
                    None => {
                        if let InboundCallItem::ControlFrame { seq, peer, .. } = item {
                            overflowed_control = Some((seq, peer));
                            break;
                        }
                        return;
                    }
                }
            }
            if overflowed_control.is_none() {
                state.signal_queue_bytes = state.signal_queue_bytes.saturating_add(item_bytes);
                state.signal_queue.push_back(item);
                return;
            }
        }

        if let Some((seq, peer)) = overflowed_control {
            // Ordered active-call control stream overflowed despite evicting all non-control
            // signaling: drop queued frames for this call and enqueue an explicit teardown marker
            // so the call ends cleanly instead of silently desyncing its encryption epoch.
            state.signal_queue.retain(|existing| {
                !matches!(
                    existing,
                    InboundCallItem::ControlFrame { seq: eseq, peer: epeer, .. }
                        if *eseq == seq && *epeer == peer
                )
            });
            state.signal_queue_bytes = state
                .signal_queue
                .iter()
                .map(InboundCallItem::approx_bytes)
                .sum();
            let marker = InboundCallItem::ControlOverflow { seq, peer };
            state.signal_queue_bytes = state
                .signal_queue_bytes
                .saturating_add(marker.approx_bytes());
            state.signal_queue.push_back(marker);
        }
    }

    /// Enqueue incoming `mailbox.v3` signaling messages (with decrypting session provenance) into
    /// the ordered FIFO queue; returns `true` if the caller should start the single-flight drain
    /// pump.
    pub(crate) fn enqueue_mailbox_signals(&self, signals: Vec<ReceivedMailboxCallSignal>) -> bool {
        if signals.is_empty() {
            return false;
        }
        let mut state = self.inner.borrow_mut();
        for received in signals {
            Self::push_bounded_signal(
                &mut state,
                InboundCallItem::MailboxSignal {
                    peer: received.peer,
                    conversation_gen: received.conversation_gen,
                    signal: received.signal,
                    earlier_session: received.earlier_session,
                    handshake_id: received.handshake_id,
                },
            );
        }
        if state.signal_queue.is_empty() || state.draining_signals {
            false
        } else {
            state.draining_signals = true;
            true
        }
    }

    /// Enqueue a raw encrypted binary frame received over the ordered in-call `RTCDataChannel`
    /// into the same FIFO queue so decryption runs strictly sequentially inside the drain pump.
    /// Returns `true` if the caller should start the single-flight drain pump.
    pub(crate) fn enqueue_control_frame(&self, seq: u64, peer: AccountId, bytes: Vec<u8>) -> bool {
        if bytes.is_empty() {
            return false;
        }
        let mut state = self.inner.borrow_mut();
        Self::push_bounded_signal(
            &mut state,
            InboundCallItem::ControlFrame { seq, peer, bytes },
        );
        if state.signal_queue.is_empty() || state.draining_signals {
            false
        } else {
            state.draining_signals = true;
            true
        }
    }

    pub(crate) fn pop_inbound(&self) -> Option<InboundCallItem> {
        let mut state = self.inner.borrow_mut();
        let item = state.signal_queue.pop_front()?;
        state.signal_queue_bytes = state.signal_queue_bytes.saturating_sub(item.approx_bytes());
        Some(item)
    }

    pub(crate) fn finish_draining_signals(&self) {
        self.inner.borrow_mut().draining_signals = false;
    }

    /// Enqueue a non-blocking outbound call side effect with reserved capacity for critical
    /// rekey/negotiation delivery, duplicate coalescing, and observable saturation (`P2-1` /
    /// `Round 8f M3` / `Round 8f M5`).
    pub(crate) fn enqueue_side_effect(&self, effect: CallSideEffect) -> SideEffectEnqueueResult {
        let mut state = self.inner.borrow_mut();

        // Coalesce duplicate responder rekey delivery/replay entries for the same `(seq, epoch)`
        // AND duplicate SDP renegotiation answers for the same `(seq, offer_gen)` (`Round 8f P2-11`).
        let coalesced_idx = match &effect {
            CallSideEffect::SendResponderRekeyAnswer { seq, epoch, .. } => {
                state.side_effect_queue.iter().position(|existing| {
                    matches!(
                        existing,
                        CallSideEffect::SendResponderRekeyAnswer {
                            seq: eseq,
                            epoch: eepoch,
                            ..
                        } if *eseq == *seq && *eepoch == *epoch
                    )
                })
            }
            CallSideEffect::ReplayResponderRekeyAnswer { seq, epoch, .. } => {
                state.side_effect_queue.iter().position(|existing| {
                    matches!(
                        existing,
                        CallSideEffect::ReplayResponderRekeyAnswer {
                            seq: eseq,
                            epoch: eepoch,
                            ..
                        } | CallSideEffect::SendResponderRekeyAnswer {
                            seq: eseq,
                            epoch: eepoch,
                            ..
                        } if *eseq == *seq && *eepoch == *epoch
                    )
                })
            }
            CallSideEffect::SendRenegotiateAnswer { seq, signal, .. } => {
                let target_gen = match &signal.payload {
                    Some(CallPayload::Renegotiate(r)) => r.offer_gen,
                    _ => None,
                };
                state.side_effect_queue.iter().position(|existing| {
                    matches!(
                        existing,
                        CallSideEffect::SendRenegotiateAnswer {
                            seq: eseq,
                            signal: esig,
                            ..
                        } if *eseq == *seq
                            && match &esig.payload {
                                Some(CallPayload::Renegotiate(r)) => r.offer_gen == target_gen,
                                _ => false,
                            }
                    )
                })
            }
            _ => None,
        };
        if let Some(idx) = coalesced_idx {
            // Keep `SendResponderRekeyAnswer` (which carries retry payload) if already queued
            // when a duplicate `ReplayResponderRekeyAnswer` arrives, and preserve `force_mailbox`
            // / `run_followup_after` flags when coalescing duplicate `SendRenegotiateAnswer`.
            match (&mut state.side_effect_queue[idx], effect) {
                (
                    CallSideEffect::SendRenegotiateAnswer {
                        vgen: dst_vgen,
                        conversation_gen: dst_cgen,
                        seq: dst_seq,
                        peer: dst_peer,
                        signal: dst_signal,
                        force_mailbox: prev_mb,
                        run_followup_after: prev_follow,
                    },
                    CallSideEffect::SendRenegotiateAnswer {
                        vgen,
                        conversation_gen,
                        seq,
                        peer,
                        signal,
                        force_mailbox,
                        run_followup_after,
                    },
                ) => {
                    *dst_vgen = vgen;
                    *dst_cgen = conversation_gen;
                    *dst_seq = seq;
                    *dst_peer = peer;
                    *dst_signal = signal;
                    *prev_mb |= force_mailbox;
                    *prev_follow |= run_followup_after;
                }
                (
                    CallSideEffect::SendResponderRekeyAnswer { .. },
                    CallSideEffect::ReplayResponderRekeyAnswer { .. },
                ) => {}
                (slot, next) => {
                    *slot = next;
                }
            }
            let start_drain = if state.draining_side_effects {
                false
            } else {
                state.draining_side_effects = true;
                true
            };
            return SideEffectEnqueueResult::Coalesced { start_drain };
        }

        let is_critical = effect.is_critical();
        let non_critical_cap = MAX_CALL_SIDE_EFFECTS.saturating_sub(RESERVED_CRITICAL_SIDE_EFFECTS);
        if !is_critical {
            let non_critical_count = state
                .side_effect_queue
                .iter()
                .filter(|e| !e.is_critical())
                .count();
            if non_critical_count >= non_critical_cap
                || state.side_effect_queue.len() >= MAX_CALL_SIDE_EFFECTS
            {
                if let Some(pos) = state
                    .side_effect_queue
                    .iter()
                    .position(|e| matches!(e, CallSideEffect::SendRinging { .. }))
                {
                    let _ = state.side_effect_queue.remove(pos);
                } else if let Some(pos) = state
                    .side_effect_queue
                    .iter()
                    .position(|e| !e.is_critical())
                {
                    let _ = state.side_effect_queue.remove(pos);
                } else {
                    return SideEffectEnqueueResult::QueueFull;
                }
            }
        } else if state.side_effect_queue.len() >= MAX_CALL_SIDE_EFFECTS {
            if let Some(pos) = state
                .side_effect_queue
                .iter()
                .position(|e| matches!(e, CallSideEffect::SendRinging { .. }))
            {
                let _ = state.side_effect_queue.remove(pos);
            } else if let Some(pos) = state
                .side_effect_queue
                .iter()
                .position(|e| !e.is_critical())
            {
                let _ = state.side_effect_queue.remove(pos);
            } else {
                return SideEffectEnqueueResult::QueueFull;
            }
        }

        state.side_effect_queue.push_back(effect);
        let start_drain = if state.draining_side_effects {
            false
        } else {
            state.draining_side_effects = true;
            true
        };
        SideEffectEnqueueResult::Enqueued { start_drain }
    }

    pub(crate) fn pop_side_effect(&self) -> Option<CallSideEffect> {
        self.inner.borrow_mut().side_effect_queue.pop_front()
    }

    pub(crate) fn finish_draining_side_effects(&self) {
        self.inner.borrow_mut().draining_side_effects = false;
    }

    /// Atomically transition a staged `IncomingCallState` into `ActiveCallState` (`Connecting`)
    /// inside a single borrow before any async `await` runs (shared by `accept_call` and glare
    /// auto-accept).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stage_accepted_active_state(
        state: &mut CallManagerInner,
        mut incoming: IncomingCallState,
        with_video: bool,
        initial_audio_muted: bool,
        screen_share_supported: bool,
        can_set_audio_output: bool,
        pip_supported: bool,
        make_connect_timeout: impl FnOnce(u64) -> Timeout,
    ) -> StagedAcceptedCall {
        incoming.ring_timeout = None;
        let peer = incoming.peer;
        let conversation_gen = incoming.conversation_gen;
        let call_id = incoming.call_id;
        let offer_video = incoming.offer.video;
        // SDP answers cannot add a new `m=video` section to an audio-only offer; the callee can
        // enable video right after connecting via `toggle_call_video()` (which renegotiates).
        let with_video = with_video && offer_video;
        let seq = state.alloc_seq();
        let connect_timeout = make_connect_timeout(seq);
        state.active = Some(ActiveCallState {
            seq,
            conversation_gen,
            call_id,
            call_id_hex: call_id_hex(&call_id),
            peer,
            peer_label: incoming.peer_label,
            role: CallRole::Responder,
            outgoing: false,
            video: with_video || offer_video,
            phase: CallPhase::Connecting,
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
            audio_muted: initial_audio_muted,
            video_enabled: with_video,
            screen_sharing: false,
            screen_audio_sharing: false,
            remote_audio_muted: false,
            remote_video_enabled: offer_video,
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
            screen_share_supported,
            pip_supported,
            pip_active: false,
            local_video_mirrored: true,
            camera_facing: "user".to_string(),
            audio_playback_blocked: false,
            can_set_audio_output,
            devices: Vec::new(),
            selected_audio_in: None,
            selected_video_in: None,
            selected_audio_out: None,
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
            connect_timeout: Some(connect_timeout),
            disconnect_timeout: None,
            pending_remote_ice: std::mem::take(&mut incoming.pending_ice),
            pending_remote_ice_end_of_candidates: incoming.pending_ice_end_of_candidates,
            pending_remote_ice_eoc_ufrag: incoming.pending_ice_eoc_ufrag,
            ice_restart_in_flight: false,
            ice_restart_offer_sent: false,
            ice_restart_gen: 0,
            ice_restart_timeout: None,
            last_ice_restart_ms: 0,
            ice_expires_at_ms: None,
            relay_only: false,
            video_toggle_in_flight: false,
            screen_share_toggle_gen: None,
            offer_sent: false,
            offer_delivery: OfferDeliveryState::NotStarted,
            coord: CallCoordinatorState::default(),
        });
        StagedAcceptedCall {
            seq,
            conversation_gen,
            peer,
            call_id,
            offer: incoming.offer,
            handshake_id: incoming.handshake_id,
            with_video,
            initial_audio_muted,
        }
    }

    /// Atomically move `state.incoming` into `state.active` (`CallPhase::Connecting`) inside one
    /// borrow BEFORE any async `await`, preventing a concurrent caller `Hangup` from missing both
    /// slots and preventing a 2nd peer's `CallOffer` from ringing alongside the accepted call.
    pub(crate) fn accept_incoming_atomically(
        &self,
        with_video: bool,
        initial_audio_muted: bool,
        screen_share_supported: bool,
        can_set_audio_output: bool,
        pip_supported: bool,
        make_connect_timeout: impl FnOnce(u64) -> Timeout,
    ) -> AcceptIncomingOutcome {
        let mut state = self.inner.borrow_mut();
        let Some(incoming) = state.incoming.take() else {
            return AcceptIncomingOutcome::NoIncoming;
        };
        if state.active.is_some() {
            return AcceptIncomingOutcome::Busy(incoming);
        }
        AcceptIncomingOutcome::Staged(Self::stage_accepted_active_state(
            &mut state,
            incoming,
            with_video,
            initial_audio_muted,
            screen_share_supported,
            can_set_audio_output,
            pip_supported,
            make_connect_timeout,
        ))
    }

    /// Advance an in-flight mid-call rekey attempt when its 20s timeout fires WITHOUT calling
    /// `ks.cancel_rekey()`: retains the ephemeral `KemSeed` so the exact same `CallRekeyOffer`
    /// can be retransmitted up to [`CALL_REKEY_MAX_ATTEMPTS`] times and any late
    /// `CallRekeyAnswer(N)` still finishes cleanly. Returns [`RekeyRetryAction::Exhausted`] once
    /// all attempts have timed out so the caller fails closed.
    pub(crate) fn advance_rekey_retry(
        &self,
        seq: u64,
        target_epoch: u32,
        make_next_timeout: impl FnOnce() -> Timeout,
    ) -> RekeyRetryAction {
        let mut state = self.inner.borrow_mut();
        let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) else {
            return RekeyRetryAction::Ignore;
        };
        if !active.rekey_in_flight {
            return RekeyRetryAction::Ignore;
        }
        let Some((pending_epoch, ek, nonce)) = active
            .key_session
            .as_ref()
            .and_then(CallKeySession::pending_rekey_offer)
        else {
            return RekeyRetryAction::Ignore;
        };
        if pending_epoch != target_epoch {
            return RekeyRetryAction::Ignore;
        }
        if active.rekey_attempts < CALL_REKEY_MAX_ATTEMPTS {
            active.rekey_attempts = active.rekey_attempts.saturating_add(1);
            active.rekey_timeout = Some(make_next_timeout());
            RekeyRetryAction::Retry {
                peer: active.peer,
                call_id: active.call_id,
                epoch: target_epoch,
                ek: Box::new(ek),
                nonce,
                attempt: active.rekey_attempts,
            }
        } else {
            active.rekey_timeout = None;
            RekeyRetryAction::Exhausted
        }
    }

    /// Mark initial local media acquisition complete on active call `seq`, optionally replacing
    /// its `Connecting` watchdog with a fresh timer once mic/camera permission prompts resolve.
    pub(crate) fn mark_media_ready(
        &self,
        seq: u64,
        refreshed_connect_timeout: Option<Timeout>,
        ui: &Ui,
    ) -> bool {
        let snap = {
            let mut state = self.inner.borrow_mut();
            let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) else {
                return false;
            };
            active.media_ready = true;
            if let Some(timer) = refreshed_connect_timeout
                && active.phase == CallPhase::Connecting
                && active.started_at_ms.is_none()
            {
                active.connect_timeout = Some(timer);
            }
            Some(active.to_ui())
        };
        let _ = ui.call.try_set(snap);
        true
    }

    /// Snapshot and publish `ui.call` without holding any `RefCell` borrow across the signal write.
    pub(crate) fn sync_active_ui(&self, ui: &Ui) {
        let snap = self
            .inner
            .borrow()
            .active
            .as_ref()
            .map(ActiveCallState::to_ui);
        let _ = ui.call.try_set(snap);
    }

    /// Snapshot and publish `ui.incoming_call` without holding any `RefCell` borrow across the
    /// signal write.
    pub(crate) fn sync_incoming_ui(&self, ui: &Ui) {
        let snap = self
            .inner
            .borrow()
            .incoming
            .as_ref()
            .map(IncomingCallState::to_ui);
        let _ = ui.incoming_call.try_set(snap);
    }

    /// Advance `elapsed_secs` from `now_monotonic_ms` independently of telemetry RPCs so stalled
    /// or failing `getStats()` calls never freeze the displayed call duration (`P2.5`).
    pub(crate) fn refresh_elapsed_secs_at(&self, seq: u64, now_monotonic_ms: u64, ui: &Ui) {
        let snap = {
            let mut state = self.inner.borrow_mut();
            let Some(active) = state.active.as_mut() else {
                return;
            };
            if active.seq != seq {
                return;
            }
            let next_elapsed = active.elapsed_secs_at(now_monotonic_ms);
            if next_elapsed == active.elapsed_secs {
                return;
            }
            active.elapsed_secs = next_elapsed;
            Some(active.to_ui())
        };
        let _ = ui.call.try_set(snap);
    }

    pub(crate) fn refresh_elapsed_secs(&self, seq: u64, ui: &Ui) {
        self.refresh_elapsed_secs_at(seq, monotonic_now_ms(), ui);
    }

    /// Update confirmed audio output selection when deferred `setSinkId()` succeeds (`P1.3`).
    pub(crate) fn apply_audio_output_confirmed(
        &self,
        seq: u64,
        device_id: Option<String>,
        ui: &Ui,
    ) -> bool {
        let snap = {
            let mut state = self.inner.borrow_mut();
            let Some(active) = state.active.as_mut() else {
                return false;
            };
            if active.seq != seq || !active.can_set_audio_output {
                return false;
            }
            if active.selected_audio_out == device_id {
                return false;
            }
            active.selected_audio_out = device_id;
            Some(active.to_ui())
        };
        let _ = ui.call.try_set(snap);
        true
    }

    /// Mark live call telemetry as stale when a periodic stats poll fails or times out (`P2.5`).
    pub(crate) fn mark_stats_stale(&self, seq: u64, ui: &Ui) {
        let snap = {
            let mut state = self.inner.borrow_mut();
            let Some(active) = state.active.as_mut() else {
                return;
            };
            if active.seq != seq || active.coord.stats_stale {
                return;
            }
            active.coord.stats_stale = true;
            Some(active.to_ui())
        };
        let _ = ui.call.try_set(snap);
    }

    /// Update active call stats snapshot and elapsed seconds without holding borrows across UI writes.
    pub(crate) fn apply_stats(&self, seq: u64, stats: CallStats, ui: &Ui) {
        let snap = {
            let mut state = self.inner.borrow_mut();
            let Some(active) = state.active.as_mut() else {
                return;
            };
            if active.seq != seq {
                return;
            }
            active.elapsed_secs = active.current_elapsed_secs();
            active.coord.stats_stale = false;
            let pair = stats.candidate_pair_type.unwrap_or_default();
            active.relay_used = pair.contains("relay");
            active.candidate_pair_type = pair;
            active.rtt_ms = stats
                .round_trip_time_ms
                .map(|ms| (ms.round().max(0.0) as u64).min(u64::from(u32::MAX)) as u32);
            active.e2ee_encrypted_frames = stats.encrypted_frames;
            active.e2ee_decrypted_frames = stats.decrypted_frames;
            active.e2ee_dropped_frames = stats.dropped_frames;
            Some(active.to_ui())
        };
        let _ = ui.call.try_set(snap);
    }

    /// Apply periodic speaking-level updates, updating `Ui` only when speaking flags change.
    pub(crate) fn apply_speaking_levels(&self, seq: u64, levels: SpeakingLevels, ui: &Ui) {
        let snap = {
            let mut state = self.inner.borrow_mut();
            let Some(active) = state.active.as_mut() else {
                return;
            };
            if active.seq != seq {
                return;
            }
            if active.local_speaking == levels.local_speaking
                && active.remote_speaking == levels.remote_speaking
            {
                return;
            }
            active.local_speaking = levels.local_speaking;
            active.remote_speaking = levels.remote_speaking;
            Some(active.to_ui())
        };
        let _ = ui.call.try_set(snap);
    }

    /// Apply remote media track availability changes.
    pub(crate) fn apply_remote_track(&self, seq: u64, media: RemoteMediaState, ui: &Ui) {
        let snap = {
            let mut state = self.inner.borrow_mut();
            let Some(active) = state.active.as_mut() else {
                return;
            };
            if active.seq != seq {
                return;
            }
            if active.has_remote_video == media.has_video
                && active.has_remote_screen == media.has_screen
            {
                return;
            }
            active.has_remote_video = media.has_video;
            active.has_remote_screen = media.has_screen;
            Some(active.to_ui())
        };
        let _ = ui.call.try_set(snap);
    }

    /// Clear `screen_audio_sharing` when the browser stops a captured tab/system audio track
    /// independently of screen video.
    pub(crate) fn apply_screen_audio_ended(&self, seq: u64, ui: &Ui) {
        let snap = {
            let mut state = self.inner.borrow_mut();
            let Some(active) = state.active.as_mut() else {
                return;
            };
            if active.seq != seq || !active.screen_audio_sharing {
                return;
            }
            active.screen_audio_sharing = false;
            Some(active.to_ui())
        };
        let _ = ui.call.try_set(snap);
    }

    /// Update active camera metadata (`camera_facing`, `local_video_mirrored`, and
    /// `selected_video_in`) and publish the updated `ActiveCallUi`.
    pub(crate) fn apply_camera_info(
        &self,
        seq: u64,
        info: &CameraInfo,
        fallback_device_id: Option<String>,
        ui: &Ui,
    ) {
        let snap = {
            let mut state = self.inner.borrow_mut();
            let Some(active) = state.active.as_mut() else {
                return;
            };
            if active.seq != seq {
                return;
            }
            active.camera_facing = info.facing_mode.clone();
            active.local_video_mirrored = info.mirrored;
            if let Some(dev_id) = info.device_id.clone().or(fallback_device_id) {
                active.selected_video_in = Some(dev_id);
            }
            Some(active.to_ui())
        };
        let _ = ui.call.try_set(snap);
    }

    /// Update `audio_playback_blocked` (Safari/iOS autoplay restriction) and publish `Ui` only on
    /// change.
    pub(crate) fn apply_autoplay_blocked(&self, seq: u64, blocked: bool, ui: &Ui) {
        let snap = {
            let mut state = self.inner.borrow_mut();
            let Some(active) = state.active.as_mut() else {
                return;
            };
            if active.seq != seq || active.audio_playback_blocked == blocked {
                return;
            }
            active.audio_playback_blocked = blocked;
            Some(active.to_ui())
        };
        let _ = ui.call.try_set(snap);
    }

    /// Update `pip_active` (browser Picture-in-Picture active state) and publish `Ui` only on
    /// change.
    pub(crate) fn apply_pip_state(&self, seq: u64, pip_active: bool, ui: &Ui) {
        let snap = {
            let mut state = self.inner.borrow_mut();
            let Some(active) = state.active.as_mut() else {
                return;
            };
            if active.seq != seq || active.pip_active == pip_active {
                return;
            }
            active.pip_active = pip_active;
            Some(active.to_ui())
        };
        let _ = ui.call.try_set(snap);
    }

    /// Handle unexpected OS termination of the local microphone track, marking the active call
    /// muted in UI state and returning peer media-state context if state changed (`P2 #7`).
    pub(crate) fn apply_local_audio_ended(
        &self,
        seq: u64,
        ui: &Ui,
    ) -> Option<(AccountId, [u8; CALL_ID_LENGTH], bool, bool)> {
        let (snap, media_info) = {
            let mut state = self.inner.borrow_mut();
            let active = state.active.as_mut()?;
            if active.seq != seq {
                return None;
            }
            let changed = !active.audio_muted || active.coord.ptt_active;
            active.audio_muted = true;
            active.coord.ptt_active = false;
            active.coord.ptt_restore_muted = false;
            active.selected_audio_in = None;
            active.local_speaking = false;
            let info = (
                active.peer,
                active.call_id,
                active.video_enabled,
                active.screen_sharing,
            );
            (Some(active.to_ui()), changed.then_some(info))
        };
        let _ = ui.call.try_set(snap);
        media_info
    }

    /// Handle unexpected OS termination of the local camera track (e.g. mobile backgrounding),
    /// clearing `video_enabled` and returning peer media-state context if state changed.
    pub(crate) fn apply_local_video_ended(
        &self,
        seq: u64,
        ui: &Ui,
    ) -> Option<(AccountId, [u8; CALL_ID_LENGTH], bool, bool)> {
        let (snap, media_info) = {
            let mut state = self.inner.borrow_mut();
            let active = state.active.as_mut()?;
            if active.seq != seq || !active.video_enabled {
                return None;
            }
            active.video_enabled = false;
            let info = (
                active.peer,
                active.call_id,
                active.audio_muted,
                active.screen_sharing,
            );
            (Some(active.to_ui()), info)
        };
        let _ = ui.call.try_set(snap);
        Some(media_info)
    }

    /// Take down the active call (if `expected_seq` is `None` or matches), disposing its bridge
    /// synchronously after releasing the `RefCell` borrow.
    pub(crate) fn take_active(&self, expected_seq: Option<u64>, ui: &Ui) -> Option<TornDownCall> {
        self.take_active_with_options(expected_seq, false, ui)
    }

    /// Take down the active call (if `expected_seq` is `None` or matches).
    ///
    /// When `defer_bridge_dispose` is `true`, media tracks, analysers, callbacks, ringtones, and
    /// encryption worker keys are stopped synchronously while the bridge's `RTCDataChannel` and
    /// `RTCPeerConnection` stay tracked in `draining_bridges` for a short bounded `CallHangup`
    /// flush before [`Self::finish_draining_bridge`] calls `dispose()`.
    pub(crate) fn take_active_with_options(
        &self,
        expected_seq: Option<u64>,
        defer_bridge_dispose: bool,
        ui: &Ui,
    ) -> Option<TornDownCall> {
        let (taken, stop_global_ringtones) = {
            let mut state = self.inner.borrow_mut();
            let matches = state
                .active
                .as_ref()
                .is_some_and(|a| expected_seq.is_none_or(|seq| a.seq == seq));
            if !matches {
                return None;
            }
            let taken = state.active.take().map(|mut active| {
                // P1-2 / P3-3: Fire per-call cancellation synchronously on teardown so suspended
                // setup futures and 5-minute background sleeps unwind immediately.
                active.coord.cancel.cancel();
                active.ring_timeout = None;
                active.connect_timeout = None;
                active.ice_flush_timer = None;
                active.disconnect_timeout = None;
                active.rekey_timeout = None;
                active.rekey_send_activate_timeout = None;
                active.ice_restart_timeout = None;
                active.coord.negotiation_timeout = None;
                active.coord.ice_restart_neg_gen = None;
                active.coord.screen_share_starting = false;
                active.coord.responder_rekey_pending_delivery_epoch = None;
                active.coord.responder_rekey_retry_timeout = None;
                active.coord.responder_rekey_retry_answer = None;
                active.coord.outbound_ice_queue.clear();
                active.coord.outbound_ice_draining = false;
                active.dc_send_gated = false;
                active.pending_rekey_dc_frame = None;
                active.pending_outbound_control.clear();
                let ended_at_ms = now();
                let was_connected = active.started_at_ms.is_some();
                let duration_secs = was_connected.then(|| active.current_elapsed_secs());
                let bridge = active.bridge.take();
                if defer_bridge_dispose && let Some(ref draining) = bridge {
                    state
                        .draining_bridges
                        .push((active.peer, Rc::clone(draining)));
                }
                // P2-10: Prune ended-call DataChannel control frames synchronously on teardown.
                state.prune_control_frames_for_seq(active.seq);
                // P2-3: Record recently terminated call identity to suppress delayed duplicate offers.
                state.record_terminal_call(
                    active.conversation_gen,
                    active.peer,
                    active.call_id,
                    ended_at_ms,
                );
                TornDownCall {
                    conversation_gen: active.conversation_gen,
                    call_id: active.call_id,
                    peer: active.peer,
                    video: active.video,
                    outgoing: active.outgoing,
                    was_connected,
                    duration_secs,
                    ended_at_ms,
                    offer_sent: active.offer_sent,
                    offer_delivery: active.offer_delivery,
                    glare_competing_offer: active.coord.glare_competing_offer.take(),
                    bridge,
                }
            });
            // P3-1: Preserve an already-ringing replacement incoming call's ringtone when the
            // torn-down active call had its own bridge (whose stop/dispose stops its own token).
            let stop_global = state.incoming.is_none();
            (taken, stop_global)
        };
        if let Some(ref torn) = taken {
            if stop_global_ringtones {
                stop_all_ringtones();
            }
            if let Some(ref bridge) = torn.bridge {
                if defer_bridge_dispose {
                    bridge.stop_media_and_keys();
                } else {
                    bridge.dispose();
                }
            }
            let _ = ui.call.try_set(None);
        }
        taken
    }

    /// Remove `bridge` from `draining_bridges` and synchronously dispose its `RTCDataChannel` and
    /// `RTCPeerConnection`.
    pub(crate) fn finish_draining_bridge(&self, bridge: &Rc<CallBridge>) {
        {
            let mut state = self.inner.borrow_mut();
            state
                .draining_bridges
                .retain(|(_, existing)| !Rc::ptr_eq(existing, bridge));
        }
        bridge.dispose();
    }

    /// Immediately dispose every bridge still waiting for a post-hangup control flush.
    pub(crate) fn dispose_draining_bridges(&self) {
        let draining = {
            let mut state = self.inner.borrow_mut();
            std::mem::take(&mut state.draining_bridges)
        };
        for (_, bridge) in draining {
            bridge.dispose();
        }
    }

    /// Synchronously tear down any active or ringing call with a deleted `peer` (no call log),
    /// disposing only `peer`'s draining bridges without cutting short unrelated peers' flushes.
    pub(crate) fn teardown_peer(&self, peer: &AccountId, ui: &Ui) {
        let (mut active_to_drop, incoming_dropped, has_remaining_incoming, draining) = {
            let mut state = self.inner.borrow_mut();
            state.signal_queue.retain(|item| item.peer() != peer);
            state.signal_queue_bytes = state
                .signal_queue
                .iter()
                .map(InboundCallItem::approx_bytes)
                .sum();
            state.side_effect_queue.retain(|item| item.peer() != peer);
            let active = if state.active.as_ref().is_some_and(|a| a.peer == *peer) {
                state.active.take().inspect(|active| {
                    active.coord.cancel.cancel();
                })
            } else {
                None
            };
            let incoming = if state.incoming.as_ref().is_some_and(|i| i.peer == *peer) {
                state.incoming.take()
            } else {
                None
            };
            let has_remaining_incoming = state.incoming.is_some();
            state.recent_terminal_calls.retain(|e| e.peer != *peer);
            let mut peer_draining = Vec::new();
            let mut i = 0;
            while i < state.draining_bridges.len() {
                if state.draining_bridges[i].0 == *peer {
                    peer_draining.push(state.draining_bridges.swap_remove(i).1);
                } else {
                    i += 1;
                }
            }
            (
                active,
                incoming.is_some(),
                has_remaining_incoming,
                peer_draining,
            )
        };
        for bridge in draining {
            bridge.dispose();
        }
        if let Some(ref mut active) = active_to_drop {
            active.send_sync_hangup_if_open();
            if let Some(bridge) = active.bridge.take() {
                bridge.dispose();
            }
            if !has_remaining_incoming {
                stop_all_ringtones();
            }
            let _ = ui.call.try_set(None);
        }
        if incoming_dropped {
            stop_all_ringtones();
            let _ = ui.incoming_call.try_set(None);
        }
    }

    /// Synchronously tear down all call resources, keys, timers, ringtones, and UI state on
    /// `pagehide` or manual vault lock. Sends a best-effort synchronous encrypted `CallHangup` if
    /// the in-call `RTCDataChannel` is currently open.
    pub(crate) fn teardown_on_pagehide(&self, ui: &Ui) {
        let (mut active, incoming, draining) = {
            let mut state = self.inner.borrow_mut();
            let _ = state.alloc_seq();
            state.signal_queue.clear();
            state.signal_queue_bytes = 0;
            state.draining_signals = false;
            state.side_effect_queue.clear();
            state.draining_side_effects = false;
            state.recent_terminal_calls.clear();
            let active = state.active.take().inspect(|active| {
                active.coord.cancel.cancel();
            });
            (
                active,
                state.incoming.take(),
                std::mem::take(&mut state.draining_bridges),
            )
        };
        for (_, bridge) in draining {
            bridge.dispose();
        }
        if let Some(ref mut active) = active {
            active.send_sync_hangup_if_open();
            if let Some(bridge) = active.bridge.take() {
                bridge.dispose();
            }
        }
        drop(active);
        drop(incoming);
        stop_all_ringtones();
        let _ = ui.call.try_set(None);
        let _ = ui.incoming_call.try_set(None);
        let _ = ui.relay_only.try_set(false);
        let _ = ui.allow_direct_p2p.try_set(false);
        ui.clear_active_voice(true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glare_resolution_is_deterministic_and_antisymmetric() {
        let alice = AccountId::from_bytes([0x01; 32]);
        let bob = AccountId::from_bytes([0x02; 32]);
        assert_eq!(
            resolve_call_glare(&alice, &bob),
            GlareResolution::LocalWinsInitiator
        );
        assert_eq!(
            resolve_call_glare(&bob, &alice),
            GlareResolution::RemoteWinsInitiator
        );
    }

    #[test]
    fn offer_staleness_enforces_45_second_threshold() {
        let now_ms = 1_700_000_100_000u64;
        // Fresh offer (0ms, 45_000ms boundary, and slight future clock skew) -> not stale.
        assert!(!is_offer_stale(now_ms, now_ms));
        assert!(!is_offer_stale(now_ms - CALL_OFFER_STALE_MS, now_ms));
        assert!(!is_offer_stale(now_ms + 10_000, now_ms));
        // 45_001ms old and older -> stale.
        assert!(is_offer_stale(now_ms - CALL_OFFER_STALE_MS - 1, now_ms));
        assert!(is_offer_stale(0, now_ms));
    }

    #[test]
    fn ice_batcher_splits_at_16_and_flushes_end_of_candidates() {
        let make = |i: usize| CallIceCandidate {
            candidate: format!(
                "candidate:{i} 1 UDP 2122252543 127.0.0.1 {} typ host",
                50000 + i
            ),
            sdp_mid: "0".to_string(),
            sdp_mline_index: Some(0),
            username_fragment: Some("ufrag-test".to_string()),
        };
        let mut batcher = IceBatcher::default();
        for i in 0..(CALL_ICE_BATCH_MAX - 1) {
            assert!(batcher.push_candidate(make(i)).is_none());
        }
        assert_eq!(batcher.pending_len(), CALL_ICE_BATCH_MAX - 1);

        // 16th candidate triggers an immediate full batch.
        let (batch, eoc) = batcher
            .push_candidate(make(CALL_ICE_BATCH_MAX - 1))
            .expect("16th candidate triggers immediate batch");
        assert_eq!(batch.len(), CALL_ICE_BATCH_MAX);
        assert!(!eoc);
        assert_eq!(batcher.pending_len(), 0);

        // Push 3 more and drain via debounce timer.
        for i in 0..3 {
            assert!(batcher.push_candidate(make(100 + i)).is_none());
        }
        let drained = batcher.drain_ready();
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].0.len(), 3);
        assert!(!drained[0].1);
        assert!(batcher.drain_ready().is_empty());

        // Push 2 more and finish -> emits final batch with end_of_candidates = true.
        assert!(batcher.push_candidate(make(200)).is_none());
        assert!(batcher.push_candidate(make(201)).is_none());
        let final_batches = batcher.finish();
        assert_eq!(final_batches.len(), 1);
        assert_eq!(final_batches[0].0.len(), 2);
        assert!(final_batches[0].1);

        // Empty finish still emits an end_of_candidates marker, and a subsequent drain is empty.
        let mut empty_batcher = IceBatcher::default();
        let eoc_only = empty_batcher.finish();
        assert_eq!(eoc_only.len(), 1);
        assert!(eoc_only[0].0.is_empty());
        assert!(eoc_only[0].1);
        assert!(empty_batcher.drain_ready().is_empty());
    }

    #[test]
    fn ice_batcher_buffers_candidates_and_finish_before_offer_sent() {
        let make = |i: usize| CallIceCandidate {
            candidate: format!(
                "candidate:{i} 1 UDP 2122252543 127.0.0.1 {} typ host",
                51000 + i
            ),
            sdp_mid: "0".to_string(),
            sdp_mline_index: Some(0),
            username_fragment: None,
        };

        // Fast LAN/localhost case: candidates and end-of-candidates arrive while `!offer_sent`.
        let mut batcher = IceBatcher::default();
        batcher.buffer_candidate(make(0));
        batcher.buffer_candidate(make(1));
        batcher.buffer_candidate(make(2));
        batcher.mark_finished();
        assert_eq!(batcher.pending_len(), 3);

        let drained = batcher.drain_ready();
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].0.len(), 3);
        assert!(drained[0].1, "final chunk must carry end_of_candidates");
        assert_eq!(batcher.pending_len(), 0);
        assert!(
            batcher.drain_ready().is_empty(),
            "second drain must not re-emit end_of_candidates"
        );

        // Zero candidates gathered before end-of-candidates while `!offer_sent`.
        let mut zero_batcher = IceBatcher::default();
        zero_batcher.mark_finished();
        let drained_zero = zero_batcher.drain_ready();
        assert_eq!(drained_zero.len(), 1);
        assert!(drained_zero[0].0.is_empty());
        assert!(drained_zero[0].1);
        assert!(zero_batcher.drain_ready().is_empty());
    }

    #[test]
    fn ice_batcher_chunks_20_plus_pre_offer_candidates_with_final_eoc() {
        let make = |i: usize| CallIceCandidate {
            candidate: format!(
                "candidate:{i} 1 UDP 2122252543 127.0.0.1 {} typ host",
                52000 + i
            ),
            sdp_mid: "0".to_string(),
            sdp_mline_index: Some(0),
            username_fragment: None,
        };

        // Buffer 22 candidates + mark_finished before `offer_sent = true` -> chunks of 16 and 6.
        let mut batcher = IceBatcher::default();
        for i in 0..22 {
            batcher.buffer_candidate(make(i));
        }
        batcher.mark_finished();
        assert_eq!(batcher.pending_len(), 22);

        let chunks = batcher.drain_ready();
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].0.len(), CALL_ICE_BATCH_MAX);
        assert!(!chunks[0].1);
        assert_eq!(chunks[1].0.len(), 22 - CALL_ICE_BATCH_MAX);
        assert!(chunks[1].1);
        let flattened: Vec<String> = chunks
            .into_iter()
            .flat_map(|(cands, _)| cands.into_iter().map(|c| c.candidate.clone()))
            .collect();
        let expected: Vec<String> = (0..22).map(|i| make(i).candidate.clone()).collect();
        assert_eq!(flattened, expected);
        assert!(batcher.drain_ready().is_empty());

        // Exact multiple (32 candidates) + mark_finished -> two full 16-candidate chunks, EOC on #2.
        let mut exact = IceBatcher::default();
        for i in 0..(CALL_ICE_BATCH_MAX * 2) {
            exact.buffer_candidate(make(i));
        }
        exact.mark_finished();
        let exact_chunks = exact.drain_ready();
        assert_eq!(exact_chunks.len(), 2);
        assert_eq!(exact_chunks[0].0.len(), CALL_ICE_BATCH_MAX);
        assert!(!exact_chunks[0].1);
        assert_eq!(exact_chunks[1].0.len(), CALL_ICE_BATCH_MAX);
        assert!(exact_chunks[1].1);
        assert!(exact.drain_ready().is_empty());

        // 20 candidates buffered WITHOUT mark_finished -> chunks of 16 and 4, both EOC=false.
        let mut open = IceBatcher::default();
        for i in 0..20 {
            open.buffer_candidate(make(i));
        }
        let open_chunks = open.drain_ready();
        assert_eq!(open_chunks.len(), 2);
        assert_eq!(open_chunks[0].0.len(), CALL_ICE_BATCH_MAX);
        assert!(!open_chunks[0].1);
        assert_eq!(open_chunks[1].0.len(), 4);
        assert!(!open_chunks[1].1);
        // Subsequent finish emits empty EOC marker once.
        let fin = open.finish();
        assert_eq!(fin.len(), 1);
        assert!(fin[0].0.is_empty());
        assert!(fin[0].1);
        assert!(open.drain_ready().is_empty());
    }

    #[test]
    fn queued_control_frames_preserve_rekey_order_and_rekey_timeout_recovers() {
        use crate::content::{CallMediaState, CallRekeyAnswer};
        use session::call::{CallContext, CallResponder};

        let alice_id = AccountId::from_bytes([0x11; 32]);
        let bob_id = AccountId::from_bytes([0x22; 32]);
        let call_id = [0x33; CALL_ID_LENGTH];
        let ctx = CallContext {
            call_id,
            initiator_account_id: *alice_id.as_bytes(),
            responder_account_id: *bob_id.as_bytes(),
            handshake_id: [0x44; session::HANDSHAKE_ID_LENGTH],
        };
        let (initiator, ek, caller_nonce) = CallInitiator::start(ctx).unwrap();
        let (ct, callee_nonce, mut bob_ks) =
            CallResponder::accept(ctx, &ek, &caller_nonce).unwrap();
        let mut alice_ks = initiator.finish(&ct, &callee_nonce).unwrap();

        // Alice initiates epoch-1 rekey; Bob replies with epoch-0 CallRekeyAnswer(1) and
        // immediately follows with an epoch-1 CallMediaState on the ordered DataChannel.
        let (epoch1, rekey_ek, offer_nonce) = alice_ks.start_rekey().unwrap();
        assert_eq!(epoch1, 1);
        let (rekey_answer_frame, _bob_epoch1) = bob_ks
            .respond_rekey_with_control_reply(epoch1, &rekey_ek, &offer_nonce, |ans_ct, ans_n| {
                CallSignal {
                    call_id: call_id.to_vec(),
                    sent_at_ms: 1_700_000_000_000,
                    payload: Some(CallPayload::RekeyAnswer(CallRekeyAnswer {
                        epoch: epoch1,
                        kem_ciphertext: ans_ct.to_vec(),
                        nonce: ans_n.to_vec(),
                    })),
                }
                .to_bytes()
            })
            .unwrap();
        let media_state_frame = bob_ks
            .encrypt_control(
                &CallSignal {
                    call_id: call_id.to_vec(),
                    sent_at_ms: 1_700_000_000_001,
                    payload: Some(CallPayload::MediaState(CallMediaState {
                        audio_muted: true,
                        video_enabled: false,
                        screen_sharing: false,
                    })),
                }
                .to_bytes(),
            )
            .unwrap();

        // Enqueue both raw frames BEFORE Alice calls finish_rekey (simulating back-to-back
        // DataChannel `onmessage` arrivals before the async drain pump runs).
        let mgr = CallManager::default();
        let seq = mgr.inner.borrow_mut().alloc_seq();
        assert!(mgr.enqueue_control_frame(seq, bob_id, rekey_answer_frame));
        assert!(!mgr.enqueue_control_frame(seq, bob_id, media_state_frame));

        // Sequential drain decrypts frame 1 under epoch 0, finishes rekey to epoch 1, then
        // decrypts frame 2 cleanly under epoch 1 without dropping it.
        let InboundCallItem::ControlFrame {
            seq: s1,
            peer: p1,
            bytes: b1,
        } = mgr.pop_inbound().expect("first frame")
        else {
            panic!("expected ControlFrame");
        };
        assert_eq!((s1, p1), (seq, bob_id));
        let sig1 = CallSignal::from_bytes(&alice_ks.decrypt_control(&b1).unwrap()).unwrap();
        let Some(CallPayload::RekeyAnswer(ref ans)) = sig1.payload else {
            panic!("expected RekeyAnswer");
        };
        alice_ks
            .finish_rekey(ans.epoch, &ans.kem_ciphertext, &ans.nonce)
            .unwrap();
        assert_eq!(alice_ks.epoch(), 1);

        let InboundCallItem::ControlFrame { bytes: b2, .. } =
            mgr.pop_inbound().expect("second frame")
        else {
            panic!("expected ControlFrame");
        };
        let sig2 = CallSignal::from_bytes(&alice_ks.decrypt_control(&b2).unwrap()).unwrap();
        assert!(matches!(
            sig2.payload,
            Some(CallPayload::MediaState(CallMediaState {
                audio_muted: true,
                ..
            }))
        ));
        mgr.finish_draining_signals();

        // Simulate a lost RekeyAnswer for epoch 2: `advance_rekey_retry` retains the pending KEM
        // seed across up to CALL_REKEY_MAX_ATTEMPTS attempts so the exact same offer can be
        // retransmitted and a late RekeyAnswer still finishes cleanly before exhaustion fails closed.
        let (epoch2, ek2, nonce2) = alice_ks.start_rekey().unwrap();
        assert_eq!(epoch2, 2);
        assert_eq!(alice_ks.pending_rekey_offer(), Some((epoch2, ek2, nonce2)));
        mgr.inner.borrow_mut().active = Some(ActiveCallState {
            seq,
            conversation_gen: 1,
            call_id,
            call_id_hex: call_id_hex(&call_id),
            peer: bob_id,
            peer_label: "Bob".into(),
            role: CallRole::Initiator,
            outgoing: true,
            video: false,
            phase: CallPhase::Connected,
            bridge: None,
            initiator: None,
            key_session: Some(alice_ks),
            control_open: true,
            rekey_in_flight: true,
            manual_rekey_notify: false,
            rekey_attempts: 1,
            rekey_timeout: Some(Timeout::new(CALL_REKEY_TIMEOUT_MS, || {})),
            rekey_send_activate_timeout: None,
            dc_send_gated: false,
            pending_rekey_dc_frame: None,
            pending_outbound_control: VecDeque::new(),
            started_at_ms: Some(1_700_000_000_000),
            connected_monotonic_ms: None,
            elapsed_secs: 0,
            sas_digits: None,
            epoch: 1,
            media_ready: true,
            audio_muted: false,
            video_enabled: false,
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
            screen_share_supported: false,
            pip_supported: false,
            pip_active: false,
            local_video_mirrored: true,
            camera_facing: "user".to_string(),
            audio_playback_blocked: false,
            can_set_audio_output: false,
            devices: Vec::new(),
            selected_audio_in: None,
            selected_video_in: None,
            selected_audio_out: None,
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
            relay_only: false,
            video_toggle_in_flight: false,
            screen_share_toggle_gen: None,
            offer_sent: true,
            offer_delivery: OfferDeliveryState::Acknowledged,
            coord: CallCoordinatorState::default(),
        });

        // Wrong seq or epoch must be ignored without mutating rekey state.
        assert!(matches!(
            mgr.advance_rekey_retry(seq + 1, epoch2, || Timeout::new(1, || {})),
            RekeyRetryAction::Ignore
        ));
        assert!(matches!(
            mgr.advance_rekey_retry(seq, epoch2 + 1, || Timeout::new(1, || {})),
            RekeyRetryAction::Ignore
        ));

        // Attempt 1 -> 2 and 2 -> 3 emit the EXACT same offer without dropping the pending seed.
        match mgr.advance_rekey_retry(seq, epoch2, || Timeout::new(CALL_REKEY_TIMEOUT_MS, || {})) {
            RekeyRetryAction::Retry {
                epoch,
                ek,
                nonce,
                attempt,
                ..
            } => {
                assert_eq!((epoch, attempt), (epoch2, 2));
                assert_eq!(*ek, ek2);
                assert_eq!(nonce, nonce2);
            }
            _ => panic!("expected retry attempt 2"),
        }
        match mgr.advance_rekey_retry(seq, epoch2, || Timeout::new(CALL_REKEY_TIMEOUT_MS, || {})) {
            RekeyRetryAction::Retry {
                epoch,
                ek,
                nonce,
                attempt,
                ..
            } => {
                assert_eq!((epoch, attempt), (epoch2, 3));
                assert_eq!(*ek, ek2);
                assert_eq!(nonce, nonce2);
            }
            _ => panic!("expected retry attempt 3"),
        }
        // Pending seed is STILL retained after retry 3 so a late RekeyAnswer can still finish!
        assert_eq!(
            mgr.inner
                .borrow()
                .active
                .as_ref()
                .unwrap()
                .key_session
                .as_ref()
                .unwrap()
                .pending_rekey_offer(),
            Some((epoch2, ek2, nonce2))
        );
        // Once attempt 3 times out, `advance_rekey_retry` reports `Exhausted` so the caller fails closed.
        assert!(matches!(
            mgr.advance_rekey_retry(seq, epoch2, || Timeout::new(1, || {})),
            RekeyRetryAction::Exhausted
        ));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn teardown_peer_only_disposes_matching_peers_draining_bridges() {
        let mgr = CallManager::default();
        let ui = Ui::new();
        let alice = AccountId::from_bytes([0xA1; 32]);
        let bob = AccountId::from_bytes([0xB2; 32]);
        let (alice_bridge, alice_mock) = CallBridge::new_test_mock();
        let (bob_bridge, bob_mock) = CallBridge::new_test_mock();
        {
            let mut st = mgr.inner.borrow_mut();
            st.draining_bridges.push((alice, Rc::clone(&alice_bridge)));
            st.draining_bridges.push((bob, Rc::clone(&bob_bridge)));
        }

        mgr.teardown_peer(&alice, &ui);
        assert!(
            alice_mock.disposed.get(),
            "deleted peer's draining bridge must be disposed immediately"
        );
        assert!(
            !bob_mock.disposed.get(),
            "unrelated peer's draining bridge must stay alive for its hangup flush"
        );
        assert_eq!(mgr.inner.borrow().draining_bridges.len(), 1);
        assert_eq!(mgr.inner.borrow().draining_bridges[0].0, bob);

        mgr.finish_draining_bridge(&bob_bridge);
        assert!(bob_mock.disposed.get());
        assert!(mgr.inner.borrow().draining_bridges.is_empty());
    }

    #[test]
    fn accept_incoming_atomically_moves_incoming_to_connecting_active_in_one_borrow() {
        let mgr = CallManager::default();
        let peer = AccountId::from_bytes([0x77; 32]);
        let call_id = [0x88; CALL_ID_LENGTH];
        let offer_handshake_id = [0x5A; session::HANDSHAKE_ID_LENGTH];
        let cand = CallIceCandidate {
            candidate: "candidate:1 1 UDP 2122252543 127.0.0.1 55555 typ host".into(),
            sdp_mid: "0".into(),
            sdp_mline_index: Some(0),
            username_fragment: Some("ufrag-accept".into()),
        };
        {
            let mut st = mgr.inner.borrow_mut();
            let seq = st.alloc_seq();
            st.incoming = Some(IncomingCallState {
                seq,
                conversation_gen: 1,
                call_id,
                call_id_hex: call_id_hex(&call_id),
                peer,
                peer_label: "Peer".into(),
                offer: CallOffer {
                    video: true,
                    sdp: "v=0\r\n".into(),
                    kem_encapsulation_key: vec![0xAB; 1568],
                    nonce: vec![0xCD; 32],
                },
                handshake_id: offer_handshake_id,
                received_at_ms: 1_700_000_000_000,
                pending_ice: vec![cand.clone()],
                pending_ice_end_of_candidates: true,
                pending_ice_eoc_ufrag: Some("ufrag-accept".into()),
                ring_timeout: Some(Timeout::new(CALL_RING_TIMEOUT_MS, || {})),
            });
        }

        let AcceptIncomingOutcome::Staged(staged) =
            mgr.accept_incoming_atomically(true, false, true, true, true, |_| {
                Timeout::new(CALL_CONNECT_TIMEOUT_MS, || {})
            })
        else {
            panic!("expected staged accepted call");
        };
        assert_eq!(staged.peer, peer);
        assert_eq!(staged.call_id, call_id);
        assert_eq!(staged.handshake_id, offer_handshake_id);
        assert!(staged.with_video);
        assert!(!staged.initial_audio_muted);

        let st = mgr.inner.borrow();
        assert!(st.incoming.is_none());
        let active = st.active.as_ref().expect("active call staged atomically");
        assert_eq!(active.seq, staged.seq);
        assert_eq!(active.phase, CallPhase::Connecting);
        assert_eq!(active.role, CallRole::Responder);
        assert!(active.connect_timeout.is_some());
        assert_eq!(active.pending_remote_ice, vec![cand]);
        assert!(active.pending_remote_ice_end_of_candidates);
    }

    #[test]
    fn ice_response_parser_and_relay_policy_enforce_privacy() {
        let local_empty =
            parse_ice_response_json(r#"{"iceServers":[],"relayAvailable":false,"ttl":3600}"#)
                .expect("empty /ice parses");
        assert_eq!(local_empty.ice_servers_json.as_str(), "[]");
        assert!(!local_empty.relay_available);
        assert_eq!(local_empty.ttl, 3600);
        assert!(enforce_relay_policy(false, &local_empty).is_ok());
        assert!(enforce_relay_policy(true, &local_empty).is_err());

        let with_turn = parse_ice_response_json(
            r#"{"iceServers":[{"urls":["turns:turn.example:443"],"username":"u","credential":"p"}],"relayAvailable":true,"ttl":600}"#,
        )
        .expect("TURN /ice parses");
        assert!(with_turn.relay_available);
        assert_eq!(with_turn.ttl, 600);
        assert!(
            with_turn
                .ice_servers_json
                .contains("turns:turn.example:443")
        );
        assert!(enforce_relay_policy(true, &with_turn).is_ok());

        assert!(parse_ice_response_json("{bad").is_err());
        assert!(parse_ice_response_json(r#"{"iceServers":"not-an-array"}"#).is_err());
        assert!(parse_ice_response_json(r#"{"iceServers":[]}"#).is_err());
        assert!(parse_ice_response_json(r#"{"iceServers":[],"relayAvailable":"true"}"#).is_err());
    }

    #[test]
    fn end_reason_maps_to_call_log_outcome() {
        assert_eq!(
            end_reason_to_outcome(CallEndReason::Normal, true),
            CallLogOutcome::Completed
        );
        assert_eq!(
            end_reason_to_outcome(CallEndReason::Normal, false),
            CallLogOutcome::Missed
        );
        assert_eq!(
            end_reason_to_outcome(CallEndReason::Declined, false),
            CallLogOutcome::Declined
        );
        assert_eq!(
            end_reason_to_outcome(CallEndReason::Declined, true),
            CallLogOutcome::Completed
        );
        assert_eq!(
            end_reason_to_outcome(CallEndReason::Busy, false),
            CallLogOutcome::Busy
        );
        assert_eq!(
            end_reason_to_outcome(CallEndReason::Busy, true),
            CallLogOutcome::Completed
        );
        assert_eq!(
            end_reason_to_outcome(CallEndReason::Timeout, false),
            CallLogOutcome::Missed
        );
        assert_eq!(
            end_reason_to_outcome(CallEndReason::Timeout, true),
            CallLogOutcome::Completed
        );
        assert_eq!(
            end_reason_to_outcome(CallEndReason::Failed, true),
            CallLogOutcome::Failed
        );
        assert_eq!(
            end_reason_to_outcome(CallEndReason::Unsupported, false),
            CallLogOutcome::Failed
        );
    }

    #[test]
    fn ice_credential_expiry_helpers_and_deferred_rekey_delay_budget() {
        let now_ms = 1_700_000_000_000u64;

        // Empty ICE config (even with non-zero TTL) does not schedule refreshes.
        let empty = IceConfig {
            ice_servers_json: zeroize::Zeroizing::new("[]".to_string()),
            relay_available: false,
            ttl: 600,
        };
        assert_eq!(compute_ice_expires_at_ms(&empty, now_ms), None);
        assert!(!should_refresh_ice_credentials(None, now_ms));

        // TURN relay config with 600s TTL expires at now + 600_000ms and refreshes within 60s.
        let turn = IceConfig {
            ice_servers_json: zeroize::Zeroizing::new(
                r#"[{"urls":["turns:turn.example:443"]}]"#.to_string(),
            ),
            relay_available: true,
            ttl: 600,
        };
        let exp = compute_ice_expires_at_ms(&turn, now_ms).expect("TURN expiry");
        assert_eq!(exp, now_ms + 600_000);
        assert!(!should_refresh_ice_credentials(
            Some(exp),
            exp - CALL_ICE_REFRESH_MARGIN_MS - 1
        ));
        assert!(should_refresh_ice_credentials(
            Some(exp),
            exp - CALL_ICE_REFRESH_MARGIN_MS
        ));
        assert!(should_refresh_ice_credentials(Some(exp), exp + 10_000));

        // Zero TTL does not report a finite expiry.
        let no_ttl = IceConfig { ttl: 0, ..turn };
        assert_eq!(compute_ice_expires_at_ms(&no_ttl, now_ms), None);

        // Responder deferred send-key fallback must exceed the full Initiator rekey retry window.
        let full_retry_window = CALL_REKEY_TIMEOUT_MS * i32::from(CALL_REKEY_MAX_ATTEMPTS);
        assert!(
            CALL_REKEY_SEND_ACTIVATE_DELAY_MS > full_retry_window,
            "deferred send activation ({CALL_REKEY_SEND_ACTIVATE_DELAY_MS}ms) must exceed \
             full retry budget ({full_retry_window}ms)"
        );
        assert_eq!(CALL_REKEY_SEND_ACTIVATE_DELAY_MS, 65_000);
    }

    #[test]
    fn mark_media_ready_publishes_ui_and_rearms_connect_timeout() {
        let mgr = CallManager::default();
        let ui = Ui::new();
        let peer = AccountId::from_bytes([0x55; 32]);
        let call_id = [0x66; CALL_ID_LENGTH];
        {
            let mut st = mgr.inner.borrow_mut();
            let seq = st.alloc_seq();
            st.incoming = Some(IncomingCallState {
                seq,
                conversation_gen: 1,
                call_id,
                call_id_hex: call_id_hex(&call_id),
                peer,
                peer_label: "Peer".into(),
                offer: CallOffer {
                    video: true,
                    sdp: "v=0\r\n".into(),
                    kem_encapsulation_key: vec![0xAB; 1568],
                    nonce: vec![0xCD; 32],
                },
                handshake_id: [0x12; session::HANDSHAKE_ID_LENGTH],
                received_at_ms: 1_700_000_000_000,
                pending_ice: Vec::new(),
                pending_ice_end_of_candidates: false,
                pending_ice_eoc_ufrag: None,
                ring_timeout: None,
            });
        }
        let AcceptIncomingOutcome::Staged(staged) =
            mgr.accept_incoming_atomically(true, false, true, true, true, |_| {
                Timeout::new(CALL_CONNECT_TIMEOUT_MS, || {})
            })
        else {
            panic!("expected staged accept");
        };
        mgr.sync_active_ui(&ui);
        assert!(!ui.call.get_untracked().unwrap().media_ready);

        // Wrong seq is a no-op.
        assert!(!mgr.mark_media_ready(staged.seq + 1, None, &ui));
        assert!(!ui.call.get_untracked().unwrap().media_ready);

        // Matching seq sets `media_ready = true` and replaces `connect_timeout` while Connecting.
        mgr.inner
            .borrow_mut()
            .active
            .as_mut()
            .unwrap()
            .connect_timeout = None;
        assert!(mgr.mark_media_ready(
            staged.seq,
            Some(Timeout::new(CALL_CONNECT_TIMEOUT_MS, || {})),
            &ui
        ));
        assert!(ui.call.get_untracked().unwrap().media_ready);
        assert!(
            mgr.inner
                .borrow()
                .active
                .as_ref()
                .unwrap()
                .connect_timeout
                .is_some()
        );
    }

    #[test]
    fn call_queue_reserves_headroom_for_active_control_frames_and_signals_overflow() {
        let mgr = CallManager::default();
        let active_peer = AccountId::from_bytes([0x11; 32]);
        let other_peer = AccountId::from_bytes([0x22; 32]);
        let call_id = [0x33; CALL_ID_LENGTH];
        {
            let mut st = mgr.inner.borrow_mut();
            let seq = st.alloc_seq();
            st.incoming = Some(IncomingCallState {
                seq,
                conversation_gen: 1,
                call_id,
                call_id_hex: call_id_hex(&call_id),
                peer: active_peer,
                peer_label: "Peer".into(),
                offer: CallOffer {
                    video: false,
                    sdp: "v=0\r\n".into(),
                    kem_encapsulation_key: vec![0xAB; 1568],
                    nonce: vec![0xCD; 32],
                },
                handshake_id: [0x12; session::HANDSHAKE_ID_LENGTH],
                received_at_ms: 1_700_000_000_000,
                pending_ice: Vec::new(),
                pending_ice_end_of_candidates: false,
                pending_ice_eoc_ufrag: None,
                ring_timeout: None,
            });
        }
        let AcceptIncomingOutcome::Staged(staged) =
            mgr.accept_incoming_atomically(false, false, false, false, false, |_| {
                Timeout::new(CALL_CONNECT_TIMEOUT_MS, || {})
            })
        else {
            panic!("expected staged accept");
        };
        let seq = staged.seq;

        // 1. Enqueue 2 active-call ordered ControlFrames, then flood with 300 unrelated mailbox
        //    signals (exceeding MAX_INBOUND_CALL_SIGNALS). Active control frames MUST NEVER be
        //    evicted AND mailbox signals must leave RESERVED_ACTIVE_CONTROL_SLOTS headroom.
        assert!(mgr.enqueue_control_frame(seq, active_peer, vec![0xAA; 128]));
        assert!(!mgr.enqueue_control_frame(seq, active_peer, vec![0xBB; 128]));
        let mut flood = Vec::new();
        for i in 0..300u32 {
            flood.push(ReceivedMailboxCallSignal {
                peer: other_peer,
                conversation_gen: 1,
                signal: CallSignal {
                    call_id: call_id.to_vec(),
                    sent_at_ms: u64::from(i),
                    payload: Some(CallPayload::Ice(crate::content::CallIce {
                        candidates: vec![crate::content::CallIceCandidate {
                            candidate: format!("candidate:{i}"),
                            sdp_mid: "0".into(),
                            sdp_mline_index: Some(0),
                            username_fragment: None,
                        }],
                        end_of_candidates: false,
                        username_fragment: None,
                    })),
                },
                earlier_session: false,
                handshake_id: None,
            });
        }
        let _ = mgr.enqueue_mailbox_signals(flood);
        {
            let st = mgr.inner.borrow();
            let control_frames: Vec<&Vec<u8>> = st
                .signal_queue
                .iter()
                .filter_map(|item| match item {
                    InboundCallItem::ControlFrame { bytes, .. } => Some(bytes),
                    _ => None,
                })
                .collect();
            assert_eq!(
                control_frames.len(),
                2,
                "active control frames must survive mailbox flood"
            );
            assert_eq!(control_frames[0].as_slice(), &[0xAA; 128]);
            assert_eq!(control_frames[1].as_slice(), &[0xBB; 128]);
            let mailbox_count = st
                .signal_queue
                .iter()
                .filter(|item| matches!(item, InboundCallItem::MailboxSignal { .. }))
                .count();
            assert!(
                mailbox_count <= MAX_INBOUND_CALL_SIGNALS - RESERVED_ACTIVE_CONTROL_SLOTS,
                "mailbox signals must respect reserved active control slot headroom"
            );
            assert!(
                st.signal_queue.len() <= MAX_INBOUND_CALL_SIGNALS,
                "total inbound signal queue must stay within MAX_INBOUND_CALL_SIGNALS"
            );
        }

        // 1b. P2-10: Even with 224 protected active-call ControlFrames already queued, a matching
        //     terminal mailbox Hangup MUST still be accepted into remaining physical capacity.
        while mgr.pop_inbound().is_some() {}
        for i in 0..(MAX_INBOUND_CALL_SIGNALS - RESERVED_ACTIVE_CONTROL_SLOTS) {
            let _ = mgr.enqueue_control_frame(seq, active_peer, vec![(i % 251) as u8; 64]);
        }
        let hangup = ReceivedMailboxCallSignal {
            peer: active_peer,
            conversation_gen: 1,
            signal: CallSignal {
                call_id: call_id.to_vec(),
                sent_at_ms: 999,
                payload: Some(CallPayload::Hangup(CallHangup {
                    reason: CallEndReason::Normal.into(),
                })),
            },
            earlier_session: false,
            handshake_id: None,
        };
        let _ = mgr.enqueue_mailbox_signals(vec![hangup]);
        assert!(
            mgr.inner.borrow().signal_queue.iter().any(|item| matches!(
                item,
                InboundCallItem::MailboxSignal {
                    signal: CallSignal {
                        payload: Some(CallPayload::Hangup(_)),
                        ..
                    },
                    ..
                }
            )),
            "matching mailbox Hangup must be accepted even when 224 protected controls are queued"
        );

        // 2. Active-call ControlFrames can use the full queue capacity (evicting mailbox signals),
        //    and overflowing the ordered active control stream itself emits `ControlOverflow`.
        for i in 0..MAX_INBOUND_CALL_SIGNALS {
            let _ = mgr.enqueue_control_frame(seq, active_peer, vec![(i % 251) as u8; 128]);
        }
        let mut saw_overflow = false;
        while let Some(item) = mgr.pop_inbound() {
            if matches!(item, InboundCallItem::ControlOverflow { seq: s, peer: p } if s == seq && p == active_peer)
            {
                saw_overflow = true;
            }
        }
        assert!(
            saw_overflow,
            "overflowing the active ordered control stream must emit an explicit ControlOverflow marker"
        );
    }

    #[test]
    fn call_relay_policy_defaults_to_relay_when_turn_is_available() {
        let with_turn = IceConfig {
            ice_servers_json: Zeroizing::new(
                r#"[{"urls":["turn:turn.example:3478"]}]"#.to_string(),
            ),
            relay_available: true,
            ttl: 3600,
        };
        let without_turn = IceConfig::empty();

        // Default flags (false, false) -> PreferRelay: relays when TURN exists, falls back if not.
        let default_policy = CallRelayPolicy::from_flags(false, false);
        assert_eq!(default_policy, CallRelayPolicy::PreferRelay);
        assert!(!default_policy.is_strict());
        assert_eq!(default_policy.resolve_ice_relay_only(&with_turn), Ok(true));
        assert_eq!(
            default_policy.resolve_ice_relay_only(&without_turn),
            Ok(false)
        );

        // Strict relay_only = true -> AlwaysRelay: fails closed when TURN is absent, overrides P2P.
        let strict = CallRelayPolicy::from_flags(true, true);
        assert_eq!(strict, CallRelayPolicy::AlwaysRelay);
        assert!(strict.is_strict());
        assert_eq!(strict.resolve_ice_relay_only(&with_turn), Ok(true));
        assert!(strict.resolve_ice_relay_only(&without_turn).is_err());

        // Opt-in allow_direct_p2p = true -> AllowDirect: allows P2P even when TURN is configured.
        let direct = CallRelayPolicy::from_flags(false, true);
        assert_eq!(direct, CallRelayPolicy::AllowDirect);
        assert!(!direct.is_strict());
        assert_eq!(direct.resolve_ice_relay_only(&with_turn), Ok(false));
        assert_eq!(direct.resolve_ice_relay_only(&without_turn), Ok(false));
    }
}
