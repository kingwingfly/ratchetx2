//! Engine integration for 1:1 Pure-PQC WebRTC calls: ephemeral `mailbox.v3` signaling,
//! stateless `POST /ice` fetch with relay-only privacy enforcement, incoming/outgoing call
//! lifecycle, mid-call `ML-KEM-1024` rekeying, device switching, stats polling, and encrypted
//! Vault call-log notes.

mod callbacks;
mod devices;
mod history;
mod ice;
mod inbound;
mod lifecycle;
mod media;
mod negotiation;
mod rekey;
mod setup;
mod signaling;
mod timers;

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(in crate::engine) use history::TerminalCallEvent;

use std::{collections::VecDeque, future::Future, rc::Rc};

use futures_util::future::{Either, select};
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
            CALL_ICE_RESTART_TIMEOUT_MS, CALL_NEGOTIATION_TIMEOUT_MS, CALL_REKEY_INTERVAL_MS,
            CALL_REKEY_SEND_ACTIVATE_DELAY_MS, CALL_REKEY_TIMEOUT_MS,
            CALL_RESPONDER_REKEY_RETRY_MS, CALL_RING_TIMEOUT_MS, CALL_STATS_INTERVAL_MS,
            CallCoordinatorState, CallManager, CallRelayPolicy, CallSideEffect,
            GlareCompetingOffer, GlareResolution, IceBatcher, IceConfig, InboundCallItem,
            IncomingCallState, MAX_BUFFERED_REMOTE_ICE, MAX_OUTBOUND_ICE_BATCHES,
            OfferDeliveryState, ReceivedMailboxCallSignal, RekeyRetryAction, StagedAcceptedCall,
            TornDownCall, call_id_hex, compute_ice_expires_at_ms, end_reason_to_outcome,
            enforce_relay_policy, is_offer_stale, parse_ice_response_json,
            remaining_offer_ring_timeout_ms, resolve_call_glare, should_refresh_ice_credentials,
        },
    },
    content::{
        CALL_ID_LENGTH, CallAnswer, CallEndReason, CallHangup, CallIce, CallIceCandidate,
        CallMediaState, CallOffer, CallPayload, CallReject, CallRekeyAnswer, CallRekeyOffer,
        CallRenegotiate, CallRinging, CallSignal,
    },
    state::{CallLogOutcome, CallPhase, Delivery},
    transport::{self, Fetch},
    util::{CancelSignal, Timeout, describe, monotonic_now_ms, now, sleep},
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

/// Race `fut` against a per-call [`CancelSignal`], returning `None` immediately when cancelled
/// (`P1-2` / `P3-3`).
pub(super) async fn race_cancel<T>(
    cancel: &CancelSignal,
    fut: impl Future<Output = T>,
) -> Option<T> {
    if cancel.is_cancelled() {
        return None;
    }
    let cancel_fut = std::pin::pin!(cancel.cancelled());
    let work_fut = std::pin::pin!(fut);
    match select(cancel_fut, work_fut).await {
        Either::Left(((), _)) => None,
        Either::Right((val, _)) => Some(val),
    }
}

/// Extract the first `a=ice-ufrag:<token>` value from an SDP offer/answer (`P2-7`).
pub(super) fn extract_sdp_ice_ufrag(sdp: &str) -> Option<String> {
    for raw in sdp.lines() {
        let line = raw.trim();
        if let Some(ufrag) = line.strip_prefix("a=ice-ufrag:") {
            let trimmed = ufrag.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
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

    /// Append a line to the UI activity log only if `vgen` is still live (`P3-2`).
    pub(super) fn log_if_live(&self, vgen: u64, msg: impl Into<String>) {
        if self.is_live(vgen) {
            self.ui.log(msg);
        }
    }

    /// Show a UI toast notification only if `vgen` is still live (`P3-2`).
    pub(super) fn notify_if_live(&self, vgen: u64, msg: impl Into<String>) {
        if self.is_live(vgen) {
            self.ui.notify(msg);
        }
    }

    /// Enforce mutual exclusion with active voice capture and inline voice playback while allowing
    /// an already-stopping voice recording to finish safely into preview (`Round 8d H1`).
    pub(super) fn clear_voice_playback_for_call(&self) {
        crate::voice::cancel_active_unless_finalizing();
        self.ui.clear_active_voice(true);
    }

    #[allow(dead_code)] // Used by Phase 2b device-switching methods above.
    pub(super) fn active_seq_and_bridge(&self) -> Result<(u64, Rc<CallBridge>), String> {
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

    /// Current server-synced Unix timestamp in milliseconds from `inner.client.clock().now()`,
    /// falling back gracefully to local wall-clock [`now()`] if `Inner` is unavailable.
    #[allow(dead_code)] // Called by Engine::start_call (Phase 2b UI entrypoint) and tests.
    pub(in crate::engine) async fn server_now_ms(&self) -> u64 {
        let guard = self.lock_inner().await;
        guard
            .as_ref()
            .map_or_else(now, |inner| inner.client.clock().now())
    }
}
