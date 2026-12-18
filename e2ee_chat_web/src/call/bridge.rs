//! Thin Rust/WASM bridge over browser WebRTC, MediaDevices, WebRTC Encoded Transform
//! (`call-crypto-worker.js`), and Web Audio ringtone/speaking-level APIs.
//!
//! Uses `#[wasm_bindgen(inline_js = ...)]` on `wasm32` so the controller bundles directly into the
//! content-hashed main JS asset under strict CSP (`script-src 'self' 'wasm-unsafe-eval'`,
//! `worker-src 'self'`) without enabling `--cfg=web_sys_unstable_apis`.

// Phase 2 integrates this bridge into the call engine and Leptos UI.
#![allow(dead_code)]

use std::rc::Rc;

#[cfg(any(target_arch = "wasm32", test))]
use std::cell::{Cell, RefCell};

#[cfg(target_arch = "wasm32")]
use js_sys::{Function, Object, Promise, Reflect, Uint8Array};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::{JsCast, JsValue, closure::Closure, prelude::wasm_bindgen};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen_futures::{JsFuture, spawn_local};

#[cfg(target_arch = "wasm32")]
use crate::{util::js_error, workers::resolve_worker_script};

/// Worker manifest key injected by `scripts/post_build.sh` for `call-crypto-worker.js`.
pub const CALL_CRYPTO_WORKER_KEY: &str = "call-crypto";

/// Which WebRTC Encoded Transform mechanism this browser exposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransformMode {
    /// Standard `RTCRtpScriptTransform` (Safari, Firefox, Chromium 118+).
    ScriptTransform,
    /// Legacy Chromium `RTCRtpSender.prototype.createEncodedStreams()`.
    LegacyEncodedStreams,
    /// Browser lacks WebRTC Encoded Transform support (calls must fail closed).
    Unsupported,
}

impl TransformMode {
    fn from_wire(value: &str) -> Self {
        match value {
            "script_transform" => Self::ScriptTransform,
            "legacy_encoded_streams" => Self::LegacyEncodedStreams,
            _ => Self::Unsupported,
        }
    }
}

/// Feature detection result for E2EE WebRTC calling in this browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallCapabilities {
    /// `true` only when WebRTC, `getUserMedia`, Web Workers, `SubtleCrypto`, and a supported
    /// Encoded Transform API are all present (strictly fail-closed).
    pub supported: bool,
    pub transform_mode: TransformMode,
    pub screen_share_supported: bool,
    /// `true` when `HTMLMediaElement.prototype.setSinkId` is available for audio output routing.
    pub can_set_audio_output: bool,
    /// Plain-English explanation when `supported == false`.
    pub reason: Option<String>,
}

/// Active local camera metadata returned after camera acquisition, switching, or flipping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CameraInfo {
    /// Active facing direction (`"user"` for front/selfie camera, `"environment"` for rear camera).
    pub facing_mode: String,
    /// Active `videoinput` device ID when reported by `MediaStreamTrack.getSettings()`.
    pub device_id: Option<String>,
    /// Whether the local preview should be horizontally mirrored (`facing_mode != "environment"`).
    pub mirrored: bool,
}

impl Default for CameraInfo {
    fn default() -> Self {
        Self {
            facing_mode: "user".to_string(),
            device_id: None,
            mirrored: true,
        }
    }
}

/// Infer `(facing_mode, mirrored)` from `MediaStreamTrack.getSettings().facingMode`, device
/// `label` heuristics (`back|rear|environment` vs `front|user|facetime`), and `fallback_facing`.
pub fn infer_camera_facing(
    settings_facing: Option<&str>,
    label: &str,
    fallback_facing: &str,
) -> (String, bool) {
    if let Some(raw) = settings_facing.map(str::trim) {
        if raw.eq_ignore_ascii_case("environment") {
            return ("environment".to_string(), false);
        }
        if raw.eq_ignore_ascii_case("user") {
            return ("user".to_string(), true);
        }
    }
    let lower = label.to_ascii_lowercase();
    let has_word = |words: &[&str]| {
        lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|token| words.contains(&token))
    };
    if has_word(&["back", "rear", "environment"]) {
        return ("environment".to_string(), false);
    }
    if has_word(&["front", "user", "facetime"]) {
        return ("user".to_string(), true);
    }
    if fallback_facing.eq_ignore_ascii_case("environment") {
        ("environment".to_string(), false)
    } else {
        ("user".to_string(), true)
    }
}

fn parse_camera_info_json(json: &str) -> Result<CameraInfo, String> {
    let val = serde_json::from_str::<serde_json::Value>(json)
        .map_err(|e| format!("invalid camera info payload: {e}"))?;
    let facing_raw = val
        .get("facingMode")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("user");
    let facing_mode = if facing_raw.eq_ignore_ascii_case("environment") {
        "environment".to_string()
    } else {
        "user".to_string()
    };
    let device_id = val
        .get("deviceId")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mirrored = val
        .get("mirrored")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(facing_mode != "environment");
    Ok(CameraInfo {
        facing_mode,
        device_id,
        mirrored,
    })
}

/// Trickle ICE candidate emitted by `RTCPeerConnection.onicecandidate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IceCandidateInfo {
    pub candidate: String,
    pub sdp_mid: Option<String>,
    pub sdp_mline_index: Option<u32>,
}

/// Normalized `RTCPeerConnection.connectionState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    New,
    Connecting,
    Connected,
    Disconnected,
    Failed,
    Closed,
}

impl ConnectionState {
    fn from_wire(value: &str) -> Self {
        match value {
            "new" => Self::New,
            "connecting" => Self::Connecting,
            "connected" => Self::Connected,
            "disconnected" => Self::Disconnected,
            "failed" => Self::Failed,
            "closed" => Self::Closed,
            _ => Self::New,
        }
    }
}

/// Normalized `RTCPeerConnection.iceConnectionState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IceConnectionState {
    New,
    Checking,
    Connected,
    Completed,
    Disconnected,
    Failed,
    Closed,
}

impl IceConnectionState {
    fn from_wire(value: &str) -> Self {
        match value {
            "new" => Self::New,
            "checking" => Self::Checking,
            "connected" => Self::Connected,
            "completed" => Self::Completed,
            "disconnected" => Self::Disconnected,
            "failed" => Self::Failed,
            "closed" => Self::Closed,
            _ => Self::New,
        }
    }
}

/// Active remote media tracks currently attached to the peer connection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RemoteMediaState {
    pub has_audio: bool,
    pub has_video: bool,
    pub has_screen: bool,
}

/// Result returned by [`CallBridge::start_screen_share`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScreenShareStartResult {
    /// `true` when Slot 1 screen transceiver was newly added or changed direction and requires SDP
    /// renegotiation.
    pub needs_reneg: bool,
    /// `true` when tab/system audio was captured alongside screen video and mixed into outbound audio.
    pub has_audio: bool,
}

/// Kind of selectable media device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaDeviceKind {
    AudioInput,
    VideoInput,
    AudioOutput,
}

impl MediaDeviceKind {
    fn from_wire(value: &str) -> Option<Self> {
        match value {
            "audioinput" => Some(Self::AudioInput),
            "videoinput" => Some(Self::VideoInput),
            "audiooutput" => Some(Self::AudioOutput),
            _ => None,
        }
    }
}

/// Enumerated microphone, camera, or speaker device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaDeviceInfo {
    pub device_id: String,
    pub kind: MediaDeviceKind,
    pub label: String,
}

/// Periodic local and remote audio RMS speaking levels (0.0..=1.0).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct SpeakingLevels {
    pub local_level: f32,
    pub remote_level: f32,
    pub local_speaking: bool,
    pub remote_speaking: bool,
}

/// Combined E2EE transform worker counters and WebRTC transport telemetry.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CallStats {
    pub encrypted_frames: u64,
    pub decrypted_frames: u64,
    pub dropped_frames: u64,
    pub active_send_epoch: Option<u32>,
    pub audio_bytes_sent: u64,
    pub audio_bytes_received: u64,
    pub video_bytes_sent: u64,
    pub video_bytes_received: u64,
    pub video_frames_decoded: u64,
    pub video_frames_encoded: u64,
    pub round_trip_time_ms: Option<f64>,
    pub candidate_pair_type: Option<String>,
}

/// Event callbacks delivered from [`CallBridge`] to the Rust call state machine.
#[derive(Clone)]
pub struct CallBridgeCallbacks {
    /// Fired for each gathered ICE candidate (`Some`), and with `None` when ICE gathering completes.
    pub on_ice_candidate: Rc<dyn Fn(Option<IceCandidateInfo>)>,
    /// Fired whenever `RTCPeerConnection.connectionState` changes.
    pub on_connection_state: Rc<dyn Fn(ConnectionState)>,
    /// Fired whenever `RTCPeerConnection.iceConnectionState` changes.
    pub on_ice_connection_state: Rc<dyn Fn(IceConnectionState)>,
    /// Fired when remote audio/video track availability changes.
    pub on_remote_track: Rc<dyn Fn(RemoteMediaState)>,
    /// Fired when the ordered `"e2ee-call-ctrl"` `RTCDataChannel` opens.
    pub on_control_open: Rc<dyn Fn()>,
    /// Fired when the `"e2ee-call-ctrl"` `RTCDataChannel` closes.
    pub on_control_close: Rc<dyn Fn()>,
    /// Fired with raw encrypted binary frames received over `"e2ee-call-ctrl"`.
    pub on_control_message: Rc<dyn Fn(Vec<u8>)>,
    /// Fired when the browser stops an active screen share (e.g. native "Stop sharing" button).
    pub on_screen_share_ended: Rc<dyn Fn()>,
    /// Fired when a captured tab/system screen audio track ends independently of screen video.
    pub on_screen_audio_ended: Rc<dyn Fn()>,
    /// Fired when the OS unexpectedly terminates the local camera track (e.g. mobile backgrounding).
    pub on_local_video_ended: Rc<dyn Fn()>,
    /// Fired when Safari/iOS blocks remote audio playback (`true` on `NotAllowedError`) or resumes
    /// playback (`false`).
    pub on_autoplay_blocked: Rc<dyn Fn(bool)>,
    /// Fired periodically (~150 ms) with local/remote speaking levels.
    pub on_speaking_levels: Rc<dyn Fn(SpeakingLevels)>,
    /// Fired when OS/browser `MediaSession` dispatches a call action (`"togglemicrophone"`,
    /// `"togglecamera"`, or `"hangup"`).
    pub on_media_session_action: Rc<dyn Fn(String)>,
    /// Fired when browser Picture-in-Picture enters (`true`) or exits (`false`) for a call video
    /// element (via manual toggle, auto-PiP, `visibilitychange`, or OS PiP window close).
    pub on_pip_state_changed: Rc<dyn Fn(bool)>,
    /// Fired on unrecoverable worker or WebRTC bridge errors.
    pub on_error: Rc<dyn Fn(String)>,
}

impl Default for CallBridgeCallbacks {
    fn default() -> Self {
        Self {
            on_ice_candidate: Rc::new(|_| {}),
            on_connection_state: Rc::new(|_| {}),
            on_ice_connection_state: Rc::new(|_| {}),
            on_remote_track: Rc::new(|_| {}),
            on_control_open: Rc::new(|| {}),
            on_control_close: Rc::new(|| {}),
            on_control_message: Rc::new(|_| {}),
            on_screen_share_ended: Rc::new(|| {}),
            on_screen_audio_ended: Rc::new(|| {}),
            on_local_video_ended: Rc::new(|| {}),
            on_autoplay_blocked: Rc::new(|_| {}),
            on_speaking_levels: Rc::new(|_| {}),
            on_media_session_action: Rc::new(|_| {}),
            on_pip_state_changed: Rc::new(|_| {}),
            on_error: Rc::new(|_| {}),
        }
    }
}

fn parse_capabilities_json(json: &str) -> CallCapabilities {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(json) else {
        return CallCapabilities {
            supported: false,
            transform_mode: TransformMode::Unsupported,
            screen_share_supported: false,
            can_set_audio_output: false,
            reason: Some("Could not inspect browser WebRTC capabilities.".to_string()),
        };
    };
    let transform_mode = val
        .get("transformMode")
        .and_then(serde_json::Value::as_str)
        .map(TransformMode::from_wire)
        .unwrap_or(TransformMode::Unsupported);
    let supported = val
        .get("supported")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
        && transform_mode != TransformMode::Unsupported;
    let screen_share_supported = val
        .get("screenShareSupported")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let can_set_audio_output = val
        .get("canSetAudioOutput")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let reason = val
        .get("reason")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    CallCapabilities {
        supported,
        transform_mode,
        screen_share_supported,
        can_set_audio_output,
        reason,
    }
}

fn parse_ice_candidate_json(json: &str) -> Option<IceCandidateInfo> {
    let val = serde_json::from_str::<serde_json::Value>(json).ok()?;
    let candidate = val.get("candidate")?.as_str()?.to_string();
    if candidate.is_empty() {
        return None;
    }
    let sdp_mid = val
        .get("sdpMid")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string);
    let sdp_mline_index = val
        .get("sdpMLineIndex")
        .and_then(serde_json::Value::as_u64)
        .and_then(|v| u32::try_from(v).ok());
    Some(IceCandidateInfo {
        candidate,
        sdp_mid,
        sdp_mline_index,
    })
}

fn parse_devices_json(json: &str) -> Result<Vec<MediaDeviceInfo>, String> {
    let val = serde_json::from_str::<serde_json::Value>(json)
        .map_err(|e| format!("invalid media devices payload: {e}"))?;
    let arr = val
        .as_array()
        .ok_or_else(|| "media devices payload is not an array".to_string())?;
    let mut devices = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(kind_str) = item.get("kind").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let Some(kind) = MediaDeviceKind::from_wire(kind_str) else {
            continue;
        };
        let device_id = item
            .get("deviceId")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string();
        let label = item
            .get("label")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string();
        devices.push(MediaDeviceInfo {
            device_id,
            kind,
            label,
        });
    }
    Ok(devices)
}

fn parse_stats_json(json: &str) -> Result<CallStats, String> {
    let val = serde_json::from_str::<serde_json::Value>(json)
        .map_err(|e| format!("invalid call stats payload: {e}"))?;
    let u64_field = |key: &str| {
        val.get(key)
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0)
    };
    let active_send_epoch = val
        .get("activeSendEpoch")
        .and_then(serde_json::Value::as_u64)
        .and_then(|v| u32::try_from(v).ok());
    let round_trip_time_ms = val
        .get("roundTripTimeMs")
        .and_then(serde_json::Value::as_f64)
        .filter(|v| v.is_finite() && *v >= 0.0);
    let candidate_pair_type = val
        .get("candidatePairType")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Ok(CallStats {
        encrypted_frames: u64_field("encryptedFrames"),
        decrypted_frames: u64_field("decryptedFrames"),
        dropped_frames: u64_field("droppedFrames"),
        active_send_epoch,
        audio_bytes_sent: u64_field("audioBytesSent"),
        audio_bytes_received: u64_field("audioBytesReceived"),
        video_bytes_sent: u64_field("videoBytesSent"),
        video_bytes_received: u64_field("videoBytesReceived"),
        video_frames_decoded: u64_field("videoFramesDecoded"),
        video_frames_encoded: u64_field("videoFramesEncoded"),
        round_trip_time_ms,
        candidate_pair_type,
    })
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen(inline_js = r#"
const SPEAKING_THRESHOLD = 0.03;
const SPEAKING_POLL_MS = 150;
const MAX_PENDING_CANDIDATES = 128;
const WORKER_RPC_TIMEOUT_MS = 5000;
const VIDEO_IDEAL_CAPS = {
  width: { ideal: 1280, max: 1920 },
  height: { ideal: 720, max: 1920 },
  frameRate: { ideal: 30, max: 30 },
};

const CALL_MEDIA_SESSION_TITLE = 'ratchetx2 · Encrypted call';
const CALL_MEDIA_SESSION_ARTIST = 'Pure-PQC E2EE';
const CALL_MEDIA_SESSION_ACTIONS = [
  'play',
  'pause',
  'togglemicrophone',
  'togglecamera',
  'hangup',
  'enterpictureinpicture',
];

let activeRingtone = null;
let sharedAudioCtx = null;
let activeMediaSessionController = null;

function getSharedAudioContext(createIfMissing = true) {
  if (sharedAudioCtx && sharedAudioCtx.state === 'closed') {
    sharedAudioCtx = null;
  }
  if (!sharedAudioCtx && createIfMissing) {
    const Ctor = globalThis.AudioContext || globalThis.webkitAudioContext;
    if (typeof Ctor === 'function') {
      try {
        sharedAudioCtx = new Ctor();
      } catch {
        sharedAudioCtx = null;
      }
    }
  }
  return sharedAudioCtx;
}

function resumeAudioContextIfNeeded(ctx) {
  if (!ctx) {
    return;
  }
  if (ctx.state === 'suspended' || ctx.state === 'interrupted') {
    try {
      const p = ctx.resume();
      if (p && typeof p.catch === 'function') {
        p.catch(() => {});
      }
    } catch {
      // Resume requires user gesture on Safari/iOS.
    }
  }
}

export function js_unlock_audio_context() {
  const ctx = getSharedAudioContext(true);
  if (!ctx || ctx.state === 'closed') {
    return;
  }
  resumeAudioContextIfNeeded(ctx);
  try {
    const buf = ctx.createBuffer(1, 1, ctx.sampleRate || 22050);
    const src = ctx.createBufferSource();
    src.buffer = buf;
    src.connect(ctx.destination);
    src.start(0);
  } catch {
    // Best-effort iOS Safari Web Audio unlock.
  }
}

export function js_resume_audio_context() {
  const ctx = getSharedAudioContext(false);
  resumeAudioContextIfNeeded(ctx);
}

export function js_stop_all_ringtones() {
  if (!activeRingtone) {
    return;
  }
  const current = activeRingtone;
  activeRingtone = null;
  if (current.timer !== null) {
    clearInterval(current.timer);
  }
  for (const t of current.timeouts) {
    clearTimeout(t);
  }
  for (const osc of current.oscillators) {
    try {
      osc.stop();
    } catch {
      // Oscillator already ended.
    }
    try {
      osc.disconnect();
    } catch {
      // Already disconnected.
    }
  }
  // Keep `sharedAudioCtx` alive and unlocked for call analysers and voice recording.
}

function scheduleDualTone(state, freqs, durationSec, gainLevel, delayMs) {
  const run = () => {
    if (activeRingtone !== state || !state.ctx || state.ctx.state === 'closed') {
      return;
    }
    try {
      resumeAudioContextIfNeeded(state.ctx);
      if (state.ctx.state !== 'running') {
        // Never schedule oscillators while suspended/interrupted so bursts do not pile up at t=0.
        return;
      }
      const now = state.ctx.currentTime;
      const gain = state.ctx.createGain();
      gain.gain.setValueAtTime(0.0001, now);
      gain.gain.exponentialRampToValueAtTime(gainLevel, now + 0.02);
      gain.gain.setValueAtTime(gainLevel, now + Math.max(0.03, durationSec - 0.04));
      gain.gain.exponentialRampToValueAtTime(0.0001, now + durationSec);
      gain.connect(state.ctx.destination);

      for (const freq of freqs) {
        const osc = state.ctx.createOscillator();
        osc.type = 'sine';
        osc.frequency.setValueAtTime(freq, now);
        osc.connect(gain);
        state.oscillators.add(osc);
        osc.onended = () => {
          state.oscillators.delete(osc);
          try {
            osc.disconnect();
          } catch {
            // Ignore disconnect errors.
          }
        };
        osc.start(now);
        osc.stop(now + durationSec + 0.02);
      }
    } catch {
      // Audio playback blocked by autoplay policy.
    }
  };
  if (delayMs <= 0) {
    run();
  } else {
    const id = setTimeout(() => {
      state.timeouts.delete(id);
      run();
    }, delayMs);
    state.timeouts.add(id);
  }
}

export function js_play_ringtone(incoming) {
  js_stop_all_ringtones();
  const ctx = getSharedAudioContext(true);
  if (!ctx) {
    return;
  }
  resumeAudioContextIfNeeded(ctx);
  const state = {
    ctx,
    timer: null,
    timeouts: new Set(),
    oscillators: new Set(),
  };
  activeRingtone = state;

  const playCycle = () => {
    if (activeRingtone !== state) {
      return;
    }
    if (incoming) {
      // Gentle two-pulse chime (A4 + C#5).
      scheduleDualTone(state, [440, 554.37], 0.35, 0.11, 0);
      scheduleDualTone(state, [440, 554.37], 0.35, 0.11, 480);
    } else {
      // Soft standard ringback cadence (440 Hz + 480 Hz).
      scheduleDualTone(state, [440, 480], 1.1, 0.055, 0);
    }
  };

  playCycle();
  state.timer = setInterval(playCycle, incoming ? 2800 : 3800);
}

function canSetAudioOutput() {
  return (
    typeof globalThis.HTMLMediaElement !== 'undefined' &&
    Boolean(globalThis.HTMLMediaElement.prototype) &&
    'setSinkId' in globalThis.HTMLMediaElement.prototype
  );
}

function safeSetMediaSessionActionHandler(ms, action, handler) {
  if (!ms || typeof ms.setActionHandler !== 'function') {
    return;
  }
  try {
    ms.setActionHandler(action, handler);
  } catch {
    // Safari and Firefox throw TypeError for unsupported WebRTC MediaSession actions.
  }
}

function safeSetMediaSessionMetadata(ms, metadata) {
  if (!ms) {
    return;
  }
  try {
    if (metadata === null) {
      ms.metadata = null;
    } else if (typeof globalThis.MediaMetadata === 'function') {
      ms.metadata = new globalThis.MediaMetadata(metadata);
    }
  } catch {
    // MediaMetadata may be unavailable or restricted in some WebViews.
  }
}

function safeSetMediaSessionPlaybackState(ms, state) {
  if (!ms) {
    return;
  }
  try {
    ms.playbackState = state;
  } catch {
    // Ignore unsupported playbackState assignment.
  }
}

function safeSetMicrophoneActive(ms, active) {
  if (!ms || typeof ms.setMicrophoneActive !== 'function') {
    return;
  }
  try {
    ms.setMicrophoneActive(Boolean(active));
  } catch {
    // Feature-detected individually for Safari/Firefox compatibility.
  }
}

function safeSetCameraActive(ms, active) {
  if (!ms || typeof ms.setCameraActive !== 'function') {
    return;
  }
  try {
    ms.setCameraActive(Boolean(active));
  } catch {
    // Feature-detected individually for Safari/Firefox compatibility.
  }
}

function isElementHidden(el) {
  if (!el || el.hidden) {
    return true;
  }
  if (typeof el.closest === 'function') {
    try {
      if (el.closest('[hidden]')) {
        return true;
      }
    } catch {
      // Ignore partial DOM shim errors.
    }
  }
  return false;
}

function hasLiveVideoTrack(el) {
  const stream = el?.srcObject;
  return Boolean(
    stream &&
      typeof stream.getVideoTracks === 'function' &&
      stream.getVideoTracks().some((t) => t && t.readyState === 'live'),
  );
}

export function js_is_pip_supported() {
  if (typeof document === 'undefined') {
    return false;
  }
  if (Boolean(document.pictureInPictureEnabled)) {
    return true;
  }
  if (
    typeof globalThis.HTMLVideoElement !== 'undefined' &&
    Boolean(globalThis.HTMLVideoElement.prototype) &&
    typeof globalThis.HTMLVideoElement.prototype.webkitSetPresentationMode === 'function'
  ) {
    if (typeof document.createElement === 'function') {
      try {
        const probe = document.createElement('video');
        return probe && typeof probe.webkitSupportsPresentationMode === 'function'
          ? Boolean(probe.webkitSupportsPresentationMode('picture-in-picture'))
          : true;
      } catch {
        return false;
      }
    }
    return true;
  }
  return false;
}

function videoElementHasLiveVideo(el) {
  if (!el) {
    return false;
  }
  if (hasLiveVideoTrack(el)) {
    return true;
  }
  return Number(el.readyState) >= 1 && Number(el.videoWidth) > 0;
}

export function js_check_capabilities() {
  const hasPc = typeof globalThis.RTCPeerConnection === 'function';
  const hasMedia =
    typeof navigator !== 'undefined' &&
    Boolean(navigator.mediaDevices) &&
    typeof navigator.mediaDevices.getUserMedia === 'function';
  const hasWorker = typeof globalThis.Worker === 'function';
  const hasSubtle = typeof globalThis.crypto !== 'undefined' && Boolean(globalThis.crypto.subtle);
  const screenShareSupported = Boolean(
    typeof navigator !== 'undefined' &&
      navigator.mediaDevices &&
      typeof navigator.mediaDevices.getDisplayMedia === 'function',
  );
  const audioOutputSupported = canSetAudioOutput();

  let transformMode = 'unsupported';
  if (
    typeof globalThis.RTCRtpScriptTransform === 'function' &&
    typeof globalThis.RTCRtpSender !== 'undefined' &&
    Boolean(globalThis.RTCRtpSender.prototype) &&
    'transform' in globalThis.RTCRtpSender.prototype &&
    typeof globalThis.RTCRtpReceiver !== 'undefined' &&
    Boolean(globalThis.RTCRtpReceiver.prototype) &&
    'transform' in globalThis.RTCRtpReceiver.prototype
  ) {
    transformMode = 'script_transform';
  } else if (
    typeof globalThis.RTCRtpSender !== 'undefined' &&
    typeof globalThis.RTCRtpSender.prototype?.createEncodedStreams === 'function' &&
    typeof globalThis.RTCRtpReceiver !== 'undefined' &&
    typeof globalThis.RTCRtpReceiver.prototype?.createEncodedStreams === 'function'
  ) {
    transformMode = 'legacy_encoded_streams';
  }

  let reason = null;
  if (!hasPc || !hasMedia) {
    reason = 'This browser does not support WebRTC media calling in this context.';
  } else if (!hasWorker || !hasSubtle) {
    reason = 'Web Workers and WebCrypto are required for end-to-end encrypted calls.';
  } else if (transformMode === 'unsupported') {
    reason =
      'This browser does not support WebRTC Encoded Transforms required for post-quantum end-to-end encrypted calls.';
  }

  return JSON.stringify({
    supported: reason === null,
    transformMode,
    screenShareSupported,
    canSetAudioOutput: audioOutputSupported,
    reason,
  });
}

export async function js_enumerate_devices() {
  if (
    typeof navigator === 'undefined' ||
    !navigator.mediaDevices ||
    typeof navigator.mediaDevices.enumerateDevices !== 'function'
  ) {
    return '[]';
  }
  const allowAudioOutput = canSetAudioOutput();
  const devices = await navigator.mediaDevices.enumerateDevices();
  const list = devices
    .filter(
      (d) =>
        d.kind === 'audioinput' ||
        d.kind === 'videoinput' ||
        (allowAudioOutput && d.kind === 'audiooutput'),
    )
    .map((d) => ({
      deviceId: d.deviceId || '',
      kind: d.kind,
      label: d.label || '',
    }));
  return JSON.stringify(list);
}

function preferVp8CodecOnTransceiver(transceiver) {
  try {
    if (
      !transceiver ||
      typeof transceiver.setCodecPreferences !== 'function' ||
      typeof globalThis.RTCRtpReceiver === 'undefined' ||
      typeof globalThis.RTCRtpReceiver.getCapabilities !== 'function'
    ) {
      return;
    }
    const caps = globalThis.RTCRtpReceiver.getCapabilities('video');
    if (!caps || !Array.isArray(caps.codecs) || caps.codecs.length === 0) {
      return;
    }
    const mimeOf = (codec) =>
      typeof codec?.mimeType === 'string' ? codec.mimeType.trim().toLowerCase() : '';
    const isUnsupportedE2eeVideoCodec = (codec) => {
      const m = mimeOf(codec);
      // Exclude HEVC/H.265 (2-byte NAL headers) and AV1 (variable-length OBU framing) because
      // codec-specific RTP packetizers reject encrypted payloads after byte 0/1.
      return (
        m === 'video/h265' ||
        m === 'video/hevc' ||
        m === 'video/av1' ||
        m === 'video/av01' ||
        m === 'video/av1x'
      );
    };
    const isRtx = (codec) => mimeOf(codec) === 'video/rtx';
    const isAuxCodec = (codec) => {
      const m = mimeOf(codec);
      return (
        m === 'video/rtx' ||
        m === 'video/red' ||
        m === 'video/ulpfec' ||
        m === 'video/flexfec-03'
      );
    };
    const aptFromFmtp = (codec) => {
      const fmtp = typeof codec?.sdpFmtpLine === 'string' ? codec.sdpFmtpLine : '';
      const match = /(?:^|[;\s])apt=(\d+)(?:$|[;\s])/i.exec(fmtp);
      return match ? Number(match[1]) : null;
    };

    const excludedPayloadTypes = new Set();
    let totalRtxCount = 0;
    for (const codec of caps.codecs) {
      if (isRtx(codec)) {
        totalRtxCount += 1;
      } else if (isUnsupportedE2eeVideoCodec(codec) && typeof codec?.payloadType === 'number') {
        excludedPayloadTypes.add(codec.payloadType);
      }
    }

    const vp8 = [];
    const rest = [];
    let hasPairedRtx = false;
    let excludedUnsupported = false;
    for (let i = 0; i < caps.codecs.length; i += 1) {
      const codec = caps.codecs[i];
      const mime = mimeOf(codec);
      if (isUnsupportedE2eeVideoCodec(codec)) {
        excludedUnsupported = true;
        const next = caps.codecs[i + 1];
        if (next && isRtx(next)) {
          const apt = aptFromFmtp(next);
          if (
            (apt !== null && excludedPayloadTypes.has(apt)) ||
            (apt === null && totalRtxCount > 1)
          ) {
            i += 1;
          }
        }
        continue;
      }
      if (isRtx(codec)) {
        const apt = aptFromFmtp(codec);
        if (apt !== null && excludedPayloadTypes.has(apt)) {
          continue;
        }
      }
      if (mime === 'video/vp8') {
        vp8.push(codec);
        const next = caps.codecs[i + 1];
        if (next && isRtx(next)) {
          const apt = aptFromFmtp(next);
          if (apt === null || !excludedPayloadTypes.has(apt)) {
            vp8.push(next);
            hasPairedRtx = true;
            i += 1;
          }
        }
      } else {
        rest.push(codec);
      }
    }
    const ordered = [...vp8, ...rest];
    const hasVideoCodec = ordered.some((c) => !isAuxCodec(c));
    if (!hasVideoCodec) {
      return;
    }
    if (vp8.length > 0 && !hasPairedRtx) {
      const rtxIdx = rest.findIndex((c) => isRtx(c));
      if (rtxIdx >= 0) {
        vp8.push(rest.splice(rtxIdx, 1)[0]);
      }
    }
    if (vp8.length > 0 || excludedUnsupported) {
      transceiver.setCodecPreferences([...vp8, ...rest]);
    }
  } catch {
    // Codec preference ordering is best-effort.
  }
}

function pickPrimaryCodecMime(params, kind) {
  const codecs = params?.codecs;
  if (!Array.isArray(codecs) || codecs.length === 0) {
    return '';
  }
  const prefix = `${kind}/`;
  for (const codec of codecs) {
    const mime = typeof codec?.mimeType === 'string' ? codec.mimeType.trim() : '';
    const lower = mime.toLowerCase();
    if (!lower.startsWith(prefix)) {
      continue;
    }
    if (
      lower === 'video/rtx' ||
      lower === 'video/red' ||
      lower === 'video/ulpfec' ||
      lower === 'video/flexfec-03' ||
      lower === 'audio/cn' ||
      lower === 'audio/telephone-event'
    ) {
      continue;
    }
    return mime;
  }
  return typeof codecs[0]?.mimeType === 'string' ? codecs[0].mimeType.trim() : '';
}

function isOverconstrainedError(err) {
  const name = err?.name;
  return name === 'OverconstrainedError' || name === 'ConstraintNotSatisfiedError';
}

function getTransceiverMediaKind(transceiver) {
  return (
    transceiver?.receiver?.track?.kind ||
    transceiver?.sender?.track?.kind ||
    transceiver?.kind ||
    ''
  );
}

function isVideoTransceiver(transceiver) {
  return Boolean(transceiver && !transceiver.stopped && getTransceiverMediaKind(transceiver) === 'video');
}

function parseVideoMidsFromSdp(sdp) {
  if (typeof sdp !== 'string' || sdp.length === 0) {
    return [];
  }
  const mids = [];
  let currentKind = '';
  for (const rawLine of sdp.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line.startsWith('m=')) {
      const spaceIdx = line.indexOf(' ');
      currentKind = (spaceIdx > 2 ? line.slice(2, spaceIdx) : line.slice(2)).toLowerCase();
    } else if (currentKind === 'video' && line.startsWith('a=mid:')) {
      const mid = line.slice(6).trim();
      if (mid.length > 0) {
        mids.push(mid);
      }
    }
  }
  return mids;
}

function replaceSingleStreamTrack(stream, track) {
  if (!stream) {
    return;
  }
  for (const existing of stream.getTracks()) {
    if (!track || existing.id !== track.id) {
      stream.removeTrack(existing);
    }
  }
  if (track && !stream.getTrackById(track.id)) {
    stream.addTrack(track);
  }
}

function inferFacingFromLabel(label, fallbackFacing = 'user') {
  const lower = typeof label === 'string' ? label.toLowerCase() : '';
  if (/(^|[^a-z0-9])(back|rear|environment)([^a-z0-9]|$)/.test(lower)) {
    return 'environment';
  }
  if (/(^|[^a-z0-9])(front|user|facetime)([^a-z0-9]|$)/.test(lower)) {
    return 'user';
  }
  return fallbackFacing === 'environment' ? 'environment' : 'user';
}

function detectTrackCameraInfo(track, fallbackFacing = 'user') {
  const settings = typeof track?.getSettings === 'function' ? track.getSettings() : null;
  const rawFacing =
    typeof settings?.facingMode === 'string' ? settings.facingMode.trim().toLowerCase() : '';
  let facingMode = '';
  if (rawFacing === 'environment' || rawFacing === 'user') {
    facingMode = rawFacing;
  } else {
    facingMode = inferFacingFromLabel(track?.label, fallbackFacing);
  }
  const deviceId =
    typeof settings?.deviceId === 'string' && settings.deviceId.length > 0
      ? settings.deviceId
      : null;
  return {
    facingMode,
    deviceId,
    mirrored: facingMode !== 'environment',
  };
}

function stopTracks(tracks) {
  for (const track of tracks) {
    if (!track) {
      continue;
    }
    try {
      track.onended = null;
      track.onmute = null;
      track.onunmute = null;
      track.stop();
    } catch {
      // Track already stopped.
    }
  }
}

function parseIceServersJson(iceServersJson) {
  let iceServers = [];
  if (typeof iceServersJson === 'string' && iceServersJson.trim() !== '') {
    const parsed = JSON.parse(iceServersJson);
    if (Array.isArray(parsed)) {
      iceServers = parsed;
    } else if (parsed && Array.isArray(parsed.iceServers)) {
      iceServers = parsed.iceServers;
    }
  }
  return iceServers;
}

export class JsCallController {
  constructor(workerUrl, iceServersJson, relayOnly, callbacks) {
    const caps = JSON.parse(js_check_capabilities());
    if (!caps.supported) {
      throw new Error(caps.reason || 'WebRTC E2EE calling is unsupported in this browser.');
    }

    const iceServers = parseIceServersJson(iceServersJson);

    this.disposed = false;
    this.mediaStopped = false;
    this.transformMode = caps.transformMode;
    this.callbacks = callbacks || {};
    this.nextReqId = 1;
    this.nextTransformId = 1;
    this.pendingWorkerReqs = new Map();
    this.transformedSenders = new WeakSet();
    this.transformedReceivers = new WeakSet();
    this.senderTransformIds = new WeakMap();
    this.receiverTransformIds = new WeakMap();
    this.transformOwners = new Map();
    this.intentionallyStoppedTransforms = new Set();
    this.pendingRemoteCandidates = [];
    this.pendingRemoteSdp = null;
    this.makingOffer = false;
    this.ignoreOffer = false;
    this.lastCodecHints = new Map();

    this.localAudioTrack = null;
    this.localVideoTrack = null;
    this.screenTrack = null;
    this.screenAudioTrack = null;
    this.screenAudioMixer = null;
    this.pendingAudioMixer = null;
    this.pendingAudioTrack = null;
    this.audioSender = null;
    this.videoSender = null;
    this.screenSender = null;
    this.audioMuted = false;
    this.videoEnabled = false;
    this.preferredFacingMode = 'user';
    this.selectedAudioDeviceId = null;
    this.selectedVideoDeviceId = null;
    this.selectedAudioOutputDeviceId = null;
    this.appliedSinkByElement = new WeakMap();
    this.currentCameraInfo = { facingMode: 'user', deviceId: null, mirrored: true };
    this.localStream = new MediaStream();
    this.localCameraStream = new MediaStream();
    this.localScreenStream = new MediaStream();
    this.remoteStream = new MediaStream();
    this.remoteCameraTrack = null;
    this.remoteScreenTrack = null;
    this.remoteCameraStream = null;
    this.remoteScreenStream = null;
    this.remoteAudioStream = null;
    this.lastRemoteAudioTrackIds = '';
    this.autoplayBlocked = false;
    this.legacySingleElementMode = false;
    this.localCameraElementId = null;
    this.localScreenElementId = null;
    this.remoteCameraElementId = null;
    this.remoteScreenElementId = null;
    this.remoteAudioElementId = null;
    this.controlChannel = null;
    this.wakeLock = null;
    this.wakeLockRequestId = 0;
    this.mediaSessionActive = false;
    this.pipActive = false;
    this.autoEnteredPip = false;
    this.pendingAutoPip = false;
    this.pipRequestPending = false;
    this.pipVideoEl = null;
    this.boundOnEnterPip = null;
    this.boundOnLeavePip = null;
    this.boundOnWebkitPresentationModeChanged = null;
    this.boundOnVisibilityChange = null;
    this.cameraOpGen = 0;
    this.cameraOpQueue = Promise.resolve();
    this.audioOpGen = 0;
    this.audioOpQueue = Promise.resolve();
    this.screenShareOpGen = 0;
    this.initialMediaInFlight = false;

    this.analyserCtx = null;
    this.localAnalyser = null;
    this.localAnalyserSource = null;
    this.localAnalyserBuf = null;
    this.remoteAnalyser = null;
    this.remoteAnalyserSource = null;
    this.remoteAnalyserBuf = null;
    this.speakingTimer = null;
    this.flushTimer = null;
    this.flushResolve = null;

    this.worker = new Worker(workerUrl);
    this.worker.onmessage = (event) => this._handleWorkerMessage(event);
    this.worker.onerror = (event) => {
      event.preventDefault?.();
      this._rejectPendingWorkerReqs('call encryption worker failed');
      this._emitError('Call encryption worker crashed.');
    };
    this.worker.onmessageerror = () => {
      this._rejectPendingWorkerReqs('call encryption worker message error');
      this._emitError('Call encryption worker message could not be decoded.');
    };

    const pcConfig = {
      iceServers,
      iceTransportPolicy: relayOnly ? 'relay' : 'all',
      bundlePolicy: 'max-bundle',
      rtcpMuxPolicy: 'require',
    };
    if (this.transformMode === 'legacy_encoded_streams') {
      pcConfig.encodedInsertableStreams = true;
    }

    try {
      this.pc = new RTCPeerConnection(pcConfig);
    } catch (err) {
      this.dispose();
      throw err;
    }

    this.pc.onicecandidate = (event) => {
      if (this.disposed) {
        return;
      }
      if (!event.candidate || !event.candidate.candidate) {
        this._call('onIceCandidate', '');
        return;
      }
      this._call(
        'onIceCandidate',
        JSON.stringify({
          candidate: event.candidate.candidate,
          sdpMid: event.candidate.sdpMid ?? null,
          sdpMLineIndex:
            typeof event.candidate.sdpMLineIndex === 'number'
              ? event.candidate.sdpMLineIndex
              : null,
        }),
      );
    };

    this.pc.onconnectionstatechange = () => {
      if (this.disposed || !this.pc) {
        return;
      }
      this._call('onConnectionState', this.pc.connectionState || 'new');
    };

    this.pc.oniceconnectionstatechange = () => {
      if (this.disposed || !this.pc) {
        return;
      }
      this._call('onIceConnectionState', this.pc.iceConnectionState || 'new');
    };

    this.pc.ontrack = (event) => {
      if (this.disposed) {
        return;
      }
      const track = event.track;
      if (!track) {
        return;
      }
      const transceiver =
        event.transceiver ||
        (event.receiver && this.pc
          ? this.pc.getTransceivers().find((t) => !t.stopped && t.receiver === event.receiver)
          : null);
      let mediaKind = track.kind;
      let isScreen = false;
      if (track.kind === 'video') {
        const slotKind = this._videoSlotKind(transceiver);
        mediaKind = slotKind || 'video';
        isScreen = mediaKind === 'screen';
      }
      if (
        event.receiver &&
        (mediaKind === 'audio' || mediaKind === 'video' || mediaKind === 'screen')
      ) {
        this._attachReceiverTransform(event.receiver, mediaKind);
      }
      if (track.kind === 'video' && transceiver) {
        preferVp8CodecOnTransceiver(transceiver);
      }
      this._syncCodecHints();
      if (track.kind === 'audio') {
        for (const existing of this.remoteStream.getAudioTracks()) {
          if (existing.id !== track.id) {
            this.remoteStream.removeTrack(existing);
          }
        }
        if (!this.remoteStream.getTrackById(track.id)) {
          this.remoteStream.addTrack(track);
        }
        track.onended = () => {
          if (this.disposed) {
            return;
          }
          this.remoteStream.removeTrack(track);
          this._syncMediaElements();
          this._emitRemoteMediaState();
        };
        track.onmute = () => {
          if (!this.disposed) {
            this._emitRemoteMediaState();
          }
        };
        track.onunmute = () => {
          if (!this.disposed) {
            this._emitRemoteMediaState();
          }
        };
        this._setupRemoteAnalyser();
      } else if (track.kind === 'video') {
        if (isScreen) {
          if (this.remoteScreenTrack !== track || !this.remoteScreenStream) {
            this.remoteScreenTrack = track;
            this.remoteScreenStream = new MediaStream([track]);
          }
        } else if (this.remoteCameraTrack !== track || !this.remoteCameraStream) {
          this.remoteCameraTrack = track;
          this.remoteCameraStream = new MediaStream([track]);
        }
        track.onended = () => {
          if (this.disposed) {
            return;
          }
          if (isScreen && this.remoteScreenTrack === track) {
            this.remoteScreenTrack = null;
            this.remoteScreenStream = null;
          } else if (!isScreen && this.remoteCameraTrack === track) {
            this.remoteCameraTrack = null;
            this.remoteCameraStream = null;
          }
          this._syncMediaElements();
          this._emitRemoteMediaState();
        };
        track.onmute = () => {
          if (!this.disposed) {
            this._emitRemoteMediaState();
          }
        };
        track.onunmute = () => {
          if (!this.disposed) {
            this._emitRemoteMediaState();
          }
        };
      }
      this._syncMediaElements();
      this._emitRemoteMediaState();
    };

    this.pc.ondatachannel = (event) => {
      if (this.disposed || !event.channel) {
        return;
      }
      if (event.channel.label === 'e2ee-call-ctrl') {
        this._wireControlChannel(event.channel);
      }
    };

    this._acquireWakeLock();
  }

  _call(name, ...args) {
    if (this.disposed) {
      return;
    }
    const fn = this.callbacks?.[name];
    if (typeof fn === 'function') {
      try {
        fn(...args);
      } catch {
        // Never let callback errors crash browser event dispatch.
      }
    }
  }

  _emitError(message) {
    this._call('onError', String(message));
  }

  _emitRemoteMediaState() {
    const hasAudio = this.remoteStream
      .getAudioTracks()
      .some((t) => t.readyState === 'live');
    const hasVideo = Boolean(this.remoteCameraTrack && this.remoteCameraTrack.readyState === 'live');
    const hasScreen = Boolean(
      this.remoteScreenTrack && this.remoteScreenTrack.readyState === 'live',
    );
    this._call('onRemoteTrack', hasAudio, hasVideo, hasScreen);
  }

  _getVideoTransceivers() {
    if (!this.pc || typeof this.pc.getTransceivers !== 'function') {
      return [];
    }
    return this.pc.getTransceivers().filter((t) => isVideoTransceiver(t));
  }

  _getAuthoritativeSdp() {
    if (!this.pc) {
      return '';
    }
    if (this.pendingRemoteSdp) {
      return this.pendingRemoteSdp;
    }
    if (this.pc.signalingState === 'have-local-offer') {
      return this.pc.localDescription?.sdp || this.pc.remoteDescription?.sdp || '';
    }
    return this.pc.remoteDescription?.sdp || this.pc.localDescription?.sdp || '';
  }

  _getAssociatedVideoTransceivers() {
    const all = this._getVideoTransceivers();
    const associated = all.filter((t) => t.mid !== null && t.mid !== undefined);
    if (associated.length <= 1) {
      return associated;
    }
    const sdpMids = parseVideoMidsFromSdp(this._getAuthoritativeSdp());
    if (sdpMids.length === 0) {
      return associated;
    }
    const midRank = new Map();
    for (let i = 0; i < sdpMids.length; i += 1) {
      if (!midRank.has(sdpMids[i])) {
        midRank.set(sdpMids[i], i);
      }
    }
    return associated
      .map((t, order) => ({
        t,
        order,
        rank: midRank.has(String(t.mid)) ? midRank.get(String(t.mid)) : Number.MAX_SAFE_INTEGER,
      }))
      .sort((a, b) => (a.rank !== b.rank ? a.rank - b.rank : a.order - b.order))
      .map((entry) => entry.t);
  }

  _getVideoTransceiverForSlot(slotIndex) {
    const associated = this._getAssociatedVideoTransceivers();
    if (slotIndex < associated.length) {
      return associated[slotIndex];
    }
    const unassociated = this._getVideoTransceivers().filter(
      (t) => t.mid === null || t.mid === undefined,
    );
    const ordered = [...associated, ...unassociated];
    return ordered[slotIndex] || null;
  }

  _videoSlotIndex(transceiver) {
    if (!transceiver || !isVideoTransceiver(transceiver)) {
      return -1;
    }
    const associated = this._getAssociatedVideoTransceivers();
    if (associated.length > 0) {
      if (transceiver.mid !== null && transceiver.mid !== undefined) {
        return associated.indexOf(transceiver);
      }
      return -1;
    }
    return this._getVideoTransceivers().indexOf(transceiver);
  }

  _videoSlotKind(transceiver) {
    const slot = this._videoSlotIndex(transceiver);
    if (slot < 0) {
      return null;
    }
    return slot === 0 ? 'video' : 'screen';
  }

  _wireControlChannel(channel) {
    if (this.controlChannel && this.controlChannel !== channel) {
      try {
        this.controlChannel.onopen = null;
        this.controlChannel.onclose = null;
        this.controlChannel.onmessage = null;
        this.controlChannel.onerror = null;
        this.controlChannel.close();
      } catch {
        // Ignore close errors.
      }
    }
    this.controlChannel = channel;
    channel.binaryType = 'arraybuffer';
    channel.onopen = () => {
      if (!this.disposed && this.controlChannel === channel) {
        this._call('onControlOpen');
      }
    };
    channel.onclose = () => {
      if (!this.disposed && this.controlChannel === channel) {
        this._call('onControlClose');
      }
    };
    channel.onmessage = (event) => {
      if (this.disposed || this.controlChannel !== channel) {
        return;
      }
      const data = event.data;
      if (data instanceof ArrayBuffer) {
        this._call('onControlMessage', new Uint8Array(data));
      } else if (ArrayBuffer.isView(data)) {
        this._call(
          'onControlMessage',
          new Uint8Array(data.buffer, data.byteOffset, data.byteLength),
        );
      }
    };
    channel.onerror = () => {
      // Closed state is handled by `onclose`.
    };
    if (channel.readyState === 'open') {
      this._call('onControlOpen');
    }
  }

  _attachSenderTransform(sender, mediaKind) {
    if (this.disposed || !this.worker) {
      throw new Error('call encryption worker is not available');
    }
    if (!sender) {
      throw new Error('missing RTP sender for E2EE transform');
    }
    if (this.transformedSenders.has(sender)) {
      return;
    }
    const transformId = this.nextTransformId++;
    if (this.transformMode === 'script_transform') {
      sender.transform = new RTCRtpScriptTransform(this.worker, {
        operation: 'encrypt',
        mediaKind,
        transformId,
      });
      this.transformedSenders.add(sender);
      this.senderTransformIds.set(sender, transformId);
      this.transformOwners.set(transformId, { kind: 'sender', owner: sender });
      return;
    }
    if (this.transformMode === 'legacy_encoded_streams') {
      const streams = sender.createEncodedStreams();
      this.worker.postMessage(
        {
          type: 'legacyTransform',
          operation: 'encrypt',
          mediaKind,
          transformId,
          readable: streams.readable,
          writable: streams.writable,
        },
        [streams.readable, streams.writable],
      );
      this.transformedSenders.add(sender);
      this.senderTransformIds.set(sender, transformId);
      this.transformOwners.set(transformId, { kind: 'sender', owner: sender });
      return;
    }
    throw new Error('No supported WebRTC Encoded Transform API available.');
  }

  _attachReceiverTransform(receiver, mediaKind) {
    if (this.disposed || !this.worker) {
      throw new Error('call encryption worker is not available');
    }
    if (!receiver) {
      throw new Error('missing RTP receiver for E2EE transform');
    }
    if (this.transformedReceivers.has(receiver)) {
      return;
    }
    const transformId = this.nextTransformId++;
    if (this.transformMode === 'script_transform') {
      receiver.transform = new RTCRtpScriptTransform(this.worker, {
        operation: 'decrypt',
        mediaKind,
        transformId,
      });
      this.transformedReceivers.add(receiver);
      this.receiverTransformIds.set(receiver, transformId);
      this.transformOwners.set(transformId, { kind: 'receiver', owner: receiver });
      return;
    }
    if (this.transformMode === 'legacy_encoded_streams') {
      const streams = receiver.createEncodedStreams();
      this.worker.postMessage(
        {
          type: 'legacyTransform',
          operation: 'decrypt',
          mediaKind,
          transformId,
          readable: streams.readable,
          writable: streams.writable,
        },
        [streams.readable, streams.writable],
      );
      this.transformedReceivers.add(receiver);
      this.receiverTransformIds.set(receiver, transformId);
      this.transformOwners.set(transformId, { kind: 'receiver', owner: receiver });
      return;
    }
    throw new Error('No supported WebRTC Encoded Transform API available.');
  }

  _attachAllCurrentReceiverTransforms() {
    if (!this.pc) {
      return;
    }
    for (const transceiver of this.pc.getTransceivers()) {
      if (transceiver.stopped) {
        continue;
      }
      const receiver = transceiver.receiver;
      const rawKind = getTransceiverMediaKind(transceiver);
      if (rawKind === 'audio') {
        if (receiver) {
          this._attachReceiverTransform(receiver, 'audio');
        }
      } else if (rawKind === 'video') {
        const mediaKind = this._videoSlotKind(transceiver);
        if (!mediaKind) {
          continue;
        }
        if (receiver) {
          this._attachReceiverTransform(receiver, mediaKind);
        }
        preferVp8CodecOnTransceiver(transceiver);
      }
    }
  }

  _postCodecHint(operation, mediaKind, mimeType) {
    if (this.disposed || !this.worker || !mimeType) {
      return;
    }
    const key = `${operation}:${mediaKind}`;
    if (this.lastCodecHints.get(key) === mimeType) {
      return;
    }
    this.lastCodecHints.set(key, mimeType);
    try {
      this.worker.postMessage({
        type: 'setCodecHint',
        operation,
        mediaKind,
        mimeType,
      });
    } catch {
      // Worker already terminated.
    }
  }

  _syncCodecHints() {
    if (this.disposed || !this.pc || !this.worker) {
      return;
    }
    for (const transceiver of this.pc.getTransceivers()) {
      if (transceiver.stopped) {
        continue;
      }
      const rawKind = getTransceiverMediaKind(transceiver);
      if (rawKind !== 'audio' && rawKind !== 'video') {
        continue;
      }
      let hintKind = 'audio';
      if (rawKind === 'video') {
        hintKind = this._videoSlotKind(transceiver);
        if (!hintKind) {
          continue;
        }
      }
      try {
        if (transceiver.sender && typeof transceiver.sender.getParameters === 'function') {
          const sendMime = pickPrimaryCodecMime(transceiver.sender.getParameters(), rawKind);
          if (sendMime) {
            this._postCodecHint('encrypt', hintKind, sendMime);
          }
        }
      } catch {
        // getParameters is best-effort.
      }
      try {
        if (transceiver.receiver && typeof transceiver.receiver.getParameters === 'function') {
          const recvMime = pickPrimaryCodecMime(transceiver.receiver.getParameters(), rawKind);
          if (recvMime) {
            this._postCodecHint('decrypt', hintKind, recvMime);
          }
        }
      } catch {
        // getParameters is best-effort.
      }
    }
  }

  _acquireWakeLock() {
    if (
      this.disposed ||
      this.mediaStopped ||
      this.wakeLock ||
      typeof navigator === 'undefined' ||
      !navigator.wakeLock ||
      typeof navigator.wakeLock.request !== 'function'
    ) {
      return;
    }
    if (typeof document !== 'undefined' && document.visibilityState === 'hidden') {
      return;
    }
    const reqId = ++this.wakeLockRequestId;
    navigator.wakeLock
      .request('screen')
      .then((sentinel) => {
        if (this.disposed || this.mediaStopped || reqId !== this.wakeLockRequestId) {
          sentinel.release().catch(() => {});
          return;
        }
        this.wakeLock = sentinel;
        sentinel.onrelease = () => {
          if (this.wakeLock === sentinel) {
            this.wakeLock = null;
          }
        };
      })
      .catch(() => {
        // Screen Wake Lock is best-effort across mobile browsers.
      });
  }

  _releaseWakeLock() {
    this.wakeLockRequestId += 1;
    const sentinel = this.wakeLock;
    this.wakeLock = null;
    if (sentinel) {
      sentinel.onrelease = null;
      try {
        sentinel.release().catch(() => {});
      } catch {
        // Already released.
      }
    }
  }

  _setPipActive(active) {
    const next = Boolean(active);
    if (this.pipActive === next) {
      return;
    }
    this.pipActive = next;
    this._call('onPipStateChanged', next);
  }

  _getCallVideoElements(extraEl = null) {
    const seen = new Set();
    const els = [];
    const addEl = (el) => {
      if (el && !seen.has(el)) {
        seen.add(el);
        els.push(el);
      }
    };
    addEl(extraEl);
    addEl(this.pipVideoEl);
    if (typeof document !== 'undefined' && typeof document.getElementById === 'function') {
      for (const id of [
        this.remoteCameraElementId,
        this.remoteScreenElementId,
        this.localCameraElementId,
        this.localScreenElementId,
        'call-remote-video',
        'call-mini-video',
      ]) {
        if (id) {
          addEl(document.getElementById(id));
        }
      }
    }
    return els;
  }

  _getActivePipCallElement(extraEl = null) {
    if (typeof document === 'undefined') {
      return null;
    }
    const candidates = this._getCallVideoElements(extraEl);
    const activePipEl = document.pictureInPictureElement || null;
    if (activePipEl && candidates.includes(activePipEl)) {
      return activePipEl;
    }
    return candidates.find((el) => el.webkitPresentationMode === 'picture-in-picture') || null;
  }

  _isOurVideoInPip(extraEl = null) {
    return this._getActivePipCallElement(extraEl) !== null;
  }

  _unbindPipElementListeners() {
    const el = this.pipVideoEl;
    if (el && typeof el.removeEventListener === 'function') {
      if (this.boundOnEnterPip) {
        el.removeEventListener('enterpictureinpicture', this.boundOnEnterPip);
      }
      if (this.boundOnLeavePip) {
        el.removeEventListener('leavepictureinpicture', this.boundOnLeavePip);
      }
      if (this.boundOnWebkitPresentationModeChanged) {
        el.removeEventListener(
          'webkitpresentationmodechanged',
          this.boundOnWebkitPresentationModeChanged,
        );
      }
    }
    this.pipVideoEl = null;
    this.boundOnEnterPip = null;
    this.boundOnLeavePip = null;
    this.boundOnWebkitPresentationModeChanged = null;
  }

  _bindPipElementListeners(el) {
    if (!el) {
      return;
    }
    if (this.pipVideoEl === el && this.boundOnLeavePip) {
      return;
    }
    this._unbindPipElementListeners();
    this.pipVideoEl = el;
    this.boundOnEnterPip = () => {
      if (this.disposed || this.mediaStopped) {
        return;
      }
      if (
        this.pendingAutoPip &&
        typeof document !== 'undefined' &&
        document.visibilityState === 'visible'
      ) {
        return;
      }
      this._setPipActive(true);
    };
    this.boundOnLeavePip = () => {
      if (this.disposed || this.mediaStopped) {
        return;
      }
      this.autoEnteredPip = false;
      this.pendingAutoPip = false;
      this._setPipActive(false);
    };
    this.boundOnWebkitPresentationModeChanged = () => {
      if (this.disposed || this.mediaStopped) {
        return;
      }
      const inPip = el.webkitPresentationMode === 'picture-in-picture';
      if (inPip) {
        const isAuto = this.pendingAutoPip;
        this.pendingAutoPip = false;
        if (
          isAuto &&
          typeof document !== 'undefined' &&
          document.visibilityState === 'visible'
        ) {
          this.autoEnteredPip = false;
          void this._exitOurPip(el);
          return;
        }
        this.autoEnteredPip = isAuto;
        this._setPipActive(true);
      } else {
        this.pendingAutoPip = false;
        this.autoEnteredPip = false;
        this._setPipActive(false);
      }
    };
    if (typeof el.addEventListener === 'function') {
      el.addEventListener('enterpictureinpicture', this.boundOnEnterPip);
      el.addEventListener('leavepictureinpicture', this.boundOnLeavePip);
      el.addEventListener(
        'webkitpresentationmodechanged',
        this.boundOnWebkitPresentationModeChanged,
      );
    }
  }

  _unbindVisibilityListener() {
    if (
      this.boundOnVisibilityChange &&
      typeof document !== 'undefined' &&
      typeof document.removeEventListener === 'function'
    ) {
      document.removeEventListener('visibilitychange', this.boundOnVisibilityChange);
    }
    this.boundOnVisibilityChange = null;
  }

  async _exitOurPip(extraEl = null) {
    if (typeof document === 'undefined') {
      return;
    }
    const candidates = this._getCallVideoElements(extraEl);
    const activePipEl = document.pictureInPictureElement || null;
    if (
      activePipEl &&
      candidates.includes(activePipEl) &&
      typeof document.exitPictureInPicture === 'function'
    ) {
      this.autoEnteredPip = false;
      this.pendingAutoPip = false;
      try {
        await document.exitPictureInPicture();
      } catch {
        // Ignore PiP exit errors.
      }
      if (!this.disposed && !this.mediaStopped) {
        if (!this._isOurVideoInPip()) {
          this._unbindPipElementListeners();
        }
        this._setPipActive(false);
      }
      return;
    }
    for (const el of candidates) {
      if (
        el &&
        el.webkitPresentationMode === 'picture-in-picture' &&
        typeof el.webkitSetPresentationMode === 'function'
      ) {
        this.autoEnteredPip = false;
        this.pendingAutoPip = false;
        try {
          el.webkitSetPresentationMode('inline');
          if (!this.disposed && !this.mediaStopped) {
            this._setPipActive(false);
            if (!this._isOurVideoInPip() || el.isConnected === false) {
              this._unbindPipElementListeners();
            }
          }
        } catch {
          // Ignore Safari PiP exit errors.
        }
      }
    }
  }

  exitPipIfDetached(unmountingElId = null, activeIds = null) {
    if (this.disposed || this.mediaStopped || typeof document === 'undefined') {
      return;
    }
    const activePipEl = this._getActivePipCallElement();
    const trackedEl = activePipEl || this.pipVideoEl;
    if (!trackedEl) {
      if (this.pipActive) {
        this.autoEnteredPip = false;
        this.pendingAutoPip = false;
        this._setPipActive(false);
      }
      return;
    }
    const id = trackedEl.id || '';
    const isDetached =
      trackedEl.isConnected === false ||
      (Boolean(id) &&
        typeof document.getElementById === 'function' &&
        document.getElementById(id) !== trackedEl);
    const isUnmounting = Boolean(unmountingElId && id === unmountingElId);
    const isUnused = Boolean(activeIds && id && !activeIds.has(id));
    if (!isDetached && !isUnmounting && !isUnused) {
      return;
    }
    if (activePipEl) {
      void this._exitOurPip(activePipEl);
    } else {
      this.autoEnteredPip = false;
      this.pendingAutoPip = false;
      this._unbindPipElementListeners();
      this._setPipActive(false);
    }
  }

  _pickAutoPipVideoElement() {
    if (typeof document === 'undefined' || typeof document.getElementById !== 'function') {
      return null;
    }
    for (const id of ['call-remote-video', 'call-mini-video']) {
      const el = document.getElementById(id);
      if (
        el &&
        !el.disablePictureInPicture &&
        !isElementHidden(el) &&
        hasLiveVideoTrack(el) &&
        Number(el.readyState) >= 1
      ) {
        return el;
      }
    }
    return null;
  }

  async _enterAutoPictureInPicture() {
    if (this.disposed || this.mediaStopped || this.pipRequestPending) {
      return;
    }
    if (this._isOurVideoInPip()) {
      return;
    }
    const el = this._pickAutoPipVideoElement();
    if (!el || typeof document === 'undefined') {
      return;
    }
    if (document.pictureInPictureEnabled && typeof el.requestPictureInPicture === 'function') {
      this.pendingAutoPip = true;
      this._bindPipElementListeners(el);
      try {
        await el.requestPictureInPicture();
      } catch {
        // Swallow NotAllowedError / InvalidStateError cleanly so auto-PiP never rejects unhandled.
        this.pendingAutoPip = false;
        if (!this._isOurVideoInPip()) {
          this._unbindPipElementListeners();
        }
        return;
      }
      const wasPendingAuto = this.pendingAutoPip;
      this.pendingAutoPip = false;
      if (this.disposed || this.mediaStopped) {
        if (
          (activeMediaSessionController === this || activeMediaSessionController === null) &&
          document.pictureInPictureElement === el &&
          typeof document.exitPictureInPicture === 'function'
        ) {
          try {
            await document.exitPictureInPicture();
          } catch {
            // Ignore cleanup failure.
          }
        }
        return;
      }
      if (this.pipRequestPending || !wasPendingAuto) {
        return;
      }
      if (typeof document !== 'undefined' && document.visibilityState === 'visible') {
        await this._exitOurPip(el);
        return;
      }
      this.autoEnteredPip = true;
      this._setPipActive(true);
      return;
    }
    if (
      typeof el.webkitSetPresentationMode === 'function' &&
      (typeof el.webkitSupportsPresentationMode === 'function'
        ? Boolean(el.webkitSupportsPresentationMode('picture-in-picture'))
        : true)
    ) {
      this._bindPipElementListeners(el);
      this.pendingAutoPip = true;
      try {
        el.webkitSetPresentationMode('picture-in-picture');
      } catch {
        this.pendingAutoPip = false;
        if (!this._isOurVideoInPip()) {
          this._unbindPipElementListeners();
        }
      }
    }
  }

  _syncMediaSessionStates() {
    if (this.disposed || this.mediaStopped || !this.mediaSessionActive) {
      return;
    }
    if (activeMediaSessionController !== this) {
      return;
    }
    if (typeof navigator === 'undefined' || !navigator.mediaSession) {
      return;
    }
    const ms = navigator.mediaSession;
    safeSetMicrophoneActive(ms, !this.audioMuted);
    safeSetCameraActive(ms, Boolean(this.videoEnabled));
  }

  syncMediaSessionState(audioMuted, videoEnabled) {
    if (this.disposed || this.mediaStopped || !this.mediaSessionActive) {
      return;
    }
    if (activeMediaSessionController !== this) {
      return;
    }
    if (typeof navigator === 'undefined' || !navigator.mediaSession) {
      return;
    }
    const ms = navigator.mediaSession;
    safeSetMicrophoneActive(ms, !Boolean(audioMuted));
    safeSetCameraActive(ms, Boolean(videoEnabled));
  }

  _activateCallMediaSession() {
    if (this.disposed || this.mediaStopped) {
      return;
    }
    activeMediaSessionController = this;
    this.mediaSessionActive = true;

    if (typeof navigator !== 'undefined' && navigator.mediaSession) {
      const ms = navigator.mediaSession;
      // Privacy invariant: NEVER expose peer names, AccountIds, SAS digits, or chat content to OS
      // lock screens / MPRIS / Control Center / SMTC media daemons.
      safeSetMediaSessionMetadata(ms, {
        title: CALL_MEDIA_SESSION_TITLE,
        artist: CALL_MEDIA_SESSION_ARTIST,
      });
      safeSetMediaSessionPlaybackState(ms, 'playing');

      safeSetMediaSessionActionHandler(ms, 'play', () => {
        if (!this.disposed && !this.mediaStopped && activeMediaSessionController === this) {
          this.resumeMedia();
        }
      });
      safeSetMediaSessionActionHandler(ms, 'pause', () => {
        // Intentional no-op: prevent Bluetooth headset / keyboard media Pause or Global Media
        // Controls Pause from silently pausing `#call-remote-audio` during a live call.
      });
      safeSetMediaSessionActionHandler(ms, 'togglemicrophone', () => {
        if (!this.disposed && !this.mediaStopped && activeMediaSessionController === this) {
          this._call('onMediaSessionAction', 'togglemicrophone');
        }
      });
      safeSetMediaSessionActionHandler(ms, 'togglecamera', () => {
        if (!this.disposed && !this.mediaStopped && activeMediaSessionController === this) {
          this._call('onMediaSessionAction', 'togglecamera');
        }
      });
      safeSetMediaSessionActionHandler(ms, 'hangup', () => {
        if (!this.disposed && !this.mediaStopped && activeMediaSessionController === this) {
          this._call('onMediaSessionAction', 'hangup');
        }
      });
      safeSetMediaSessionActionHandler(ms, 'enterpictureinpicture', () => {
        if (!this.disposed && !this.mediaStopped && activeMediaSessionController === this) {
          void this._enterAutoPictureInPicture();
        }
      });
      this._syncMediaSessionStates();
    }

    if (
      !this.boundOnVisibilityChange &&
      typeof document !== 'undefined' &&
      typeof document.addEventListener === 'function'
    ) {
      this.boundOnVisibilityChange = () => {
        if (this.disposed || this.mediaStopped) {
          return;
        }
        if (document.visibilityState === 'visible' && this.autoEnteredPip) {
          this.autoEnteredPip = false;
          if (this._isOurVideoInPip()) {
            void this._exitOurPip();
          } else {
            this._setPipActive(false);
          }
        }
      };
      document.addEventListener('visibilitychange', this.boundOnVisibilityChange);
    }
  }

  _deactivateCallMediaSession() {
    const wasOwner = activeMediaSessionController === this;
    const pipEl = this.pipVideoEl;
    const hadSessionOrPip = Boolean(this.mediaSessionActive || pipEl || this.pipActive);

    this._unbindVisibilityListener();
    this._unbindPipElementListeners();
    this.autoEnteredPip = false;
    this.pendingAutoPip = false;
    this._setPipActive(false);

    if ((wasOwner || activeMediaSessionController === null) && hadSessionOrPip) {
      void this._exitOurPip(pipEl);
    }

    this.mediaSessionActive = false;
    if (wasOwner) {
      activeMediaSessionController = null;
      if (typeof navigator !== 'undefined' && navigator.mediaSession) {
        const ms = navigator.mediaSession;
        for (const action of CALL_MEDIA_SESSION_ACTIONS) {
          safeSetMediaSessionActionHandler(ms, action, null);
        }
        safeSetMicrophoneActive(ms, false);
        safeSetCameraActive(ms, false);
        safeSetMediaSessionMetadata(ms, null);
        safeSetMediaSessionPlaybackState(ms, 'none');
      }
    }
  }

  async togglePictureInPicture(videoElId) {
    if (this.disposed || this.mediaStopped) {
      throw new Error('call bridge is disposed');
    }
    if (typeof document === 'undefined' || !js_is_pip_supported()) {
      throw new Error('Picture-in-Picture is not supported in this browser.');
    }
    if (this.pipRequestPending) {
      return this.pipActive;
    }
    this.pipRequestPending = true;
    try {
      const el = videoElId ? document.getElementById(videoElId) : null;
      if (this._isOurVideoInPip(el)) {
        this.autoEnteredPip = false;
        this.pendingAutoPip = false;
        await this._exitOurPip(el);
        return false;
      }
      if (!el) {
        throw new Error('No active video element is available for Picture-in-Picture.');
      }
      if (el.disablePictureInPicture) {
        throw new Error('Picture-in-Picture is disabled for this video element.');
      }
      if (document.pictureInPictureEnabled && typeof el.requestPictureInPicture === 'function') {
        if (!videoElementHasLiveVideo(el)) {
          throw new Error('No live video stream is available for Picture-in-Picture.');
        }
        if (
          document.pictureInPictureElement &&
          typeof document.exitPictureInPicture === 'function'
        ) {
          await document.exitPictureInPicture();
        }
        if (this.disposed || this.mediaStopped) {
          throw new Error('call bridge is disposed');
        }
        this.pendingAutoPip = false;
        this._bindPipElementListeners(el);
        try {
          await el.requestPictureInPicture();
        } catch (err) {
          if (!this._isOurVideoInPip()) {
            this._unbindPipElementListeners();
          }
          throw err;
        }
        if (this.disposed || this.mediaStopped) {
          if (
            (activeMediaSessionController === this || activeMediaSessionController === null) &&
            document.pictureInPictureElement === el &&
            typeof document.exitPictureInPicture === 'function'
          ) {
            try {
              await document.exitPictureInPicture();
            } catch {
              // Ignore cleanup failure.
            }
          }
          return false;
        }
        this.autoEnteredPip = false;
        this._setPipActive(true);
        return true;
      }
      if (typeof el.webkitSetPresentationMode === 'function') {
        if (
          typeof el.webkitSupportsPresentationMode === 'function' &&
          !el.webkitSupportsPresentationMode('picture-in-picture')
        ) {
          throw new Error('Picture-in-Picture is not supported in this browser.');
        }
        if (!videoElementHasLiveVideo(el)) {
          throw new Error('No live video stream is available for Picture-in-Picture.');
        }
        this.pendingAutoPip = false;
        this._bindPipElementListeners(el);
        try {
          el.webkitSetPresentationMode('picture-in-picture');
        } catch (err) {
          this.pendingAutoPip = false;
          if (!this._isOurVideoInPip()) {
            this._unbindPipElementListeners();
          }
          throw err;
        }
        return this.pipActive;
      }
      throw new Error('Picture-in-Picture is not supported in this browser.');
    } finally {
      this.pipRequestPending = false;
    }
  }

  _handleWorkerMessage(event) {
    const msg = event?.data;
    if (!msg || typeof msg !== 'object') {
      return;
    }
    if (msg.type === 'transformError') {
      const tid = msg.transformId;
      const entry = tid != null ? this.transformOwners.get(tid) : null;
      if (entry) {
        this.transformOwners.delete(tid);
        if (entry.kind === 'sender') {
          this.transformedSenders.delete(entry.owner);
          this.senderTransformIds.delete(entry.owner);
        } else if (entry.kind === 'receiver') {
          this.transformedReceivers.delete(entry.owner);
          this.receiverTransformIds.delete(entry.owner);
        }
      }
      const expectedTeardown =
        this.disposed ||
        this.mediaStopped ||
        (tid != null && this.intentionallyStoppedTransforms.delete(tid));
      if (!expectedTeardown) {
        this._emitError(
          `Call encryption stream failed (${msg.operation || 'transform'} ${msg.mediaKind || 'media'}).`,
        );
      }
      return;
    }
    const reqId = msg.requestId;
    if (reqId !== null && reqId !== undefined && this.pendingWorkerReqs.has(reqId)) {
      const pending = this.pendingWorkerReqs.get(reqId);
      this.pendingWorkerReqs.delete(reqId);
      clearTimeout(pending.timer);
      if (msg.type === 'keysError') {
        pending.reject(new Error(msg.error || 'worker key installation failed'));
      } else {
        pending.resolve(msg);
      }
    }
  }

  _rejectPendingWorkerReqs(reason) {
    const err = new Error(reason);
    for (const pending of this.pendingWorkerReqs.values()) {
      clearTimeout(pending.timer);
      pending.reject(err);
    }
    this.pendingWorkerReqs.clear();
  }

  _workerRequest(message, transfer = []) {
    if (this.disposed || !this.worker) {
      return Promise.reject(new Error('call bridge is disposed'));
    }
    const requestId = this.nextReqId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this.pendingWorkerReqs.delete(requestId)) {
          reject(new Error('call crypto worker request timed out'));
        }
      }, WORKER_RPC_TIMEOUT_MS);
      this.pendingWorkerReqs.set(requestId, { resolve, reject, timer });
      try {
        this.worker.postMessage({ ...message, requestId }, transfer);
      } catch (err) {
        clearTimeout(timer);
        this.pendingWorkerReqs.delete(requestId);
        reject(err);
      }
    });
  }

  installKeys(epoch, sendKey, sendIv, recvKey, recvIv, deferSendActivation = false) {
    if (this.disposed || !this.worker) {
      return Promise.reject(new Error('call bridge is disposed'));
    }
    const sk = new Uint8Array(32);
    sk.set(sendKey);
    const si = new Uint8Array(12);
    si.set(sendIv);
    const rk = new Uint8Array(32);
    rk.set(recvKey);
    const ri = new Uint8Array(12);
    ri.set(recvIv);
    const zeroUntransferred = () => {
      if (sk.byteLength > 0) sk.fill(0);
      if (si.byteLength > 0) si.fill(0);
      if (rk.byteLength > 0) rk.fill(0);
      if (ri.byteLength > 0) ri.fill(0);
    };
    let req;
    try {
      req = this._workerRequest(
        {
          type: 'setKeys',
          epoch: epoch >>> 0,
          sendKey: sk,
          sendIv: si,
          recvKey: rk,
          recvIv: ri,
          deferSendActivation: Boolean(deferSendActivation),
        },
        [sk.buffer, si.buffer, rk.buffer, ri.buffer],
      );
    } catch (err) {
      zeroUntransferred();
      return Promise.reject(err);
    }
    zeroUntransferred();
    return req.then(() => undefined);
  }

  activateSendEpoch(epoch) {
    if (this.disposed || this.mediaStopped || !this.worker) {
      return;
    }
    try {
      this.worker.postMessage({
        type: 'activateSendEpoch',
        epoch: epoch >>> 0,
      });
    } catch {
      // Worker already terminated.
    }
  }

  clearKeys() {
    this.lastCodecHints.clear();
    if (this.disposed || !this.worker) {
      return;
    }
    try {
      this.worker.postMessage({ type: 'clearKeys' });
    } catch {
      // Worker already terminated.
    }
  }

  _ensureAnalyserContext() {
    if (this.disposed) {
      return null;
    }
    this.analyserCtx = getSharedAudioContext(true);
    resumeAudioContextIfNeeded(this.analyserCtx);
    return this.analyserCtx;
  }

  _startSpeakingPoll() {
    if (this.speakingTimer !== null || this.disposed) {
      return;
    }
    const measureRms = (analyser, buf) => {
      if (!analyser || !buf) {
        return 0;
      }
      try {
        analyser.getFloatTimeDomainData(buf);
        let sum = 0;
        for (let i = 0; i < buf.length; i += 1) {
          const v = buf[i];
          sum += v * v;
        }
        return Math.min(1, Math.sqrt(sum / buf.length));
      } catch {
        return 0;
      }
    };
    this.speakingTimer = setInterval(() => {
      if (this.disposed) {
        return;
      }
      const localLevel =
        !this.audioMuted &&
        this.localAudioTrack &&
        this.localAudioTrack.enabled &&
        this.localAudioTrack.readyState === 'live'
          ? measureRms(this.localAnalyser, this.localAnalyserBuf)
          : 0;
      const remoteLevel = this.remoteStream
        .getAudioTracks()
        .some((t) => t.readyState === 'live')
        ? measureRms(this.remoteAnalyser, this.remoteAnalyserBuf)
        : 0;
      this._call(
        'onSpeakingLevels',
        localLevel,
        remoteLevel,
        localLevel >= SPEAKING_THRESHOLD,
        remoteLevel >= SPEAKING_THRESHOLD,
      );
    }, SPEAKING_POLL_MS);
  }

  _setupLocalAnalyser() {
    if (this.localAnalyserSource) {
      try {
        this.localAnalyserSource.disconnect();
      } catch {
        // Ignore disconnect error.
      }
      this.localAnalyserSource = null;
      this.localAnalyser = null;
      this.localAnalyserBuf = null;
    }
    if (!this.localAudioTrack || this.localAudioTrack.readyState !== 'live') {
      return;
    }
    const ctx = this._ensureAnalyserContext();
    if (!ctx) {
      return;
    }
    try {
      const stream = new MediaStream([this.localAudioTrack]);
      const source = ctx.createMediaStreamSource(stream);
      const analyser = ctx.createAnalyser();
      analyser.fftSize = 256;
      source.connect(analyser);
      this.localAnalyserSource = source;
      this.localAnalyser = analyser;
      this.localAnalyserBuf = new Float32Array(analyser.fftSize);
      this._startSpeakingPoll();
    } catch {
      // Speaking level detection is best-effort.
    }
  }

  _setupRemoteAnalyser() {
    if (this.remoteAnalyserSource) {
      try {
        this.remoteAnalyserSource.disconnect();
      } catch {
        // Ignore disconnect error.
      }
      this.remoteAnalyserSource = null;
      this.remoteAnalyser = null;
      this.remoteAnalyserBuf = null;
    }
    const tracks = this.remoteStream.getAudioTracks().filter((t) => t.readyState === 'live');
    if (tracks.length === 0) {
      return;
    }
    const ctx = this._ensureAnalyserContext();
    if (!ctx) {
      return;
    }
    try {
      const stream = new MediaStream([tracks[0]]);
      const source = ctx.createMediaStreamSource(stream);
      const analyser = ctx.createAnalyser();
      analyser.fftSize = 256;
      source.connect(analyser);
      this.remoteAnalyserSource = source;
      this.remoteAnalyser = analyser;
      this.remoteAnalyserBuf = new Float32Array(analyser.fftSize);
      this._startSpeakingPoll();
    } catch {
      // Speaking level detection is best-effort.
    }
  }

  _maybeApplyPreferredAudioSink(el) {
    if (
      !el ||
      !this.selectedAudioOutputDeviceId ||
      !canSetAudioOutput() ||
      typeof el.setSinkId !== 'function'
    ) {
      return;
    }
    const desiredSink = this.selectedAudioOutputDeviceId;
    if (this.appliedSinkByElement.get(el) === desiredSink) {
      return;
    }
    this.appliedSinkByElement.set(el, desiredSink);
    try {
      const p = el.setSinkId(desiredSink);
      if (p && typeof p.catch === 'function') {
        p.catch(() => {
          if (this.appliedSinkByElement.get(el) === desiredSink) {
            this.appliedSinkByElement.delete(el);
          }
          // Best-effort preferred speaker routing; ignore unplugged/unavailable device errors.
        });
      }
    } catch {
      if (this.appliedSinkByElement.get(el) === desiredSink) {
        this.appliedSinkByElement.delete(el);
      }
      // Best-effort preferred speaker routing.
    }
  }

  _syncVideoElement(elementId, stream, { muted = true, forcePlay = false, applySink = false } = {}) {
    if (!elementId || typeof document === 'undefined') {
      return;
    }
    const el = document.getElementById(elementId);
    if (!el) {
      return;
    }
    el.playsInline = true;
    el.muted = muted;
    if (applySink) {
      this._maybeApplyPreferredAudioSink(el);
    }
    const srcChanged = el.srcObject !== stream;
    if (srcChanged) {
      el.srcObject = stream;
    }
    if (stream && typeof el.play === 'function' && (forcePlay || srcChanged || el.paused)) {
      el.play().catch(() => {});
    }
  }

  _detachElementIfUnused(oldId, activeIds) {
    if (!oldId || activeIds.has(oldId) || typeof document === 'undefined') {
      return;
    }
    const el = document.getElementById(oldId);
    if (el) {
      try {
        el.srcObject = null;
      } catch {
        // Ignore detach error.
      }
    }
  }

  _syncLocalElements(forcePlay = false) {
    const camLive = Boolean(this.localVideoTrack && this.localVideoTrack.readyState === 'live');
    const scrLive = Boolean(this.screenTrack && this.screenTrack.readyState === 'live');
    replaceSingleStreamTrack(this.localCameraStream, camLive ? this.localVideoTrack : null);
    replaceSingleStreamTrack(this.localScreenStream, scrLive ? this.screenTrack : null);

    let localCamStream = camLive ? this.localCameraStream : null;
    if (this.legacySingleElementMode && !this.localScreenElementId && scrLive) {
      localCamStream = this.localScreenStream;
    }
    const localScrStream = scrLive ? this.localScreenStream : null;

    this._syncVideoElement(this.localCameraElementId, localCamStream, {
      muted: true,
      forcePlay,
    });
    this._syncVideoElement(this.localScreenElementId, localScrStream, {
      muted: true,
      forcePlay,
    });
  }

  _syncRemoteElements(forcePlay = false) {
    if (typeof document === 'undefined') {
      return;
    }
    const audioTracks = this.remoteStream.getAudioTracks().filter((t) => t.readyState === 'live');
    const audioIds = audioTracks
      .map((t) => t.id)
      .sort()
      .join(',');

    if (audioIds !== this.lastRemoteAudioTrackIds) {
      this.lastRemoteAudioTrackIds = audioIds;
      this.remoteAudioStream = audioTracks.length > 0 ? new MediaStream(audioTracks) : null;
    } else if (audioTracks.length > 0 && !this.remoteAudioStream) {
      this.remoteAudioStream = new MediaStream(audioTracks);
    }

    const remCamLive = Boolean(
      this.remoteCameraTrack && this.remoteCameraTrack.readyState === 'live',
    );
    const remScrLive = Boolean(
      this.remoteScreenTrack && this.remoteScreenTrack.readyState === 'live',
    );
    let remCamStream = remCamLive ? this.remoteCameraStream : null;
    const remScrStream = remScrLive ? this.remoteScreenStream : null;
    if (this.legacySingleElementMode && !this.remoteScreenElementId && remScrStream) {
      remCamStream = remScrStream;
    }

    const muteRemoteVideo = Boolean(this.remoteAudioElementId);
    this._syncVideoElement(this.remoteCameraElementId, remCamStream, {
      muted: muteRemoteVideo,
      forcePlay,
      applySink: !muteRemoteVideo,
    });
    this._syncVideoElement(this.remoteScreenElementId, remScrStream, {
      muted: true,
      forcePlay,
    });

    if (this.remoteAudioElementId) {
      const audioEl = document.getElementById(this.remoteAudioElementId);
      if (audioEl) {
        this._maybeApplyPreferredAudioSink(audioEl);
        const audioSrcChanged = audioEl.srcObject !== this.remoteAudioStream;
        if (audioSrcChanged) {
          audioEl.srcObject = this.remoteAudioStream;
        }
        if (
          this.remoteAudioStream &&
          typeof audioEl.play === 'function' &&
          (forcePlay || audioSrcChanged || (!this.autoplayBlocked && audioEl.paused))
        ) {
          const playRes = audioEl.play();
          if (playRes && typeof playRes.then === 'function') {
            playRes.then(
              () => {
                if (!this.disposed && !this.mediaStopped && this.autoplayBlocked) {
                  this.autoplayBlocked = false;
                  this._call('onAutoplayBlocked', false);
                }
              },
              (err) => {
                if (
                  !this.disposed &&
                  !this.mediaStopped &&
                  err?.name === 'NotAllowedError' &&
                  (forcePlay || !this.autoplayBlocked)
                ) {
                  this.autoplayBlocked = true;
                  this._call('onAutoplayBlocked', true);
                }
              },
            );
          }
        }
      }
    }
  }

  _syncMediaElements(forcePlay = false) {
    this._syncLocalElements(forcePlay);
    this._syncRemoteElements(forcePlay);
  }

  _wireLocalVideoTrackLifecycle(track) {
    if (!track) {
      return;
    }
    track.onended = () => {
      if (this.disposed || this.mediaStopped || this.localVideoTrack !== track) {
        return;
      }
      this.localStream.removeTrack(track);
      this.localCameraStream.removeTrack(track);
      this.localVideoTrack = null;
      this.videoEnabled = false;
      this._syncMediaSessionStates();
      if (this.videoSender) {
        this.videoSender.replaceTrack(null).catch(() => {});
      }
      this._syncLocalElements();
      this._call('onLocalVideoEnded');
    };
  }

  _recordCameraTrack(track, fallbackFacing, explicitDeviceId = null) {
    const info = detectTrackCameraInfo(track, fallbackFacing || this.preferredFacingMode || 'user');
    if (!info.deviceId && explicitDeviceId) {
      info.deviceId = explicitDeviceId;
    }
    this.currentCameraInfo = info;
    this.preferredFacingMode = info.facingMode;
    if (info.deviceId) {
      this.selectedVideoDeviceId = info.deviceId;
    }
    return info;
  }

  _videoConstraintPresets(videoDeviceId, facingMode) {
    const idealFacing = facingMode === 'environment' ? 'environment' : 'user';
    const presets = [];
    if (videoDeviceId) {
      presets.push({ deviceId: { ideal: videoDeviceId }, ...VIDEO_IDEAL_CAPS });
      presets.push({ deviceId: { ideal: videoDeviceId } });
    }
    presets.push({ facingMode: { ideal: idealFacing }, ...VIDEO_IDEAL_CAPS });
    presets.push({ facingMode: { ideal: idealFacing } });
    presets.push(true);
    return presets;
  }

  _enqueueCameraOp(opGen, supersededMessage, fn) {
    const run = async () => {
      if (this.disposed || this.mediaStopped || !this.pc) {
        throw new Error('call bridge is disposed');
      }
      if (opGen !== this.cameraOpGen) {
        throw new Error(supersededMessage);
      }
      return await fn();
    };
    const next = this.cameraOpQueue.then(run, run);
    this.cameraOpQueue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  _enqueueAudioSenderOp(fn) {
    const run = async () => await fn();
    const next = this.audioOpQueue.then(run, run);
    this.audioOpQueue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  _enqueueAudioOp(opGen, supersededMessage, fn) {
    return this._enqueueAudioSenderOp(async () => {
      if (this.disposed || this.mediaStopped || !this.pc) {
        throw new Error('call bridge is disposed');
      }
      if (opGen !== this.audioOpGen) {
        throw new Error(supersededMessage);
      }
      return await fn();
    });
  }

  async _getUserMediaWithVideoPresets(audioConstraint, videoPresets, isActive = null) {
    let lastErr = null;
    for (let i = 0; i < videoPresets.length; i += 1) {
      if (this.disposed || this.mediaStopped) {
        throw new Error('call bridge was disposed while acquiring media');
      }
      if (isActive && !isActive()) {
        throw new Error('camera operation superseded');
      }
      try {
        return await navigator.mediaDevices.getUserMedia({
          audio: audioConstraint,
          video: videoPresets[i],
        });
      } catch (err) {
        lastErr = err;
        if (this.disposed || this.mediaStopped) {
          throw new Error('call bridge was disposed while acquiring media');
        }
        if (isActive && !isActive()) {
          throw new Error('camera operation superseded');
        }
        if (!isOverconstrainedError(err) || i + 1 >= videoPresets.length) {
          throw err;
        }
      }
    }
    throw lastErr || new Error('Could not acquire camera stream.');
  }

  _releaseLocalCameraForSwitch() {
    if (
      (!this.legacySingleElementMode || !this.screenTrack) &&
      this.localCameraElementId &&
      typeof document !== 'undefined'
    ) {
      const el = document.getElementById(this.localCameraElementId);
      if (el) {
        try {
          el.srcObject = null;
        } catch {
          // Ignore detach error.
        }
      }
    }
    const prev = this.localVideoTrack;
    this.localVideoTrack = null;
    if (prev) {
      this.localStream.removeTrack(prev);
      this.localCameraStream.removeTrack(prev);
      stopTracks([prev]);
    }
  }

  _handleLostLocalCamera() {
    this.videoEnabled = false;
    this._syncMediaSessionStates();
    if (this.videoSender) {
      this.videoSender.replaceTrack(null).catch(() => {});
    }
    this._syncLocalElements();
    this._call('onLocalVideoEnded');
  }

  async _restorePreviousCamera(prevDeviceId, prevFacing, wasVideoEnabled, opGen) {
    if (this.disposed || this.mediaStopped || !this.pc || opGen !== this.cameraOpGen) {
      return false;
    }
    let track = null;
    let committed = false;
    let prevToStop = null;
    try {
      const stream = await this._getUserMediaWithVideoPresets(
        false,
        this._videoConstraintPresets(prevDeviceId, prevFacing),
        () => opGen === this.cameraOpGen,
      );
      track = stream.getVideoTracks()[0] || null;
      const unused = stream.getTracks().filter((t) => t !== track);
      if (unused.length > 0) {
        stopTracks(unused);
      }
      if (
        !track ||
        this.disposed ||
        this.mediaStopped ||
        !this.pc ||
        opGen !== this.cameraOpGen
      ) {
        return false;
      }
      track.enabled = wasVideoEnabled;
      await this._attachOrReplaceCameraTrack(track);
      if (this.disposed || this.mediaStopped || !this.pc || opGen !== this.cameraOpGen) {
        return false;
      }
      const prev = this.localVideoTrack;
      this.localVideoTrack = track;
      if (prev && prev !== track) {
        this.localStream.removeTrack(prev);
        this.localCameraStream.removeTrack(prev);
        prevToStop = prev;
      }
      if (!this.localStream.getTrackById(track.id)) {
        this.localStream.addTrack(track);
      }
      replaceSingleStreamTrack(this.localCameraStream, track);
      this._wireLocalVideoTrackLifecycle(track);
      this._recordCameraTrack(track, prevFacing, prevDeviceId);
      committed = true;
      this._syncLocalElements();
      return true;
    } catch {
      if (!this.disposed && !this.mediaStopped && opGen === this.cameraOpGen) {
        this._syncLocalElements();
      }
      return false;
    } finally {
      if (prevToStop) {
        stopTracks([prevToStop]);
      }
      if (
        track &&
        (!committed || this.disposed || this.mediaStopped || opGen !== this.cameraOpGen)
      ) {
        if (this.localVideoTrack === track) {
          this.localStream.removeTrack(track);
          this.localCameraStream.removeTrack(track);
          this.localVideoTrack = null;
        }
        stopTracks([track]);
      }
    }
  }

  async _attachOrReplaceAudioTrack(track) {
    if (this.disposed || this.mediaStopped || !this.pc || !this.worker) {
      throw new Error('call bridge is disposed');
    }
    if (this.audioSender) {
      const existingTransceiver = this.pc
        .getTransceivers()
        .find((t) => !t.stopped && t.sender === this.audioSender);
      if (existingTransceiver) {
        this._attachSenderTransform(this.audioSender, 'audio');
        if (existingTransceiver.receiver) {
          this._attachReceiverTransform(existingTransceiver.receiver, 'audio');
        }
        await this.audioSender.replaceTrack(track);
        if (this.disposed || this.mediaStopped) {
          throw new Error('call bridge was disposed while replacing audio track');
        }
        if (
          existingTransceiver.direction === 'recvonly' ||
          existingTransceiver.direction === 'inactive'
        ) {
          existingTransceiver.direction = 'sendrecv';
        }
        this._syncCodecHints();
        return (
          existingTransceiver.currentDirection !== 'sendrecv' &&
          existingTransceiver.currentDirection !== 'sendonly'
        );
      }
      this.audioSender = null;
    }

    const reusable = this.pc.getTransceivers().find((t) => {
      if (t.stopped || !t.sender) {
        return false;
      }
      return getTransceiverMediaKind(t) === 'audio' && !t.sender.track;
    });
    if (reusable) {
      const sender = reusable.sender;
      const prevDir = reusable.direction;
      const curDir = reusable.currentDirection;
      this._attachSenderTransform(sender, 'audio');
      if (reusable.receiver) {
        this._attachReceiverTransform(reusable.receiver, 'audio');
      }
      await sender.replaceTrack(track);
      if (this.disposed || this.mediaStopped) {
        throw new Error('call bridge was disposed while attaching audio track');
      }
      if (prevDir === 'recvonly' || prevDir === 'inactive') {
        reusable.direction = 'sendrecv';
      }
      this.audioSender = sender;
      this._syncCodecHints();
      return curDir !== 'sendrecv' && curDir !== 'sendonly';
    }

    const sender = this.pc.addTrack(track, this.localStream);
    try {
      this._attachSenderTransform(sender, 'audio');
      const transceiver = this.pc.getTransceivers().find((t) => !t.stopped && t.sender === sender);
      if (transceiver?.receiver) {
        this._attachReceiverTransform(transceiver.receiver, 'audio');
      }
    } catch (err) {
      try {
        this.pc.removeTrack(sender);
      } catch {
        // Ignore rollback failure if peer connection already closed.
      }
      throw err;
    }
    this.audioSender = sender;
    return true;
  }

  _ensureCameraTransceiver() {
    if (this.disposed || this.mediaStopped || !this.pc || !this.worker) {
      throw new Error('call bridge is disposed');
    }
    const existing = this._getVideoTransceiverForSlot(0);
    if (existing) {
      this._attachSenderTransform(existing.sender, 'video');
      if (existing.receiver) {
        this._attachReceiverTransform(existing.receiver, 'video');
      }
      preferVp8CodecOnTransceiver(existing);
      this.videoSender = existing.sender;
      return existing;
    }
    const transceiver = this.pc.addTransceiver('video', { direction: 'recvonly' });
    try {
      this._attachSenderTransform(transceiver.sender, 'video');
      if (transceiver.receiver) {
        this._attachReceiverTransform(transceiver.receiver, 'video');
      }
      preferVp8CodecOnTransceiver(transceiver);
    } catch (err) {
      try {
        this.pc.removeTrack(transceiver.sender);
      } catch {
        // Ignore rollback failure.
      }
      throw err;
    }
    this.videoSender = transceiver.sender;
    return transceiver;
  }

  async _attachOrReplaceCameraTrack(track) {
    if (this.disposed || this.mediaStopped || !this.pc || !this.worker) {
      throw new Error('call bridge is disposed');
    }
    // Permanent Slot 0 invariant: camera video ALWAYS lives on associated video Slot 0.
    let slot0 = this._getVideoTransceiverForSlot(0);
    if (!slot0 && this.videoSender) {
      slot0 =
        this.pc
          .getTransceivers()
          .find((t) => !t.stopped && t.sender === this.videoSender) || null;
    }
    if (slot0) {
      const sender = slot0.sender;
      const prevDir = slot0.direction;
      const curDir = slot0.currentDirection;
      this._attachSenderTransform(sender, 'video');
      if (slot0.receiver) {
        this._attachReceiverTransform(slot0.receiver, 'video');
      }
      preferVp8CodecOnTransceiver(slot0);
      await sender.replaceTrack(track);
      if (this.disposed || this.mediaStopped) {
        throw new Error('call bridge was disposed while replacing camera track');
      }
      if (prevDir === 'recvonly' || prevDir === 'inactive') {
        slot0.direction = 'sendrecv';
      }
      this.videoSender = sender;
      this._syncCodecHints();
      return curDir !== 'sendrecv' && curDir !== 'sendonly';
    }

    // Use `pc.addTrack` (not `addTransceiver`) for a brand-new Slot 0 camera sender so per
    // JSEP section 5.10 a callee calling `startLocalMedia` before `setRemoteDescription(offer)`
    // reuses this transceiver bidirectionally instead of creating a duplicate video m-line.
    replaceSingleStreamTrack(this.localCameraStream, track);
    const sender = this.pc.addTrack(track, this.localStream);
    try {
      this._attachSenderTransform(sender, 'video');
      const transceiver = this.pc
        .getTransceivers()
        .find((t) => !t.stopped && t.sender === sender);
      if (transceiver?.receiver) {
        this._attachReceiverTransform(transceiver.receiver, 'video');
      }
      if (transceiver) {
        preferVp8CodecOnTransceiver(transceiver);
      }
    } catch (err) {
      try {
        this.pc.removeTrack(sender);
      } catch {
        // Ignore rollback failure.
      }
      throw err;
    }
    this.videoSender = sender;
    this._syncCodecHints();
    return true;
  }

  async _attachOrReplaceScreenTrack(track) {
    if (this.disposed || this.mediaStopped || !this.pc || !this.worker) {
      throw new Error('call bridge is disposed');
    }
    // Permanent Slot 0 -> Slot 1 invariant: ensure Slot 0 (camera) exists BEFORE Slot 1 (screen).
    this._ensureCameraTransceiver();

    const slot1 = this._getVideoTransceiverForSlot(1);
    if (slot1) {
      const sender = slot1.sender;
      const prevDir = slot1.direction;
      const curDir = slot1.currentDirection;
      this._attachSenderTransform(sender, 'screen');
      if (slot1.receiver) {
        this._attachReceiverTransform(slot1.receiver, 'screen');
      }
      preferVp8CodecOnTransceiver(slot1);
      await sender.replaceTrack(track);
      if (this.disposed || this.mediaStopped) {
        throw new Error('call bridge was disposed while replacing screen track');
      }
      if (prevDir === 'recvonly' || prevDir === 'inactive') {
        slot1.direction = 'sendrecv';
      }
      this.screenSender = sender;
      this._syncCodecHints();
      return curDir !== 'sendrecv' && curDir !== 'sendonly';
    }

    replaceSingleStreamTrack(this.localScreenStream, track);
    const transceiver = this.pc.addTransceiver(track, {
      direction: 'sendrecv',
      streams: [this.localScreenStream],
    });
    try {
      this._attachSenderTransform(transceiver.sender, 'screen');
      if (transceiver.receiver) {
        this._attachReceiverTransform(transceiver.receiver, 'screen');
      }
      preferVp8CodecOnTransceiver(transceiver);
    } catch (err) {
      try {
        this.pc.removeTrack(transceiver.sender);
      } catch {
        // Ignore rollback failure.
      }
      throw err;
    }
    this.screenSender = transceiver.sender;
    this._syncCodecHints();
    return true;
  }

  _applyAudioMuteState() {
    if (this.pendingAudioMixer?.micGain) {
      this.pendingAudioMixer.micGain.gain.value = this.audioMuted ? 0 : 1;
    }
    if (this.pendingAudioTrack) {
      this.pendingAudioTrack.enabled = !this.audioMuted;
    }
    if (this.screenAudioMixer) {
      if (this.screenAudioMixer.micGain) {
        this.screenAudioMixer.micGain.gain.value = this.audioMuted ? 0 : 1;
      }
      if (this.localAudioTrack && this.localAudioTrack.readyState === 'live') {
        this.localAudioTrack.enabled = true;
      }
    } else if (this.localAudioTrack) {
      this.localAudioTrack.enabled = !this.audioMuted;
    }
    this._syncMediaSessionStates();
  }

  _buildScreenAudioMixer(micTrack, screenAudioTrack) {
    const ctx = getSharedAudioContext(true);
    if (!ctx || typeof ctx.createMediaStreamDestination !== 'function') {
      return null;
    }
    resumeAudioContextIfNeeded(ctx);
    let micSource = null;
    let micGain = null;
    let screenSource = null;
    let screenGain = null;
    let mixDest = null;
    try {
      mixDest = ctx.createMediaStreamDestination();
      screenSource = ctx.createMediaStreamSource(new MediaStream([screenAudioTrack]));
      screenGain = ctx.createGain();
      screenGain.gain.value = 1;
      screenSource.connect(screenGain);
      screenGain.connect(mixDest);

      if (micTrack && micTrack.readyState === 'live') {
        // Never enable a muted raw `micTrack` before `audioSender.replaceTrack(mixer.mixedTrack)`
        // resolves; `_applyAudioMuteState()` enables it only after the mixed sender is committed.
        micSource = ctx.createMediaStreamSource(new MediaStream([micTrack]));
        micGain = ctx.createGain();
        micGain.gain.value = this.audioMuted ? 0 : 1;
        micSource.connect(micGain);
        micGain.connect(mixDest);
      }

      const mixedTrack = mixDest.stream.getAudioTracks()[0] || null;
      if (!mixedTrack) {
        throw new Error('no mixed audio track produced');
      }
      return {
        ctx,
        micSource,
        micGain,
        screenSource,
        screenGain,
        mixDest,
        mixedTrack,
      };
    } catch {
      try {
        micSource?.disconnect();
      } catch {
        // Ignore.
      }
      try {
        micGain?.disconnect();
      } catch {
        // Ignore.
      }
      try {
        screenSource?.disconnect();
      } catch {
        // Ignore.
      }
      try {
        screenGain?.disconnect();
      } catch {
        // Ignore.
      }
      return null;
    }
  }

  _disposeMixerNodes(mixer) {
    if (!mixer) {
      return;
    }
    try {
      mixer.micSource?.disconnect();
    } catch {
      // Ignore.
    }
    try {
      mixer.micGain?.disconnect();
    } catch {
      // Ignore.
    }
    try {
      mixer.screenSource?.disconnect();
    } catch {
      // Ignore.
    }
    try {
      mixer.screenGain?.disconnect();
    } catch {
      // Ignore.
    }
    stopTracks([mixer.mixedTrack]);
  }

  async _restoreRawAudioSenderUnlocked() {
    this._applyAudioMuteState();
    if (!this.disposed && !this.mediaStopped && this.audioSender) {
      const fallback =
        this.localAudioTrack && this.localAudioTrack.readyState === 'live'
          ? this.localAudioTrack
          : null;
      try {
        await this.audioSender.replaceTrack(fallback);
      } catch {
        // Ignore if peer connection closed concurrently.
      }
      if (!this.disposed && !this.mediaStopped) {
        this._applyAudioMuteState();
      }
    }
  }

  async _setupScreenAudioMixer(screenAudioTrack, expectedScreenTrack, expectedOpGen) {
    if (!screenAudioTrack) {
      return false;
    }
    return await this._enqueueAudioSenderOp(async () => {
      const isValid = () =>
        !this.disposed &&
        !this.mediaStopped &&
        this.screenTrack === expectedScreenTrack &&
        expectedOpGen === this.screenShareOpGen &&
        screenAudioTrack.readyState === 'live';

      if (!isValid()) {
        stopTracks([screenAudioTrack]);
        await this._teardownScreenAudioMixerUnlocked(true);
        return false;
      }

      const mixer = this._buildScreenAudioMixer(this.localAudioTrack, screenAudioTrack);
      if (!mixer) {
        stopTracks([screenAudioTrack]);
        await this._teardownScreenAudioMixerUnlocked(true);
        return false;
      }

      let committed = false;
      let replacedSender = false;
      this.pendingAudioMixer = mixer;
      try {
        if (this.audioSender) {
          await this.audioSender.replaceTrack(mixer.mixedTrack);
          replacedSender = true;
        }
        if (!isValid()) {
          throw new Error('screen share superseded while attaching screen audio mix');
        }
        const prevMixer = this.screenAudioMixer;
        const prevAudio = this.screenAudioTrack;
        this.pendingAudioMixer = null;
        this.screenAudioMixer = mixer;
        this.screenAudioTrack = screenAudioTrack;
        committed = true;
        this._applyAudioMuteState();
        this._disposeMixerNodes(prevMixer);
        if (prevAudio && prevAudio !== screenAudioTrack) {
          stopTracks([prevAudio]);
        }
        screenAudioTrack.onended = () => {
          if (this.disposed || this.mediaStopped || this.screenAudioTrack !== screenAudioTrack) {
            return;
          }
          void this._teardownScreenAudioMixer(true, screenAudioTrack).finally(() => {
            this._call('onScreenAudioEnded');
          });
        };
        return true;
      } catch {
        if (this.pendingAudioMixer === mixer) {
          this.pendingAudioMixer = null;
        }
        if (!committed) {
          this._disposeMixerNodes(mixer);
          stopTracks([screenAudioTrack]);
          const hadPrevMixer = Boolean(this.screenAudioMixer || this.screenAudioTrack);
          if (hadPrevMixer) {
            await this._teardownScreenAudioMixerUnlocked(true);
          } else if (replacedSender) {
            await this._restoreRawAudioSenderUnlocked();
          } else {
            this._applyAudioMuteState();
          }
        }
        return false;
      }
    });
  }

  async _teardownScreenAudioMixerUnlocked(restoreSender = true, expectedScreenAudio = null) {
    if (expectedScreenAudio && this.screenAudioTrack !== expectedScreenAudio) {
      return;
    }
    const mixer = this.screenAudioMixer;
    const screenAudio = this.screenAudioTrack;
    this.screenAudioMixer = null;
    this.screenAudioTrack = null;

    this._disposeMixerNodes(mixer);
    if (screenAudio) {
      stopTracks([screenAudio]);
    }
    this._applyAudioMuteState();
    if (restoreSender) {
      await this._restoreRawAudioSenderUnlocked();
    }
  }

  async _teardownScreenAudioMixer(restoreSender = true, expectedScreenAudio = null) {
    return await this._enqueueAudioSenderOp(() =>
      this._teardownScreenAudioMixerUnlocked(restoreSender, expectedScreenAudio),
    );
  }

  async startLocalMedia(audio, video, audioDeviceId, videoDeviceId, audioOutputDeviceId = null) {
    if (this.disposed || this.mediaStopped || !this.pc) {
      throw new Error('call bridge is disposed');
    }
    if (videoDeviceId) {
      this.selectedVideoDeviceId = videoDeviceId;
    }
    if (!audio && !video) {
      return;
    }
    const audioOpGen = audio ? ++this.audioOpGen : this.audioOpGen;
    const videoOpGen = video ? ++this.cameraOpGen : this.cameraOpGen;
    this.initialMediaInFlight = true;
    const run = async () => {
      if (this.disposed || this.mediaStopped || !this.pc) {
        throw new Error('call bridge is disposed');
      }
      this._acquireWakeLock();
      const preferredAudioConstraint = audio
        ? audioDeviceId
          ? { deviceId: { ideal: audioDeviceId } }
          : true
        : false;
      const targetVideoDevice = videoDeviceId || this.selectedVideoDeviceId || null;
      let stream;
      if (video) {
        try {
          stream = await this._getUserMediaWithVideoPresets(
            preferredAudioConstraint,
            this._videoConstraintPresets(targetVideoDevice, this.preferredFacingMode),
            () => !audio || audioOpGen === this.audioOpGen || videoOpGen === this.cameraOpGen,
          );
        } catch (err) {
          if (audio && audioDeviceId && isOverconstrainedError(err)) {
            stream = await this._getUserMediaWithVideoPresets(
              true,
              this._videoConstraintPresets(targetVideoDevice, this.preferredFacingMode),
              () => audioOpGen === this.audioOpGen || videoOpGen === this.cameraOpGen,
            );
          } else {
            throw err;
          }
        }
      } else {
        try {
          stream = await navigator.mediaDevices.getUserMedia({
            audio: preferredAudioConstraint,
            video: false,
          });
        } catch (err) {
          if (audio && audioDeviceId && isOverconstrainedError(err)) {
            stream = await navigator.mediaDevices.getUserMedia({ audio: true, video: false });
          } else {
            throw err;
          }
        }
      }
      const newAudio = stream.getAudioTracks()[0] || null;
      const newVideo = stream.getVideoTracks()[0] || null;
      const unused = stream.getTracks().filter((t) => t !== newAudio && t !== newVideo);
      if (unused.length > 0) {
        stopTracks(unused);
      }
      if (this.disposed || this.mediaStopped) {
        stopTracks([newAudio, newVideo]);
        throw new Error('call bridge was disposed while acquiring media');
      }

      let audioCommitted = false;
      let videoCommitted = false;
      let prevAudioToStop = null;
      let prevVideoToStop = null;
      try {
        if (newAudio && audioOpGen === this.audioOpGen) {
          newAudio.enabled = !this.audioMuted;
          this.pendingAudioTrack = newAudio;
          try {
            await this._attachOrReplaceAudioTrack(newAudio);
          } finally {
            if (this.pendingAudioTrack === newAudio) {
              this.pendingAudioTrack = null;
            }
          }
          if (this.disposed || this.mediaStopped) {
            throw new Error('call bridge was disposed while attaching audio');
          }
          if (audioOpGen === this.audioOpGen) {
            const prev = this.localAudioTrack;
            this.localAudioTrack = newAudio;
            const actualAudioId =
              typeof newAudio.getSettings === 'function' ? newAudio.getSettings()?.deviceId : null;
            this.selectedAudioDeviceId = actualAudioId || audioDeviceId || null;
            if (prev && prev !== newAudio) {
              this.localStream.removeTrack(prev);
              prevAudioToStop = prev;
            }
            if (!this.localStream.getTrackById(newAudio.id)) {
              this.localStream.addTrack(newAudio);
            }
            audioCommitted = true;
            this._applyAudioMuteState();
            this._setupLocalAnalyser();
          }
        }

        if (newVideo && videoOpGen === this.cameraOpGen) {
          newVideo.enabled = true;
          await this._attachOrReplaceCameraTrack(newVideo);
          if (this.disposed || this.mediaStopped) {
            throw new Error('call bridge was disposed while attaching video');
          }
          if (videoOpGen === this.cameraOpGen) {
            const prev = this.localVideoTrack;
            this.localVideoTrack = newVideo;
            this.videoEnabled = true;
            if (prev && prev !== newVideo) {
              this.localStream.removeTrack(prev);
              this.localCameraStream.removeTrack(prev);
              prevVideoToStop = prev;
            }
            if (!this.localStream.getTrackById(newVideo.id)) {
              this.localStream.addTrack(newVideo);
            }
            replaceSingleStreamTrack(this.localCameraStream, newVideo);
            this._wireLocalVideoTrackLifecycle(newVideo);
            this._recordCameraTrack(newVideo, this.preferredFacingMode, targetVideoDevice);
            videoCommitted = true;
            this._syncLocalElements();
          }
        }

        if (audioOutputDeviceId && canSetAudioOutput() && !this.disposed && !this.mediaStopped) {
          try {
            await this.setAudioOutputDevice(audioOutputDeviceId);
          } catch {
            // Best-effort preferred speaker routing; fall back silently if device was unplugged.
          }
        }
        if (!this.disposed && !this.mediaStopped) {
          this._activateCallMediaSession();
        }
      } finally {
        if (prevAudioToStop) {
          stopTracks([prevAudioToStop]);
        }
        if (prevVideoToStop) {
          stopTracks([prevVideoToStop]);
        }
        if (
          newAudio &&
          (!audioCommitted || this.disposed || this.mediaStopped || audioOpGen !== this.audioOpGen)
        ) {
          if (this.localAudioTrack === newAudio) {
            this.localStream.removeTrack(newAudio);
            this.localAudioTrack = null;
          }
          stopTracks([newAudio]);
        }
        if (
          newVideo &&
          (!videoCommitted || this.disposed || this.mediaStopped || videoOpGen !== this.cameraOpGen)
        ) {
          if (this.localVideoTrack === newVideo) {
            this.localStream.removeTrack(newVideo);
            this.localCameraStream.removeTrack(newVideo);
            this.localVideoTrack = null;
          }
          stopTracks([newVideo]);
        }
      }
    };
    try {
      const runWithVideoQueue = () =>
        video ? this._enqueueCameraOp(videoOpGen, 'camera operation superseded', run) : run();
      if (audio) {
        return await this._enqueueAudioOp(
          audioOpGen,
          'microphone operation superseded',
          runWithVideoQueue,
        );
      }
      return await runWithVideoQueue();
    } finally {
      this.initialMediaInFlight = false;
    }
  }

  updateIceServers(iceServersJson, relayOnly) {
    if (this.disposed || this.mediaStopped || !this.pc) {
      throw new Error('call bridge is disposed');
    }
    if (typeof this.pc.setConfiguration !== 'function') {
      throw new Error('RTCPeerConnection.setConfiguration is unavailable');
    }
    const iceServers = parseIceServersJson(iceServersJson);
    const pcConfig = {
      iceServers,
      iceTransportPolicy: relayOnly ? 'relay' : 'all',
      bundlePolicy: 'max-bundle',
      rtcpMuxPolicy: 'require',
    };
    if (this.transformMode === 'legacy_encoded_streams') {
      pcConfig.encodedInsertableStreams = true;
    }
    this.pc.setConfiguration(pcConfig);
  }

  async createOffer(iceRestart, createControlChannel = false) {
    if (this.disposed || this.mediaStopped || !this.pc) {
      throw new Error('call bridge is disposed');
    }
    if (!iceRestart && this.pc.signalingState && this.pc.signalingState !== 'stable') {
      throw new Error(`cannot create offer in signaling state ${this.pc.signalingState}`);
    }
    this.makingOffer = true;
    try {
      if (createControlChannel && !this.controlChannel) {
        const channel = this.pc.createDataChannel('e2ee-call-ctrl', { ordered: true });
        this._wireControlChannel(channel);
      }
      for (const transceiver of this.pc.getTransceivers()) {
        if (isVideoTransceiver(transceiver)) {
          preferVp8CodecOnTransceiver(transceiver);
        }
      }
      const offer = await this.pc.createOffer(iceRestart ? { iceRestart: true } : undefined);
      if (this.disposed || this.mediaStopped || !this.pc) {
        throw new Error('call bridge is disposed');
      }
      await this.pc.setLocalDescription(offer);
      this._syncCodecHints();
      return this.pc.localDescription?.sdp || offer.sdp || '';
    } finally {
      this.makingOffer = false;
    }
  }

  async rollbackLocalOffer() {
    if (this.disposed || this.mediaStopped || !this.pc) {
      return;
    }
    this.ignoreOffer = false;
    if (this.pc.signalingState === 'have-local-offer') {
      const preRollbackVideoTransceivers = new Set(this._getVideoTransceivers());
      await this.pc.setLocalDescription({ type: 'rollback' });
      if (this.disposed || this.mediaStopped || !this.pc) {
        return;
      }
      await this._cleanupOrphanedVideoTransceivers(preRollbackVideoTransceivers);
      this._syncCodecHints();
    }
  }

  async _flushPendingRemoteCandidates() {
    if (this.disposed || this.mediaStopped || !this.pc || !this.pc.remoteDescription) {
      return;
    }
    const queued = this.pendingRemoteCandidates.splice(0);
    for (const init of queued) {
      if (this.disposed || this.mediaStopped || !this.pc) {
        return;
      }
      try {
        await this.pc.addIceCandidate(init);
      } catch {
        // Ignore stale ICE candidates from earlier generation/restart.
      }
    }
  }

  async _cleanupOrphanedVideoTransceivers(restrictToSet = null) {
    if (this.disposed || this.mediaStopped || !this.pc || this.pc.signalingState !== 'stable') {
      return;
    }
    const orphans = this._getVideoTransceivers().filter(
      (t) =>
        (t.mid === null || t.mid === undefined) && (!restrictToSet || restrictToSet.has(t)),
    );
    for (const t of orphans) {
      if (t.sender) {
        if (this.videoSender === t.sender) {
          this.videoSender = null;
        }
        if (this.screenSender === t.sender) {
          this.screenSender = null;
        }
        try {
          await t.sender.replaceTrack(null);
        } catch {
          // Ignore if sender or peer connection already closed.
        }
      }
      try {
        if (typeof t.stop === 'function' && !t.stopped) {
          const senderTid = t.sender ? this.senderTransformIds.get(t.sender) : null;
          if (senderTid != null) {
            this.intentionallyStoppedTransforms.add(senderTid);
          }
          const receiverTid = t.receiver ? this.receiverTransformIds.get(t.receiver) : null;
          if (receiverTid != null) {
            this.intentionallyStoppedTransforms.add(receiverTid);
          }
          t.stop();
        }
      } catch {
        // Ignore if transceiver cannot be stopped.
      }
    }
  }

  async handleOfferAndCreateAnswer(sdp, polite = false) {
    if (this.disposed || this.mediaStopped || !this.pc) {
      throw new Error('call bridge is disposed');
    }
    const offerCollision =
      this.makingOffer || (Boolean(this.pc.signalingState) && this.pc.signalingState !== 'stable');
    this.ignoreOffer = !polite && offerCollision;
    if (this.ignoreOffer) {
      return '';
    }
    let preRollbackVideoTransceivers = null;
    if (polite && offerCollision) {
      preRollbackVideoTransceivers = new Set(this._getVideoTransceivers());
      if (this.pc.signalingState === 'have-local-offer') {
        await this.pc.setLocalDescription({ type: 'rollback' });
        if (this.disposed || this.mediaStopped || !this.pc) {
          throw new Error('call bridge is disposed');
        }
      }
    }
    this.pendingRemoteSdp = sdp;
    try {
      await this.pc.setRemoteDescription({ type: 'offer', sdp });
    } finally {
      this.pendingRemoteSdp = null;
    }
    if (this.disposed || this.mediaStopped || !this.pc) {
      throw new Error('call bridge is disposed');
    }
    this._attachAllCurrentReceiverTransforms();
    this._syncCodecHints();
    await this._flushPendingRemoteCandidates();
    if (this.disposed || this.mediaStopped || !this.pc) {
      throw new Error('call bridge is disposed');
    }
    const answer = await this.pc.createAnswer();
    if (this.disposed || this.mediaStopped || !this.pc) {
      throw new Error('call bridge is disposed');
    }
    await this.pc.setLocalDescription(answer);
    if (preRollbackVideoTransceivers) {
      await this._cleanupOrphanedVideoTransceivers(preRollbackVideoTransceivers);
    }
    this._syncCodecHints();
    return this.pc.localDescription?.sdp || answer.sdp || '';
  }

  async handleAnswer(sdp) {
    if (this.disposed || this.mediaStopped || !this.pc) {
      throw new Error('call bridge is disposed');
    }
    this.ignoreOffer = false;
    this.pendingRemoteSdp = sdp;
    try {
      await this.pc.setRemoteDescription({ type: 'answer', sdp });
    } finally {
      this.pendingRemoteSdp = null;
    }
    if (this.disposed || this.mediaStopped || !this.pc) {
      throw new Error('call bridge is disposed');
    }
    this._attachAllCurrentReceiverTransforms();
    this._syncCodecHints();
    await this._flushPendingRemoteCandidates();
  }

  async addIceCandidate(candidate, sdpMid, sdpMLineIndex) {
    if (this.disposed || !this.pc) {
      return;
    }
    // Empty candidate string signals end-of-candidates (`pc.addIceCandidate(null)`).
    const init = !candidate
      ? null
      : {
          candidate,
          sdpMid: sdpMid ?? null,
          sdpMLineIndex: sdpMLineIndex ?? null,
        };
    if (!this.pc.remoteDescription) {
      if (this.ignoreOffer) {
        return;
      }
      if (this.pendingRemoteCandidates.length < MAX_PENDING_CANDIDATES) {
        this.pendingRemoteCandidates.push(init);
      }
      return;
    }
    try {
      await this.pc.addIceCandidate(init);
    } catch (err) {
      if (init !== null && !this.ignoreOffer) {
        throw err;
      }
    }
  }

  sendControlBytes(bytes) {
    if (this.disposed) {
      throw new Error('call bridge is disposed');
    }
    if (!this.controlChannel || this.controlChannel.readyState !== 'open') {
      throw new Error('control data channel is not open');
    }
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    this.controlChannel.send(copy);
  }

  setAudioMuted(muted) {
    if (this.disposed) {
      throw new Error('call bridge is disposed');
    }
    this.audioMuted = Boolean(muted);
    this._applyAudioMuteState();
  }

  setVideoEnabled(enabled) {
    if (this.disposed || this.mediaStopped || !this.pc) {
      return Promise.reject(new Error('call bridge is disposed'));
    }
    if (this.initialMediaInFlight) {
      return Promise.reject(new Error('Call media is still initializing.'));
    }
    const want = Boolean(enabled);
    const opGen = ++this.cameraOpGen;

    return this._enqueueCameraOp(opGen, 'camera operation superseded', async () => {
      if (!want) {
        this.videoEnabled = false;
        if (this.localVideoTrack) {
          this.localVideoTrack.enabled = false;
        }
        this._syncLocalElements();
        this._syncMediaSessionStates();
        return false;
      }

      if (this.localVideoTrack && this.localVideoTrack.readyState === 'live') {
        const track = this.localVideoTrack;
        const prevEnabled = track.enabled;
        track.enabled = true;
        let added;
        try {
          added = await this._attachOrReplaceCameraTrack(track);
        } catch (err) {
          if (
            !this.disposed &&
            !this.mediaStopped &&
            opGen === this.cameraOpGen &&
            this.localVideoTrack === track
          ) {
            track.enabled = prevEnabled;
          }
          throw err;
        }
        if (this.disposed || this.mediaStopped || opGen !== this.cameraOpGen) {
          throw new Error(
            this.disposed || this.mediaStopped
              ? 'call bridge was disposed while enabling video'
              : 'camera operation superseded',
          );
        }
        this.videoEnabled = true;
        this._syncLocalElements();
        this._syncMediaSessionStates();
        return added;
      }

      const stream = await this._getUserMediaWithVideoPresets(
        false,
        this._videoConstraintPresets(this.selectedVideoDeviceId, this.preferredFacingMode),
        () => opGen === this.cameraOpGen,
      );
      const track = stream.getVideoTracks()[0] || null;
      const unused = stream.getTracks().filter((t) => t !== track);
      if (unused.length > 0) {
        stopTracks(unused);
      }
      if (this.disposed || this.mediaStopped || opGen !== this.cameraOpGen) {
        stopTracks([track]);
        throw new Error(
          this.disposed || this.mediaStopped
            ? 'call bridge was disposed while enabling video'
            : 'camera operation superseded',
        );
      }
      if (!track) {
        throw new Error('no camera track returned');
      }
      let committed = false;
      let prevToStop = null;
      let added = false;
      try {
        track.enabled = true;
        added = await this._attachOrReplaceCameraTrack(track);
        if (this.disposed || this.mediaStopped || opGen !== this.cameraOpGen) {
          throw new Error(
            this.disposed || this.mediaStopped
              ? 'call bridge was disposed while enabling video'
              : 'camera operation superseded',
          );
        }
        const prev = this.localVideoTrack;
        this.localVideoTrack = track;
        this.videoEnabled = true;
        if (prev && prev !== track) {
          this.localStream.removeTrack(prev);
          this.localCameraStream.removeTrack(prev);
          prevToStop = prev;
        }
        if (!this.localStream.getTrackById(track.id)) {
          this.localStream.addTrack(track);
        }
        replaceSingleStreamTrack(this.localCameraStream, track);
        this._wireLocalVideoTrackLifecycle(track);
        this._recordCameraTrack(track, this.preferredFacingMode, this.selectedVideoDeviceId);
        committed = true;
        this._syncLocalElements();
        this._syncMediaSessionStates();
        return added;
      } finally {
        if (prevToStop) {
          stopTracks([prevToStop]);
        }
        if (!committed || this.disposed || this.mediaStopped || opGen !== this.cameraOpGen) {
          if (this.localVideoTrack === track) {
            this.localStream.removeTrack(track);
            this.localCameraStream.removeTrack(track);
            this.localVideoTrack = null;
          }
          stopTracks([track]);
        }
      }
    });
  }

  async startScreenShare() {
    if (this.disposed || this.mediaStopped || !this.pc) {
      throw new Error('call bridge is disposed');
    }
    if (
      typeof navigator === 'undefined' ||
      !navigator.mediaDevices ||
      typeof navigator.mediaDevices.getDisplayMedia !== 'function'
    ) {
      throw new Error('Screen sharing is not supported in this browser.');
    }
    // Synchronously unlock shared AudioContext inside user gesture before `getDisplayMedia` awaits
    // so optional tab/system audio mixing works cleanly across browsers.
    js_unlock_audio_context();
    const opGen = ++this.screenShareOpGen;

    const shouldFallbackDisplayMedia = (err) => {
      const name = err?.name;
      return (
        name === 'TypeError' ||
        name === 'OverconstrainedError' ||
        name === 'NotSupportedError'
      );
    };
    const displayMediaAttempts = [
      {
        video: true,
        audio: {
          suppressLocalAudioPlayback: true,
          echoCancellation: true,
          restrictOwnAudio: true,
        },
        selfBrowserSurface: 'exclude',
      },
      {
        video: true,
        audio: true,
        selfBrowserSurface: 'exclude',
      },
      { video: true, audio: false },
    ];
    let stream;
    for (let i = 0; i < displayMediaAttempts.length; i += 1) {
      try {
        stream = await navigator.mediaDevices.getDisplayMedia(displayMediaAttempts[i]);
        break;
      } catch (err) {
        if (!shouldFallbackDisplayMedia(err) || i + 1 >= displayMediaAttempts.length) {
          throw err;
        }
      }
    }

    const track = stream.getVideoTracks()[0] || null;
    const screenAudioTrack = stream.getAudioTracks()[0] || null;
    const unused = stream.getTracks().filter((t) => t !== track && t !== screenAudioTrack);
    if (unused.length > 0) {
      stopTracks(unused);
    }
    if (this.disposed || this.mediaStopped || opGen !== this.screenShareOpGen) {
      stopTracks([track, screenAudioTrack]);
      throw new Error(
        this.disposed || this.mediaStopped
          ? 'call bridge was disposed while starting screen share'
          : 'screen share superseded',
      );
    }
    if (!track) {
      stopTracks([screenAudioTrack]);
      throw new Error('no display track returned');
    }
    let committed = false;
    let prevScreen = null;
    let screenAudioClaimed = false;
    try {
      const needsReneg = await this._attachOrReplaceScreenTrack(track);
      if (this.disposed || this.mediaStopped || opGen !== this.screenShareOpGen) {
        if (
          !this.disposed &&
          !this.mediaStopped &&
          this.screenSender &&
          this.screenSender.track === track
        ) {
          try {
            await this.screenSender.replaceTrack(null);
          } catch {
            // Ignore cleanup failure on closed peer connection.
          }
        }
        throw new Error(
          this.disposed || this.mediaStopped
            ? 'call bridge was disposed while starting screen share'
            : 'screen share superseded',
        );
      }
      prevScreen = this.screenTrack;
      this.screenTrack = track;
      replaceSingleStreamTrack(this.localScreenStream, track);
      track.onended = () => {
        if (this.disposed || this.mediaStopped || this.screenTrack !== track) {
          return;
        }
        void this.stopScreenShare().finally(() => {
          this._call('onScreenShareEnded');
        });
      };

      let hasAudio = false;
      if (screenAudioTrack) {
        screenAudioClaimed = true;
        hasAudio = await this._setupScreenAudioMixer(screenAudioTrack, track, opGen);
      } else {
        await this._teardownScreenAudioMixer(true);
      }

      if (
        this.disposed ||
        this.mediaStopped ||
        this.screenTrack !== track ||
        opGen !== this.screenShareOpGen
      ) {
        throw new Error(
          this.disposed || this.mediaStopped
            ? 'call bridge was disposed while starting screen share'
            : 'screen share superseded',
        );
      }

      committed = true;
      this._syncLocalElements();
      return { needsReneg: Boolean(needsReneg), hasAudio: Boolean(hasAudio) };
    } finally {
      if (prevScreen && prevScreen !== track) {
        stopTracks([prevScreen]);
      }
      if (
        !committed ||
        this.disposed ||
        this.mediaStopped ||
        opGen !== this.screenShareOpGen
      ) {
        if (this.screenTrack === track) {
          this.screenTrack = null;
          replaceSingleStreamTrack(this.localScreenStream, null);
        }
        stopTracks([track]);
        if (screenAudioTrack && !screenAudioClaimed) {
          stopTracks([screenAudioTrack]);
        }
      }
    }
  }

  async stopScreenShare() {
    const stopGen = ++this.screenShareOpGen;
    if (
      !this.screenTrack &&
      !this.screenAudioTrack &&
      !this.screenAudioMixer &&
      !this.pendingAudioMixer
    ) {
      return;
    }
    const prevScreen = this.screenTrack;
    this.screenTrack = null;
    replaceSingleStreamTrack(this.localScreenStream, null);
    stopTracks([prevScreen]);

    await this._teardownScreenAudioMixer(true);

    if (
      !this.disposed &&
      !this.mediaStopped &&
      stopGen === this.screenShareOpGen &&
      !this.screenTrack &&
      this.screenSender
    ) {
      try {
        await this.screenSender.replaceTrack(null);
      } catch {
        // Ignore if peer connection closed concurrently.
      }
      if (
        !this.disposed &&
        !this.mediaStopped &&
        stopGen === this.screenShareOpGen &&
        !this.screenTrack &&
        this.pc
      ) {
        const screenTransceiver = this.pc
          .getTransceivers()
          .find((t) => !t.stopped && t.sender === this.screenSender);
        if (screenTransceiver) {
          // NEVER call `transceiver.stop()` so Slot 0 / Slot 1 indices stay permanent for the call.
          screenTransceiver.direction = 'recvonly';
        }
      }
    }
    this._syncLocalElements();
  }

  switchAudioDevice(deviceId) {
    if (this.disposed || this.mediaStopped || !this.pc) {
      return Promise.reject(new Error('call bridge is disposed'));
    }
    if (this.initialMediaInFlight) {
      return Promise.reject(new Error('Call media is still initializing.'));
    }
    const opGen = ++this.audioOpGen;
    return (async () => {
      const stream = await navigator.mediaDevices.getUserMedia({
        audio: deviceId ? { deviceId: { exact: deviceId } } : true,
        video: false,
      });
      const track = stream.getAudioTracks()[0] || null;
      const unused = stream.getTracks().filter((t) => t !== track);
      if (unused.length > 0) {
        stopTracks(unused);
      }
      if (this.disposed || this.mediaStopped || opGen !== this.audioOpGen) {
        stopTracks([track]);
        throw new Error(
          this.disposed || this.mediaStopped
            ? 'call bridge was disposed while switching microphone'
            : 'microphone switch superseded',
        );
      }
      if (!track) {
        throw new Error('no audio track returned');
      }

      try {
        await this._enqueueAudioSenderOp(async () => {
          if (this.disposed || this.mediaStopped || !this.pc || opGen !== this.audioOpGen) {
            throw new Error(
              this.disposed || this.mediaStopped || !this.pc
                ? 'call bridge was disposed while switching microphone'
                : 'microphone switch superseded',
            );
          }

          let committed = false;
          let prevToStop = null;
          let newMixer = null;
          let prevMixerToDispose = null;
          let senderMutated = false;
          try {
            const currentScreenAudio =
              this.screenAudioTrack && this.screenAudioTrack.readyState === 'live'
                ? this.screenAudioTrack
                : null;
            if (currentScreenAudio) {
              track.enabled = !this.audioMuted;
              newMixer = this._buildScreenAudioMixer(track, currentScreenAudio);
              if (newMixer) {
                this.pendingAudioMixer = newMixer;
                await this._attachOrReplaceAudioTrack(newMixer.mixedTrack);
                senderMutated = true;
              } else {
                if (this.screenAudioMixer) {
                  senderMutated = true;
                }
                await this._teardownScreenAudioMixerUnlocked(false);
                track.enabled = !this.audioMuted;
                this.pendingAudioTrack = track;
                await this._attachOrReplaceAudioTrack(track);
                senderMutated = true;
              }
            } else {
              if (this.screenAudioMixer || this.screenAudioTrack) {
                if (this.screenAudioMixer) {
                  senderMutated = true;
                }
                await this._teardownScreenAudioMixerUnlocked(false);
              }
              track.enabled = !this.audioMuted;
              this.pendingAudioTrack = track;
              await this._attachOrReplaceAudioTrack(track);
              senderMutated = true;
            }

            if (this.disposed || this.mediaStopped || !this.pc || opGen !== this.audioOpGen) {
              throw new Error(
                this.disposed || this.mediaStopped || !this.pc
                  ? 'call bridge was disposed while switching microphone'
                  : 'microphone switch superseded',
              );
            }

            if (
              newMixer &&
              (!this.screenAudioTrack ||
                this.screenAudioTrack !== currentScreenAudio ||
                this.screenAudioTrack.readyState !== 'live')
            ) {
              const staleMixer = newMixer;
              newMixer = null;
              if (this.pendingAudioMixer === staleMixer) {
                this.pendingAudioMixer = null;
              }
              this._disposeMixerNodes(staleMixer);
              await this._teardownScreenAudioMixerUnlocked(false);
              track.enabled = !this.audioMuted;
              this.pendingAudioTrack = track;
              await this._attachOrReplaceAudioTrack(track);
              senderMutated = true;
              if (this.disposed || this.mediaStopped || !this.pc || opGen !== this.audioOpGen) {
                throw new Error(
                  this.disposed || this.mediaStopped || !this.pc
                    ? 'call bridge was disposed while switching microphone'
                    : 'microphone switch superseded',
                );
              }
            }

            const prev = this.localAudioTrack;
            this.pendingAudioTrack = null;
            this.pendingAudioMixer = null;
            this.localAudioTrack = track;
            if (newMixer) {
              prevMixerToDispose = this.screenAudioMixer;
              this.screenAudioMixer = newMixer;
            }
            const actualAudioId =
              typeof track.getSettings === 'function' ? track.getSettings()?.deviceId : null;
            this.selectedAudioDeviceId = actualAudioId || deviceId || null;
            if (prev && prev !== track) {
              this.localStream.removeTrack(prev);
              prevToStop = prev;
            }
            if (!this.localStream.getTrackById(track.id)) {
              this.localStream.addTrack(track);
            }
            committed = true;
            this._applyAudioMuteState();
            this._setupLocalAnalyser();
          } finally {
            if (this.pendingAudioTrack === track) {
              this.pendingAudioTrack = null;
            }
            if (newMixer && this.pendingAudioMixer === newMixer) {
              this.pendingAudioMixer = null;
            }
            if (prevMixerToDispose) {
              this._disposeMixerNodes(prevMixerToDispose);
            }
            if (prevToStop) {
              stopTracks([prevToStop]);
            }
            if (!committed || this.disposed || this.mediaStopped || opGen !== this.audioOpGen) {
              if (senderMutated && !this.disposed && !this.mediaStopped && this.audioSender) {
                const restoreTrack =
                  this.screenAudioMixer?.mixedTrack &&
                  this.screenAudioMixer.mixedTrack.readyState === 'live'
                    ? this.screenAudioMixer.mixedTrack
                    : this.localAudioTrack && this.localAudioTrack.readyState === 'live'
                      ? this.localAudioTrack
                      : null;
                try {
                  await this.audioSender.replaceTrack(restoreTrack);
                } catch {
                  // Ignore restore failure on closed peer connection.
                }
                this._applyAudioMuteState();
              }
              if (newMixer && this.screenAudioMixer !== newMixer) {
                this._disposeMixerNodes(newMixer);
              }
              if (this.localAudioTrack === track) {
                this.localStream.removeTrack(track);
                this.localAudioTrack = null;
              }
              stopTracks([track]);
            }
          }
        });
      } catch (err) {
        if (this.localAudioTrack !== track) {
          stopTracks([track]);
        }
        throw err;
      }
    })();
  }

  switchVideoDevice(deviceId) {
    if (this.disposed || this.mediaStopped || !this.pc) {
      return Promise.reject(new Error('call bridge is disposed'));
    }
    if (this.initialMediaInFlight) {
      return Promise.reject(new Error('Call media is still initializing.'));
    }
    const opGen = ++this.cameraOpGen;
    return this._enqueueCameraOp(opGen, 'camera switch superseded', async () => {
      const prevDeviceId =
        this.selectedVideoDeviceId ||
        this.currentCameraInfo?.deviceId ||
        this.localVideoTrack?.getSettings?.()?.deviceId ||
        null;
      const prevFacing = this.currentCameraInfo?.facingMode || this.preferredFacingMode || 'user';
      const hadLiveLocalVideo = Boolean(
        this.localVideoTrack && this.localVideoTrack.readyState === 'live',
      );
      const wasVideoEnabled = this.videoEnabled;

      // Audio-only / camera-off call: persist the preferred camera ID and inferred facing/mirroring
      // without acquiring or attaching a camera track until video is actually enabled (so enabling
      // video later properly performs SDP renegotiation when `videoSender` was not yet created).
      if (!hadLiveLocalVideo && !wasVideoEnabled) {
        const targetDeviceId = deviceId || null;
        let facingMode = prevFacing;
        if (
          targetDeviceId &&
          typeof navigator !== 'undefined' &&
          navigator.mediaDevices &&
          typeof navigator.mediaDevices.enumerateDevices === 'function'
        ) {
          try {
            const all = await navigator.mediaDevices.enumerateDevices();
            if (this.disposed || this.mediaStopped || opGen !== this.cameraOpGen) {
              throw new Error(
                this.disposed || this.mediaStopped
                  ? 'call bridge was disposed while switching camera'
                  : 'camera switch superseded',
              );
            }
            const match = all.find(
              (d) => d.kind === 'videoinput' && d.deviceId === targetDeviceId,
            );
            if (match?.label) {
              facingMode = inferFacingFromLabel(match.label, facingMode);
            }
          } catch (err) {
            if (this.disposed || this.mediaStopped || opGen !== this.cameraOpGen) {
              throw err;
            }
            // Best-effort device label lookup.
          }
        }
        if (this.disposed || this.mediaStopped || opGen !== this.cameraOpGen) {
          throw new Error(
            this.disposed || this.mediaStopped
              ? 'call bridge was disposed while switching camera'
              : 'camera switch superseded',
          );
        }
        this.selectedVideoDeviceId = targetDeviceId;
        this.preferredFacingMode = facingMode;
        this.currentCameraInfo = {
          facingMode,
          deviceId: targetDeviceId,
          mirrored: facingMode !== 'environment',
        };
        return;
      }

      const shouldRestore = hadLiveLocalVideo || wasVideoEnabled;

      // Release active camera hardware BEFORE calling `getUserMedia` so iOS Safari and Android
      // single-camera hardware locks do not reject with `NotReadableError`/`AbortError`.
      this._releaseLocalCameraForSwitch();

      const presets = deviceId
        ? [
            { deviceId: { exact: deviceId }, ...VIDEO_IDEAL_CAPS },
            { deviceId: { exact: deviceId } },
          ]
        : this._videoConstraintPresets(null, prevFacing);

      let track = null;
      let committed = false;
      let prevToStop = null;
      try {
        // Inner `try/finally` ensures any newly acquired `track` is ALWAYS stopped BEFORE the outer
        // `catch` attempts `_restorePreviousCamera` (preserving mobile single-camera hardware locks).
        try {
          const stream = await this._getUserMediaWithVideoPresets(
            false,
            presets,
            () => opGen === this.cameraOpGen,
          );
          track = stream.getVideoTracks()[0] || null;
          const unused = stream.getTracks().filter((t) => t !== track);
          if (unused.length > 0) {
            stopTracks(unused);
          }
          if (this.disposed || this.mediaStopped || opGen !== this.cameraOpGen) {
            throw new Error(
              this.disposed || this.mediaStopped
                ? 'call bridge was disposed while switching camera'
                : 'camera switch superseded',
            );
          }
          if (!track) {
            throw new Error('no video track returned');
          }
          track.enabled = this.videoEnabled;
          await this._attachOrReplaceCameraTrack(track);
          if (this.disposed || this.mediaStopped || opGen !== this.cameraOpGen) {
            throw new Error(
              this.disposed || this.mediaStopped
                ? 'call bridge was disposed while switching camera'
                : 'camera switch superseded',
            );
          }
          const prev = this.localVideoTrack;
          this.localVideoTrack = track;
          if (prev && prev !== track) {
            this.localStream.removeTrack(prev);
            this.localCameraStream.removeTrack(prev);
            prevToStop = prev;
          }
          if (!this.localStream.getTrackById(track.id)) {
            this.localStream.addTrack(track);
          }
          replaceSingleStreamTrack(this.localCameraStream, track);
          this._wireLocalVideoTrackLifecycle(track);
          this._recordCameraTrack(track, prevFacing, deviceId || null);
          committed = true;
          this._syncLocalElements();
        } finally {
          if (prevToStop) {
            stopTracks([prevToStop]);
          }
          if (
            track &&
            (!committed || this.disposed || this.mediaStopped || opGen !== this.cameraOpGen)
          ) {
            if (this.localVideoTrack === track) {
              this.localStream.removeTrack(track);
              this.localCameraStream.removeTrack(track);
              this.localVideoTrack = null;
            }
            stopTracks([track]);
          }
        }
      } catch (err) {
        if (
          !this.disposed &&
          !this.mediaStopped &&
          opGen === this.cameraOpGen &&
          shouldRestore
        ) {
          const restored = await this._restorePreviousCamera(
            prevDeviceId,
            prevFacing,
            wasVideoEnabled,
            opGen,
          );
          if (!restored && !this.disposed && !this.mediaStopped && opGen === this.cameraOpGen) {
            this._handleLostLocalCamera();
          }
        }
        throw err;
      }
    });
  }

  flipCamera() {
    if (this.disposed || this.mediaStopped || !this.pc) {
      return Promise.reject(new Error('call bridge is disposed'));
    }
    if (this.initialMediaInFlight) {
      return Promise.reject(new Error('Call media is still initializing.'));
    }
    const opGen = ++this.cameraOpGen;
    return this._enqueueCameraOp(opGen, 'camera flip superseded', async () => {
      const prevFacing = this.currentCameraInfo?.facingMode || this.preferredFacingMode || 'user';
      const nextFacing = prevFacing === 'environment' ? 'user' : 'environment';
      const prevDeviceId =
        this.selectedVideoDeviceId ||
        this.currentCameraInfo?.deviceId ||
        this.localVideoTrack?.getSettings?.()?.deviceId ||
        null;
      const hadLiveLocalVideo = Boolean(
        this.localVideoTrack && this.localVideoTrack.readyState === 'live',
      );
      const wasVideoEnabled = this.videoEnabled;
      const shouldRestore = hadLiveLocalVideo || wasVideoEnabled;

      // Enumerate video inputs before stopping the track so labels/IDs remain visible for desktop
      // multi-cam fallback.
      let videoInputIds = [];
      try {
        if (
          typeof navigator !== 'undefined' &&
          navigator.mediaDevices &&
          typeof navigator.mediaDevices.enumerateDevices === 'function'
        ) {
          const all = await navigator.mediaDevices.enumerateDevices();
          videoInputIds = all
            .filter((d) => d.kind === 'videoinput' && d.deviceId)
            .map((d) => d.deviceId);
        }
      } catch {
        // Best-effort enumeration.
      }
      if (this.disposed || this.mediaStopped || !this.pc || opGen !== this.cameraOpGen) {
        throw new Error(
          this.disposed || this.mediaStopped || !this.pc
            ? 'call bridge is disposed'
            : 'camera flip superseded',
        );
      }

      const pickNextDesktopDeviceId = () => {
        if (videoInputIds.length < 2) {
          return null;
        }
        const idx = prevDeviceId ? videoInputIds.indexOf(prevDeviceId) : -1;
        return videoInputIds[(idx + 1) % videoInputIds.length] || null;
      };

      // Release active camera track + preview BEFORE acquiring the flipped camera (iOS/Android lock).
      this._releaseLocalCameraForSwitch();

      let track = null;
      let committed = false;
      let restoredInPlace = false;
      let prevToStop = null;
      let fallbackFacing = nextFacing;
      let explicitDeviceId = null;

      const extractTrack = (stream) => {
        const t = stream.getVideoTracks()[0] || null;
        const unused = stream.getTracks().filter((x) => x !== t);
        if (unused.length > 0) {
          stopTracks(unused);
        }
        return t;
      };
      const isCurrentOp = () => opGen === this.cameraOpGen;

      try {
        try {
          // 1. Try exact facingMode first (most reliable on iOS Safari & Android phones).
          try {
            const s = await this._getUserMediaWithVideoPresets(
              false,
              [
                { facingMode: { exact: nextFacing }, ...VIDEO_IDEAL_CAPS },
                { facingMode: { exact: nextFacing } },
              ],
              isCurrentOp,
            );
            track = extractTrack(s);
            if (this.disposed || this.mediaStopped || opGen !== this.cameraOpGen) {
              throw new Error(
                this.disposed || this.mediaStopped
                  ? 'call bridge was disposed while flipping camera'
                  : 'camera flip superseded',
              );
            }
          } catch (err) {
            if (this.disposed || this.mediaStopped || opGen !== this.cameraOpGen) {
              throw new Error(
                this.disposed || this.mediaStopped
                  ? 'call bridge was disposed while flipping camera'
                  : 'camera flip superseded',
              );
            }
            if (!isOverconstrainedError(err)) {
              throw err;
            }
          }

          // 2. Fallback to ideal facingMode; if the exact same deviceId is returned, either cycle
          //    to an alternate desktop deviceId or (on single-camera devices) preserve the original
          //    facing/mirroring in place and report no alternate camera.
          if (!track && !this.disposed && !this.mediaStopped && opGen === this.cameraOpGen) {
            try {
              const s = await this._getUserMediaWithVideoPresets(
                false,
                [
                  { facingMode: { ideal: nextFacing }, ...VIDEO_IDEAL_CAPS },
                  { facingMode: { ideal: nextFacing } },
                ],
                isCurrentOp,
              );
              const candidate = extractTrack(s);
              if (this.disposed || this.mediaStopped || opGen !== this.cameraOpGen) {
                stopTracks([candidate]);
                throw new Error(
                  this.disposed || this.mediaStopped
                    ? 'call bridge was disposed while flipping camera'
                    : 'camera flip superseded',
                );
              }
              const candidateId = candidate?.getSettings?.()?.deviceId || null;
              const altId = pickNextDesktopDeviceId();
              if (candidate && prevDeviceId && candidateId === prevDeviceId) {
                if (altId) {
                  stopTracks([candidate]);
                } else {
                  track = candidate;
                  track.enabled = wasVideoEnabled;
                  await this._attachOrReplaceCameraTrack(track);
                  if (this.disposed || this.mediaStopped || opGen !== this.cameraOpGen) {
                    throw new Error(
                      this.disposed || this.mediaStopped
                        ? 'call bridge was disposed while flipping camera'
                        : 'camera flip superseded',
                    );
                  }
                  const prev = this.localVideoTrack;
                  this.localVideoTrack = track;
                  if (prev && prev !== track) {
                    this.localStream.removeTrack(prev);
                    this.localCameraStream.removeTrack(prev);
                    prevToStop = prev;
                  }
                  if (!this.localStream.getTrackById(track.id)) {
                    this.localStream.addTrack(track);
                  }
                  replaceSingleStreamTrack(this.localCameraStream, track);
                  this._wireLocalVideoTrackLifecycle(track);
                  this._recordCameraTrack(track, prevFacing, prevDeviceId);
                  committed = true;
                  restoredInPlace = true;
                  this._syncLocalElements();
                  throw new Error('No alternate camera is available on this device.');
                }
              } else {
                track = candidate;
              }
            } catch (err) {
              if (restoredInPlace) {
                throw err;
              }
              if (this.disposed || this.mediaStopped || opGen !== this.cameraOpGen) {
                throw new Error(
                  this.disposed || this.mediaStopped
                    ? 'call bridge was disposed while flipping camera'
                    : 'camera flip superseded',
                );
              }
              if (!isOverconstrainedError(err)) {
                throw err;
              }
            }
          }

          // 3. Desktop multi-cam fallback: cycle to the next alternate videoinput deviceId.
          if (!track && !this.disposed && !this.mediaStopped && opGen === this.cameraOpGen) {
            const altId = pickNextDesktopDeviceId();
            if (altId) {
              const s = await this._getUserMediaWithVideoPresets(
                false,
                [
                  { deviceId: { exact: altId }, ...VIDEO_IDEAL_CAPS },
                  { deviceId: { exact: altId } },
                ],
                isCurrentOp,
              );
              track = extractTrack(s);
              fallbackFacing = 'user';
              explicitDeviceId = altId;
            }
          }

          if (this.disposed || this.mediaStopped || opGen !== this.cameraOpGen) {
            throw new Error(
              this.disposed || this.mediaStopped
                ? 'call bridge was disposed while flipping camera'
                : 'camera flip superseded',
            );
          }
          if (!track) {
            throw new Error('No alternate camera is available on this device.');
          }

          track.enabled = this.videoEnabled;
          await this._attachOrReplaceCameraTrack(track);
          if (this.disposed || this.mediaStopped || opGen !== this.cameraOpGen) {
            throw new Error(
              this.disposed || this.mediaStopped
                ? 'call bridge was disposed while flipping camera'
                : 'camera flip superseded',
            );
          }
          const prev = this.localVideoTrack;
          this.localVideoTrack = track;
          if (prev && prev !== track) {
            this.localStream.removeTrack(prev);
            this.localCameraStream.removeTrack(prev);
            prevToStop = prev;
          }
          if (!this.localStream.getTrackById(track.id)) {
            this.localStream.addTrack(track);
          }
          replaceSingleStreamTrack(this.localCameraStream, track);
          this._wireLocalVideoTrackLifecycle(track);
          const info = this._recordCameraTrack(track, fallbackFacing, explicitDeviceId);
          committed = true;
          this._syncLocalElements();
          return JSON.stringify(info);
        } finally {
          if (prevToStop) {
            stopTracks([prevToStop]);
          }
          if (
            track &&
            (!committed || this.disposed || this.mediaStopped || opGen !== this.cameraOpGen)
          ) {
            if (this.localVideoTrack === track) {
              this.localStream.removeTrack(track);
              this.localCameraStream.removeTrack(track);
              this.localVideoTrack = null;
            }
            stopTracks([track]);
          }
        }
      } catch (err) {
        if (
          !restoredInPlace &&
          !this.disposed &&
          !this.mediaStopped &&
          opGen === this.cameraOpGen &&
          shouldRestore
        ) {
          const restored = await this._restorePreviousCamera(
            prevDeviceId,
            prevFacing,
            wasVideoEnabled,
            opGen,
          );
          if (!restored && !this.disposed && !this.mediaStopped && opGen === this.cameraOpGen) {
            this._handleLostLocalCamera();
          }
        }
        throw err;
      }
    });
  }

  getCameraInfo() {
    return JSON.stringify(this.currentCameraInfo);
  }

  getSelectedAudioDeviceId() {
    return this.selectedAudioDeviceId || '';
  }

  getSelectedAudioOutputDeviceId() {
    return this.selectedAudioOutputDeviceId || '';
  }

  resumeMedia() {
    if (this.disposed || this.mediaStopped) {
      return;
    }
    this.autoplayBlocked = false;
    js_unlock_audio_context();
    this._acquireWakeLock();
    this._syncMediaElements(true);
  }

  needsIceRestart(allowSupersedeOffer = false) {
    if (this.disposed || this.mediaStopped || !this.pc) {
      return false;
    }
    const sig = this.pc.signalingState;
    if (sig !== 'stable' && !(allowSupersedeOffer && sig === 'have-local-offer')) {
      return false;
    }
    const ice = this.pc.iceConnectionState;
    const conn = this.pc.connectionState;
    if (ice === 'checking' && !allowSupersedeOffer) {
      return false;
    }
    return (
      ice === 'disconnected' ||
      ice === 'failed' ||
      conn === 'disconnected' ||
      conn === 'failed'
    );
  }

  async recoverRolledBackVideo() {
    if (this.disposed || this.mediaStopped || !this.pc || this.pc.signalingState !== 'stable') {
      return false;
    }
    // Detach and stop any unassociated (`mid === null`) ghost video transceivers left behind by
    // polite rollback so they can never shift slot indices or swallow future sends.
    await this._cleanupOrphanedVideoTransceivers();
    if (this.disposed || this.mediaStopped || !this.pc || this.pc.signalingState !== 'stable') {
      return false;
    }
    const wantCamera = Boolean(
      this.videoEnabled && this.localVideoTrack && this.localVideoTrack.readyState === 'live',
    );
    const wantScreen = Boolean(this.screenTrack && this.screenTrack.readyState === 'live');
    if (!wantCamera && !wantScreen) {
      return false;
    }
    let needsReneg = false;

    // Recover associated Slot 0 (camera) first so Slot 0 always precedes Slot 1.
    if (wantCamera) {
      const t0 = this._getAssociatedVideoTransceivers()[0] || null;
      const sending =
        t0 &&
        (t0.currentDirection === 'sendrecv' || t0.currentDirection === 'sendonly') &&
        t0.sender?.track === this.localVideoTrack;
      if (!sending) {
        if (!t0) {
          this.videoSender = null;
        }
        const camNeeds = await this._attachOrReplaceCameraTrack(this.localVideoTrack);
        if (camNeeds) {
          needsReneg = true;
        }
      } else {
        this.videoSender = t0.sender;
      }
      if (this.disposed || this.mediaStopped || !this.pc) {
        return false;
      }
    }

    // Recover associated Slot 1 (screen share).
    if (wantScreen) {
      const t1 = this._getAssociatedVideoTransceivers()[1] || null;
      const sending =
        t1 &&
        (t1.currentDirection === 'sendrecv' || t1.currentDirection === 'sendonly') &&
        t1.sender?.track === this.screenTrack;
      if (!sending) {
        if (!t1) {
          this.screenSender = null;
        }
        const screenNeeds = await this._attachOrReplaceScreenTrack(this.screenTrack);
        if (screenNeeds) {
          needsReneg = true;
        }
      } else {
        this.screenSender = t1.sender;
      }
      if (this.disposed || this.mediaStopped || !this.pc) {
        return false;
      }
    }

    return needsReneg;
  }

  onForegroundReturn() {
    if (this.disposed || this.mediaStopped) {
      return false;
    }
    js_resume_audio_context();
    this._acquireWakeLock();
    this._syncMediaElements(true);
    return this.needsIceRestart();
  }

  attachMediaStreams(
    remoteCameraElId,
    remoteScreenElId,
    localCameraElId,
    localScreenElId,
    remoteAudioElId,
  ) {
    if (this.disposed) {
      return;
    }
    const prevIds = [
      this.remoteCameraElementId,
      this.remoteScreenElementId,
      this.localCameraElementId,
      this.localScreenElementId,
      this.remoteAudioElementId,
    ];
    this.legacySingleElementMode = false;
    this.remoteCameraElementId = remoteCameraElId || null;
    this.remoteScreenElementId = remoteScreenElId || null;
    this.localCameraElementId = localCameraElId || null;
    this.localScreenElementId = localScreenElId || null;
    this.remoteAudioElementId = remoteAudioElId || null;

    const activeIds = new Set(
      [
        this.remoteCameraElementId,
        this.remoteScreenElementId,
        this.localCameraElementId,
        this.localScreenElementId,
        this.remoteAudioElementId,
      ].filter(Boolean),
    );
    for (const oldId of prevIds) {
      this._detachElementIfUnused(oldId, activeIds);
    }
    this.exitPipIfDetached(null, activeIds);
    this._syncMediaElements();
  }

  attachLocalVideo(elementId) {
    if (this.disposed) {
      return;
    }
    const prevLocalCam = this.localCameraElementId;
    const prevLocalScr = this.localScreenElementId;
    this.legacySingleElementMode = true;
    this.localCameraElementId = elementId || null;
    this.localScreenElementId = null;
    const activeIds = new Set(
      [
        this.remoteCameraElementId,
        this.remoteScreenElementId,
        this.localCameraElementId,
        this.remoteAudioElementId,
      ].filter(Boolean),
    );
    this._detachElementIfUnused(prevLocalCam, activeIds);
    this._detachElementIfUnused(prevLocalScr, activeIds);
    this.exitPipIfDetached(null, activeIds);
    this._syncLocalElements();
  }

  attachRemoteMedia(videoElementId, audioElementId) {
    if (this.disposed) {
      return;
    }
    const prevRemoteCam = this.remoteCameraElementId;
    const prevRemoteScr = this.remoteScreenElementId;
    const prevRemoteAud = this.remoteAudioElementId;
    this.legacySingleElementMode = true;
    this.remoteCameraElementId = videoElementId || null;
    this.remoteScreenElementId = null;
    this.remoteAudioElementId = audioElementId || null;
    const activeIds = new Set(
      [
        this.remoteCameraElementId,
        this.localCameraElementId,
        this.localScreenElementId,
        this.remoteAudioElementId,
      ].filter(Boolean),
    );
    this._detachElementIfUnused(prevRemoteCam, activeIds);
    this._detachElementIfUnused(prevRemoteScr, activeIds);
    this._detachElementIfUnused(prevRemoteAud, activeIds);
    this.exitPipIfDetached(null, activeIds);
    this._syncRemoteElements();
  }

  async setAudioOutputDevice(deviceId) {
    if (this.disposed || typeof document === 'undefined') {
      return;
    }
    if (!canSetAudioOutput()) {
      throw new Error('Selecting audio output device is not supported in this browser.');
    }
    const target = deviceId || '';
    const seen = new Set();
    const elements = [];
    for (const id of [
      this.remoteAudioElementId,
      this.remoteCameraElementId,
      this.remoteScreenElementId,
    ]) {
      if (!id || seen.has(id)) {
        continue;
      }
      seen.add(id);
      const el = document.getElementById(id);
      if (el && typeof el.setSinkId === 'function') {
        elements.push(el);
      }
    }
    if (elements.length === 0) {
      if (
        target &&
        typeof navigator !== 'undefined' &&
        navigator.mediaDevices &&
        typeof navigator.mediaDevices.enumerateDevices === 'function'
      ) {
        let outputs = null;
        try {
          const devices = await navigator.mediaDevices.enumerateDevices();
          outputs = devices.filter((d) => d.kind === 'audiooutput');
        } catch {
          outputs = null;
        }
        if (outputs && outputs.length > 0 && !outputs.some((d) => d.deviceId === target)) {
          throw new Error('Requested audio output device is not available.');
        }
      }
      if (!this.disposed) {
        this.selectedAudioOutputDeviceId = target || null;
      }
      return;
    }
    let succeeded = 0;
    let firstError = null;
    for (const el of elements) {
      try {
        await el.setSinkId(target);
        this.appliedSinkByElement.set(el, target || null);
        succeeded += 1;
      } catch (err) {
        if (!firstError) {
          firstError = err;
        }
      }
    }
    if (this.disposed) {
      return;
    }
    if (succeeded > 0) {
      this.selectedAudioOutputDeviceId = target || null;
    } else if (firstError) {
      throw firstError;
    }
  }

  async getStats() {
    if (this.disposed || !this.pc) {
      throw new Error('call bridge is disposed');
    }
    const [workerStats, pcReport] = await Promise.all([
      this._workerRequest({ type: 'getStats' }).catch(() => ({
        encrypted: 0,
        decrypted: 0,
        dropped: 0,
        activeSendEpoch: null,
      })),
      this.pc.getStats(),
    ]);

    let audioBytesSent = 0;
    let audioBytesReceived = 0;
    let videoBytesSent = 0;
    let videoBytesReceived = 0;
    let videoFramesDecoded = 0;
    let videoFramesEncoded = 0;
    let roundTripTimeMs = null;
    let transportSelectedPairId = null;
    const candidatePairs = new Map();
    const candidates = new Map();

    pcReport.forEach((stat) => {
      if (stat.type === 'outbound-rtp') {
        const kind = stat.kind || stat.mediaType;
        if (kind === 'audio') {
          audioBytesSent += stat.bytesSent || 0;
        } else if (kind === 'video') {
          videoBytesSent += stat.bytesSent || 0;
          videoFramesEncoded += stat.framesEncoded || 0;
        }
      } else if (stat.type === 'inbound-rtp') {
        const kind = stat.kind || stat.mediaType;
        if (kind === 'audio') {
          audioBytesReceived += stat.bytesReceived || 0;
        } else if (kind === 'video') {
          videoBytesReceived += stat.bytesReceived || 0;
          videoFramesDecoded += stat.framesDecoded || 0;
        }
      } else if (stat.type === 'transport' && stat.selectedCandidatePairId) {
        transportSelectedPairId = stat.selectedCandidatePairId;
      } else if (stat.type === 'candidate-pair') {
        candidatePairs.set(stat.id, stat);
      } else if (stat.type === 'local-candidate' || stat.type === 'remote-candidate') {
        candidates.set(stat.id, stat.candidateType || '');
      }
    });

    let activePair = transportSelectedPairId ? candidatePairs.get(transportSelectedPairId) : null;
    if (!activePair) {
      for (const pair of candidatePairs.values()) {
        if (pair.selected) {
          activePair = pair;
          break;
        }
      }
    }
    if (!activePair) {
      for (const pair of candidatePairs.values()) {
        if (pair.nominated && pair.state === 'succeeded') {
          activePair = pair;
          break;
        }
      }
    }
    if (!activePair) {
      for (const pair of candidatePairs.values()) {
        if (pair.state === 'succeeded') {
          activePair = pair;
          break;
        }
      }
    }

    let candidatePairType = null;
    if (activePair) {
      if (typeof activePair.currentRoundTripTime === 'number') {
        roundTripTimeMs = activePair.currentRoundTripTime * 1000;
      }
      const localType = activePair.localCandidateId
        ? candidates.get(activePair.localCandidateId) || ''
        : '';
      const remoteType = activePair.remoteCandidateId
        ? candidates.get(activePair.remoteCandidateId) || ''
        : '';
      if (localType || remoteType) {
        candidatePairType =
          localType && remoteType ? `${localType}/${remoteType}` : localType || remoteType;
      }
    }

    return JSON.stringify({
      encryptedFrames: workerStats.encrypted || 0,
      decryptedFrames: workerStats.decrypted || 0,
      droppedFrames: workerStats.dropped || 0,
      activeSendEpoch:
        typeof workerStats.activeSendEpoch === 'number' ? workerStats.activeSendEpoch : null,
      audioBytesSent,
      audioBytesReceived,
      videoBytesSent,
      videoBytesReceived,
      videoFramesDecoded,
      videoFramesEncoded,
      roundTripTimeMs,
      candidatePairType,
    });
  }

  stopMediaAndKeys() {
    this.mediaStopped = true;
    this.cameraOpGen += 1;
    this.audioOpGen += 1;
    this.screenShareOpGen += 1;
    this.makingOffer = false;
    this.ignoreOffer = false;
    this.pendingAudioMixer = null;
    this.pendingAudioTrack = null;

    this._deactivateCallMediaSession();
    this.callbacks = {};

    js_stop_all_ringtones();
    this._releaseWakeLock();

    if (this.speakingTimer !== null) {
      clearInterval(this.speakingTimer);
      this.speakingTimer = null;
    }
    if (this.localAnalyserSource) {
      try {
        this.localAnalyserSource.disconnect();
      } catch {
        // Ignore.
      }
      this.localAnalyserSource = null;
    }
    if (this.remoteAnalyserSource) {
      try {
        this.remoteAnalyserSource.disconnect();
      } catch {
        // Ignore.
      }
      this.remoteAnalyserSource = null;
    }
    this.localAnalyser = null;
    this.localAnalyserBuf = null;
    this.remoteAnalyser = null;
    this.remoteAnalyserBuf = null;
    // Do not close `sharedAudioCtx` — keep it gesture-unlocked for subsequent calls & voice notes.
    this.analyserCtx = null;

    const mixerToDispose = this.screenAudioMixer;
    this.screenAudioMixer = null;
    this._disposeMixerNodes(mixerToDispose);

    stopTracks([
      this.localAudioTrack,
      this.localVideoTrack,
      this.screenTrack,
      this.screenAudioTrack,
      this.remoteCameraTrack,
      this.remoteScreenTrack,
      ...this.localStream.getTracks(),
      ...this.localCameraStream.getTracks(),
      ...this.localScreenStream.getTracks(),
      ...this.remoteStream.getTracks(),
    ]);
    replaceSingleStreamTrack(this.localCameraStream, null);
    replaceSingleStreamTrack(this.localScreenStream, null);
    this.localAudioTrack = null;
    this.localVideoTrack = null;
    this.screenTrack = null;
    this.screenAudioTrack = null;
    this.audioSender = null;
    this.videoSender = null;
    this.screenSender = null;
    this.remoteCameraTrack = null;
    this.remoteScreenTrack = null;
    this.remoteCameraStream = null;
    this.remoteScreenStream = null;
    this.remoteAudioStream = null;
    this.lastRemoteAudioTrackIds = '';
    this.autoplayBlocked = false;
    this.lastCodecHints.clear();

    if (typeof document !== 'undefined') {
      for (const id of [
        this.localCameraElementId,
        this.localScreenElementId,
        this.remoteCameraElementId,
        this.remoteScreenElementId,
        this.remoteAudioElementId,
      ]) {
        if (!id) {
          continue;
        }
        const el = document.getElementById(id);
        if (el) {
          try {
            el.srcObject = null;
          } catch {
            // Ignore detach error.
          }
        }
      }
    }
    this.localCameraElementId = null;
    this.localScreenElementId = null;
    this.remoteCameraElementId = null;
    this.remoteScreenElementId = null;
    this.remoteAudioElementId = null;

    this._rejectPendingWorkerReqs('call bridge disposed');
    if (this.worker) {
      this.worker.onmessage = null;
      this.worker.onerror = null;
      this.worker.onmessageerror = null;
      try {
        this.worker.postMessage({ type: 'clearKeys' });
      } catch {
        // Ignore.
      }
      try {
        this.worker.terminate();
      } catch {
        // Ignore.
      }
      this.worker = null;
    }

    if (this.controlChannel) {
      this.controlChannel.onopen = null;
      this.controlChannel.onclose = null;
      this.controlChannel.onmessage = null;
      this.controlChannel.onerror = null;
    }

    if (this.pc) {
      this.pc.onicecandidate = null;
      this.pc.onconnectionstatechange = null;
      this.pc.oniceconnectionstatechange = null;
      this.pc.ontrack = null;
      this.pc.ondatachannel = null;
    }
    this.pendingRemoteCandidates = [];
  }

  waitControlFlush(timeoutMs) {
    if (this.disposed) {
      return Promise.resolve(false);
    }
    const channel = this.controlChannel;
    if (!channel) {
      return Promise.resolve(false);
    }
    if (channel.readyState === 'closed') {
      return Promise.resolve(true);
    }
    const ms = Math.max(0, Number(timeoutMs) || 0);
    return new Promise((resolve) => {
      let settled = false;
      const finish = (peerClosed) => {
        if (settled) {
          return;
        }
        settled = true;
        if (this.flushTimer !== null) {
          clearTimeout(this.flushTimer);
          this.flushTimer = null;
        }
        if (this.flushResolve === finish) {
          this.flushResolve = null;
        }
        if (this.controlChannel === channel) {
          channel.onclose = null;
        }
        if (this.pc) {
          this.pc.onconnectionstatechange = null;
        }
        resolve(Boolean(peerClosed));
      };
      if (this.flushResolve) {
        this.flushResolve(false);
      }
      this.flushResolve = finish;
      channel.onclose = () => finish(true);
      if (this.pc) {
        this.pc.onconnectionstatechange = () => {
          if (this.pc && this.pc.connectionState === 'closed') {
            finish(true);
          }
        };
      }
      this.flushTimer = setTimeout(() => finish(false), ms);
    });
  }

  dispose() {
    if (this.disposed) {
      return;
    }
    this.disposed = true;
    this.cameraOpGen += 1;
    this.audioOpGen += 1;
    this.screenShareOpGen += 1;
    if (this.flushTimer !== null) {
      clearTimeout(this.flushTimer);
      this.flushTimer = null;
    }
    if (this.flushResolve) {
      const resolveFlush = this.flushResolve;
      this.flushResolve = null;
      resolveFlush(false);
    }

    this.stopMediaAndKeys();

    if (this.controlChannel) {
      try {
        this.controlChannel.close();
      } catch {
        // Ignore.
      }
      this.controlChannel = null;
    }

    if (this.pc) {
      try {
        this.pc.close();
      } catch {
        // Ignore.
      }
      this.pc = null;
    }
  }
}

// ---------------------------------------------------------------------------
// Voice message recorder (shared in the single inline_js snippet so
// wasm-bindgen emits strictly one inline0.js file for APP_SHELL_ASSETS).
// Candidate priority order and MIME/extension normalization live in Rust
// (`crate::voice::VOICE_MIME_CANDIDATES` / `normalize_voice_mime`).
// ---------------------------------------------------------------------------
const VOICE_MAX_DURATION_MS = 600000;
const VOICE_FINALIZE_TIMEOUT_MS = 3000;
const VOICE_WAVEFORM_BARS = 40;
const VOICE_TICK_MS = 100;

let activeVoiceRec = null;
let voiceRecSeq = 0;

function pickVoiceMime(candidates) {
  if (typeof globalThis.MediaRecorder !== 'function') {
    return null;
  }
  const list = Array.isArray(candidates) ? candidates : [];
  if (list.length === 0) {
    return null;
  }
  const hasIsType = typeof globalThis.MediaRecorder.isTypeSupported === 'function';
  if (!hasIsType) {
    return list[1] || list[0];
  }
  for (const mime of list) {
    try {
      if (typeof mime === 'string' && globalThis.MediaRecorder.isTypeSupported(mime)) {
        return mime;
      }
    } catch {
      // Probe next candidate.
    }
  }
  return null;
}

function downsampleVoicePeaks(samples, targetBars) {
  const count = Math.max(0, targetBars | 0);
  if (!samples || samples.length === 0 || count === 0) {
    return new Uint8Array(0);
  }
  const out = new Uint8Array(count);
  const n = samples.length;
  for (let i = 0; i < count; i += 1) {
    const start = Math.floor((i * n) / count);
    const end = Math.max(start + 1, Math.floor(((i + 1) * n) / count));
    let peak = 0;
    for (let j = start; j < end && j < n; j += 1) {
      if (samples[j] > peak) {
        peak = samples[j];
      }
    }
    out[i] = Math.max(0, Math.min(255, peak | 0));
  }
  return out;
}

function voiceMonotonicNow() {
  if (
    typeof globalThis.performance !== 'undefined' &&
    typeof globalThis.performance.now === 'function'
  ) {
    return globalThis.performance.now();
  }
  return Date.now();
}

function releaseVoiceResources(rec) {
  if (rec.timer !== null) {
    clearInterval(rec.timer);
    rec.timer = null;
  }
  if (rec.stopWatchdog !== null) {
    clearTimeout(rec.stopWatchdog);
    rec.stopWatchdog = null;
  }
  if (rec.source) {
    try {
      rec.source.disconnect();
    } catch {
      // Ignore disconnect failure.
    }
    rec.source = null;
  }
  rec.analyser = null;
  rec.analyserBuf = null;
  // Keep `sharedAudioCtx` open and gesture-unlocked across recordings and calls.
  rec.audioCtx = null;
  if (rec.stream) {
    stopTracks(rec.stream.getTracks());
    rec.stream = null;
  }
}

export function js_voice_is_supported(candidates) {
  const hasMedia =
    typeof navigator !== 'undefined' &&
    Boolean(navigator.mediaDevices) &&
    typeof navigator.mediaDevices.getUserMedia === 'function';
  return hasMedia && pickVoiceMime(candidates) !== null;
}

export function js_voice_make_file(blob, filename, mime) {
  return new File([blob], filename, { type: mime });
}

export function js_voice_is_recording() {
  return Boolean(activeVoiceRec && !activeVoiceRec.cancelled && !activeVoiceRec.maxFired);
}

export function js_voice_is_paused() {
  return Boolean(
    activeVoiceRec &&
      !activeVoiceRec.cancelled &&
      !activeVoiceRec.maxFired &&
      !activeVoiceRec.stopPromise &&
      activeVoiceRec.paused,
  );
}

export function js_voice_pause() {
  const rec = activeVoiceRec;
  if (
    !rec ||
    rec.cancelled ||
    rec.maxFired ||
    rec.stopPromise ||
    rec.paused ||
    !rec.recorder ||
    rec.recorder.state !== 'recording' ||
    typeof rec.recorder.pause !== 'function'
  ) {
    return false;
  }
  try {
    rec.recorder.pause();
  } catch {
    return false;
  }
  if (rec.segmentStartedAt !== null) {
    rec.accumulatedMs += Math.max(0, voiceMonotonicNow() - rec.segmentStartedAt);
  }
  rec.segmentStartedAt = null;
  rec.paused = true;
  return true;
}

export function js_voice_resume() {
  const rec = activeVoiceRec;
  if (
    !rec ||
    rec.cancelled ||
    rec.maxFired ||
    rec.stopPromise ||
    !rec.paused ||
    !rec.recorder ||
    rec.recorder.state !== 'paused' ||
    typeof rec.recorder.resume !== 'function'
  ) {
    return false;
  }
  resumeAudioContextIfNeeded(rec.audioCtx || getSharedAudioContext(false));
  try {
    rec.recorder.resume();
  } catch {
    return false;
  }
  rec.segmentStartedAt = voiceMonotonicNow();
  rec.paused = false;
  return true;
}

function computeVoiceElapsedMs(rec) {
  const activeSegment =
    rec.paused || rec.segmentStartedAt === null
      ? 0
      : Math.max(0, voiceMonotonicNow() - rec.segmentStartedAt);
  return Math.min(VOICE_MAX_DURATION_MS, Math.max(0, Math.round(rec.accumulatedMs + activeSegment)));
}

export function js_voice_cancel_active() {
  const rec = activeVoiceRec;
  if (!rec) {
    return;
  }
  activeVoiceRec = null;
  rec.cancelled = true;
  rec.paused = false;
  rec.segmentStartedAt = null;
  rec.finishStop = null;
  if (rec.stopWatchdog !== null) {
    clearTimeout(rec.stopWatchdog);
    rec.stopWatchdog = null;
  }
  if (rec.recorder) {
    rec.recorder.ondataavailable = null;
    rec.recorder.onstop = null;
    rec.recorder.onerror = null;
    try {
      if (rec.recorder.state !== 'inactive') {
        rec.recorder.stop();
      }
    } catch {
      // Recorder already stopped.
    }
    rec.recorder = null;
  }
  releaseVoiceResources(rec);
  rec.chunks.length = 0;
  rec.samples.length = 0;
  if (rec.rejectStop) {
    const reject = rec.rejectStop;
    rec.rejectStop = null;
    rec.resolveStop = null;
    reject(new Error('Voice recording was cancelled.'));
  }
}

function finalizeVoiceRecording(rec) {
  if (rec.stopPromise) {
    return rec.stopPromise;
  }
  rec.stopPromise = new Promise((resolve, reject) => {
    rec.resolveStop = resolve;
    rec.rejectStop = reject;
    if (rec.cancelled) {
      rec.resolveStop = null;
      rec.rejectStop = null;
      reject(new Error('Voice recording was cancelled.'));
      return;
    }
    const finalDurationMs = Math.min(
      VOICE_MAX_DURATION_MS,
      Math.max(1, computeVoiceElapsedMs(rec)),
    );
    const wasPaused = Boolean(rec.paused);
    rec.accumulatedMs = finalDurationMs;
    rec.segmentStartedAt = null;
    rec.paused = wasPaused;

    let finished = false;
    const finish = (stopStatus = 'complete') => {
      if (finished || rec.cancelled) {
        return;
      }
      finished = true;
      rec.finishStop = null;
      const timedOut = stopStatus === 'timeout';
      const failedStop = stopStatus === 'stop_error';
      if (rec.stopWatchdog !== null) {
        clearTimeout(rec.stopWatchdog);
        rec.stopWatchdog = null;
      }
      const durationMs = finalDurationMs;
      const activeRecorder = rec.recorder;
      const observedMime =
        (activeRecorder &&
          typeof activeRecorder.mimeType === 'string' &&
          activeRecorder.mimeType) ||
        rec.actualMime ||
        '';
      if (activeRecorder) {
        activeRecorder.ondataavailable = null;
        activeRecorder.onstop = null;
        activeRecorder.onerror = null;
        if (timedOut) {
          try {
            if (activeRecorder.state !== 'inactive') {
              activeRecorder.stop();
            }
          } catch {
            // Ignore stalled recorder stop error.
          }
        }
      }
      const fallbackMime = rec.fallbackMime || 'audio/mp4';
      const blob = new Blob(rec.chunks);
      const waveform = downsampleVoicePeaks(rec.samples, VOICE_WAVEFORM_BARS);
      rec.chunks.length = 0;
      rec.samples.length = 0;
      releaseVoiceResources(rec);
      rec.recorder = null;
      if ((timedOut || failedStop || blob.size === 0) && activeVoiceRec === rec) {
        activeVoiceRec = null;
      }
      if (blob.size === 0) {
        rec.resolveStop = null;
        rec.rejectStop = null;
        reject(
          new Error(
            timedOut
              ? 'Voice recording timed out while finishing.'
              : failedStop
                ? 'Voice recorder failed while stopping.'
                : 'Recorded voice message was empty.',
          ),
        );
        return;
      }
      const done = rec.resolveStop;
      rec.resolveStop = null;
      rec.rejectStop = null;
      if (done) {
        done({ blob, observedMime, fallbackMime, durationMs, waveform, stopStatus });
      }
    };

    if (rec.timer !== null) {
      clearInterval(rec.timer);
      rec.timer = null;
    }
    const recorder = rec.recorder;
    if (!recorder || recorder.state === 'inactive') {
      // Only classify an already-inactive recorder as complete when stop was explicitly
      // requested and completed cleanly without an unsolicited stop; unsolicited inactivity
      // must be treated as incomplete so callers force preview rather than auto-sending.
      finish(
        rec.stopRequested && rec.stoppedCleanly && !rec.unexpectedStop ? 'complete' : 'stop_error',
      );
      return;
    }
    rec.stopRequested = true;
    rec.finishStop = finish;
    recorder.onstop = () => {
      if (rec.cancelled) {
        return;
      }
      rec.stoppedCleanly = true;
      finish('complete');
    };
    rec.stopWatchdog = setTimeout(() => {
      rec.stopWatchdog = null;
      finish('timeout');
    }, VOICE_FINALIZE_TIMEOUT_MS);
    try {
      if (recorder.state === 'paused') {
        // Flush buffered audio and work around WebKit's stop-from-paused quirk where `onstop` or
        // final `dataavailable` can stall; `rec.paused` and `finalDurationMs` stay frozen.
        if (typeof recorder.requestData === 'function') {
          try {
            recorder.requestData();
          } catch {
            // Ignore unsupported requestData in paused state.
          }
        }
        if (typeof recorder.resume === 'function') {
          try {
            recorder.resume();
          } catch {
            // Fall through to direct stop().
          }
        }
      }
      recorder.stop();
    } catch {
      finish('stop_error');
    }
  });
  return rec.stopPromise;
}

export async function js_voice_start(candidates, onTick, onMaxReached, onError) {
  // Synchronously unlock the shared AudioContext inside the user tap before `getUserMedia` awaits.
  js_unlock_audio_context();
  js_voice_cancel_active();
  const selectedMime = pickVoiceMime(candidates);
  if (!selectedMime) {
    throw new Error('Voice recording is not supported in this browser.');
  }
  if (
    typeof navigator === 'undefined' ||
    !navigator.mediaDevices ||
    typeof navigator.mediaDevices.getUserMedia !== 'function'
  ) {
    throw new Error('Microphone access is not available in this browser.');
  }
  const rec = {
    id: ++voiceRecSeq,
    fallbackMime: selectedMime,
    actualMime: '',
    cancelled: false,
    paused: false,
    accumulatedMs: 0,
    segmentStartedAt: null,
    stream: null,
    audioCtx: null,
    source: null,
    analyser: null,
    analyserBuf: null,
    recorder: null,
    chunks: [],
    samples: [],
    timer: null,
    stopWatchdog: null,
    stopPromise: null,
    resolveStop: null,
    rejectStop: null,
    finishStop: null,
    stopRequested: false,
    unexpectedStop: false,
    stoppedCleanly: false,
    maxFired: false,
  };
  activeVoiceRec = rec;

  let stream;
  try {
    stream = await navigator.mediaDevices.getUserMedia({ audio: true, video: false });
  } catch (err) {
    if (activeVoiceRec === rec) {
      activeVoiceRec = null;
    }
    throw err;
  }
  if (activeVoiceRec !== rec || rec.cancelled) {
    stopTracks(stream.getTracks());
    throw new Error('Voice recording was cancelled.');
  }
  rec.stream = stream;

  for (const track of stream.getAudioTracks()) {
    track.onended = () => {
      if (rec.cancelled || activeVoiceRec !== rec || rec.stopPromise) {
        return;
      }
      js_voice_cancel_active();
      if (typeof onError === 'function') {
        try {
          onError('Microphone capture was interrupted.');
        } catch {
          // Ignore callback errors.
        }
      }
    };
  }

  try {
    const ctx = getSharedAudioContext(true);
    if (ctx) {
      try {
        resumeAudioContextIfNeeded(ctx);
        const source = ctx.createMediaStreamSource(stream);
        const analyser = ctx.createAnalyser();
        analyser.fftSize = 256;
        source.connect(analyser);
        rec.audioCtx = ctx;
        rec.source = source;
        rec.analyser = analyser;
        rec.analyserBuf = new Float32Array(analyser.fftSize);
      } catch {
        // Live waveform analysis is best-effort; never close `sharedAudioCtx`.
      }
    }

    let recorder;
    try {
      recorder = new MediaRecorder(stream, {
        mimeType: selectedMime,
        audioBitsPerSecond: 32000,
      });
    } catch {
      try {
        recorder = new MediaRecorder(stream, { mimeType: selectedMime });
      } catch {
        recorder = new MediaRecorder(stream);
      }
    }
    rec.recorder = recorder;
    if (typeof recorder.mimeType === 'string' && recorder.mimeType.trim()) {
      rec.actualMime = recorder.mimeType.trim();
    }
    recorder.ondataavailable = (event) => {
      if (!rec.cancelled && event.data && event.data.size > 0) {
        if (!rec.actualMime && typeof event.data.type === 'string' && event.data.type.trim()) {
          rec.actualMime = event.data.type.trim();
        }
        rec.chunks.push(event.data);
      }
    };
    recorder.onstop = () => {
      if (rec.cancelled) {
        return;
      }
      if (!rec.stopRequested) {
        rec.unexpectedStop = true;
        rec.accumulatedMs = computeVoiceElapsedMs(rec);
        rec.segmentStartedAt = null;
        if (rec.timer !== null) {
          clearInterval(rec.timer);
          rec.timer = null;
        }
        return;
      }
      rec.stoppedCleanly = true;
      if (typeof rec.finishStop === 'function') {
        rec.finishStop('complete');
      }
    };
    recorder.onerror = (event) => {
      if (rec.cancelled) {
        return;
      }
      const msg = event?.error?.message || 'Voice recording failed.';
      js_voice_cancel_active();
      if (typeof onError === 'function') {
        try {
          onError(String(msg));
        } catch {
          // Ignore callback errors.
        }
      }
    };

    rec.paused = false;
    rec.accumulatedMs = 0;
    rec.segmentStartedAt = voiceMonotonicNow();
    // Omit timeslice to avoid Safari fMP4 fragmentation (data emits cleanly on `recorder.stop()`).
    recorder.start();
    if (!rec.actualMime && typeof recorder.mimeType === 'string' && recorder.mimeType.trim()) {
      rec.actualMime = recorder.mimeType.trim();
    }

    const sampleLevel = () => {
      if (!rec.analyser || !rec.analyserBuf) {
        return 0;
      }
      try {
        rec.analyser.getFloatTimeDomainData(rec.analyserBuf);
        let sum = 0;
        for (let i = 0; i < rec.analyserBuf.length; i += 1) {
          const v = rec.analyserBuf[i];
          sum += v * v;
        }
        const rms = Math.sqrt(sum / rec.analyserBuf.length);
        return Math.min(255, Math.round(Math.min(1, rms * 3.5) * 255));
      } catch {
        return 0;
      }
    };

    rec.timer = setInterval(() => {
      if (rec.cancelled || activeVoiceRec !== rec || rec.paused || rec.stopPromise) {
        return;
      }
      if (rec.recorder && rec.recorder.state === 'inactive' && !rec.stopRequested) {
        rec.unexpectedStop = true;
        rec.accumulatedMs = computeVoiceElapsedMs(rec);
        rec.segmentStartedAt = null;
        if (rec.timer !== null) {
          clearInterval(rec.timer);
          rec.timer = null;
        }
        return;
      }
      const elapsedMs = computeVoiceElapsedMs(rec);
      const level = sampleLevel();
      rec.samples.push(level);
      if (typeof onTick === 'function') {
        try {
          onTick(elapsedMs, level);
        } catch {
          // Ignore callback errors.
        }
      }
      if (elapsedMs >= VOICE_MAX_DURATION_MS && !rec.maxFired) {
        rec.maxFired = true;
        void finalizeVoiceRecording(rec).catch(() => {});
        if (typeof onMaxReached === 'function') {
          try {
            onMaxReached();
          } catch {
            // Ignore callback errors.
          }
        }
      }
    }, VOICE_TICK_MS);
  } catch (err) {
    if (activeVoiceRec === rec) {
      js_voice_cancel_active();
    } else {
      rec.cancelled = true;
      releaseVoiceResources(rec);
    }
    throw err;
  }
}

export function js_voice_stop() {
  const rec = activeVoiceRec;
  if (!rec || rec.cancelled) {
    return Promise.reject(new Error('No active voice recording.'));
  }
  return finalizeVoiceRecording(rec).finally(() => {
    if (activeVoiceRec === rec) {
      activeVoiceRec = null;
    }
  });
}
"#)]
extern "C" {
    fn js_check_capabilities() -> String;
    fn js_is_pip_supported() -> bool;
    fn js_enumerate_devices() -> Promise;
    fn js_play_ringtone(incoming: bool);
    fn js_stop_all_ringtones();
    fn js_unlock_audio_context();
    fn js_resume_audio_context();
    pub(crate) fn js_voice_is_supported(candidates: &js_sys::Array) -> bool;
    pub(crate) fn js_voice_make_file(
        blob: &web_sys::Blob,
        filename: &str,
        mime: &str,
    ) -> web_sys::File;
    pub(crate) fn js_voice_is_recording() -> bool;
    pub(crate) fn js_voice_pause() -> bool;
    pub(crate) fn js_voice_resume() -> bool;
    pub(crate) fn js_voice_is_paused() -> bool;
    pub(crate) fn js_voice_start(
        candidates: &js_sys::Array,
        on_tick: &Function,
        on_max_reached: &Function,
        on_error: &Function,
    ) -> Promise;
    pub(crate) fn js_voice_stop() -> Promise;
    pub(crate) fn js_voice_cancel_active();

    type JsCallController;

    #[wasm_bindgen(constructor, catch)]
    fn new(
        worker_url: &str,
        ice_servers_json: &str,
        relay_only: bool,
        callbacks: &JsValue,
    ) -> Result<JsCallController, JsValue>;

    #[wasm_bindgen(method, js_name = installKeys)]
    fn install_keys(
        this: &JsCallController,
        epoch: u32,
        send_key: &[u8],
        send_iv: &[u8],
        recv_key: &[u8],
        recv_iv: &[u8],
        defer_send_activation: bool,
    ) -> Promise;

    #[wasm_bindgen(method, js_name = activateSendEpoch)]
    fn activate_send_epoch(this: &JsCallController, epoch: u32);

    #[wasm_bindgen(method, js_name = clearKeys)]
    fn clear_keys(this: &JsCallController);

    #[wasm_bindgen(method, js_name = startLocalMedia)]
    fn start_local_media(
        this: &JsCallController,
        audio: bool,
        video: bool,
        audio_device_id: Option<&str>,
        video_device_id: Option<&str>,
        audio_output_device_id: Option<&str>,
    ) -> Promise;

    #[wasm_bindgen(method, js_name = updateIceServers, catch)]
    fn update_ice_servers(
        this: &JsCallController,
        ice_servers_json: &str,
        relay_only: bool,
    ) -> Result<(), JsValue>;

    #[wasm_bindgen(method, js_name = createOffer)]
    fn create_offer(
        this: &JsCallController,
        ice_restart: bool,
        create_control_channel: bool,
    ) -> Promise;

    #[wasm_bindgen(method, js_name = rollbackLocalOffer)]
    fn rollback_local_offer(this: &JsCallController) -> Promise;

    #[wasm_bindgen(method, js_name = handleOfferAndCreateAnswer)]
    fn handle_offer_and_create_answer(this: &JsCallController, sdp: &str, polite: bool) -> Promise;

    #[wasm_bindgen(method, js_name = handleAnswer)]
    fn handle_answer(this: &JsCallController, sdp: &str) -> Promise;

    #[wasm_bindgen(method, js_name = addIceCandidate)]
    fn add_ice_candidate(
        this: &JsCallController,
        candidate: &str,
        sdp_mid: Option<&str>,
        sdp_mline_index: Option<u32>,
    ) -> Promise;

    #[wasm_bindgen(method, js_name = sendControlBytes, catch)]
    fn send_control_bytes(this: &JsCallController, bytes: &[u8]) -> Result<(), JsValue>;

    #[wasm_bindgen(method, js_name = setAudioMuted, catch)]
    fn set_audio_muted(this: &JsCallController, muted: bool) -> Result<(), JsValue>;

    #[wasm_bindgen(method, js_name = setVideoEnabled)]
    fn set_video_enabled(this: &JsCallController, enabled: bool) -> Promise;

    #[wasm_bindgen(method, js_name = togglePictureInPicture)]
    fn toggle_picture_in_picture(this: &JsCallController, video_el_id: &str) -> Promise;

    #[wasm_bindgen(method, js_name = exitPipIfDetached)]
    fn exit_pip_if_detached(this: &JsCallController, unmounting_el_id: Option<&str>);

    #[wasm_bindgen(method, js_name = syncMediaSessionState)]
    fn sync_media_session_state(this: &JsCallController, audio_muted: bool, video_enabled: bool);

    #[wasm_bindgen(method, js_name = startScreenShare)]
    fn start_screen_share(this: &JsCallController) -> Promise;

    #[wasm_bindgen(method, js_name = stopScreenShare)]
    fn stop_screen_share(this: &JsCallController) -> Promise;

    #[wasm_bindgen(method, js_name = switchAudioDevice)]
    fn switch_audio_device(this: &JsCallController, device_id: &str) -> Promise;

    #[wasm_bindgen(method, js_name = switchVideoDevice)]
    fn switch_video_device(this: &JsCallController, device_id: &str) -> Promise;

    #[wasm_bindgen(method, js_name = flipCamera)]
    fn flip_camera(this: &JsCallController) -> Promise;

    #[wasm_bindgen(method, js_name = getCameraInfo)]
    fn get_camera_info(this: &JsCallController) -> String;

    #[wasm_bindgen(method, js_name = getSelectedAudioDeviceId)]
    fn get_selected_audio_device_id(this: &JsCallController) -> String;

    #[wasm_bindgen(method, js_name = getSelectedAudioOutputDeviceId)]
    fn get_selected_audio_output_device_id(this: &JsCallController) -> String;

    #[wasm_bindgen(method, js_name = resumeMedia)]
    fn resume_media(this: &JsCallController);

    #[wasm_bindgen(method, js_name = needsIceRestart)]
    fn needs_ice_restart(this: &JsCallController, allow_supersede_offer: bool) -> bool;

    #[wasm_bindgen(method, js_name = recoverRolledBackVideo)]
    fn recover_rolled_back_video(this: &JsCallController) -> Promise;

    #[wasm_bindgen(method, js_name = onForegroundReturn)]
    fn on_foreground_return(this: &JsCallController) -> bool;

    #[wasm_bindgen(method, js_name = attachMediaStreams)]
    fn attach_media_streams(
        this: &JsCallController,
        remote_camera_el_id: Option<&str>,
        remote_screen_el_id: Option<&str>,
        local_camera_el_id: Option<&str>,
        local_screen_el_id: Option<&str>,
        remote_audio_el_id: Option<&str>,
    );

    #[wasm_bindgen(method, js_name = attachLocalVideo)]
    fn attach_local_video(this: &JsCallController, element_id: &str);

    #[wasm_bindgen(method, js_name = attachRemoteMedia)]
    fn attach_remote_media(
        this: &JsCallController,
        video_element_id: Option<&str>,
        audio_element_id: Option<&str>,
    );

    #[wasm_bindgen(method, js_name = setAudioOutputDevice)]
    fn set_audio_output_device(this: &JsCallController, device_id: &str) -> Promise;

    #[wasm_bindgen(method, js_name = getStats)]
    fn get_stats(this: &JsCallController) -> Promise;

    #[wasm_bindgen(method, js_name = stopMediaAndKeys)]
    fn stop_media_and_keys(this: &JsCallController);

    #[wasm_bindgen(method, js_name = waitControlFlush)]
    fn wait_control_flush(this: &JsCallController, timeout_ms: u32) -> Promise;

    #[wasm_bindgen(method)]
    fn dispose(this: &JsCallController);
}

/// Detect whether this browser supports fail-closed E2EE WebRTC calling.
pub fn check_capabilities() -> CallCapabilities {
    #[cfg(target_arch = "wasm32")]
    {
        parse_capabilities_json(&js_check_capabilities())
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        CallCapabilities {
            supported: false,
            transform_mode: TransformMode::Unsupported,
            screen_share_supported: false,
            can_set_audio_output: false,
            reason: Some("WebRTC is only available in a browser environment.".to_string()),
        }
    }
}

/// Detect whether this browser supports Picture-in-Picture (`document.pictureInPictureEnabled`
/// or Safari `HTMLVideoElement.prototype.webkitSetPresentationMode`).
pub fn is_pip_supported() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        js_is_pip_supported()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        false
    }
}

/// Synchronously unlock/resume the shared Web Audio context inside a user gesture (for iOS Safari
/// ringtones, speaking levels, and voice recording waveform analysers).
pub fn unlock_audio_context() {
    #[cfg(target_arch = "wasm32")]
    js_unlock_audio_context();
}

/// Best-effort resume of an existing shared Web Audio context (e.g. after returning to foreground
/// from iOS Safari `'interrupted'` or `'suspended'` state).
pub fn resume_audio_context() {
    #[cfg(target_arch = "wasm32")]
    js_resume_audio_context();
}

/// Enumerate available microphones, cameras, and audio output devices.
pub async fn enumerate_devices() -> Result<Vec<MediaDeviceInfo>, String> {
    #[cfg(target_arch = "wasm32")]
    {
        let raw = JsFuture::from(js_enumerate_devices())
            .await
            .map_err(js_error)?
            .as_string()
            .unwrap_or_else(|| "[]".to_string());
        parse_devices_json(&raw)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        Ok(Vec::new())
    }
}

/// Start playing the synthesized incoming-call chime (usable before a [`CallBridge`] is created).
pub fn play_incoming_ringtone() {
    #[cfg(target_arch = "wasm32")]
    js_play_ringtone(true);
}

/// Start playing the synthesized outgoing ringback tone.
pub fn play_outgoing_ringback() {
    #[cfg(target_arch = "wasm32")]
    js_play_ringtone(false);
}

/// Synchronously stop any active incoming ringtone or outgoing ringback tone.
pub fn stop_all_ringtones() {
    #[cfg(target_arch = "wasm32")]
    js_stop_all_ringtones();
}

#[cfg(target_arch = "wasm32")]
struct ClosureBag {
    _on_ice_candidate: Closure<dyn FnMut(String)>,
    _on_connection_state: Closure<dyn FnMut(String)>,
    _on_ice_connection_state: Closure<dyn FnMut(String)>,
    _on_remote_track: Closure<dyn FnMut(bool, bool, bool)>,
    _on_control_open: Closure<dyn FnMut()>,
    _on_control_close: Closure<dyn FnMut()>,
    _on_control_message: Closure<dyn FnMut(Uint8Array)>,
    _on_screen_share_ended: Closure<dyn FnMut()>,
    _on_screen_audio_ended: Closure<dyn FnMut()>,
    _on_local_video_ended: Closure<dyn FnMut()>,
    _on_autoplay_blocked: Closure<dyn FnMut(bool)>,
    _on_speaking_levels: Closure<dyn FnMut(f32, f32, bool, bool)>,
    _on_media_session_action: Closure<dyn FnMut(String)>,
    _on_pip_state_changed: Closure<dyn FnMut(bool)>,
    _on_error: Closure<dyn FnMut(String)>,
}

#[cfg(target_arch = "wasm32")]
struct ActiveBridge {
    controller: JsCallController,
    closures: ClosureBag,
}

#[cfg(all(test, not(target_arch = "wasm32")))]
#[allow(clippy::type_complexity)]
pub(crate) struct TestCallBridgeMock {
    pub(crate) needs_ice_restart: Cell<bool>,
    pub(crate) needs_ice_restart_supersede: Cell<bool>,
    pub(crate) needs_ice_restart_calls: RefCell<Vec<bool>>,
    pub(crate) install_keys_ok: Cell<bool>,
    pub(crate) install_keys_gate:
        RefCell<Option<futures_channel::oneshot::Receiver<Result<(), String>>>>,
    pub(crate) installed_keys: RefCell<Vec<(u32, bool)>>,
    pub(crate) activated_send_epochs: RefCell<Vec<u32>>,
    pub(crate) start_local_media_calls:
        RefCell<Vec<(bool, bool, Option<String>, Option<String>, Option<String>)>>,
    pub(crate) start_local_media_result: RefCell<Result<(), String>>,
    pub(crate) offer_result: RefCell<Result<String, String>>,
    pub(crate) create_offer_gate:
        RefCell<Option<futures_channel::oneshot::Receiver<Result<String, String>>>>,
    pub(crate) rollback_local_offer_calls: Cell<usize>,
    pub(crate) rollback_local_offer_result: RefCell<Result<(), String>>,
    pub(crate) set_audio_muted_calls: RefCell<Vec<bool>>,
    pub(crate) answer_result: RefCell<Result<String, String>>,
    pub(crate) handle_answer_result: RefCell<Result<(), String>>,
    pub(crate) handle_answer_calls: RefCell<Vec<String>>,
    pub(crate) updated_ice_servers: RefCell<Vec<(String, bool)>>,
    pub(crate) update_ice_servers_result: RefCell<Result<(), String>>,
    pub(crate) send_control_ok: Cell<bool>,
    pub(crate) offers_created: RefCell<Vec<(bool, bool)>>,
    pub(crate) glare_offers_handled: RefCell<Vec<(String, bool)>>,
    pub(crate) recover_rolled_back_video_result: Cell<bool>,
    pub(crate) recover_rolled_back_video_calls: Cell<usize>,
    pub(crate) set_video_enabled_result: RefCell<Result<bool, String>>,
    pub(crate) set_video_enabled_calls: RefCell<Vec<bool>>,
    pub(crate) toggle_pip_calls: RefCell<Vec<String>>,
    pub(crate) toggle_pip_result: RefCell<Result<bool, String>>,
    pub(crate) exit_pip_if_detached_calls: RefCell<Vec<Option<String>>>,
    pub(crate) media_session_sync_calls: RefCell<Vec<(bool, bool)>>,
    pub(crate) start_screen_share_result: RefCell<Result<ScreenShareStartResult, String>>,
    pub(crate) stop_screen_share_result: RefCell<Result<(), String>>,
    pub(crate) stop_screen_share_calls: Cell<usize>,
    pub(crate) switch_audio_device_result: RefCell<Result<(), String>>,
    pub(crate) switch_video_device_result: RefCell<Result<(), String>>,
    pub(crate) set_audio_output_device_result: RefCell<Result<(), String>>,
    pub(crate) flip_camera_result: RefCell<Result<CameraInfo, String>>,
    pub(crate) attached_media_streams: RefCell<
        Vec<(
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
        )>,
    >,
    pub(crate) control_frames_sent: RefCell<Vec<Vec<u8>>>,
    pub(crate) resume_media_calls: Cell<usize>,
    pub(crate) disposed: Cell<bool>,
}

#[cfg(all(test, not(target_arch = "wasm32")))]
impl Default for TestCallBridgeMock {
    fn default() -> Self {
        Self {
            needs_ice_restart: Cell::new(false),
            needs_ice_restart_supersede: Cell::new(false),
            needs_ice_restart_calls: RefCell::new(Vec::new()),
            install_keys_ok: Cell::new(true),
            install_keys_gate: RefCell::new(None),
            installed_keys: RefCell::new(Vec::new()),
            activated_send_epochs: RefCell::new(Vec::new()),
            start_local_media_calls: RefCell::new(Vec::new()),
            start_local_media_result: RefCell::new(Ok(())),
            offer_result: RefCell::new(Ok("v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n".into())),
            create_offer_gate: RefCell::new(None),
            rollback_local_offer_calls: Cell::new(0),
            rollback_local_offer_result: RefCell::new(Ok(())),
            set_audio_muted_calls: RefCell::new(Vec::new()),
            answer_result: RefCell::new(Ok("v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n".into())),
            handle_answer_result: RefCell::new(Ok(())),
            handle_answer_calls: RefCell::new(Vec::new()),
            updated_ice_servers: RefCell::new(Vec::new()),
            update_ice_servers_result: RefCell::new(Ok(())),
            send_control_ok: Cell::new(true),
            offers_created: RefCell::new(Vec::new()),
            glare_offers_handled: RefCell::new(Vec::new()),
            recover_rolled_back_video_result: Cell::new(false),
            recover_rolled_back_video_calls: Cell::new(0),
            set_video_enabled_result: RefCell::new(Ok(false)),
            set_video_enabled_calls: RefCell::new(Vec::new()),
            toggle_pip_calls: RefCell::new(Vec::new()),
            toggle_pip_result: RefCell::new(Ok(true)),
            exit_pip_if_detached_calls: RefCell::new(Vec::new()),
            media_session_sync_calls: RefCell::new(Vec::new()),
            start_screen_share_result: RefCell::new(Ok(ScreenShareStartResult::default())),
            stop_screen_share_result: RefCell::new(Ok(())),
            stop_screen_share_calls: Cell::new(0),
            switch_audio_device_result: RefCell::new(Ok(())),
            switch_video_device_result: RefCell::new(Ok(())),
            set_audio_output_device_result: RefCell::new(Ok(())),
            flip_camera_result: RefCell::new(Ok(CameraInfo::default())),
            attached_media_streams: RefCell::new(Vec::new()),
            control_frames_sent: RefCell::new(Vec::new()),
            resume_media_calls: Cell::new(0),
            disposed: Cell::new(false),
        }
    }
}

/// Active WebRTC + E2EE Encoded Transform controller for a single 1:1 call.
///
/// Calling [`CallBridge::dispose`] (or dropping the bridge) synchronously stops all ringtones,
/// media tracks, audio analysers, clears & terminates the encryption worker, closes the
/// `RTCPeerConnection` and `RTCDataChannel`, and detaches media DOM elements.
pub struct CallBridge {
    #[cfg(target_arch = "wasm32")]
    disposed: Cell<bool>,
    #[cfg(target_arch = "wasm32")]
    inner: RefCell<Option<ActiveBridge>>,
    #[cfg(all(test, not(target_arch = "wasm32")))]
    test_mock: Option<Rc<TestCallBridgeMock>>,
}

#[cfg(all(test, not(target_arch = "wasm32")))]
thread_local! {
    static NEXT_TEST_BRIDGE_MOCK: RefCell<Option<Rc<TestCallBridgeMock>>> = const { RefCell::new(None) };
}

#[cfg(all(test, not(target_arch = "wasm32")))]
impl CallBridge {
    /// Construct an in-memory mock [`CallBridge`] for native unit tests.
    pub(crate) fn new_test_mock() -> (Rc<Self>, Rc<TestCallBridgeMock>) {
        let mock = Rc::new(TestCallBridgeMock::default());
        let bridge = Rc::new(Self {
            test_mock: Some(Rc::clone(&mock)),
        });
        (bridge, mock)
    }

    /// Stage `mock` so the next [`CallBridge::new`] call on this thread returns a mock bridge
    /// instead of failing with a non-wasm32 error (for testing full async setup paths natively).
    pub(crate) fn set_next_test_mock(mock: Option<Rc<TestCallBridgeMock>>) {
        NEXT_TEST_BRIDGE_MOCK.with(|slot| {
            *slot.borrow_mut() = mock;
        });
    }
}

impl CallBridge {
    /// Create a new fail-closed WebRTC call controller backed by `call-crypto-worker.js`.
    pub fn new(
        ice_servers_json: &str,
        relay_only: bool,
        callbacks: CallBridgeCallbacks,
    ) -> Result<Self, String> {
        #[cfg(target_arch = "wasm32")]
        {
            let worker_url = resolve_worker_script(CALL_CRYPTO_WORKER_KEY)?;

            let on_ice_candidate = {
                let cb = callbacks.on_ice_candidate;
                Closure::<dyn FnMut(String)>::new(move |json: String| {
                    if json.is_empty() {
                        cb(None);
                    } else {
                        cb(parse_ice_candidate_json(&json));
                    }
                })
            };
            let on_connection_state = {
                let cb = callbacks.on_connection_state;
                Closure::<dyn FnMut(String)>::new(move |state: String| {
                    cb(ConnectionState::from_wire(&state));
                })
            };
            let on_ice_connection_state = {
                let cb = callbacks.on_ice_connection_state;
                Closure::<dyn FnMut(String)>::new(move |state: String| {
                    cb(IceConnectionState::from_wire(&state));
                })
            };
            let on_remote_track = {
                let cb = callbacks.on_remote_track;
                Closure::<dyn FnMut(bool, bool, bool)>::new(
                    move |has_audio: bool, has_video: bool, has_screen: bool| {
                        cb(RemoteMediaState {
                            has_audio,
                            has_video,
                            has_screen,
                        });
                    },
                )
            };
            let on_control_open = {
                let cb = callbacks.on_control_open;
                Closure::<dyn FnMut()>::new(move || cb())
            };
            let on_control_close = {
                let cb = callbacks.on_control_close;
                Closure::<dyn FnMut()>::new(move || cb())
            };
            let on_control_message = {
                let cb = callbacks.on_control_message;
                Closure::<dyn FnMut(Uint8Array)>::new(move |bytes: Uint8Array| {
                    cb(bytes.to_vec());
                })
            };
            let on_screen_share_ended = {
                let cb = callbacks.on_screen_share_ended;
                Closure::<dyn FnMut()>::new(move || cb())
            };
            let on_screen_audio_ended = {
                let cb = callbacks.on_screen_audio_ended;
                Closure::<dyn FnMut()>::new(move || cb())
            };
            let on_local_video_ended = {
                let cb = callbacks.on_local_video_ended;
                Closure::<dyn FnMut()>::new(move || cb())
            };
            let on_autoplay_blocked = {
                let cb = callbacks.on_autoplay_blocked;
                Closure::<dyn FnMut(bool)>::new(move |blocked: bool| cb(blocked))
            };
            let on_speaking_levels = {
                let cb = callbacks.on_speaking_levels;
                Closure::<dyn FnMut(f32, f32, bool, bool)>::new(
                    move |local_level: f32,
                          remote_level: f32,
                          local_speaking: bool,
                          remote_speaking: bool| {
                        cb(SpeakingLevels {
                            local_level,
                            remote_level,
                            local_speaking,
                            remote_speaking,
                        });
                    },
                )
            };
            let on_media_session_action = {
                let cb = callbacks.on_media_session_action;
                Closure::<dyn FnMut(String)>::new(move |action: String| cb(action))
            };
            let on_pip_state_changed = {
                let cb = callbacks.on_pip_state_changed;
                Closure::<dyn FnMut(bool)>::new(move |active: bool| cb(active))
            };
            let on_error = {
                let cb = callbacks.on_error;
                Closure::<dyn FnMut(String)>::new(move |err: String| cb(err))
            };

            let cb_obj = Object::new();
            let set_cb = |name: &str, f: &Function| -> Result<(), String> {
                Reflect::set(&cb_obj, &JsValue::from_str(name), f)
                    .map(|_| ())
                    .map_err(js_error)
            };
            set_cb("onIceCandidate", on_ice_candidate.as_ref().unchecked_ref())?;
            set_cb(
                "onConnectionState",
                on_connection_state.as_ref().unchecked_ref(),
            )?;
            set_cb(
                "onIceConnectionState",
                on_ice_connection_state.as_ref().unchecked_ref(),
            )?;
            set_cb("onRemoteTrack", on_remote_track.as_ref().unchecked_ref())?;
            set_cb("onControlOpen", on_control_open.as_ref().unchecked_ref())?;
            set_cb("onControlClose", on_control_close.as_ref().unchecked_ref())?;
            set_cb(
                "onControlMessage",
                on_control_message.as_ref().unchecked_ref(),
            )?;
            set_cb(
                "onScreenShareEnded",
                on_screen_share_ended.as_ref().unchecked_ref(),
            )?;
            set_cb(
                "onScreenAudioEnded",
                on_screen_audio_ended.as_ref().unchecked_ref(),
            )?;
            set_cb(
                "onLocalVideoEnded",
                on_local_video_ended.as_ref().unchecked_ref(),
            )?;
            set_cb(
                "onAutoplayBlocked",
                on_autoplay_blocked.as_ref().unchecked_ref(),
            )?;
            set_cb(
                "onSpeakingLevels",
                on_speaking_levels.as_ref().unchecked_ref(),
            )?;
            set_cb(
                "onMediaSessionAction",
                on_media_session_action.as_ref().unchecked_ref(),
            )?;
            set_cb(
                "onPipStateChanged",
                on_pip_state_changed.as_ref().unchecked_ref(),
            )?;
            set_cb("onError", on_error.as_ref().unchecked_ref())?;

            let controller =
                JsCallController::new(&worker_url, ice_servers_json, relay_only, cb_obj.as_ref())
                    .map_err(js_error)?;

            Ok(Self {
                disposed: Cell::new(false),
                inner: RefCell::new(Some(ActiveBridge {
                    controller,
                    closures: ClosureBag {
                        _on_ice_candidate: on_ice_candidate,
                        _on_connection_state: on_connection_state,
                        _on_ice_connection_state: on_ice_connection_state,
                        _on_remote_track: on_remote_track,
                        _on_control_open: on_control_open,
                        _on_control_close: on_control_close,
                        _on_control_message: on_control_message,
                        _on_screen_share_ended: on_screen_share_ended,
                        _on_screen_audio_ended: on_screen_audio_ended,
                        _on_local_video_ended: on_local_video_ended,
                        _on_autoplay_blocked: on_autoplay_blocked,
                        _on_speaking_levels: on_speaking_levels,
                        _on_media_session_action: on_media_session_action,
                        _on_pip_state_changed: on_pip_state_changed,
                        _on_error: on_error,
                    },
                })),
            })
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(mock) = NEXT_TEST_BRIDGE_MOCK.with(|slot| slot.borrow_mut().take()) {
                let _ = (ice_servers_json, relay_only, callbacks);
                return Ok(Self {
                    test_mock: Some(mock),
                });
            }
            let _ = (ice_servers_json, relay_only, callbacks);
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    #[cfg(target_arch = "wasm32")]
    fn with_controller<T>(&self, f: impl FnOnce(&JsCallController) -> T) -> Result<T, String> {
        if self.disposed.get() {
            return Err("call bridge is disposed".to_string());
        }
        let guard = self.inner.borrow();
        let active = guard
            .as_ref()
            .ok_or_else(|| "call bridge is disposed".to_string())?;
        Ok(f(&active.controller))
    }

    /// Install directional AES-256-GCM media keys for `epoch` into `call-crypto-worker.js`,
    /// immediately activating outbound encryption under `epoch`.
    pub async fn install_keys(
        &self,
        epoch: u32,
        send_key: &[u8; 32],
        send_iv: &[u8; 12],
        recv_key: &[u8; 32],
        recv_iv: &[u8; 12],
    ) -> Result<(), String> {
        self.install_keys_with_options(epoch, send_key, send_iv, recv_key, recv_iv, false)
            .await
    }

    /// Install directional AES-256-GCM media keys for `epoch` into `call-crypto-worker.js`,
    /// waiting for the worker's non-extractable `CryptoKey` installation confirmation.
    ///
    /// When `defer_send_activation` is `true`, inbound decryption for `epoch` activates
    /// immediately while outbound encryption stays on the previous epoch until the first
    /// authenticated inbound frame of `epoch` arrives or [`Self::activate_send_epoch`] runs.
    pub async fn install_keys_with_options(
        &self,
        epoch: u32,
        send_key: &[u8; 32],
        send_iv: &[u8; 12],
        recv_key: &[u8; 32],
        recv_iv: &[u8; 12],
        defer_send_activation: bool,
    ) -> Result<(), String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise = self.with_controller(|c| {
                c.install_keys(
                    epoch,
                    send_key,
                    send_iv,
                    recv_key,
                    recv_iv,
                    defer_send_activation,
                )
            })?;
            JsFuture::from(promise).await.map_err(js_error)?;
            Ok(())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.installed_keys
                    .borrow_mut()
                    .push((epoch, defer_send_activation));
                let gate = mock.install_keys_gate.borrow_mut().take();
                if let Some(rx) = gate {
                    return rx
                        .await
                        .unwrap_or_else(|_| Err("mock install_keys gate dropped".to_string()));
                }
                if mock.install_keys_ok.get() {
                    return Ok(());
                }
                return Err("mock worker key install failed".to_string());
            }
            let _ = (
                epoch,
                send_key,
                send_iv,
                recv_key,
                recv_iv,
                defer_send_activation,
            );
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Promote a staged deferred send epoch in `call-crypto-worker.js` to active outbound
    /// encryption (e.g. fallback timer when the peer is muted during a rekey).
    pub fn activate_send_epoch(&self, epoch: u32) {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = self.with_controller(|c| c.activate_send_epoch(epoch));
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.activated_send_epochs.borrow_mut().push(epoch);
                return;
            }
            let _ = epoch;
        }
    }

    /// Immediately wipe all media encryption/decryption keys in the worker.
    pub fn clear_keys(&self) {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = self.with_controller(JsCallController::clear_keys);
        }
    }

    /// Capture local microphone and/or camera tracks (using `ideal` constraints for preferred
    /// devices), add them to `RTCPeerConnection`, attach outbound E2EE transforms, and best-effort
    /// apply `audio_output_device_id` when supported.
    pub async fn start_local_media(
        &self,
        audio: bool,
        video: bool,
        audio_device_id: Option<&str>,
        video_device_id: Option<&str>,
        audio_output_device_id: Option<&str>,
    ) -> Result<(), String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise = self.with_controller(|c| {
                c.start_local_media(
                    audio,
                    video,
                    audio_device_id,
                    video_device_id,
                    audio_output_device_id,
                )
            })?;
            JsFuture::from(promise).await.map_err(js_error)?;
            Ok(())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.start_local_media_calls.borrow_mut().push((
                    audio,
                    video,
                    audio_device_id.map(str::to_string),
                    video_device_id.map(str::to_string),
                    audio_output_device_id.map(str::to_string),
                ));
                return mock.start_local_media_result.borrow().clone();
            }
            let _ = (
                audio,
                video,
                audio_device_id,
                video_device_id,
                audio_output_device_id,
            );
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Refresh `RTCPeerConnection` ICE servers via `setConfiguration`, preserving
    /// `iceTransportPolicy` (`"relay"` when `relay_only == true`) and legacy encoded-stream mode.
    pub fn update_ice_servers(
        &self,
        ice_servers_json: &str,
        relay_only: bool,
    ) -> Result<(), String> {
        #[cfg(target_arch = "wasm32")]
        {
            self.with_controller(|c| c.update_ice_servers(ice_servers_json, relay_only))?
                .map_err(js_error)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.updated_ice_servers
                    .borrow_mut()
                    .push((ice_servers_json.to_string(), relay_only));
                return mock.update_ice_servers_result.borrow().clone();
            }
            let _ = (ice_servers_json, relay_only);
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Create an SDP offer and set it as local description.
    ///
    /// Pass `create_control_channel == true` **only** for the initial Initiator offer so the
    /// Responder never creates a duplicate `"e2ee-call-ctrl"` DataChannel during renegotiation or
    /// ICE restart.
    pub async fn create_offer(
        &self,
        ice_restart: bool,
        create_control_channel: bool,
    ) -> Result<String, String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise =
                self.with_controller(|c| c.create_offer(ice_restart, create_control_channel))?;
            let value = JsFuture::from(promise).await.map_err(js_error)?;
            value
                .as_string()
                .ok_or_else(|| "createOffer returned non-string SDP".to_string())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.offers_created
                    .borrow_mut()
                    .push((ice_restart, create_control_channel));
                let gate = mock.create_offer_gate.borrow_mut().take();
                if let Some(rx) = gate {
                    return rx
                        .await
                        .unwrap_or_else(|_| Err("mock create_offer gate dropped".to_string()));
                }
                return mock.offer_result.borrow().clone();
            }
            let _ = (ice_restart, create_control_channel);
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Roll back an unsent/failed local SDP offer (`have-local-offer` -> `stable`) and clean up
    /// any newly orphaned unassociated video transceivers so subsequent renegotiations and ICE
    /// restarts are never stranded.
    pub async fn rollback_local_offer(&self) -> Result<(), String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise = self.with_controller(JsCallController::rollback_local_offer)?;
            JsFuture::from(promise).await.map_err(js_error)?;
            Ok(())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.rollback_local_offer_calls
                    .set(mock.rollback_local_offer_calls.get() + 1);
                return mock.rollback_local_offer_result.borrow().clone();
            }
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Apply a remote SDP offer, attach inbound E2EE transforms, flush queued ICE candidates, and
    /// return the local SDP answer.
    pub async fn handle_offer_and_create_answer(&self, sdp: &str) -> Result<String, String> {
        self.handle_offer_and_create_answer_with_glare(sdp, false)
            .await
    }

    /// Apply a remote SDP offer with optional polite rollback on glare (`have-local-offer`), attach
    /// inbound E2EE transforms, flush queued ICE candidates, and return the local SDP answer.
    pub async fn handle_offer_and_create_answer_with_glare(
        &self,
        sdp: &str,
        polite: bool,
    ) -> Result<String, String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise =
                self.with_controller(|c| c.handle_offer_and_create_answer(sdp, polite))?;
            let value = JsFuture::from(promise).await.map_err(js_error)?;
            value
                .as_string()
                .ok_or_else(|| "createAnswer returned non-string SDP".to_string())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.glare_offers_handled
                    .borrow_mut()
                    .push((sdp.to_string(), polite));
                return mock.answer_result.borrow().clone();
            }
            let _ = (sdp, polite);
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Apply a remote SDP answer, attach inbound E2EE transforms, and flush queued ICE candidates.
    pub async fn handle_answer(&self, sdp: &str) -> Result<(), String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise = self.with_controller(|c| c.handle_answer(sdp))?;
            JsFuture::from(promise).await.map_err(js_error)?;
            Ok(())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.handle_answer_calls.borrow_mut().push(sdp.to_string());
                return mock.handle_answer_result.borrow().clone();
            }
            let _ = sdp;
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Add a remote trickle ICE candidate (buffering until `setRemoteDescription` completes).
    pub async fn add_ice_candidate(
        &self,
        candidate: &str,
        sdp_mid: Option<&str>,
        sdp_mline_index: Option<u32>,
    ) -> Result<(), String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise =
                self.with_controller(|c| c.add_ice_candidate(candidate, sdp_mid, sdp_mline_index))?;
            JsFuture::from(promise).await.map_err(js_error)?;
            Ok(())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (candidate, sdp_mid, sdp_mline_index);
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Send an encrypted binary control message over the ordered `"e2ee-call-ctrl"` DataChannel.
    pub fn send_control_bytes(&self, bytes: &[u8]) -> Result<(), String> {
        #[cfg(target_arch = "wasm32")]
        {
            self.with_controller(|c| c.send_control_bytes(bytes))?
                .map_err(js_error)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                if mock.send_control_ok.get() {
                    mock.control_frames_sent.borrow_mut().push(bytes.to_vec());
                    return Ok(());
                }
                return Err("mock control data channel closed".to_string());
            }
            let _ = bytes;
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Mute or unmute the local microphone track without renegotiation.
    pub fn set_audio_muted(&self, muted: bool) -> Result<(), String> {
        #[cfg(target_arch = "wasm32")]
        {
            self.with_controller(|c| c.set_audio_muted(muted))?
                .map_err(js_error)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.set_audio_muted_calls.borrow_mut().push(muted);
                return Ok(());
            }
            let _ = muted;
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Enable or disable local camera video.
    ///
    /// Returns `Ok(true)` if a brand-new video sender was added (caller should run SDP
    /// renegotiation via [`CallBridge::create_offer`]), or `Ok(false)` when toggling/replacing on
    /// an existing video sender.
    pub async fn set_video_enabled(&self, enabled: bool) -> Result<bool, String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise = self.with_controller(|c| c.set_video_enabled(enabled))?;
            let value = JsFuture::from(promise).await.map_err(js_error)?;
            Ok(value.as_bool().unwrap_or(false))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.set_video_enabled_calls.borrow_mut().push(enabled);
                return mock.set_video_enabled_result.borrow().clone();
            }
            let _ = enabled;
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Toggle browser Picture-in-Picture on `<video id=video_el_id>` through this call controller
    /// so manual toggles coordinate cleanly with Auto-PiP and `pip_active` notifications.
    pub async fn toggle_picture_in_picture(&self, video_el_id: &str) -> Result<bool, String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise = self.with_controller(|c| c.toggle_picture_in_picture(video_el_id))?;
            let value = JsFuture::from(promise).await.map_err(js_error)?;
            Ok(value.as_bool().unwrap_or(false))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.toggle_pip_calls
                    .borrow_mut()
                    .push(video_el_id.to_string());
                return mock.toggle_pip_result.borrow().clone();
            }
            let _ = video_el_id;
            Err("Picture-in-Picture is only available in a browser environment.".to_string())
        }
    }

    /// Exit any active browser Picture-in-Picture session whose `<video>` element is detached
    /// or about to unmount (e.g. minimizing `#call-remote-video` or expanding `#call-mini-video`).
    pub fn exit_pip_if_detached(&self, unmounting_el_id: Option<&str>) {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = self.with_controller(|c| c.exit_pip_if_detached(unmounting_el_id));
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.exit_pip_if_detached_calls
                    .borrow_mut()
                    .push(unmounting_el_id.map(str::to_string));
                return;
            }
            let _ = unmounting_el_id;
        }
    }

    /// Re-synchronize `navigator.mediaSession` microphone/camera active states with authoritative
    /// Rust call state (e.g. after rollback or failed mid-call camera toggle).
    pub fn sync_media_session_state(&self, audio_muted: bool, video_enabled: bool) {
        #[cfg(target_arch = "wasm32")]
        {
            let _ =
                self.with_controller(|c| c.sync_media_session_state(audio_muted, video_enabled));
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.media_session_sync_calls
                    .borrow_mut()
                    .push((audio_muted, video_enabled));
                return;
            }
            let _ = (audio_muted, video_enabled);
        }
    }

    /// Start screen sharing via `getDisplayMedia` on dedicated Slot 1 (`STREAM_SCREEN = 3`)
    /// without disturbing camera Slot 0 (`STREAM_VIDEO = 2`), optionally mixing captured
    /// tab/system audio with local microphone audio.
    pub async fn start_screen_share(&self) -> Result<ScreenShareStartResult, String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise = self.with_controller(JsCallController::start_screen_share)?;
            let value = JsFuture::from(promise).await.map_err(js_error)?;
            let needs_reneg = Reflect::get(&value, &JsValue::from_str("needsReneg"))
                .ok()
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let has_audio = Reflect::get(&value, &JsValue::from_str("hasAudio"))
                .ok()
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            Ok(ScreenShareStartResult {
                needs_reneg,
                has_audio,
            })
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                return mock.start_screen_share_result.borrow().clone();
            }
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Stop an active screen share on Slot 1, tear down any screen-audio mixer, and set Slot 1
    /// back to `recvonly` while leaving camera Slot 0 completely untouched.
    pub async fn stop_screen_share(&self) -> Result<(), String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise = self.with_controller(JsCallController::stop_screen_share)?;
            JsFuture::from(promise).await.map_err(js_error)?;
            Ok(())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.stop_screen_share_calls
                    .set(mock.stop_screen_share_calls.get() + 1);
                return mock.stop_screen_share_result.borrow().clone();
            }
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Enumerate available audio/video input and output devices.
    pub async fn enumerate_devices(&self) -> Result<Vec<MediaDeviceInfo>, String> {
        enumerate_devices().await
    }

    /// Switch the active microphone to `device_id` using `replaceTrack` (transform stays intact).
    pub async fn switch_audio_device(&self, device_id: &str) -> Result<(), String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise = self.with_controller(|c| c.switch_audio_device(device_id))?;
            JsFuture::from(promise).await.map_err(js_error)?;
            Ok(())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                let _ = device_id;
                return mock.switch_audio_device_result.borrow().clone();
            }
            let _ = device_id;
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Switch the active camera to `device_id` using `replaceTrack` (transform stays intact).
    pub async fn switch_video_device(&self, device_id: &str) -> Result<(), String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise = self.with_controller(|c| c.switch_video_device(device_id))?;
            JsFuture::from(promise).await.map_err(js_error)?;
            Ok(())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                let _ = device_id;
                return mock.switch_video_device_result.borrow().clone();
            }
            let _ = device_id;
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Flip between front (`"user"`) and rear (`"environment"`) cameras (releasing active camera
    /// hardware first for iOS/Android single-camera locks, falling back to alternate desktop
    /// cameras, and restoring the previous camera on failure).
    pub async fn flip_camera(&self) -> Result<CameraInfo, String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise = self.with_controller(JsCallController::flip_camera)?;
            let raw = JsFuture::from(promise)
                .await
                .map_err(js_error)?
                .as_string()
                .ok_or_else(|| "flipCamera returned non-string camera metadata".to_string())?;
            parse_camera_info_json(&raw)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                return mock.flip_camera_result.borrow().clone();
            }
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Inspect the currently active local camera's detected `facing_mode`, `device_id`, and
    /// `mirrored` preference.
    pub fn camera_info(&self) -> CameraInfo {
        #[cfg(target_arch = "wasm32")]
        {
            self.with_controller(JsCallController::get_camera_info)
                .ok()
                .and_then(|raw| parse_camera_info_json(&raw).ok())
                .unwrap_or_default()
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            CameraInfo::default()
        }
    }

    /// Inspect the currently active microphone's reported `deviceId`, if known.
    pub fn selected_audio_device_id(&self) -> Option<String> {
        #[cfg(target_arch = "wasm32")]
        {
            self.with_controller(JsCallController::get_selected_audio_device_id)
                .ok()
                .filter(|s| !s.is_empty())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            None
        }
    }

    /// Inspect the currently active audio output (speaker) `deviceId`, if set.
    pub fn selected_audio_output_device_id(&self) -> Option<String> {
        #[cfg(target_arch = "wasm32")]
        {
            self.with_controller(JsCallController::get_selected_audio_output_device_id)
                .ok()
                .filter(|s| !s.is_empty())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            None
        }
    }

    /// Synchronously unlock the shared `AudioContext`, re-acquire Screen Wake Lock, and re-trigger
    /// `.play()` on attached local/remote media elements (called from a user tap when Safari/iOS
    /// blocked audio autoplay).
    pub fn resume_media(&self) {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = self.with_controller(JsCallController::resume_media);
        }
        #[cfg(all(test, not(target_arch = "wasm32")))]
        if let Some(ref mock) = self.test_mock {
            mock.resume_media_calls
                .set(mock.resume_media_calls.get() + 1);
        }
    }

    /// Whether the underlying `RTCPeerConnection` is currently `disconnected`/`failed` with
    /// `signalingState === "stable"` and eligible for an ICE restart offer.
    pub fn needs_ice_restart(&self) -> bool {
        self.needs_ice_restart_with_options(false)
    }

    /// Whether the underlying `RTCPeerConnection` is currently `disconnected`/`failed` and
    /// eligible for an ICE restart offer. When `allow_supersede_offer` is `true`, also permits
    /// superseding an unanswered local offer in `have-local-offer`.
    pub fn needs_ice_restart_with_options(&self, allow_supersede_offer: bool) -> bool {
        #[cfg(target_arch = "wasm32")]
        {
            self.with_controller(|c| c.needs_ice_restart(allow_supersede_offer))
                .unwrap_or(false)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.needs_ice_restart_calls
                    .borrow_mut()
                    .push(allow_supersede_offer);
                return if allow_supersede_offer {
                    mock.needs_ice_restart.get() || mock.needs_ice_restart_supersede.get()
                } else {
                    mock.needs_ice_restart.get()
                };
            }
            let _ = allow_supersede_offer;
            false
        }
    }

    /// After polite SDP rollback, ensure any active local camera or screen-share track is still
    /// attached to a sending video transceiver; returns `Ok(true)` if a follow-up renegotiation
    /// offer is needed once signaling is `stable`.
    pub async fn recover_rolled_back_video(&self) -> Result<bool, String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise = self.with_controller(JsCallController::recover_rolled_back_video)?;
            let value = JsFuture::from(promise).await.map_err(js_error)?;
            Ok(value.as_bool().unwrap_or(false))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.recover_rolled_back_video_calls
                    .set(mock.recover_rolled_back_video_calls.get() + 1);
                return Ok(mock.recover_rolled_back_video_result.get());
            }
            Ok(false)
        }
    }

    /// Recover browser media resources after returning to the foreground (`visibilitychange`):
    /// resumes suspended/interrupted `AudioContext`, re-acquires Screen Wake Lock, replays paused
    /// Safari `<video>`/`<audio>`, and returns `true` if ICE needs restart.
    pub fn on_foreground_return(&self) -> bool {
        #[cfg(target_arch = "wasm32")]
        {
            self.with_controller(JsCallController::on_foreground_return)
                .unwrap_or(false)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            false
        }
    }

    /// Bind all simultaneous call media streams (remote camera, remote screen, local camera,
    /// local screen, and remote audio) to DOM elements by `id`. `None` or `Some("")` detaches that
    /// stream without resetting unrelated elements.
    pub fn attach_media_streams(
        &self,
        remote_camera_el: Option<&str>,
        remote_screen_el: Option<&str>,
        local_camera_el: Option<&str>,
        local_screen_el: Option<&str>,
        remote_audio_el: Option<&str>,
    ) -> Result<(), String> {
        #[cfg(target_arch = "wasm32")]
        {
            self.with_controller(|c| {
                c.attach_media_streams(
                    remote_camera_el,
                    remote_screen_el,
                    local_camera_el,
                    local_screen_el,
                    remote_audio_el,
                )
            })
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                let norm = |v: Option<&str>| v.filter(|s| !s.is_empty()).map(str::to_string);
                mock.attached_media_streams.borrow_mut().push((
                    norm(remote_camera_el),
                    norm(remote_screen_el),
                    norm(local_camera_el),
                    norm(local_screen_el),
                    norm(remote_audio_el),
                ));
                return Ok(());
            }
            let _ = (
                remote_camera_el,
                remote_screen_el,
                local_camera_el,
                local_screen_el,
                remote_audio_el,
            );
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Bind the active local video (camera or screen share) stream to `<video id=element_id>`.
    pub fn attach_local_video(&self, element_id: &str) -> Result<(), String> {
        #[cfg(target_arch = "wasm32")]
        {
            self.with_controller(|c| c.attach_local_video(element_id))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = element_id;
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Bind the remote `MediaStream` to `<video>` and/or `<audio>` elements by DOM `id`.
    pub fn attach_remote_media(
        &self,
        video_element_id: Option<&str>,
        audio_element_id: Option<&str>,
    ) -> Result<(), String> {
        #[cfg(target_arch = "wasm32")]
        {
            self.with_controller(|c| c.attach_remote_media(video_element_id, audio_element_id))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (video_element_id, audio_element_id);
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Route remote call audio output to `device_id` on browsers supporting `HTMLMediaElement.setSinkId`.
    pub async fn set_audio_output_device(&self, device_id: &str) -> Result<(), String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise = self.with_controller(|c| c.set_audio_output_device(device_id))?;
            JsFuture::from(promise).await.map_err(js_error)?;
            Ok(())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                let _ = device_id;
                return mock.set_audio_output_device_result.borrow().clone();
            }
            let _ = device_id;
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Query combined E2EE frame transform counters and WebRTC `RTCPeerConnection.getStats()`.
    pub async fn get_stats(&self) -> Result<CallStats, String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise = self.with_controller(JsCallController::get_stats)?;
            let raw = JsFuture::from(promise)
                .await
                .map_err(js_error)?
                .as_string()
                .ok_or_else(|| "getStats returned non-string JSON".to_string())?;
            parse_stats_json(&raw)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Play the synthesized incoming ringtone (`incoming == true`) or outgoing ringback tone.
    pub fn play_ringtone(&self, incoming: bool) {
        if incoming {
            play_incoming_ringtone();
        } else {
            play_outgoing_ringback();
        }
    }

    /// Stop any active synthesized ringtone or ringback tone.
    pub fn stop_ringtone(&self) {
        stop_all_ringtones();
    }

    /// Synchronously stop local/remote media tracks, analysers, ringtones, callbacks, and media
    /// encryption worker keys while keeping the `RTCDataChannel` and `RTCPeerConnection` open
    /// briefly so a queued `CallHangup` control frame can flush before [`Self::dispose`].
    pub fn stop_media_and_keys(&self) {
        #[cfg(target_arch = "wasm32")]
        {
            stop_all_ringtones();
            let _ = self.with_controller(JsCallController::stop_media_and_keys);
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            stop_all_ringtones();
        }
    }

    /// Wait up to `timeout_ms` for the remote peer to close the control `RTCDataChannel` after
    /// receiving a queued `CallHangup` frame. Returns `true` if the peer closed cleanly, or
    /// `false` on timeout/disposal (signaling the caller to send a `mailbox.v3` hangup backup).
    pub async fn wait_control_flush(&self, timeout_ms: u32) -> bool {
        #[cfg(target_arch = "wasm32")]
        {
            let Ok(promise) = self.with_controller(|c| c.wait_control_flush(timeout_ms)) else {
                return false;
            };
            JsFuture::from(promise)
                .await
                .ok()
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = timeout_ms;
            false
        }
    }

    /// Synchronously tear down all browser call resources (safe to invoke from `pagehide`, vault
    /// lock, hangup, or inside a bridge callback). Idempotent.
    pub fn dispose(&self) {
        #[cfg(target_arch = "wasm32")]
        {
            if self.disposed.replace(true) {
                return;
            }
            stop_all_ringtones();
            if let Some(active) = self.inner.borrow_mut().take() {
                active.controller.dispose();
                // Defer dropping JS-bound Rust closures until the next microtask so calling
                // `dispose()` from inside a bridge callback never triggers a recursive borrow.
                let closures = active.closures;
                spawn_local(async move {
                    drop(closures);
                });
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.disposed.set(true);
            }
            stop_all_ringtones();
        }
    }
}

impl Drop for CallBridge {
    fn drop(&mut self) {
        self.dispose();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capabilities_json_enforces_fail_closed_transform_requirement() {
        let supported = parse_capabilities_json(
            r#"{"supported":true,"transformMode":"script_transform","screenShareSupported":true,"canSetAudioOutput":true,"reason":null}"#,
        );
        assert!(supported.supported);
        assert_eq!(supported.transform_mode, TransformMode::ScriptTransform);
        assert!(supported.screen_share_supported);
        assert!(supported.can_set_audio_output);
        assert_eq!(supported.reason, None);

        let legacy = parse_capabilities_json(
            r#"{"supported":true,"transformMode":"legacy_encoded_streams","screenShareSupported":false,"canSetAudioOutput":false,"reason":null}"#,
        );
        assert!(legacy.supported);
        assert_eq!(legacy.transform_mode, TransformMode::LegacyEncodedStreams);
        assert!(!legacy.screen_share_supported);
        assert!(!legacy.can_set_audio_output);

        // Even if `supported: true` were somehow set, `unsupported` transform forces fail-closed.
        let unsupported = parse_capabilities_json(
            r#"{"supported":true,"transformMode":"unsupported","screenShareSupported":true,"reason":"no transform"}"#,
        );
        assert!(!unsupported.supported);
        assert_eq!(unsupported.transform_mode, TransformMode::Unsupported);
        assert!(!unsupported.can_set_audio_output);
        assert_eq!(unsupported.reason.as_deref(), Some("no transform"));

        let malformed = parse_capabilities_json("{not-json");
        assert!(!malformed.supported);
        assert_eq!(malformed.transform_mode, TransformMode::Unsupported);
        assert!(!malformed.can_set_audio_output);
    }

    #[test]
    fn camera_facing_and_info_parsers_disable_mirroring_for_rear_camera() {
        assert_eq!(
            infer_camera_facing(Some("environment"), "Front Camera", "user"),
            ("environment".to_string(), false)
        );
        assert_eq!(
            infer_camera_facing(Some("user"), "Back Camera", "environment"),
            ("user".to_string(), true)
        );
        assert_eq!(
            infer_camera_facing(None, "Back Triple Camera", "user"),
            ("environment".to_string(), false)
        );
        assert_eq!(
            infer_camera_facing(None, "camera2 0, facing back", "user"),
            ("environment".to_string(), false)
        );
        assert_eq!(
            infer_camera_facing(None, "Rear Camera", "user"),
            ("environment".to_string(), false)
        );
        assert_eq!(
            infer_camera_facing(None, "FaceTime HD Camera", "environment"),
            ("user".to_string(), true)
        );
        // Unknown label falls back to `fallback_facing`.
        assert_eq!(
            infer_camera_facing(None, "USB Webcam", "user"),
            ("user".to_string(), true)
        );
        assert_eq!(
            infer_camera_facing(None, "USB Webcam", "environment"),
            ("environment".to_string(), false)
        );

        let rear = parse_camera_info_json(
            r#"{"facingMode":"environment","deviceId":"cam-rear-1","mirrored":false}"#,
        )
        .expect("rear camera json");
        assert_eq!(rear.facing_mode, "environment");
        assert_eq!(rear.device_id.as_deref(), Some("cam-rear-1"));
        assert!(!rear.mirrored);

        let front = parse_camera_info_json(r#"{"facingMode":"user","deviceId":""}"#)
            .expect("front camera json");
        assert_eq!(front.facing_mode, "user");
        assert_eq!(front.device_id, None);
        assert!(front.mirrored);

        assert!(parse_camera_info_json("bad-json").is_err());
    }

    #[test]
    fn ice_candidate_devices_and_stats_json_parsers_handle_valid_and_empty_inputs() {
        let cand = parse_ice_candidate_json(
            r#"{"candidate":"candidate:1 1 UDP 2122252543 127.0.0.1 54321 typ host","sdpMid":"0","sdpMLineIndex":0}"#,
        )
        .expect("valid candidate");
        assert_eq!(cand.sdp_mid.as_deref(), Some("0"));
        assert_eq!(cand.sdp_mline_index, Some(0));
        assert!(cand.candidate.contains("typ host"));

        assert!(parse_ice_candidate_json(r#"{"candidate":""}"#).is_none());
        assert!(parse_ice_candidate_json("invalid").is_none());

        let devices = parse_devices_json(
            r#"[
                {"deviceId":"mic-1","kind":"audioinput","label":"USB Mic"},
                {"deviceId":"cam-1","kind":"videoinput","label":"Webcam"},
                {"deviceId":"spk-1","kind":"audiooutput","label":"Headphones"},
                {"deviceId":"ign-1","kind":"unknown","label":"Ignored"}
            ]"#,
        )
        .expect("valid devices");
        assert_eq!(devices.len(), 3);
        assert_eq!(devices[0].kind, MediaDeviceKind::AudioInput);
        assert_eq!(devices[1].kind, MediaDeviceKind::VideoInput);
        assert_eq!(devices[2].kind, MediaDeviceKind::AudioOutput);

        let stats = parse_stats_json(
            r#"{
                "encryptedFrames": 42,
                "decryptedFrames": 40,
                "droppedFrames": 2,
                "activeSendEpoch": 1,
                "audioBytesSent": 1000,
                "audioBytesReceived": 900,
                "videoBytesSent": 50000,
                "videoBytesReceived": 48000,
                "videoFramesDecoded": 120,
                "videoFramesEncoded": 125,
                "roundTripTimeMs": 14.5,
                "candidatePairType": "host/host"
            }"#,
        )
        .expect("valid stats");
        assert_eq!(stats.encrypted_frames, 42);
        assert_eq!(stats.decrypted_frames, 40);
        assert_eq!(stats.dropped_frames, 2);
        assert_eq!(stats.active_send_epoch, Some(1));
        assert_eq!(stats.video_frames_decoded, 120);
        assert_eq!(stats.round_trip_time_ms, Some(14.5));
        assert_eq!(stats.candidate_pair_type.as_deref(), Some("host/host"));
    }

    #[test]
    fn connection_state_enums_normalize_strings() {
        assert_eq!(
            ConnectionState::from_wire("connected"),
            ConnectionState::Connected
        );
        assert_eq!(
            ConnectionState::from_wire("failed"),
            ConnectionState::Failed
        );
        assert_eq!(ConnectionState::from_wire("unknown"), ConnectionState::New);

        assert_eq!(
            IceConnectionState::from_wire("completed"),
            IceConnectionState::Completed
        );
        assert_eq!(
            IceConnectionState::from_wire("checking"),
            IceConnectionState::Checking
        );
        assert_eq!(
            IceConnectionState::from_wire("disconnected"),
            IceConnectionState::Disconnected
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn js_call_controller_audio_mixer_glare_and_rollback_harness() {
        use std::io::Write;
        use std::process::{Command, Stdio};

        const SRC: &str = include_str!("bridge.rs");
        const START_MARKER: &str = concat!("#[wasm_bindgen(", "inline_js = r#\"\n");
        const END_MARKER: &str = concat!("\n\"#", ")]");

        let start = SRC
            .find(START_MARKER)
            .expect("bridge.rs must contain inline_js start marker")
            + START_MARKER.len();
        let rest = &SRC[start..];
        let end = rest
            .find(END_MARKER)
            .expect("bridge.rs must contain inline_js end marker");
        let inline_js = &rest[..end];

        let harness = r#"
import assert from 'node:assert/strict';

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function flushMicrotasks(rounds = 8) {
  for (let i = 0; i < rounds; i += 1) {
    await Promise.resolve();
  }
}

class FakeTrack {
  constructor(kind, id, deviceId = null) {
    this.kind = kind;
    this.id = id;
    this.label = id;
    this.enabled = true;
    this.readyState = 'live';
    this._deviceId = deviceId;
    this.onended = null;
    this.onmute = null;
    this.onunmute = null;
  }
  getSettings() {
    return this._deviceId ? { deviceId: this._deviceId } : {};
  }
  stop() {
    this.readyState = 'ended';
  }
  fireEnded() {
    this.readyState = 'ended';
    if (typeof this.onended === 'function') {
      this.onended();
    }
  }
}

class FakeMediaStream {
  constructor(tracks = []) {
    this._tracks = [...tracks];
  }
  getTracks() {
    return [...this._tracks];
  }
  getAudioTracks() {
    return this._tracks.filter((t) => t.kind === 'audio');
  }
  getVideoTracks() {
    return this._tracks.filter((t) => t.kind === 'video');
  }
  getTrackById(id) {
    return this._tracks.find((t) => t.id === id) || null;
  }
  addTrack(track) {
    if (!this._tracks.includes(track)) {
      this._tracks.push(track);
    }
  }
  removeTrack(track) {
    this._tracks = this._tracks.filter((t) => t !== track);
  }
}

let mixedCounter = 0;
class FakeAudioContext {
  constructor() {
    this.state = 'running';
    this.sampleRate = 48000;
    this.currentTime = 0;
    this.destination = {};
  }
  resume() {
    this.state = 'running';
    return Promise.resolve();
  }
  createBuffer() {
    return {};
  }
  createBufferSource() {
    return { buffer: null, connect() {}, start() {} };
  }
  createAnalyser() {
    return {
      fftSize: 256,
      getFloatTimeDomainData() {},
    };
  }
  createMediaStreamSource(stream) {
    return {
      stream,
      track: stream.getAudioTracks()[0] || null,
      disconnected: false,
      connect() {},
      disconnect() {
        this.disconnected = true;
      },
    };
  }
  createGain() {
    return {
      gain: { value: 1 },
      disconnected: false,
      connect() {},
      disconnect() {
        this.disconnected = true;
      },
    };
  }
  createMediaStreamDestination() {
    mixedCounter += 1;
    const mixedTrack = new FakeTrack('audio', `mixed-${mixedCounter}`);
    return {
      stream: new FakeMediaStream([mixedTrack]),
    };
  }
}

class FakeWorker {
  constructor() {
    this.onmessage = null;
    this.onerror = null;
    this.onmessageerror = null;
  }
  postMessage(msg) {
    if (msg && msg.requestId !== undefined) {
      queueMicrotask(() => {
        this.onmessage?.({ data: { type: 'ok', requestId: msg.requestId } });
      });
    }
  }
  terminate() {}
}

class FakeRTCRtpScriptTransform {
  constructor(worker, options) {
    this.worker = worker;
    this.options = options;
  }
}

class FakeSender {
  constructor(track, kind, pc) {
    this.track = track || null;
    this._kind = kind || track?.kind || 'audio';
    this.transform = null;
    this._pc = pc;
  }
  async replaceTrack(nextTrack) {
    if (this._pc._replaceTrackHook) {
      await this._pc._replaceTrackHook(this, nextTrack);
    }
    this.track = nextTrack;
  }
  getParameters() {
    return { codecs: [] };
  }
}

class FakeReceiver {
  constructor(kind) {
    this.track = new FakeTrack(kind, `remote-${kind}`);
    this.transform = null;
  }
  getParameters() {
    return { codecs: [] };
  }
}

class FakeTransceiver {
  constructor(kind, sender, direction = 'sendrecv', createdByAddTrack = false) {
    this.mid = null;
    this.direction = direction;
    this.currentDirection = null;
    this.stopped = false;
    this.sender = sender;
    this.receiver = new FakeReceiver(kind);
    this._kind = kind;
    this._createdByAddTrack = createdByAddTrack;
  }
  stop() {
    this.stopped = true;
  }
}

class FakeRTCPeerConnection {
  constructor() {
    this.signalingState = 'stable';
    this.iceConnectionState = 'connected';
    this.connectionState = 'connected';
    this.localDescription = null;
    this.remoteDescription = null;
    this._transceivers = [];
    this._nextMid = 0;
    this._replaceTrackHook = null;
    this._createOfferHook = null;
    this._rejectIce = false;
    this._setRemoteCalls = 0;
    this._rollbackCalls = 0;
    this._pendingLocalMids = new Set();
  }
  getTransceivers() {
    return this._transceivers;
  }
  addTrack(track) {
    const sender = new FakeSender(track, track.kind, this);
    const t = new FakeTransceiver(track.kind, sender, 'sendrecv', true);
    this._transceivers.push(t);
    return sender;
  }
  addTransceiver(trackOrKind, init = {}) {
    const isTrack = typeof trackOrKind !== 'string';
    const kind = isTrack ? trackOrKind.kind : trackOrKind;
    const track = isTrack ? trackOrKind : null;
    const sender = new FakeSender(track, kind, this);
    const t = new FakeTransceiver(kind, sender, init.direction || 'sendrecv', false);
    this._transceivers.push(t);
    return t;
  }
  removeTrack(sender) {
    sender.track = null;
  }
  createDataChannel(label) {
    return { label, readyState: 'open', send() {}, close() {} };
  }
  _buildSdp() {
    const lines = ['v=0'];
    for (const t of this._transceivers) {
      if (t.stopped) continue;
      if (t.mid === null) {
        t.mid = String(this._nextMid++);
        this._pendingLocalMids.add(t.mid);
      }
      lines.push(`m=${t._kind} 9 UDP/TLS/RTP/SAVPF 96`);
      lines.push(`a=mid:${t.mid}`);
    }
    return lines.join('\r\n') + '\r\n';
  }
  _parseMids(sdp) {
    const sections = [];
    let cur = null;
    for (const raw of sdp.split(/\r?\n/)) {
      if (raw.startsWith('m=')) {
        cur = { kind: raw.slice(2).split(' ')[0], mid: null };
        sections.push(cur);
      } else if (cur && raw.startsWith('a=mid:')) {
        cur.mid = raw.slice(6).trim();
      }
    }
    return sections;
  }
  async createOffer() {
    if (this._createOfferHook) {
      await this._createOfferHook();
    }
    return { type: 'offer', sdp: this._buildSdp() };
  }
  async createAnswer() {
    return { type: 'answer', sdp: this._buildSdp() };
  }
  async setLocalDescription(desc) {
    if (desc.type === 'rollback') {
      this._rollbackCalls += 1;
      for (const t of this._transceivers) {
        if (this._pendingLocalMids.has(t.mid)) {
          t.mid = null;
          t.currentDirection = null;
        }
      }
      this._pendingLocalMids.clear();
      this.localDescription = null;
      this.signalingState = 'stable';
      return;
    }
    this.localDescription = desc;
    if (desc.type === 'offer') {
      this.signalingState = 'have-local-offer';
    } else if (desc.type === 'answer') {
      this._pendingLocalMids.clear();
      for (const t of this._transceivers) {
        if (!t.stopped && t.mid !== null) {
          t.currentDirection = t.direction;
        }
      }
      this.signalingState = 'stable';
    }
  }
  async setRemoteDescription(desc) {
    this._setRemoteCalls += 1;
    this.remoteDescription = desc;
    const sections = this._parseMids(desc.sdp || '');
    for (const sec of sections) {
      const existing = this._transceivers.find((t) => !t.stopped && t.mid === sec.mid);
      if (!existing) {
        // JSEP 5.10: only transceivers created by `addTrack` are reusable for incoming m-lines;
        // `addTransceiver` transceivers remain unassociated (`mid === null`) after rollback.
        const unassoc = this._transceivers.find(
          (t) => !t.stopped && t.mid === null && t._kind === sec.kind && t._createdByAddTrack,
        );
        if (unassoc) {
          unassoc.mid = sec.mid;
        } else {
          const sender = new FakeSender(null, sec.kind, this);
          const t = new FakeTransceiver(sec.kind, sender, 'recvonly');
          t.mid = sec.mid;
          this._transceivers.push(t);
        }
      }
    }
    if (desc.type === 'offer') {
      this.signalingState = 'have-remote-offer';
    } else if (desc.type === 'answer') {
      this._pendingLocalMids.clear();
      for (const t of this._transceivers) {
        if (!t.stopped && t.mid !== null) {
          t.currentDirection = t.direction;
        }
      }
      this.signalingState = 'stable';
    }
  }
  async addIceCandidate(init) {
    if (this._rejectIce && init !== null) {
      throw new Error('OperationError: candidate for ignored offer');
    }
  }
  close() {
    this.signalingState = 'closed';
  }
}

// Install browser globals for JsCallController.
FakeSender.prototype.transform = null;
FakeReceiver.prototype.transform = null;
globalThis.MediaStream = FakeMediaStream;
globalThis.AudioContext = FakeAudioContext;
globalThis.Worker = FakeWorker;
globalThis.RTCPeerConnection = FakeRTCPeerConnection;
globalThis.RTCRtpSender = FakeSender;
globalThis.RTCRtpReceiver = FakeReceiver;
globalThis.RTCRtpScriptTransform = FakeRTCRtpScriptTransform;
if (!globalThis.crypto || !globalThis.crypto.subtle) {
  Object.defineProperty(globalThis, 'crypto', {
    configurable: true,
    value: { subtle: {} },
  });
}

let nextUserMedia = null;
let nextDisplayMedia = null;
Object.defineProperty(globalThis, 'navigator', {
  configurable: true,
  value: {
    mediaDevices: {
      getUserMedia: async () => {
        if (!nextUserMedia) throw new Error('unexpected getUserMedia');
        return await nextUserMedia();
      },
      getDisplayMedia: async () => {
        if (!nextDisplayMedia) throw new Error('unexpected getDisplayMedia');
        return await nextDisplayMedia();
      },
      enumerateDevices: async () => [],
    },
  },
});

async function makeController() {
  const ctrl = new JsCallController('/worker.js', '[]', false, {});
  const mic1 = new FakeTrack('audio', 'mic-1', 'dev-mic-1');
  nextUserMedia = async () => new FakeMediaStream([mic1]);
  await ctrl.startLocalMedia(true, false, 'dev-mic-1', null, null);
  return { ctrl, mic1 };
}

// ---------------------------------------------------------------------------
// Test 1 (#1 / H1 / Opus L1): Mute pressed while switchAudioDevice awaits replaceTrack
// ---------------------------------------------------------------------------
{
  const { ctrl, mic1 } = await makeController();
  const mic2 = new FakeTrack('audio', 'mic-2', 'dev-mic-2');
  nextUserMedia = async () => new FakeMediaStream([mic2]);

  const gate = deferred();
  ctrl.pc._replaceTrackHook = async (sender, track) => {
    if (track === mic2) {
      await gate.promise;
    }
  };

  const switchPromise = ctrl.switchAudioDevice('dev-mic-2');
  await flushMicrotasks();
  // User presses Mute while `replaceTrack(mic2)` is still pending!
  ctrl.setAudioMuted(true);
  assert.equal(mic2.enabled, false, 'pending raw replacement mic must mute immediately');

  gate.resolve();
  await switchPromise;

  assert.equal(ctrl.audioMuted, true);
  assert.equal(ctrl.localAudioTrack, mic2);
  assert.equal(ctrl.audioSender.track, mic2);
  assert.equal(mic2.enabled, false, 'committed mic must stay disabled when muted mid-switch');
  assert.equal(mic1.readyState, 'ended', 'old mic stopped after commit');
  ctrl.dispose();
}

// ---------------------------------------------------------------------------
// Test 1b (#1 / H1 mixed path): Mute pressed while mixed switchAudioDevice awaits replaceTrack
// ---------------------------------------------------------------------------
{
  const { ctrl, mic1 } = await makeController();
  const scrVid = new FakeTrack('video', 'scr-vid-h1m');
  const scrAud = new FakeTrack('audio', 'scr-aud-h1m');
  nextDisplayMedia = async () => new FakeMediaStream([scrVid, scrAud]);
  const startRes = await ctrl.startScreenShare();
  assert.equal(startRes.hasAudio, true);
  assert.equal(ctrl.screenAudioMixer.micGain.gain.value, 1);

  const mic2 = new FakeTrack('audio', 'mic-2-h1m', 'dev-mic-2');
  nextUserMedia = async () => new FakeMediaStream([mic2]);
  const mixGate = deferred();
  ctrl.pc._replaceTrackHook = async (sender, track) => {
    if (sender === ctrl.audioSender && track && track.id.startsWith('mixed-')) {
      await mixGate.promise;
    }
  };

  const switchPromise = ctrl.switchAudioDevice('dev-mic-2');
  await flushMicrotasks();
  assert.ok(ctrl.pendingAudioMixer, 'pendingAudioMixer tracked during mixed replaceTrack');
  ctrl.setAudioMuted(true);
  assert.equal(
    ctrl.pendingAudioMixer.micGain.gain.value,
    0,
    'pending mixed replacement micGain must mute immediately before replaceTrack resolves',
  );

  mixGate.resolve();
  await switchPromise;
  assert.equal(ctrl.audioMuted, true);
  assert.equal(ctrl.localAudioTrack, mic2);
  assert.equal(ctrl.screenAudioMixer.micGain.gain.value, 0, 'committed mixer micGain stays 0');
  assert.equal(mic2.enabled, true, 'mixed mic stays enabled behind zeroed micGain');
  assert.equal(mic1.readyState, 'ended');
  ctrl.dispose();
}

// ---------------------------------------------------------------------------
// Test 2 (#1 / H2): Muted user starting screen share with audio never enables raw mic early
// ---------------------------------------------------------------------------
{
  const { ctrl, mic1 } = await makeController();
  ctrl.setAudioMuted(true);
  assert.equal(mic1.enabled, false);
  assert.equal(ctrl.audioSender.track, mic1);

  const scrVid = new FakeTrack('video', 'scr-vid-1');
  const scrAud = new FakeTrack('audio', 'scr-aud-1');
  nextDisplayMedia = async () => new FakeMediaStream([scrVid, scrAud]);

  const mixGate = deferred();
  let observedMicEnabledBeforeMixCommit = null;
  let observedMicGainBeforeMixCommit = null;
  ctrl.pc._replaceTrackHook = async (sender, track) => {
    if (sender === ctrl.audioSender && track && track.id.startsWith('mixed-')) {
      observedMicEnabledBeforeMixCommit = mic1.enabled;
      observedMicGainBeforeMixCommit = ctrl.pendingAudioMixer?.micGain?.gain?.value;
      await mixGate.promise;
    }
  };

  const sharePromise = ctrl.startScreenShare();
  await flushMicrotasks();
  assert.equal(
    observedMicEnabledBeforeMixCommit,
    false,
    'raw mic MUST remain disabled while replaceTrack(mixedTrack) is in flight',
  );
  assert.equal(observedMicGainBeforeMixCommit, 0, 'micGain must initialize to 0 while muted');
  assert.equal(mic1.enabled, false, 'raw mic still disabled while awaiting replaceTrack');

  mixGate.resolve();
  const res = await sharePromise;
  assert.equal(res.hasAudio, true);
  assert.equal(ctrl.audioSender.track, ctrl.screenAudioMixer.mixedTrack);
  assert.equal(ctrl.screenAudioMixer.micGain.gain.value, 0, 'micGain stays 0 after commit');
  assert.equal(mic1.enabled, true, 'mic enabled only after mixedTrack is active on audioSender');
  ctrl.dispose();
}

// ---------------------------------------------------------------------------
// Test 3 (#1 / H3): stopScreenShare / track.onended during mixer setup restores raw mic & mute
// ---------------------------------------------------------------------------
{
  const { ctrl, mic1 } = await makeController();
  const scrVid = new FakeTrack('video', 'scr-vid-h3');
  const scrAud = new FakeTrack('audio', 'scr-aud-h3');
  nextDisplayMedia = async () => new FakeMediaStream([scrVid, scrAud]);

  const mixGate = deferred();
  let obsoleteMixedTrack = null;
  ctrl.pc._replaceTrackHook = async (sender, track) => {
    if (sender === ctrl.audioSender && track && track.id.startsWith('mixed-')) {
      obsoleteMixedTrack = track;
      await mixGate.promise;
    }
  };

  const sharePromise = ctrl.startScreenShare();
  await flushMicrotasks();

  // Browser fires `track.onended` while `_setupScreenAudioMixer` is awaiting `replaceTrack`!
  scrVid.fireEnded();
  await flushMicrotasks();

  mixGate.resolve();
  await assert.rejects(sharePromise, /superseded/);
  // Wait for queued teardown inside `audioOpQueue` to settle completely.
  await ctrl.audioOpQueue;

  assert.equal(ctrl.screenTrack, null);
  assert.equal(ctrl.screenAudioTrack, null);
  assert.equal(ctrl.screenAudioMixer, null);
  assert.equal(scrAud.readyState, 'ended', 'obsolete display audio track must be stopped');
  assert.equal(obsoleteMixedTrack.readyState, 'ended', 'obsolete mixed track must be stopped');
  assert.equal(ctrl.audioSender.track, mic1, 'raw mic must be restored onto audioSender');

  ctrl.setAudioMuted(true);
  assert.equal(mic1.enabled, false, 'subsequent mute must disable restored raw mic');
  ctrl.dispose();
}

// ---------------------------------------------------------------------------
// Test 4 (#1 / Gemini H1): Overlapping startScreenShare & switchAudioDevice (both orders)
// ---------------------------------------------------------------------------
{
  // Order A: startScreenShare mixer replaceTrack pending while switchAudioDevice runs
  const { ctrl, mic1 } = await makeController();
  const scrVid = new FakeTrack('video', 'scr-vid-oa');
  const scrAud = new FakeTrack('audio', 'scr-aud-oa');
  nextDisplayMedia = async () => new FakeMediaStream([scrVid, scrAud]);

  const firstMixGate = deferred();
  let firstMixedTrack = null;
  ctrl.pc._replaceTrackHook = async (sender, track) => {
    if (sender === ctrl.audioSender && track && track.id.startsWith('mixed-') && !firstMixedTrack) {
      firstMixedTrack = track;
      await firstMixGate.promise;
    }
  };

  const sharePromise = ctrl.startScreenShare();
  await flushMicrotasks();

  const mic2 = new FakeTrack('audio', 'mic-2-oa', 'dev-mic-2');
  nextUserMedia = async () => new FakeMediaStream([mic2]);
  const switchPromise = ctrl.switchAudioDevice('dev-mic-2');
  await flushMicrotasks();

  firstMixGate.resolve();
  await Promise.all([sharePromise, switchPromise]);

  assert.equal(ctrl.localAudioTrack, mic2);
  assert.equal(ctrl.screenAudioTrack, scrAud);
  assert.ok(ctrl.screenAudioMixer, 'mixer must be rebuilt with new mic2 + live scrAud');
  assert.notEqual(ctrl.screenAudioMixer.mixedTrack, firstMixedTrack);
  assert.equal(firstMixedTrack.readyState, 'ended', 'first mixer disposed cleanly');
  assert.equal(ctrl.audioSender.track, ctrl.screenAudioMixer.mixedTrack);
  assert.equal(ctrl.screenAudioMixer.micSource.track, mic2);
  assert.equal(mic1.readyState, 'ended');

  // Mute must mute mic2 via the active rebuilt mixer's micGain!
  ctrl.setAudioMuted(true);
  assert.equal(ctrl.screenAudioMixer.micGain.gain.value, 0);

  // Order B: stopScreenShare while switchAudioDevice(mic3) is awaiting mixer replaceTrack
  const mic3 = new FakeTrack('audio', 'mic-3-oa', 'dev-mic-3');
  nextUserMedia = async () => new FakeMediaStream([mic3]);
  const switchGate = deferred();
  ctrl.pc._replaceTrackHook = async (sender, track) => {
    if (sender === ctrl.audioSender && track && track.id.startsWith('mixed-')) {
      await switchGate.promise;
    }
  };
  const switch3Promise = ctrl.switchAudioDevice('dev-mic-3');
  await flushMicrotasks();
  const stopPromise = ctrl.stopScreenShare();
  await flushMicrotasks();

  switchGate.resolve();
  await Promise.all([switch3Promise, stopPromise]);

  assert.equal(ctrl.localAudioTrack, mic3);
  assert.equal(mic2.readyState, 'ended');
  assert.equal(mic3.readyState, 'live');
  assert.equal(ctrl.screenAudioMixer, null);
  assert.equal(ctrl.audioSender.track, mic3, 'teardown must restore NEW mic3, never stopped mic2');
  assert.equal(mic3.enabled, false, 'mute state preserved on restored raw mic3');
  ctrl.dispose();
}

// ---------------------------------------------------------------------------
// Test 4c (#1 / Gemini H1 reverse order): switchAudioDevice replaceTrack pending while
// startScreenShare queues _setupScreenAudioMixer behind it
// ---------------------------------------------------------------------------
{
  const { ctrl, mic1 } = await makeController();
  const mic2 = new FakeTrack('audio', 'mic-2-rev', 'dev-mic-2');
  nextUserMedia = async () => new FakeMediaStream([mic2]);

  const switchGate = deferred();
  ctrl.pc._replaceTrackHook = async (sender, track) => {
    if (sender === ctrl.audioSender && track === mic2) {
      await switchGate.promise;
    }
  };
  const switchPromise = ctrl.switchAudioDevice('dev-mic-2');
  await flushMicrotasks();

  const scrVid = new FakeTrack('video', 'scr-vid-rev');
  const scrAud = new FakeTrack('audio', 'scr-aud-rev');
  nextDisplayMedia = async () => new FakeMediaStream([scrVid, scrAud]);
  const sharePromise = ctrl.startScreenShare();
  await flushMicrotasks();

  switchGate.resolve();
  await Promise.all([switchPromise, sharePromise]);

  assert.equal(ctrl.localAudioTrack, mic2);
  assert.equal(mic1.readyState, 'ended');
  assert.equal(mic2.readyState, 'live');
  assert.equal(ctrl.screenAudioMixer.micSource.track, mic2, 'mixer must feed live mic2, never stopped mic1');
  assert.equal(ctrl.audioSender.track, ctrl.screenAudioMixer.mixedTrack);
  ctrl.dispose();
}

// ---------------------------------------------------------------------------
// Test 5 (#2 / H5): Impolite peer ignores colliding offer (both have-local-offer & makingOffer),
// polite peer rolls back, cleans orphans, and recovers simultaneous dual screen share
// ---------------------------------------------------------------------------
{
  const { ctrl: impolite } = await makeController();
  const { ctrl: polite } = await makeController();

  // Initial audio-only negotiation to reach `stable`.
  const initOffer = await impolite.createOffer(false, true);
  const initAnswer = await polite.handleOfferAndCreateAnswer(initOffer, true);
  await impolite.handleAnswer(initAnswer);
  assert.equal(impolite.pc.signalingState, 'stable');
  assert.equal(polite.pc.signalingState, 'stable');

  // Verify `makingOffer === true` collision check on impolite peer:
  const offerGate = deferred();
  impolite.pc._createOfferHook = () => offerGate.promise;
  const sVidImp = new FakeTrack('video', 'imp-scr');
  nextDisplayMedia = async () => new FakeMediaStream([sVidImp]);
  await impolite.startScreenShare();
  const impOfferPromise = impolite.createOffer(false, false);
  await flushMicrotasks();
  assert.equal(impolite.makingOffer, true);

  const sVidPol = new FakeTrack('video', 'pol-scr');
  nextDisplayMedia = async () => new FakeMediaStream([sVidPol]);
  await polite.startScreenShare();
  const polOffer = await polite.createOffer(false, false);
  assert.equal(polite.pc.signalingState, 'have-local-offer');

  // Colliding offer arriving while impolite peer has `makingOffer === true` is ignored!
  const remoteCallsBefore = impolite.pc._setRemoteCalls;
  const ignoredWhileMaking = await impolite.handleOfferAndCreateAnswer(polOffer, false);
  assert.equal(ignoredWhileMaking, '', 'impolite peer must return empty sentinel during makingOffer');
  assert.equal(impolite.ignoreOffer, true);
  assert.equal(impolite.pc._setRemoteCalls, remoteCallsBefore);

  offerGate.resolve();
  impolite.pc._createOfferHook = null;
  const impOffer = await impOfferPromise;
  assert.equal(impolite.makingOffer, false);
  assert.equal(impolite.pc.signalingState, 'have-local-offer');

  // Colliding offer arriving while impolite peer is in `have-local-offer` is ALSO ignored!
  const ignoredInHaveLocalOffer = await impolite.handleOfferAndCreateAnswer(polOffer, false);
  assert.equal(ignoredInHaveLocalOffer, '', 'impolite peer must ignore offer in have-local-offer');
  assert.equal(impolite.pc.signalingState, 'have-local-offer');
  assert.equal(impolite.pc._setRemoteCalls, remoteCallsBefore);

  // Candidates for the ignored offer must suppress addIceCandidate errors per Perfect Negotiation.
  impolite.pc._rejectIce = true;
  await impolite.addIceCandidate('candidate:stale', '0', 0);
  impolite.pc._rejectIce = false;

  // Polite peer receives impolite's offer in `have-local-offer`: rolls back, accepts, answers!
  const polAnswer = await polite.handleOfferAndCreateAnswer(impOffer, true);
  assert.ok(polAnswer.length > 0, 'polite peer must answer after rollback');
  assert.equal(polite.pc._rollbackCalls, 1);
  assert.equal(polite.pc.signalingState, 'stable');

  // Impolite peer applies polite's answer -> resets `ignoreOffer` and reaches `stable`!
  await impolite.handleAnswer(polAnswer);
  assert.equal(impolite.ignoreOffer, false);
  assert.equal(impolite.pc.signalingState, 'stable');

  // Polite peer recovers its rolled-back screen share and renegotiates cleanly!
  const needsFollowup = await polite.recoverRolledBackVideo();
  assert.equal(needsFollowup, true, 'polite peer must detect rolled-back screen track');
  const polOffer2 = await polite.createOffer(false, false);
  const impAnswer2 = await impolite.handleOfferAndCreateAnswer(polOffer2, false);
  assert.ok(impAnswer2.length > 0, 'impolite peer accepts follow-up offer once stable');
  await polite.handleAnswer(impAnswer2);
  assert.equal(impolite.pc.signalingState, 'stable');
  assert.equal(polite.pc.signalingState, 'stable');
  assert.equal(impolite.screenSender.track, sVidImp);
  assert.equal(polite.screenSender.track, sVidPol);

  impolite.dispose();
  polite.dispose();
}

// ---------------------------------------------------------------------------
// Test 6 (#5 / M4): rollbackLocalOffer returns have-local-offer -> stable & cleans orphans
// ---------------------------------------------------------------------------
{
  const { ctrl } = await makeController();
  const sVid = new FakeTrack('video', 'scr-rollback');
  nextDisplayMedia = async () => new FakeMediaStream([sVid]);
  await ctrl.startScreenShare();

  await ctrl.createOffer(false, false);
  assert.equal(ctrl.pc.signalingState, 'have-local-offer');

  await ctrl.rollbackLocalOffer();
  assert.equal(ctrl.pc.signalingState, 'stable', 'rollbackLocalOffer must restore stable state');
  assert.equal(ctrl.ignoreOffer, false);
  const liveOrphans = ctrl.pc
    .getTransceivers()
    .filter((t) => t._kind === 'video' && !t.stopped && (t.mid === null || t.mid === undefined));
  assert.equal(liveOrphans.length, 0, 'unassociated video transceivers must be cleaned up');

  // Subsequent createOffer succeeds cleanly now that signalingState is stable again.
  const nextSdp = await ctrl.createOffer(false, false);
  assert.ok(nextSdp.length > 0);
  ctrl.dispose();
}

console.log('ALL_BRIDGE_JS_TESTS_PASSED');
"#;

        let mut child = Command::new("node")
            .args(["--input-type=module", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("node must be available to run bridge.rs JS harness tests");
        {
            let stdin = child.stdin.as_mut().expect("child stdin");
            stdin
                .write_all(inline_js.as_bytes())
                .expect("write inline_js to node");
            stdin.write_all(b"\n").expect("write newline to node");
            stdin
                .write_all(harness.as_bytes())
                .expect("write harness to node");
        }
        let output = child.wait_with_output().expect("wait for node harness");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains("ALL_BRIDGE_JS_TESTS_PASSED"),
            "bridge.rs Node.js harness failed (status {:?})\nstdout:\n{}\nstderr:\n{}",
            output.status,
            stdout,
            stderr
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn js_call_controller_mediasession_and_pip_cross_platform_harness() {
        use std::io::Write;
        use std::process::{Command, Stdio};

        const SRC: &str = include_str!("bridge.rs");
        const START_MARKER: &str = concat!("#[wasm_bindgen(", "inline_js = r#\"\n");
        const END_MARKER: &str = concat!("\n\"#", ")]");

        let start = SRC
            .find(START_MARKER)
            .expect("bridge.rs must contain inline_js start marker")
            + START_MARKER.len();
        let rest = &SRC[start..];
        let end = rest
            .find(END_MARKER)
            .expect("bridge.rs must contain inline_js end marker");
        let inline_js = &rest[..end];

        let harness = r#"
import assert from 'node:assert/strict';

async function flushMicrotasks(rounds = 8) {
  for (let i = 0; i < rounds; i += 1) {
    await Promise.resolve();
  }
}

class FakeTrack {
  constructor(kind, id) {
    this.kind = kind;
    this.id = id;
    this.label = id;
    this.enabled = true;
    this.readyState = 'live';
    this.onended = null;
    this.onmute = null;
    this.onunmute = null;
  }
  getSettings() {
    return { deviceId: `dev-${this.id}` };
  }
  stop() {
    this.readyState = 'ended';
  }
}

class FakeMediaStream {
  constructor(tracks = []) {
    this._tracks = [...tracks];
  }
  getTracks() {
    return [...this._tracks];
  }
  getAudioTracks() {
    return this._tracks.filter((t) => t.kind === 'audio');
  }
  getVideoTracks() {
    return this._tracks.filter((t) => t.kind === 'video');
  }
  getTrackById(id) {
    return this._tracks.find((t) => t.id === id) || null;
  }
  addTrack(track) {
    if (!this._tracks.includes(track)) {
      this._tracks.push(track);
    }
  }
  removeTrack(track) {
    this._tracks = this._tracks.filter((t) => t !== track);
  }
}

class FakeAudioContext {
  constructor() {
    this.state = 'running';
    this.sampleRate = 48000;
    this.currentTime = 0;
    this.destination = {};
  }
  resume() {
    return Promise.resolve();
  }
  createBuffer() {
    return {};
  }
  createBufferSource() {
    return { buffer: null, connect() {}, start() {} };
  }
  createAnalyser() {
    return { fftSize: 256, getFloatTimeDomainData() {} };
  }
  createMediaStreamSource() {
    return { connect() {}, disconnect() {} };
  }
}

class FakeWorker {
  constructor() {
    this.onmessage = null;
    this.onerror = null;
    this.onmessageerror = null;
  }
  postMessage() {}
  terminate() {}
}

class FakeRTCRtpScriptTransform {
  constructor(worker, options) {
    this.worker = worker;
    this.options = options;
  }
}

class FakeSender {
  constructor(track, kind) {
    this.track = track || null;
    this._kind = kind || track?.kind || 'audio';
    this.transform = null;
  }
  async replaceTrack(next) {
    this.track = next;
  }
  getParameters() {
    return { codecs: [] };
  }
}

class FakeReceiver {
  constructor(kind) {
    this.track = new FakeTrack(kind, `remote-${kind}`);
    this.transform = null;
  }
  getParameters() {
    return { codecs: [] };
  }
}

class FakeTransceiver {
  constructor(kind, sender, direction = 'sendrecv') {
    this.mid = null;
    this.direction = direction;
    this.currentDirection = direction;
    this.stopped = false;
    this.sender = sender;
    this.receiver = new FakeReceiver(kind);
    this._kind = kind;
  }
  stop() {
    this.stopped = true;
  }
}

class FakeRTCPeerConnection {
  constructor() {
    this.signalingState = 'stable';
    this.iceConnectionState = 'connected';
    this.connectionState = 'connected';
    this.localDescription = null;
    this.remoteDescription = null;
    this._transceivers = [];
  }
  getTransceivers() {
    return this._transceivers;
  }
  addTrack(track) {
    const sender = new FakeSender(track, track.kind);
    this._transceivers.push(new FakeTransceiver(track.kind, sender, 'sendrecv'));
    return sender;
  }
  addTransceiver(trackOrKind, init = {}) {
    const isTrack = typeof trackOrKind !== 'string';
    const kind = isTrack ? trackOrKind.kind : trackOrKind;
    const track = isTrack ? trackOrKind : null;
    const sender = new FakeSender(track, kind);
    const t = new FakeTransceiver(kind, sender, init.direction || 'sendrecv');
    this._transceivers.push(t);
    return t;
  }
  removeTrack(sender) {
    sender.track = null;
  }
  close() {
    this.signalingState = 'closed';
  }
}

FakeSender.prototype.transform = null;
FakeReceiver.prototype.transform = null;
globalThis.MediaStream = FakeMediaStream;
globalThis.AudioContext = FakeAudioContext;
globalThis.Worker = FakeWorker;
globalThis.RTCPeerConnection = FakeRTCPeerConnection;
globalThis.RTCRtpSender = FakeSender;
globalThis.RTCRtpReceiver = FakeReceiver;
globalThis.RTCRtpScriptTransform = FakeRTCRtpScriptTransform;
if (!globalThis.crypto || !globalThis.crypto.subtle) {
  Object.defineProperty(globalThis, 'crypto', {
    configurable: true,
    value: { subtle: {} },
  });
}

class FakeEventTarget {
  constructor() {
    this._listeners = new Map();
  }
  addEventListener(type, fn) {
    if (!this._listeners.has(type)) {
      this._listeners.set(type, new Set());
    }
    this._listeners.get(type).add(fn);
  }
  removeEventListener(type, fn) {
    this._listeners.get(type)?.delete(fn);
  }
  dispatch(type) {
    const set = this._listeners.get(type);
    if (!set) return;
    for (const fn of [...set]) {
      fn({ type, target: this });
    }
  }
  listenerCount(type) {
    return this._listeners.get(type)?.size || 0;
  }
}

class FakeVideoElement extends FakeEventTarget {
  constructor(id, opts = {}) {
    super();
    this.id = id;
    this.hidden = Boolean(opts.hidden);
    this.isConnected = opts.isConnected ?? true;
    this.disablePictureInPicture = Boolean(opts.disablePictureInPicture);
    this.srcObject = opts.srcObject || null;
    this.readyState = opts.readyState ?? 2;
    this.videoWidth = opts.videoWidth ?? 640;
    this.playsInline = false;
    this.muted = true;
    this.paused = false;
    this._playCalls = 0;
    this._parentHidden = Boolean(opts.parentHidden);
    this._requestPipError = null;
    this._requestPipGate = null;
    this._requestPipCalls = 0;
    this.webkitPresentationMode = 'inline';
    this._webkitModeCalls = [];
    this._webkitSupported = opts.webkitSupported ?? false;
    this._webkitSilentRefuse = Boolean(opts.webkitSilentRefuse);
    if (opts.hasStandardPip) {
      this.requestPictureInPicture = async () => {
        this._requestPipCalls += 1;
        if (this._requestPipGate) {
          const gate = this._requestPipGate;
          this._requestPipGate = null;
          await gate;
        }
        if (this._requestPipError) {
          throw this._requestPipError;
        }
        globalThis.document.pictureInPictureElement = this;
        this.dispatch('enterpictureinpicture');
        return { width: 320, height: 180 };
      };
    }
    if (opts.hasWebkitPip) {
      this.webkitSupportsPresentationMode = (mode) =>
        mode === 'picture-in-picture' ? Boolean(this._webkitSupported) : true;
      this.webkitSetPresentationMode = (mode) => {
        this._webkitModeCalls.push(mode);
        if (this._webkitSilentRefuse && mode === 'picture-in-picture') {
          return;
        }
        this.webkitPresentationMode = mode;
        this.dispatch('webkitpresentationmodechanged');
      };
    }
  }
  closest(selector) {
    if (selector === '[hidden]' && (this.hidden || this._parentHidden)) {
      return this;
    }
    return null;
  }
  play() {
    this._playCalls += 1;
    this.paused = false;
    return Promise.resolve();
  }
}

class FakeDocument extends FakeEventTarget {
  constructor(opts = {}) {
    super();
    this.pictureInPictureEnabled = Boolean(opts.pictureInPictureEnabled);
    this.pictureInPictureElement = null;
    this.visibilityState = 'visible';
    this._elements = new Map();
    this._exitPipCalls = 0;
    this._probeFactory = opts.probeFactory || null;
    if (opts.hasExitPip !== false) {
      this.exitPictureInPicture = async () => {
        this._exitPipCalls += 1;
        const prev = this.pictureInPictureElement;
        this.pictureInPictureElement = null;
        if (prev) {
          prev.dispatch('leavepictureinpicture');
        }
      };
    }
  }
  register(el) {
    el.isConnected = true;
    this._elements.set(el.id, el);
  }
  unregister(id) {
    const el = this._elements.get(id);
    if (el) {
      el.isConnected = false;
      this._elements.delete(id);
    }
  }
  getElementById(id) {
    return this._elements.get(id) || null;
  }
  createElement(tag) {
    if (tag === 'video' && this._probeFactory) {
      return this._probeFactory();
    }
    return new FakeVideoElement('probe');
  }
  setVisibility(state) {
    this.visibilityState = state;
    this.dispatch('visibilitychange');
  }
}

let nextUserMedia = null;
function installProfile({
  documentObj,
  mediaSessionObj,
  mediaMetadataCtor,
  htmlVideoProto,
}) {
  globalThis.document = documentObj;
  globalThis.MediaMetadata = mediaMetadataCtor;
  globalThis.HTMLVideoElement = htmlVideoProto ? { prototype: htmlVideoProto } : undefined;
  Object.defineProperty(globalThis, 'navigator', {
    configurable: true,
    value: {
      mediaSession: mediaSessionObj,
      mediaDevices: {
        getUserMedia: async (constraints) => {
          if (nextUserMedia) {
            return await nextUserMedia(constraints);
          }
          const tracks = [];
          if (constraints?.audio) tracks.push(new FakeTrack('audio', 'mic-default'));
          if (constraints?.video) tracks.push(new FakeTrack('video', 'cam-default'));
          return new FakeMediaStream(tracks);
        },
        enumerateDevices: async () => [],
      },
    },
  });
}

// ===========================================================================
// Profile 1: Chrome / Edge Desktop
// ===========================================================================
{
  const handlers = new Map();
  const micActiveLog = [];
  const camActiveLog = [];
  const ms = {
    metadata: null,
    playbackState: 'none',
    setActionHandler(action, fn) {
      handlers.set(action, fn);
    },
    setMicrophoneActive(active) {
      micActiveLog.push(Boolean(active));
    },
    setCameraActive(active) {
      camActiveLog.push(Boolean(active));
    },
  };
  class FakeMediaMetadata {
    constructor(init) {
      this.title = init.title;
      this.artist = init.artist;
    }
  }

  const doc = new FakeDocument({ pictureInPictureEnabled: true });
  const remoteVideoTrack = new FakeTrack('video', 'rem-cam-1');
  const remoteAudioTrack = new FakeTrack('audio', 'rem-aud-1');
  const remoteVideoEl = new FakeVideoElement('call-remote-video', {
    hasStandardPip: true,
    srcObject: new FakeMediaStream([remoteVideoTrack]),
    readyState: 2,
  });
  const miniVideoEl = new FakeVideoElement('call-mini-video', {
    hasStandardPip: true,
    srcObject: new FakeMediaStream([new FakeTrack('video', 'mini-cam-1')]),
    readyState: 2,
  });
  const remoteAudioEl = new FakeVideoElement('call-remote-audio');
  doc.register(remoteVideoEl);
  doc.register(miniVideoEl);
  doc.register(remoteAudioEl);

  installProfile({
    documentObj: doc,
    mediaSessionObj: ms,
    mediaMetadataCtor: FakeMediaMetadata,
    htmlVideoProto: {},
  });

  assert.equal(js_is_pip_supported(), true, 'Chrome desktop supports standard PiP');

  const actionsReceived = [];
  const pipChanges = [];
  const ctrl = new JsCallController('/worker.js', '[]', false, {
    onMediaSessionAction: (action) => actionsReceived.push(action),
    onPipStateChanged: (active) => pipChanges.push(active),
  });
  await ctrl.startLocalMedia(true, true, null, null, null);
  ctrl.remoteStream.addTrack(remoteAudioTrack);
  ctrl.remoteCameraTrack = remoteVideoTrack;
  ctrl.remoteCameraStream = remoteVideoEl.srcObject;
  ctrl.attachMediaStreams('call-remote-video', null, null, null, 'call-remote-audio');

  // Privacy-safe metadata and playbackState.
  assert.ok(ms.metadata instanceof FakeMediaMetadata);
  assert.equal(ms.metadata.title, 'ratchetx2 · Encrypted call');
  assert.equal(ms.metadata.artist, 'Pure-PQC E2EE');
  assert.equal(ms.playbackState, 'playing');

  // All 6 MediaSession handlers registered (including L4 play/pause guards).
  for (const action of [
    'play',
    'pause',
    'togglemicrophone',
    'togglecamera',
    'hangup',
    'enterpictureinpicture',
  ]) {
    assert.equal(typeof handlers.get(action), 'function', `Chrome registers ${action}`);
  }
  assert.equal(micActiveLog.at(-1), true, 'initial mic active');
  assert.equal(camActiveLog.at(-1), true, 'initial camera active');

  // L4: `play` resumes paused remote audio via `resumeMedia()`; `pause` is a no-op that never
  // pauses `#call-remote-audio` or mutates playbackState.
  remoteAudioEl.paused = true;
  const playCallsBefore = remoteAudioEl._playCalls;
  handlers.get('play')();
  assert.ok(remoteAudioEl._playCalls > playCallsBefore, 'MediaSession play invokes resumeMedia()');
  assert.equal(remoteAudioEl.paused, false);
  handlers.get('pause')();
  assert.equal(remoteAudioEl.paused, false, 'MediaSession pause must not pause live call audio');
  assert.equal(ms.playbackState, 'playing');
  assert.deepEqual(actionsReceived, [], 'play/pause do not emit call action callbacks');

  // Action handlers forward to Rust callback.
  handlers.get('togglemicrophone')();
  handlers.get('togglecamera')();
  handlers.get('hangup')();
  assert.deepEqual(actionsReceived, ['togglemicrophone', 'togglecamera', 'hangup']);

  // Mute/unmute and camera toggles keep MediaSession indicators synced.
  ctrl.setAudioMuted(true);
  assert.equal(micActiveLog.at(-1), false);
  ctrl.setAudioMuted(false);
  assert.equal(micActiveLog.at(-1), true);
  await ctrl.setVideoEnabled(false);
  assert.equal(camActiveLog.at(-1), false);
  await ctrl.setVideoEnabled(true);
  assert.equal(camActiveLog.at(-1), true);
  ctrl.syncMediaSessionState(true, false);
  assert.equal(micActiveLog.at(-1), false);
  assert.equal(camActiveLog.at(-1), false);
  ctrl.syncMediaSessionState(false, true);
  assert.equal(micActiveLog.at(-1), true);
  assert.equal(camActiveLog.at(-1), true);

  // Auto-PiP picks `#call-remote-video` while tab is hidden, and `visibilitychange -> visible` auto-exits it.
  doc.setVisibility('hidden');
  handlers.get('enterpictureinpicture')();
  await flushMicrotasks();
  assert.equal(doc.pictureInPictureElement, remoteVideoEl);
  assert.equal(ctrl.autoEnteredPip, true);
  assert.equal(pipChanges.at(-1), true);

  doc.setVisibility('visible');
  await flushMicrotasks();
  assert.equal(doc.pictureInPictureElement, null, 'visibilitychange -> visible auto-exits auto-PiP');
  assert.equal(ctrl.autoEnteredPip, false);
  assert.equal(pipChanges.at(-1), false);

  // Auto-PiP falls back to `#call-mini-video` when `#call-remote-video` is hidden.
  remoteVideoEl.hidden = true;
  doc.setVisibility('hidden');
  handlers.get('enterpictureinpicture')();
  await flushMicrotasks();
  assert.equal(doc.pictureInPictureElement, miniVideoEl, 'auto-PiP falls back to #call-mini-video');
  assert.equal(ctrl.autoEnteredPip, true);
  assert.equal(pipChanges.at(-1), true);

  // Closing OS PiP window via native `leavepictureinpicture` clears `pipActive` & `autoEnteredPip`.
  doc.pictureInPictureElement = null;
  miniVideoEl.dispatch('leavepictureinpicture');
  assert.equal(ctrl.autoEnteredPip, false);
  assert.equal(pipChanges.at(-1), false);

  // L1: Tab returns to `visible` while `requestPictureInPicture()` is still pending ->
  // auto-PiP immediately exits upon resolution and never stays open over a visible tab.
  remoteVideoEl.hidden = false;
  doc.setVisibility('hidden');
  let releaseAutoGate;
  remoteVideoEl._requestPipGate = new Promise((resolve) => {
    releaseAutoGate = resolve;
  });
  const exitCallsBeforeL1 = doc._exitPipCalls;
  const pendingAuto = ctrl._enterAutoPictureInPicture();
  // User returns to the tab before `requestPictureInPicture()` resolves.
  doc.setVisibility('visible');
  releaseAutoGate();
  await pendingAuto;
  await flushMicrotasks();
  assert.equal(doc.pictureInPictureElement, null, 'L1: auto-PiP racing visible tab exits immediately');
  assert.ok(doc._exitPipCalls > exitCallsBeforeL1, 'L1: exitPictureInPicture invoked');
  assert.equal(ctrl.autoEnteredPip, false);
  assert.equal(ctrl.pipActive, false);

  // L2: Manual PiP request pending while tab is hidden blocks concurrent auto-PiP so manual PiP
  // is never misclassified as auto-entered.
  let releaseManualGate;
  remoteVideoEl._requestPipGate = new Promise((resolve) => {
    releaseManualGate = resolve;
  });
  const callsBeforeL2 = remoteVideoEl._requestPipCalls;
  const pendingManual = ctrl.togglePictureInPicture('call-remote-video');
  assert.equal(ctrl.pipRequestPending, true, 'L2: pipRequestPending set during manual toggle');
  assert.equal(remoteVideoEl._requestPipCalls, callsBeforeL2 + 1);
  doc.setVisibility('hidden');
  await ctrl._enterAutoPictureInPicture();
  assert.equal(
    remoteVideoEl._requestPipCalls,
    callsBeforeL2 + 1,
    'L2: auto-PiP skips while manual pipRequestPending is true',
  );
  releaseManualGate();
  assert.equal(await pendingManual, true);
  assert.equal(ctrl.pipRequestPending, false);
  assert.equal(ctrl.autoEnteredPip, false);
  assert.equal(ctrl.pipActive, true);
  assert.equal(doc.pictureInPictureElement, remoteVideoEl);
  doc.setVisibility('visible');
  await flushMicrotasks();
  assert.equal(
    doc.pictureInPictureElement,
    remoteVideoEl,
    'L2: manual PiP stays open after visibilitychange -> visible',
  );
  assert.equal(await ctrl.togglePictureInPicture('call-remote-video'), false);
  assert.equal(doc.pictureInPictureElement, null);

  // Auto-PiP swallows `NotAllowedError` cleanly without unhandled rejection.
  doc.setVisibility('hidden');
  remoteVideoEl._requestPipError = Object.assign(new Error('denied'), { name: 'NotAllowedError' });
  await ctrl._enterAutoPictureInPicture();
  assert.equal(doc.pictureInPictureElement, null);
  assert.equal(ctrl.autoEnteredPip, false);
  assert.equal(ctrl.pipActive, false);
  remoteVideoEl._requestPipError = null;

  // Audio-only / no metadata (`readyState === 0`) skips auto-PiP cleanly.
  remoteVideoEl.readyState = 0;
  miniVideoEl.hidden = true;
  await ctrl._enterAutoPictureInPicture();
  assert.equal(doc.pictureInPictureElement, null);
  remoteVideoEl.readyState = 2;
  miniVideoEl.hidden = false;
  doc.setVisibility('visible');

  // Manual PiP toggle sets `autoEnteredPip = false` and NEVER auto-exits on `visibilitychange -> visible`!
  const enteredManual = await ctrl.togglePictureInPicture('call-remote-video');
  assert.equal(enteredManual, true);
  assert.equal(ctrl.autoEnteredPip, false);
  assert.equal(doc.pictureInPictureElement, remoteVideoEl);
  assert.equal(pipChanges.at(-1), true);

  // Triggering `enterpictureinpicture` while already in manual PiP is a no-op (keeps `autoEnteredPip = false`).
  doc.setVisibility('hidden');
  await ctrl._enterAutoPictureInPicture();
  assert.equal(ctrl.autoEnteredPip, false);

  doc.setVisibility('visible');
  await flushMicrotasks();
  assert.equal(
    doc.pictureInPictureElement,
    remoteVideoEl,
    'manual PiP MUST stay open across visibilitychange -> visible',
  );
  assert.equal(ctrl.pipActive, true);

  // M1-a: Minimizing via `exitPipIfDetached('call-remote-video')` exits PiP before unmount so
  // minimized view never holds a frozen detached PiP window or blocks Auto-PiP to `#call-mini-video`.
  ctrl.exitPipIfDetached('call-remote-video');
  await flushMicrotasks();
  assert.equal(doc.pictureInPictureElement, null, 'M1-a: minimize exits PiP on unmounting element');
  assert.equal(ctrl.pipActive, false);
  assert.equal(pipChanges.at(-1), false);

  doc.unregister('call-remote-video');
  doc.setVisibility('hidden');
  await ctrl._enterAutoPictureInPicture();
  assert.equal(
    doc.pictureInPictureElement,
    miniVideoEl,
    'M1-a: Auto-PiP to #call-mini-video works cleanly after minimize exited #call-remote-video PiP',
  );
  doc.setVisibility('visible');
  await flushMicrotasks();
  assert.equal(doc.pictureInPictureElement, null);

  // M1-b: `attachMediaStreams` exits PiP when `pipVideoEl` is detached or no longer in `activeIds`.
  doc.register(remoteVideoEl);
  ctrl.attachMediaStreams('call-remote-video', null, null, null, 'call-remote-audio');
  assert.equal(await ctrl.togglePictureInPicture('call-remote-video'), true);
  assert.equal(doc.pictureInPictureElement, remoteVideoEl);
  doc.unregister('call-remote-video');
  ctrl.attachMediaStreams('call-mini-video', null, null, null, 'call-remote-audio');
  await flushMicrotasks();
  assert.equal(
    doc.pictureInPictureElement,
    null,
    'M1-b: attachMediaStreams exits PiP on detached/unused element',
  );
  assert.equal(ctrl.pipActive, false);

  // M1-c: Even if an old detached call element survived in PiP across unmount/remount, clicking
  // `togglePictureInPicture('call-remote-video')` on the new element ALWAYS exits instead of re-entering!
  doc.register(remoteVideoEl);
  ctrl.attachMediaStreams('call-remote-video', null, null, null, 'call-remote-audio');
  assert.equal(await ctrl.togglePictureInPicture('call-remote-video'), true);
  assert.equal(doc.pictureInPictureElement, remoteVideoEl);
  remoteVideoEl.isConnected = false;
  const remountedRemoteVideoEl = new FakeVideoElement('call-remote-video', {
    hasStandardPip: true,
    srcObject: new FakeMediaStream([remoteVideoTrack]),
    readyState: 2,
  });
  doc.register(remountedRemoteVideoEl);
  const exitedDetached = await ctrl.togglePictureInPicture('call-remote-video');
  assert.equal(exitedDetached, false, 'M1-c: toggle exits detached call PiP instead of re-entering');
  assert.equal(doc.pictureInPictureElement, null);
  assert.equal(remountedRemoteVideoEl._requestPipCalls, 0);
  assert.equal(ctrl.pipActive, false);

  // Also exiting when another call element (`#call-mini-video`) is in PiP exits cleanly.
  assert.equal(await ctrl.togglePictureInPicture('call-mini-video'), true);
  assert.equal(doc.pictureInPictureElement, miniVideoEl);
  assert.equal(
    await ctrl.togglePictureInPicture('call-remote-video'),
    false,
    'M1-c: toggle exits any active call video element in PiP',
  );
  assert.equal(doc.pictureInPictureElement, null);
  assert.equal(remountedRemoteVideoEl._requestPipCalls, 0);
  doc.register(remoteVideoEl);

  // Draining Call 1's delayed `dispose()` MUST NEVER wipe Call 2's MediaSession or PiP!
  // Scenario A: Call 1 stops media (enters draining_bridges), Call 2 starts immediately, Call 1 disposes 300 ms later.
  ctrl.stopMediaAndKeys();
  assert.equal(ms.metadata, null);
  assert.equal(ms.playbackState, 'none');
  for (const action of [
    'play',
    'pause',
    'togglemicrophone',
    'togglecamera',
    'hangup',
    'enterpictureinpicture',
  ]) {
    assert.equal(handlers.get(action), null, `Call 1 teardown cleared ${action}`);
  }
  assert.equal(micActiveLog.at(-1), false);
  assert.equal(camActiveLog.at(-1), false);
  assert.equal(doc.listenerCount('visibilitychange'), 0, 'visibilitychange listener cleaned up');

  const call2Actions = [];
  const ctrl2 = new JsCallController('/worker.js', '[]', false, {
    onMediaSessionAction: (a) => call2Actions.push(a),
  });
  await ctrl2.startLocalMedia(true, true, null, null, null);
  await ctrl2.togglePictureInPicture('call-remote-video');
  assert.equal(doc.pictureInPictureElement, remoteVideoEl);
  assert.equal(ms.playbackState, 'playing');

  // Delayed Call 1 dispose while Call 2 is active.
  ctrl.dispose();
  assert.equal(ms.playbackState, 'playing', 'Call 1 delayed dispose must not wipe Call 2 playbackState');
  assert.equal(ms.metadata?.title, 'ratchetx2 · Encrypted call');
  assert.equal(typeof handlers.get('togglemicrophone'), 'function');
  assert.equal(typeof handlers.get('pause'), 'function');
  assert.equal(doc.pictureInPictureElement, remoteVideoEl, 'Call 1 delayed dispose must not exit Call 2 PiP');
  handlers.get('togglemicrophone')();
  assert.deepEqual(call2Actions, ['togglemicrophone']);

  // Scenario B: Call 3 takes over BEFORE Call 2 disposes -> Call 2's `dispose()` must NOT wipe Call 3!
  const call3Actions = [];
  const ctrl3 = new JsCallController('/worker.js', '[]', false, {
    onMediaSessionAction: (a) => call3Actions.push(a),
  });
  await ctrl3.startLocalMedia(true, false, null, null, null);
  ctrl2.dispose();
  assert.equal(ms.playbackState, 'playing', 'superseded Call 2 dispose must not wipe Call 3');
  assert.equal(typeof handlers.get('hangup'), 'function');
  handlers.get('hangup')();
  assert.deepEqual(call3Actions, ['hangup']);

  ctrl3.dispose();
  assert.equal(ms.metadata, null);
  assert.equal(ms.playbackState, 'none');
  assert.equal(doc.listenerCount('visibilitychange'), 0);
}

// ===========================================================================
// Profile 2: Safari (macOS / iOS) — WebRTC MediaSession actions throw TypeError
// while play/pause succeed; webkitSetPresentationMode PiP supported
// ===========================================================================
{
  const attemptedActions = [];
  const safariHandlers = new Map();
  const ms = {
    metadata: null,
    playbackState: 'none',
    setActionHandler(action, fn) {
      attemptedActions.push([action, fn !== null]);
      if (action === 'play' || action === 'pause') {
        safariHandlers.set(action, fn);
        return;
      }
      throw new TypeError(`Unsupported MediaSessionAction: ${action}`);
    },
    // Safari omits setMicrophoneActive / setCameraActive.
  };
  class FakeMediaMetadata {
    constructor(init) {
      this.title = init.title;
      this.artist = init.artist;
    }
  }

  const doc = new FakeDocument({
    pictureInPictureEnabled: false,
    hasExitPip: false,
    probeFactory: () => new FakeVideoElement('probe', { hasWebkitPip: true, webkitSupported: true }),
  });
  const safariVideo = new FakeVideoElement('call-remote-video', {
    hasWebkitPip: true,
    webkitSupported: true,
    srcObject: new FakeMediaStream([new FakeTrack('video', 'safari-vid')]),
    readyState: 2,
  });
  doc.register(safariVideo);

  installProfile({
    documentObj: doc,
    mediaSessionObj: ms,
    mediaMetadataCtor: FakeMediaMetadata,
    htmlVideoProto: { webkitSetPresentationMode() {} },
  });

  assert.equal(js_is_pip_supported(), true, 'Safari with webkitSupportsPresentationMode=true supports PiP');

  const safariPipChanges = [];
  const ctrl = new JsCallController('/worker.js', '[]', false, {
    onPipStateChanged: (active) => safariPipChanges.push(active),
  });
  // Must NOT throw even though all 4 WebRTC setActionHandler calls throw TypeError!
  await ctrl.startLocalMedia(true, true, null, null, null);
  assert.equal(attemptedActions.length, 6, 'all 6 MediaSession actions attempted individually');
  assert.equal(typeof safariHandlers.get('play'), 'function', 'Safari registers play');
  assert.equal(typeof safariHandlers.get('pause'), 'function', 'Safari registers pause');
  assert.equal(ms.metadata?.title, 'ratchetx2 · Encrypted call');
  assert.equal(ms.playbackState, 'playing');

  // Mute/camera toggle must not throw without setMicrophoneActive/setCameraActive.
  ctrl.setAudioMuted(true);
  await ctrl.setVideoEnabled(false);

  // L3: Safari silent refusal MUST leave `pipActive === false` until `webkitpresentationmodechanged`!
  safariVideo._webkitSilentRefuse = true;
  assert.equal(
    await ctrl.togglePictureInPicture('call-remote-video'),
    false,
    'L3: Safari silent refusal returns false (non-optimistic)',
  );
  assert.equal(ctrl.pipActive, false);
  assert.deepEqual(safariPipChanges, [], 'L3: no optimistic onPipStateChanged(true) on silent refusal');

  doc.setVisibility('hidden');
  await ctrl._enterAutoPictureInPicture();
  assert.equal(ctrl.pipActive, false, 'L3: auto-PiP silent refusal leaves pipActive false');
  assert.equal(ctrl.autoEnteredPip, false, 'L3: autoEnteredPip stays false until event confirms');
  assert.deepEqual(safariPipChanges, []);

  // Once Safari fires `webkitpresentationmodechanged` with `'picture-in-picture'`, state updates
  // and `pendingAutoPip` is promoted to `autoEnteredPip`.
  safariVideo.webkitPresentationMode = 'picture-in-picture';
  safariVideo.dispatch('webkitpresentationmodechanged');
  assert.equal(ctrl.pipActive, true);
  assert.equal(ctrl.autoEnteredPip, true);
  assert.equal(ctrl.pendingAutoPip, false);
  assert.equal(safariPipChanges.at(-1), true);
  doc.setVisibility('visible');
  assert.equal(safariVideo.webkitPresentationMode, 'inline');
  assert.equal(ctrl.autoEnteredPip, false);
  assert.equal(safariPipChanges.at(-1), false);
  safariVideo._webkitSilentRefuse = false;

  // Manual Safari PiP toggle uses webkitSetPresentationMode & tracks webkitpresentationmodechanged.
  assert.equal(await ctrl.togglePictureInPicture('call-remote-video'), true);
  assert.equal(safariVideo.webkitPresentationMode, 'picture-in-picture');
  assert.equal(safariPipChanges.at(-1), true);
  assert.equal(ctrl.autoEnteredPip, false);

  // Manual Safari PiP stays open on visibilitychange -> visible.
  doc.setVisibility('visible');
  assert.equal(safariVideo.webkitPresentationMode, 'picture-in-picture');

  // M1 on Safari: remounting `#call-remote-video` while old element is in webkit PiP exits cleanly.
  safariVideo.isConnected = false;
  const safariRemounted = new FakeVideoElement('call-remote-video', {
    hasWebkitPip: true,
    webkitSupported: true,
    srcObject: safariVideo.srcObject,
    readyState: 2,
  });
  doc.register(safariRemounted);
  assert.equal(
    await ctrl.togglePictureInPicture('call-remote-video'),
    false,
    'M1 Safari: toggle exits old webkit PiP instead of re-entering',
  );
  assert.equal(safariVideo.webkitPresentationMode, 'inline');
  assert.equal(safariRemounted._webkitModeCalls.length, 0);
  assert.equal(safariPipChanges.at(-1), false);
  doc.register(safariVideo);

  // OS Safari PiP close fires webkitpresentationmodechanged -> updates pip_active to false!
  assert.equal(await ctrl.togglePictureInPicture('call-remote-video'), true);
  safariVideo.webkitPresentationMode = 'inline';
  safariVideo.dispatch('webkitpresentationmodechanged');
  assert.equal(safariPipChanges.at(-1), false);

  // Auto-PiP on Safari enters via webkitSetPresentationMode while hidden and auto-exits on visible.
  doc.setVisibility('hidden');
  await ctrl._enterAutoPictureInPicture();
  assert.equal(safariVideo.webkitPresentationMode, 'picture-in-picture');
  assert.equal(ctrl.autoEnteredPip, true);
  assert.equal(safariPipChanges.at(-1), true);
  doc.setVisibility('visible');
  assert.equal(safariVideo.webkitPresentationMode, 'inline');
  assert.equal(ctrl.autoEnteredPip, false);
  assert.equal(safariPipChanges.at(-1), false);

  ctrl.dispose();
  assert.equal(safariHandlers.get('play'), null, 'Safari dispose clears play');
  assert.equal(safariHandlers.get('pause'), null, 'Safari dispose clears pause');
  assert.equal(ms.metadata, null);
  assert.equal(ms.playbackState, 'none');
}

// ===========================================================================
// Profile 3: Firefox — WebRTC MediaSession actions throw TypeError, no PiP API
// ===========================================================================
{
  const ms = {
    metadata: null,
    playbackState: 'none',
    setActionHandler(action) {
      throw new TypeError(`'${action}' is not a valid value for enumeration MediaSessionAction`);
    },
  };
  const doc = new FakeDocument({ pictureInPictureEnabled: false, hasExitPip: false });
  const ffVideo = new FakeVideoElement('call-remote-video', {
    srcObject: new FakeMediaStream([new FakeTrack('video', 'ff-vid')]),
    readyState: 2,
  });
  doc.register(ffVideo);

  installProfile({
    documentObj: doc,
    mediaSessionObj: ms,
    mediaMetadataCtor: undefined,
    htmlVideoProto: {},
  });

  assert.equal(js_is_pip_supported(), false, 'Firefox reports js_is_pip_supported() === false');

  const ctrl = new JsCallController('/worker.js', '[]', false, {});
  await ctrl.startLocalMedia(true, true, null, null, null);
  ctrl.setAudioMuted(true);
  await ctrl.setVideoEnabled(false);
  await ctrl._enterAutoPictureInPicture();
  await assert.rejects(
    () => ctrl.togglePictureInPicture('call-remote-video'),
    /not supported/i,
  );
  ctrl.dispose();
  assert.equal(ms.playbackState, 'none');
}

// ===========================================================================
// Profile 4: iOS WebView (PiP disabled) — webkitSetPresentationMode exists on
// prototype, but webkitSupportsPresentationMode('picture-in-picture') === false
// ===========================================================================
{
  const doc = new FakeDocument({
    pictureInPictureEnabled: false,
    hasExitPip: false,
    probeFactory: () => new FakeVideoElement('probe', { hasWebkitPip: true, webkitSupported: false }),
  });
  const webviewVideo = new FakeVideoElement('call-remote-video', {
    hasWebkitPip: true,
    webkitSupported: false,
    srcObject: new FakeMediaStream([new FakeTrack('video', 'wv-vid')]),
    readyState: 2,
  });
  doc.register(webviewVideo);

  installProfile({
    documentObj: doc,
    mediaSessionObj: undefined,
    mediaMetadataCtor: undefined,
    htmlVideoProto: { webkitSetPresentationMode() {} },
  });

  assert.equal(
    js_is_pip_supported(),
    false,
    'iOS WebView with webkitSupportsPresentationMode("picture-in-picture") === false must report false',
  );

  const ctrl = new JsCallController('/worker.js', '[]', false, {});
  await ctrl.startLocalMedia(true, true, null, null, null);
  await ctrl._enterAutoPictureInPicture();
  assert.equal(webviewVideo._webkitModeCalls.length, 0);
  await assert.rejects(
    () => ctrl.togglePictureInPicture('call-remote-video'),
    /not supported/i,
  );
  ctrl.dispose();
}

console.log('ALL_MEDIASESSION_PIP_CROSS_PLATFORM_TESTS_PASSED');
"#;

        let mut child = Command::new("node")
            .args(["--input-type=module", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("node must be available to run MediaSession/PiP harness tests");
        {
            let stdin = child.stdin.as_mut().expect("child stdin");
            stdin
                .write_all(inline_js.as_bytes())
                .expect("write inline_js to node");
            stdin.write_all(b"\n").expect("write newline to node");
            stdin
                .write_all(harness.as_bytes())
                .expect("write MediaSession/PiP harness to node");
        }
        let output = child.wait_with_output().expect("wait for node harness");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success()
                && stdout.contains("ALL_MEDIASESSION_PIP_CROSS_PLATFORM_TESTS_PASSED"),
            "bridge.rs MediaSession/PiP cross-platform harness failed (status {:?})\nstdout:\n{}\nstderr:\n{}",
            output.status,
            stdout,
            stderr
        );
    }
}
