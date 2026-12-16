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
    /// Fired when the OS unexpectedly terminates the local camera track (e.g. mobile backgrounding).
    pub on_local_video_ended: Rc<dyn Fn()>,
    /// Fired when Safari/iOS blocks remote audio playback (`true` on `NotAllowedError`) or resumes
    /// playback (`false`).
    pub on_autoplay_blocked: Rc<dyn Fn(bool)>,
    /// Fired periodically (~150 ms) with local/remote speaking levels.
    pub on_speaking_levels: Rc<dyn Fn(SpeakingLevels)>,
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
            on_local_video_ended: Rc::new(|| {}),
            on_autoplay_blocked: Rc::new(|_| {}),
            on_speaking_levels: Rc::new(|_| {}),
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

let activeRingtone = null;
let sharedAudioCtx = null;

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
    const isHevc = (codec) => {
      const m = mimeOf(codec);
      return m === 'video/h265' || m === 'video/hevc';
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
      } else if (isHevc(codec) && typeof codec?.payloadType === 'number') {
        excludedPayloadTypes.add(codec.payloadType);
      }
    }

    const vp8 = [];
    const rest = [];
    let hasPairedRtx = false;
    let excludedHevc = false;
    for (let i = 0; i < caps.codecs.length; i += 1) {
      const codec = caps.codecs[i];
      const mime = mimeOf(codec);
      if (isHevc(codec)) {
        excludedHevc = true;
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
    if (vp8.length > 0 || excludedHevc) {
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
    this.pendingWorkerReqs = new Map();
    this.transformedSenders = new WeakSet();
    this.transformedReceivers = new WeakSet();
    this.pendingRemoteCandidates = [];
    this.lastCodecHints = new Map();

    this.localAudioTrack = null;
    this.localVideoTrack = null;
    this.screenTrack = null;
    this.audioSender = null;
    this.videoSender = null;
    this.audioMuted = false;
    this.videoEnabled = false;
    this.preferredFacingMode = 'user';
    this.selectedVideoDeviceId = null;
    this.currentCameraInfo = { facingMode: 'user', deviceId: null, mirrored: true };
    this.localStream = new MediaStream();
    this.remoteStream = new MediaStream();
    this.remoteVideoStream = null;
    this.remoteAudioStream = null;
    this.lastRemoteVideoTrackIds = '';
    this.lastRemoteAudioTrackIds = '';
    this.autoplayBlocked = false;
    this.localVideoElementId = null;
    this.remoteVideoElementId = null;
    this.remoteAudioElementId = null;
    this.controlChannel = null;
    this.wakeLock = null;
    this.wakeLockRequestId = 0;
    this.cameraOpGen = 0;
    this.cameraOpQueue = Promise.resolve();
    this.audioOpGen = 0;
    this.audioOpQueue = Promise.resolve();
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
      if (event.receiver && track) {
        this._attachReceiverTransform(event.receiver, track.kind);
      }
      if (track?.kind === 'video' && event.transceiver) {
        preferVp8CodecOnTransceiver(event.transceiver);
      }
      this._syncCodecHints();
      if (!track) {
        return;
      }
      // Replace any previous track of the same kind on remoteStream.
      for (const existing of this.remoteStream.getTracks()) {
        if (existing.kind === track.kind && existing.id !== track.id) {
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
        this._syncRemoteElements();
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
      if (track.kind === 'audio') {
        this._setupRemoteAnalyser();
      }
      this._syncRemoteElements();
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
    const hasVideo = this.remoteStream
      .getVideoTracks()
      .some((t) => t.readyState === 'live');
    this._call('onRemoteTrack', hasAudio, hasVideo);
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
    if (this.transformMode === 'script_transform') {
      sender.transform = new RTCRtpScriptTransform(this.worker, {
        operation: 'encrypt',
        mediaKind,
      });
      this.transformedSenders.add(sender);
      return;
    }
    if (this.transformMode === 'legacy_encoded_streams') {
      const streams = sender.createEncodedStreams();
      this.worker.postMessage(
        {
          type: 'legacyTransform',
          operation: 'encrypt',
          mediaKind,
          readable: streams.readable,
          writable: streams.writable,
        },
        [streams.readable, streams.writable],
      );
      this.transformedSenders.add(sender);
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
    if (this.transformMode === 'script_transform') {
      receiver.transform = new RTCRtpScriptTransform(this.worker, {
        operation: 'decrypt',
        mediaKind,
      });
      this.transformedReceivers.add(receiver);
      return;
    }
    if (this.transformMode === 'legacy_encoded_streams') {
      const streams = receiver.createEncodedStreams();
      this.worker.postMessage(
        {
          type: 'legacyTransform',
          operation: 'decrypt',
          mediaKind,
          readable: streams.readable,
          writable: streams.writable,
        },
        [streams.readable, streams.writable],
      );
      this.transformedReceivers.add(receiver);
      return;
    }
    throw new Error('No supported WebRTC Encoded Transform API available.');
  }

  _attachAllCurrentReceiverTransforms() {
    if (!this.pc) {
      return;
    }
    for (const transceiver of this.pc.getTransceivers()) {
      const receiver = transceiver.receiver;
      const kind = receiver?.track?.kind || transceiver.sender?.track?.kind;
      if (receiver && (kind === 'audio' || kind === 'video')) {
        this._attachReceiverTransform(receiver, kind);
      }
      if (kind === 'video') {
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
      const kind = transceiver.sender?.track?.kind || transceiver.receiver?.track?.kind;
      if (kind !== 'audio' && kind !== 'video') {
        continue;
      }
      try {
        if (transceiver.sender && typeof transceiver.sender.getParameters === 'function') {
          const sendMime = pickPrimaryCodecMime(transceiver.sender.getParameters(), kind);
          if (sendMime) {
            this._postCodecHint('encrypt', kind, sendMime);
          }
        }
      } catch {
        // getParameters is best-effort.
      }
      try {
        if (transceiver.receiver && typeof transceiver.receiver.getParameters === 'function') {
          const recvMime = pickPrimaryCodecMime(transceiver.receiver.getParameters(), kind);
          if (recvMime) {
            this._postCodecHint('decrypt', kind, recvMime);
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

  _handleWorkerMessage(event) {
    const msg = event?.data;
    if (!msg || typeof msg !== 'object') {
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
        this.localAudioTrack && this.localAudioTrack.enabled && this.localAudioTrack.readyState === 'live'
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

  _activeLocalVideoTrack() {
    if (this.screenTrack && this.screenTrack.readyState === 'live') {
      return this.screenTrack;
    }
    if (this.localVideoTrack && this.localVideoTrack.readyState === 'live') {
      return this.localVideoTrack;
    }
    return null;
  }

  _syncLocalVideoElement() {
    if (!this.localVideoElementId || typeof document === 'undefined') {
      return;
    }
    const el = document.getElementById(this.localVideoElementId);
    if (!el) {
      return;
    }
    const videoTrack = this._activeLocalVideoTrack();
    el.muted = true;
    el.playsInline = true;
    el.srcObject = videoTrack ? new MediaStream([videoTrack]) : null;
    if (videoTrack && typeof el.play === 'function') {
      el.play().catch(() => {});
    }
  }

  _syncRemoteElements(forcePlay = false) {
    if (typeof document === 'undefined') {
      return;
    }
    const videoTracks = this.remoteStream.getVideoTracks().filter((t) => t.readyState === 'live');
    const audioTracks = this.remoteStream.getAudioTracks().filter((t) => t.readyState === 'live');
    const videoIds = videoTracks
      .map((t) => t.id)
      .sort()
      .join(',');
    const audioIds = audioTracks
      .map((t) => t.id)
      .sort()
      .join(',');

    if (videoIds !== this.lastRemoteVideoTrackIds) {
      this.lastRemoteVideoTrackIds = videoIds;
      this.remoteVideoStream = videoTracks.length > 0 ? new MediaStream(videoTracks) : null;
    } else if (videoTracks.length > 0 && !this.remoteVideoStream) {
      this.remoteVideoStream = new MediaStream(videoTracks);
    }

    if (audioIds !== this.lastRemoteAudioTrackIds) {
      this.lastRemoteAudioTrackIds = audioIds;
      this.remoteAudioStream = audioTracks.length > 0 ? new MediaStream(audioTracks) : null;
    } else if (audioTracks.length > 0 && !this.remoteAudioStream) {
      this.remoteAudioStream = new MediaStream(audioTracks);
    }

    if (this.remoteVideoElementId) {
      const videoEl = document.getElementById(this.remoteVideoElementId);
      if (videoEl) {
        videoEl.playsInline = true;
        // If a separate remote audio element is attached, mute the video element to avoid double audio.
        videoEl.muted = Boolean(this.remoteAudioElementId);
        const videoSrcChanged = videoEl.srcObject !== this.remoteVideoStream;
        if (videoSrcChanged) {
          videoEl.srcObject = this.remoteVideoStream;
        }
        if (
          this.remoteVideoStream &&
          typeof videoEl.play === 'function' &&
          (forcePlay || videoSrcChanged || videoEl.paused)
        ) {
          videoEl.play().catch(() => {});
        }
      }
    }
    if (this.remoteAudioElementId) {
      const audioEl = document.getElementById(this.remoteAudioElementId);
      if (audioEl) {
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

  _wireLocalVideoTrackLifecycle(track) {
    if (!track) {
      return;
    }
    track.onended = () => {
      if (this.disposed || this.mediaStopped || this.localVideoTrack !== track) {
        return;
      }
      this.localStream.removeTrack(track);
      this.localVideoTrack = null;
      this.videoEnabled = false;
      if (!this.screenTrack && this.videoSender) {
        this.videoSender.replaceTrack(null).catch(() => {});
      }
      this._syncLocalVideoElement();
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

  _enqueueAudioOp(opGen, supersededMessage, fn) {
    const run = async () => {
      if (this.disposed || this.mediaStopped || !this.pc) {
        throw new Error('call bridge is disposed');
      }
      if (opGen !== this.audioOpGen) {
        throw new Error(supersededMessage);
      }
      return await fn();
    };
    const next = this.audioOpQueue.then(run, run);
    this.audioOpQueue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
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
    if (!this.screenTrack && this.localVideoElementId && typeof document !== 'undefined') {
      const el = document.getElementById(this.localVideoElementId);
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
      stopTracks([prev]);
    }
  }

  _handleLostLocalCamera() {
    this.videoEnabled = false;
    if (!this.screenTrack && this.videoSender) {
      this.videoSender.replaceTrack(null).catch(() => {});
    }
    this._syncLocalVideoElement();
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
      if (!this.screenTrack) {
        await this._attachOrReplaceSenderTrack('video', track);
      }
      if (this.disposed || this.mediaStopped || !this.pc || opGen !== this.cameraOpGen) {
        return false;
      }
      const prev = this.localVideoTrack;
      this.localVideoTrack = track;
      if (prev && prev !== track) {
        this.localStream.removeTrack(prev);
        prevToStop = prev;
      }
      if (!this.localStream.getTrackById(track.id)) {
        this.localStream.addTrack(track);
      }
      this._wireLocalVideoTrackLifecycle(track);
      this._recordCameraTrack(track, prevFacing, prevDeviceId);
      committed = true;
      this._syncLocalVideoElement();
      return true;
    } catch {
      if (!this.disposed && !this.mediaStopped && opGen === this.cameraOpGen) {
        this._syncLocalVideoElement();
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
          this.localVideoTrack = null;
        }
        stopTracks([track]);
      }
    }
  }

  async _attachOrReplaceSenderTrack(kind, track) {
    if (this.disposed || this.mediaStopped || !this.pc || !this.worker) {
      throw new Error('call bridge is disposed');
    }
    const existingSender = kind === 'audio' ? this.audioSender : this.videoSender;
    if (existingSender) {
      const existingTransceiver = this.pc
        .getTransceivers()
        .find((t) => !t.stopped && t.sender === existingSender);
      if (existingTransceiver) {
        this._attachSenderTransform(existingSender, kind);
        if (existingTransceiver.receiver) {
          this._attachReceiverTransform(existingTransceiver.receiver, kind);
        }
        if (kind === 'video') {
          preferVp8CodecOnTransceiver(existingTransceiver);
        }
        await existingSender.replaceTrack(track);
        if (this.disposed || this.mediaStopped) {
          throw new Error('call bridge was disposed while replacing media track');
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
      if (kind === 'audio') {
        this.audioSender = null;
      } else {
        this.videoSender = null;
      }
    }

    // Reuse an existing non-stopped transceiver of the same kind (e.g. a `recvonly` video
    // transceiver created when callee accepted a video call audio-only) instead of adding a
    // duplicate second `m=video` transceiver.
    const reusable = this.pc.getTransceivers().find((t) => {
      if (t.stopped || !t.sender) {
        return false;
      }
      const tKind = t.receiver?.track?.kind || t.sender?.track?.kind;
      return tKind === kind && !t.sender.track;
    });
    if (reusable) {
      const sender = reusable.sender;
      const prevDir = reusable.direction;
      const curDir = reusable.currentDirection;
      this._attachSenderTransform(sender, kind);
      if (reusable.receiver) {
        this._attachReceiverTransform(reusable.receiver, kind);
      }
      if (kind === 'video') {
        preferVp8CodecOnTransceiver(reusable);
      }
      await sender.replaceTrack(track);
      if (this.disposed || this.mediaStopped) {
        throw new Error('call bridge was disposed while attaching media track');
      }
      if (prevDir === 'recvonly' || prevDir === 'inactive') {
        reusable.direction = 'sendrecv';
      }
      if (kind === 'audio') {
        this.audioSender = sender;
      } else {
        this.videoSender = sender;
      }
      this._syncCodecHints();
      return curDir !== 'sendrecv' && curDir !== 'sendonly';
    }

    const sender = this.pc.addTrack(track, this.localStream);
    try {
      this._attachSenderTransform(sender, kind);
      const transceiver = this.pc.getTransceivers().find((t) => t.sender === sender);
      if (transceiver?.receiver) {
        this._attachReceiverTransform(transceiver.receiver, kind);
      }
      if (kind === 'video') {
        preferVp8CodecOnTransceiver(transceiver);
      }
    } catch (err) {
      try {
        this.pc.removeTrack(sender);
      } catch {
        // Ignore rollback failure if peer connection already closed.
      }
      throw err;
    }
    if (kind === 'audio') {
      this.audioSender = sender;
    } else {
      this.videoSender = sender;
    }
    return true;
  }

  async startLocalMedia(audio, video, audioDeviceId, videoDeviceId) {
    if (this.disposed || this.mediaStopped || !this.pc) {
      throw new Error('call bridge is disposed');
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
      const audioConstraint = audio
        ? audioDeviceId
          ? { deviceId: { ideal: audioDeviceId } }
          : true
        : false;
      const targetVideoDevice = videoDeviceId || this.selectedVideoDeviceId || null;
      const stream = video
        ? await this._getUserMediaWithVideoPresets(
            audioConstraint,
            this._videoConstraintPresets(targetVideoDevice, this.preferredFacingMode),
            () => !audio || audioOpGen === this.audioOpGen || videoOpGen === this.cameraOpGen,
          )
        : await navigator.mediaDevices.getUserMedia({ audio: audioConstraint, video: false });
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
          await this._attachOrReplaceSenderTrack('audio', newAudio);
          if (this.disposed || this.mediaStopped) {
            throw new Error('call bridge was disposed while attaching audio');
          }
          if (audioOpGen === this.audioOpGen) {
            const prev = this.localAudioTrack;
            this.localAudioTrack = newAudio;
            if (prev && prev !== newAudio) {
              this.localStream.removeTrack(prev);
              prevAudioToStop = prev;
            }
            if (!this.localStream.getTrackById(newAudio.id)) {
              this.localStream.addTrack(newAudio);
            }
            audioCommitted = true;
            this._setupLocalAnalyser();
          }
        }

        if (newVideo && videoOpGen === this.cameraOpGen) {
          newVideo.enabled = true;
          if (!this.screenTrack) {
            await this._attachOrReplaceSenderTrack('video', newVideo);
            if (this.disposed || this.mediaStopped) {
              throw new Error('call bridge was disposed while attaching video');
            }
          }
          if (videoOpGen === this.cameraOpGen) {
            const prev = this.localVideoTrack;
            this.localVideoTrack = newVideo;
            this.videoEnabled = true;
            if (prev && prev !== newVideo) {
              this.localStream.removeTrack(prev);
              prevVideoToStop = prev;
            }
            if (!this.localStream.getTrackById(newVideo.id)) {
              this.localStream.addTrack(newVideo);
            }
            this._wireLocalVideoTrackLifecycle(newVideo);
            this._recordCameraTrack(newVideo, this.preferredFacingMode, targetVideoDevice);
            videoCommitted = true;
            this._syncLocalVideoElement();
          }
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
    if (createControlChannel && !this.controlChannel) {
      const channel = this.pc.createDataChannel('e2ee-call-ctrl', { ordered: true });
      this._wireControlChannel(channel);
    }
    for (const transceiver of this.pc.getTransceivers()) {
      const kind = transceiver.sender?.track?.kind || transceiver.receiver?.track?.kind;
      if (kind === 'video') {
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

  async handleOfferAndCreateAnswer(sdp, polite = false) {
    if (this.disposed || this.mediaStopped || !this.pc) {
      throw new Error('call bridge is disposed');
    }
    if (polite && this.pc.signalingState === 'have-local-offer') {
      await this.pc.setLocalDescription({ type: 'rollback' });
      if (this.disposed || this.mediaStopped || !this.pc) {
        throw new Error('call bridge is disposed');
      }
    }
    await this.pc.setRemoteDescription({ type: 'offer', sdp });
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
    this._syncCodecHints();
    return this.pc.localDescription?.sdp || answer.sdp || '';
  }

  async handleAnswer(sdp) {
    if (this.disposed || this.mediaStopped || !this.pc) {
      throw new Error('call bridge is disposed');
    }
    await this.pc.setRemoteDescription({ type: 'answer', sdp });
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
      if (this.pendingRemoteCandidates.length < MAX_PENDING_CANDIDATES) {
        this.pendingRemoteCandidates.push(init);
      }
      return;
    }
    try {
      await this.pc.addIceCandidate(init);
    } catch (err) {
      if (init !== null) {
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
    if (this.localAudioTrack) {
      this.localAudioTrack.enabled = !this.audioMuted;
    }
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
        this._syncLocalVideoElement();
        return false;
      }

      if (this.localVideoTrack && this.localVideoTrack.readyState === 'live') {
        const track = this.localVideoTrack;
        const prevEnabled = track.enabled;
        track.enabled = true;
        if (!this.screenTrack) {
          let added;
          try {
            added = await this._attachOrReplaceSenderTrack('video', track);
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
          this._syncLocalVideoElement();
          return added;
        }
        this.videoEnabled = true;
        this._syncLocalVideoElement();
        return false;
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
        if (!this.screenTrack) {
          added = await this._attachOrReplaceSenderTrack('video', track);
          if (this.disposed || this.mediaStopped || opGen !== this.cameraOpGen) {
            throw new Error(
              this.disposed || this.mediaStopped
                ? 'call bridge was disposed while enabling video'
                : 'camera operation superseded',
            );
          }
        }
        const prev = this.localVideoTrack;
        this.localVideoTrack = track;
        this.videoEnabled = true;
        if (prev && prev !== track) {
          this.localStream.removeTrack(prev);
          prevToStop = prev;
        }
        if (!this.localStream.getTrackById(track.id)) {
          this.localStream.addTrack(track);
        }
        this._wireLocalVideoTrackLifecycle(track);
        this._recordCameraTrack(track, this.preferredFacingMode, this.selectedVideoDeviceId);
        committed = true;
        this._syncLocalVideoElement();
        return added;
      } finally {
        if (prevToStop) {
          stopTracks([prevToStop]);
        }
        if (!committed || this.disposed || this.mediaStopped || opGen !== this.cameraOpGen) {
          if (this.localVideoTrack === track) {
            this.localStream.removeTrack(track);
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
    const stream = await navigator.mediaDevices.getDisplayMedia({ video: true, audio: false });
    const track = stream.getVideoTracks()[0] || null;
    const unused = stream.getTracks().filter((t) => t !== track);
    if (unused.length > 0) {
      stopTracks(unused);
    }
    if (this.disposed || this.mediaStopped) {
      stopTracks([track]);
      throw new Error('call bridge was disposed while starting screen share');
    }
    if (!track) {
      throw new Error('no display track returned');
    }
    let committed = false;
    let prevScreen = null;
    try {
      const added = await this._attachOrReplaceSenderTrack('video', track);
      if (this.disposed || this.mediaStopped) {
        throw new Error('call bridge was disposed while starting screen share');
      }
      prevScreen = this.screenTrack;
      this.screenTrack = track;
      track.onended = () => {
        if (this.disposed || this.mediaStopped || this.screenTrack !== track) {
          return;
        }
        void this.stopScreenShare().finally(() => {
          this._call('onScreenShareEnded');
        });
      };
      committed = true;
      this._syncLocalVideoElement();
      return added;
    } finally {
      if (prevScreen && prevScreen !== track) {
        stopTracks([prevScreen]);
      }
      if (!committed || this.disposed || this.mediaStopped) {
        if (this.screenTrack === track) {
          this.screenTrack = null;
        }
        stopTracks([track]);
      }
    }
  }

  async stopScreenShare() {
    if (!this.screenTrack) {
      return;
    }
    const prevScreen = this.screenTrack;
    this.screenTrack = null;
    stopTracks([prevScreen]);
    if (!this.disposed && !this.mediaStopped && this.videoSender) {
      const fallback =
        this.localVideoTrack && this.localVideoTrack.readyState === 'live'
          ? this.localVideoTrack
          : null;
      if (fallback) {
        fallback.enabled = this.videoEnabled;
      }
      await this.videoSender.replaceTrack(fallback);
    }
    this._syncLocalVideoElement();
  }

  switchAudioDevice(deviceId) {
    if (this.disposed || this.mediaStopped || !this.pc) {
      return Promise.reject(new Error('call bridge is disposed'));
    }
    if (this.initialMediaInFlight) {
      return Promise.reject(new Error('Call media is still initializing.'));
    }
    const opGen = ++this.audioOpGen;
    return this._enqueueAudioOp(opGen, 'microphone switch superseded', async () => {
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
      let committed = false;
      let prevToStop = null;
      try {
        track.enabled = !this.audioMuted;
        await this._attachOrReplaceSenderTrack('audio', track);
        if (this.disposed || this.mediaStopped || opGen !== this.audioOpGen) {
          throw new Error(
            this.disposed || this.mediaStopped
              ? 'call bridge was disposed while switching microphone'
              : 'microphone switch superseded',
          );
        }
        const prev = this.localAudioTrack;
        this.localAudioTrack = track;
        if (prev && prev !== track) {
          this.localStream.removeTrack(prev);
          prevToStop = prev;
        }
        if (!this.localStream.getTrackById(track.id)) {
          this.localStream.addTrack(track);
        }
        committed = true;
        this._setupLocalAnalyser();
      } finally {
        if (prevToStop) {
          stopTracks([prevToStop]);
        }
        if (!committed || this.disposed || this.mediaStopped || opGen !== this.audioOpGen) {
          if (this.localAudioTrack === track) {
            this.localStream.removeTrack(track);
            this.localAudioTrack = null;
          }
          stopTracks([track]);
        }
      }
    });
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
          if (!this.screenTrack) {
            await this._attachOrReplaceSenderTrack('video', track);
            if (this.disposed || this.mediaStopped || opGen !== this.cameraOpGen) {
              throw new Error(
                this.disposed || this.mediaStopped
                  ? 'call bridge was disposed while switching camera'
                  : 'camera switch superseded',
              );
            }
          }
          const prev = this.localVideoTrack;
          this.localVideoTrack = track;
          if (prev && prev !== track) {
            this.localStream.removeTrack(prev);
            prevToStop = prev;
          }
          if (!this.localStream.getTrackById(track.id)) {
            this.localStream.addTrack(track);
          }
          this._wireLocalVideoTrackLifecycle(track);
          this._recordCameraTrack(track, prevFacing, deviceId || null);
          committed = true;
          this._syncLocalVideoElement();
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
                  if (!this.screenTrack) {
                    await this._attachOrReplaceSenderTrack('video', track);
                    if (this.disposed || this.mediaStopped || opGen !== this.cameraOpGen) {
                      throw new Error(
                        this.disposed || this.mediaStopped
                          ? 'call bridge was disposed while flipping camera'
                          : 'camera flip superseded',
                      );
                    }
                  }
                  const prev = this.localVideoTrack;
                  this.localVideoTrack = track;
                  if (prev && prev !== track) {
                    this.localStream.removeTrack(prev);
                    prevToStop = prev;
                  }
                  if (!this.localStream.getTrackById(track.id)) {
                    this.localStream.addTrack(track);
                  }
                  this._wireLocalVideoTrackLifecycle(track);
                  this._recordCameraTrack(track, prevFacing, prevDeviceId);
                  committed = true;
                  restoredInPlace = true;
                  this._syncLocalVideoElement();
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
          if (!this.screenTrack) {
            await this._attachOrReplaceSenderTrack('video', track);
            if (this.disposed || this.mediaStopped || opGen !== this.cameraOpGen) {
              throw new Error(
                this.disposed || this.mediaStopped
                  ? 'call bridge was disposed while flipping camera'
                  : 'camera flip superseded',
              );
            }
          }
          const prev = this.localVideoTrack;
          this.localVideoTrack = track;
          if (prev && prev !== track) {
            this.localStream.removeTrack(prev);
            prevToStop = prev;
          }
          if (!this.localStream.getTrackById(track.id)) {
            this.localStream.addTrack(track);
          }
          this._wireLocalVideoTrackLifecycle(track);
          const info = this._recordCameraTrack(track, fallbackFacing, explicitDeviceId);
          committed = true;
          this._syncLocalVideoElement();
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

  resumeMedia() {
    if (this.disposed || this.mediaStopped) {
      return;
    }
    this.autoplayBlocked = false;
    js_unlock_audio_context();
    this._acquireWakeLock();
    this._syncLocalVideoElement();
    this._syncRemoteElements(true);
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
    const desiredTrack =
      this.screenTrack && this.screenTrack.readyState === 'live'
        ? this.screenTrack
        : this.videoEnabled && this.localVideoTrack && this.localVideoTrack.readyState === 'live'
          ? this.localVideoTrack
          : null;
    if (!desiredTrack) {
      return false;
    }
    const transceivers = this.pc.getTransceivers();
    const activeTransceiver = this.videoSender
      ? transceivers.find((t) => !t.stopped && t.sender === this.videoSender)
      : null;
    if (activeTransceiver) {
      const curDir = activeTransceiver.currentDirection;
      const sending = curDir === 'sendrecv' || curDir === 'sendonly';
      if (activeTransceiver.sender.track === desiredTrack && sending) {
        return false;
      }
      if (activeTransceiver.sender.track !== desiredTrack) {
        await activeTransceiver.sender.replaceTrack(desiredTrack);
        if (this.disposed || this.mediaStopped || !this.pc) {
          return false;
        }
      }
      if (
        activeTransceiver.direction === 'recvonly' ||
        activeTransceiver.direction === 'inactive'
      ) {
        activeTransceiver.direction = 'sendrecv';
      }
      preferVp8CodecOnTransceiver(activeTransceiver);
      this._syncCodecHints();
      return (
        activeTransceiver.currentDirection !== 'sendrecv' &&
        activeTransceiver.currentDirection !== 'sendonly'
      );
    }
    this.videoSender = null;
    return await this._attachOrReplaceSenderTrack('video', desiredTrack);
  }

  onForegroundReturn() {
    if (this.disposed || this.mediaStopped) {
      return false;
    }
    js_resume_audio_context();
    this._acquireWakeLock();
    this._syncLocalVideoElement();
    this._syncRemoteElements(true);
    return this.needsIceRestart();
  }

  attachLocalVideo(elementId) {
    if (this.disposed) {
      return;
    }
    this.localVideoElementId = elementId || null;
    this._syncLocalVideoElement();
  }

  attachRemoteMedia(videoElementId, audioElementId) {
    if (this.disposed) {
      return;
    }
    this.remoteVideoElementId = videoElementId || null;
    this.remoteAudioElementId = audioElementId || null;
    this._syncRemoteElements();
  }

  async setAudioOutputDevice(deviceId) {
    if (this.disposed || typeof document === 'undefined') {
      return;
    }
    const ids = [this.remoteAudioElementId, this.remoteVideoElementId].filter(Boolean);
    for (const id of ids) {
      const el = document.getElementById(id);
      if (el && typeof el.setSinkId === 'function') {
        await el.setSinkId(deviceId || '');
      }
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

    stopTracks([
      this.localAudioTrack,
      this.localVideoTrack,
      this.screenTrack,
      ...this.localStream.getTracks(),
      ...this.remoteStream.getTracks(),
    ]);
    this.localAudioTrack = null;
    this.localVideoTrack = null;
    this.screenTrack = null;
    this.audioSender = null;
    this.videoSender = null;
    this.remoteVideoStream = null;
    this.remoteAudioStream = null;
    this.lastRemoteVideoTrackIds = '';
    this.lastRemoteAudioTrackIds = '';
    this.autoplayBlocked = false;
    this.lastCodecHints.clear();

    if (typeof document !== 'undefined') {
      for (const id of [
        this.localVideoElementId,
        this.remoteVideoElementId,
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
    this.localVideoElementId = null;
    this.remoteVideoElementId = null;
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
// ---------------------------------------------------------------------------
const VOICE_MAX_DURATION_MS = 600000;
const VOICE_WAVEFORM_BARS = 40;
const VOICE_TICK_MS = 100;
const VOICE_MIME_CANDIDATES = [
  { mime: 'audio/mp4;codecs=mp4a.40.2', ext: 'm4a', cleanMime: 'audio/mp4' },
  { mime: 'audio/mp4', ext: 'm4a', cleanMime: 'audio/mp4' },
  { mime: 'audio/webm;codecs=opus', ext: 'weba', cleanMime: 'audio/webm' },
  { mime: 'audio/webm', ext: 'weba', cleanMime: 'audio/webm' },
  { mime: 'audio/ogg;codecs=opus', ext: 'ogg', cleanMime: 'audio/ogg' },
];

let activeVoiceRec = null;
let voiceRecSeq = 0;

function pickVoiceFormat() {
  if (typeof globalThis.MediaRecorder !== 'function') {
    return null;
  }
  const hasIsType = typeof globalThis.MediaRecorder.isTypeSupported === 'function';
  if (!hasIsType) {
    return VOICE_MIME_CANDIDATES[1];
  }
  for (const candidate of VOICE_MIME_CANDIDATES) {
    try {
      if (globalThis.MediaRecorder.isTypeSupported(candidate.mime)) {
        return candidate;
      }
    } catch {
      // Probe next candidate.
    }
  }
  return null;
}

function resolveVoiceMimeAndExt(actualMime, fallbackFormat) {
  const raw = typeof actualMime === 'string' ? actualMime.trim() : '';
  const essence = raw ? raw.split(';')[0].trim().toLowerCase() : '';
  if (
    essence === 'audio/mp4' ||
    essence === 'audio/x-m4a' ||
    essence === 'audio/aac' ||
    essence === 'video/mp4'
  ) {
    return { cleanMime: 'audio/mp4', ext: 'm4a' };
  }
  if (essence === 'audio/webm' || essence === 'video/webm') {
    return { cleanMime: 'audio/webm', ext: 'weba' };
  }
  if (essence === 'audio/ogg' || essence === 'application/ogg') {
    return { cleanMime: 'audio/ogg', ext: 'ogg' };
  }
  if (essence === 'audio/wav' || essence === 'audio/wave' || essence === 'audio/x-wav') {
    return { cleanMime: 'audio/wav', ext: 'wav' };
  }
  if (essence.startsWith('audio/')) {
    return { cleanMime: essence, ext: fallbackFormat?.ext || 'm4a' };
  }
  return {
    cleanMime: fallbackFormat?.cleanMime || 'audio/mp4',
    ext: fallbackFormat?.ext || 'm4a',
  };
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

function buildVoiceFilename(ext) {
  const d = new Date();
  const pad = (n) => String(n).padStart(2, '0');
  const stamp = `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(
    d.getHours(),
  )}${pad(d.getMinutes())}${pad(d.getSeconds())}`;
  return `voice-${stamp}.${ext}`;
}

function releaseVoiceResources(rec) {
  if (rec.timer !== null) {
    clearInterval(rec.timer);
    rec.timer = null;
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

export function js_voice_is_supported() {
  const hasMedia =
    typeof navigator !== 'undefined' &&
    Boolean(navigator.mediaDevices) &&
    typeof navigator.mediaDevices.getUserMedia === 'function';
  return hasMedia && pickVoiceFormat() !== null;
}

export function js_voice_is_recording() {
  return Boolean(activeVoiceRec && !activeVoiceRec.cancelled && !activeVoiceRec.maxFired);
}

export function js_voice_cancel_active() {
  const rec = activeVoiceRec;
  if (!rec) {
    return;
  }
  activeVoiceRec = null;
  rec.cancelled = true;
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
    const finish = () => {
      if (rec.cancelled) {
        return;
      }
      const durationMs = Math.min(
        VOICE_MAX_DURATION_MS,
        Math.max(1, Math.round((rec.stoppedAt || performance.now()) - rec.startedAt)),
      );
      const observedMime =
        (rec.recorder && typeof rec.recorder.mimeType === 'string' && rec.recorder.mimeType) ||
        rec.actualMime ||
        '';
      const resolved = resolveVoiceMimeAndExt(observedMime, rec.format);
      const mime = resolved.cleanMime;
      const filename = buildVoiceFilename(resolved.ext);
      const blob = new Blob(rec.chunks, { type: mime });
      const waveform = downsampleVoicePeaks(rec.samples, VOICE_WAVEFORM_BARS);
      rec.chunks.length = 0;
      rec.samples.length = 0;
      releaseVoiceResources(rec);
      rec.recorder = null;
      if (blob.size === 0) {
        if (activeVoiceRec === rec) {
          activeVoiceRec = null;
        }
        rec.resolveStop = null;
        rec.rejectStop = null;
        reject(new Error('Recorded voice message was empty.'));
        return;
      }
      const file = new File([blob], filename, { type: mime });
      const done = rec.resolveStop;
      rec.resolveStop = null;
      rec.rejectStop = null;
      if (done) {
        done({ file, durationMs, waveform, mime });
      }
    };

    rec.stoppedAt = performance.now();
    if (rec.timer !== null) {
      clearInterval(rec.timer);
      rec.timer = null;
    }
    const recorder = rec.recorder;
    if (!recorder || recorder.state === 'inactive') {
      finish();
      return;
    }
    recorder.onstop = () => {
      finish();
    };
    try {
      recorder.stop();
    } catch {
      finish();
    }
  });
  return rec.stopPromise;
}

export async function js_voice_start(onTick, onMaxReached, onError) {
  // Synchronously unlock the shared AudioContext inside the user tap before `getUserMedia` awaits.
  js_unlock_audio_context();
  js_voice_cancel_active();
  const format = pickVoiceFormat();
  if (!format) {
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
    format,
    actualMime: '',
    cancelled: false,
    stream: null,
    audioCtx: null,
    source: null,
    analyser: null,
    analyserBuf: null,
    recorder: null,
    chunks: [],
    samples: [],
    startedAt: 0,
    stoppedAt: 0,
    timer: null,
    stopPromise: null,
    resolveStop: null,
    rejectStop: null,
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
        mimeType: format.mime,
        audioBitsPerSecond: 32000,
      });
    } catch {
      try {
        recorder = new MediaRecorder(stream, { mimeType: format.mime });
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

    rec.startedAt = performance.now();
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
      if (rec.cancelled || activeVoiceRec !== rec) {
        return;
      }
      const elapsedMs = Math.min(
        VOICE_MAX_DURATION_MS,
        Math.max(0, Math.round(performance.now() - rec.startedAt)),
      );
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
    fn js_enumerate_devices() -> Promise;
    fn js_play_ringtone(incoming: bool);
    fn js_stop_all_ringtones();
    fn js_unlock_audio_context();
    fn js_resume_audio_context();
    pub(crate) fn js_voice_is_supported() -> bool;
    pub(crate) fn js_voice_is_recording() -> bool;
    pub(crate) fn js_voice_start(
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

    #[wasm_bindgen(method, js_name = resumeMedia)]
    fn resume_media(this: &JsCallController);

    #[wasm_bindgen(method, js_name = needsIceRestart)]
    fn needs_ice_restart(this: &JsCallController, allow_supersede_offer: bool) -> bool;

    #[wasm_bindgen(method, js_name = recoverRolledBackVideo)]
    fn recover_rolled_back_video(this: &JsCallController) -> Promise;

    #[wasm_bindgen(method, js_name = onForegroundReturn)]
    fn on_foreground_return(this: &JsCallController) -> bool;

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
    _on_remote_track: Closure<dyn FnMut(bool, bool)>,
    _on_control_open: Closure<dyn FnMut()>,
    _on_control_close: Closure<dyn FnMut()>,
    _on_control_message: Closure<dyn FnMut(Uint8Array)>,
    _on_screen_share_ended: Closure<dyn FnMut()>,
    _on_local_video_ended: Closure<dyn FnMut()>,
    _on_autoplay_blocked: Closure<dyn FnMut(bool)>,
    _on_speaking_levels: Closure<dyn FnMut(f32, f32, bool, bool)>,
    _on_error: Closure<dyn FnMut(String)>,
}

#[cfg(target_arch = "wasm32")]
struct ActiveBridge {
    controller: JsCallController,
    closures: ClosureBag,
}

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) struct TestCallBridgeMock {
    pub(crate) needs_ice_restart: Cell<bool>,
    pub(crate) needs_ice_restart_supersede: Cell<bool>,
    pub(crate) needs_ice_restart_calls: RefCell<Vec<bool>>,
    pub(crate) install_keys_ok: Cell<bool>,
    pub(crate) installed_keys: RefCell<Vec<(u32, bool)>>,
    pub(crate) activated_send_epochs: RefCell<Vec<u32>>,
    pub(crate) offer_result: RefCell<Result<String, String>>,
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
    pub(crate) start_screen_share_result: RefCell<Result<bool, String>>,
    pub(crate) stop_screen_share_result: RefCell<Result<(), String>>,
    pub(crate) switch_audio_device_result: RefCell<Result<(), String>>,
    pub(crate) switch_video_device_result: RefCell<Result<(), String>>,
    pub(crate) flip_camera_result: RefCell<Result<CameraInfo, String>>,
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
            installed_keys: RefCell::new(Vec::new()),
            activated_send_epochs: RefCell::new(Vec::new()),
            offer_result: RefCell::new(Ok("v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n".into())),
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
            start_screen_share_result: RefCell::new(Ok(false)),
            stop_screen_share_result: RefCell::new(Ok(())),
            switch_audio_device_result: RefCell::new(Ok(())),
            switch_video_device_result: RefCell::new(Ok(())),
            flip_camera_result: RefCell::new(Ok(CameraInfo::default())),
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
impl CallBridge {
    /// Construct an in-memory mock [`CallBridge`] for native unit tests.
    pub(crate) fn new_test_mock() -> (Rc<Self>, Rc<TestCallBridgeMock>) {
        let mock = Rc::new(TestCallBridgeMock::default());
        let bridge = Rc::new(Self {
            test_mock: Some(Rc::clone(&mock)),
        });
        (bridge, mock)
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
                Closure::<dyn FnMut(bool, bool)>::new(move |has_audio: bool, has_video: bool| {
                    cb(RemoteMediaState {
                        has_audio,
                        has_video,
                    });
                })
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
                        _on_local_video_ended: on_local_video_ended,
                        _on_autoplay_blocked: on_autoplay_blocked,
                        _on_speaking_levels: on_speaking_levels,
                        _on_error: on_error,
                    },
                })),
            })
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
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

    /// Capture local microphone and/or camera tracks, add them to `RTCPeerConnection`, and attach
    /// outbound E2EE transforms immediately.
    pub async fn start_local_media(
        &self,
        audio: bool,
        video: bool,
        audio_device_id: Option<&str>,
        video_device_id: Option<&str>,
    ) -> Result<(), String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise = self.with_controller(|c| {
                c.start_local_media(audio, video, audio_device_id, video_device_id)
            })?;
            JsFuture::from(promise).await.map_err(js_error)?;
            Ok(())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (audio, video, audio_device_id, video_device_id);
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
                return mock.offer_result.borrow().clone();
            }
            let _ = (ice_restart, create_control_channel);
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

    /// Start screen sharing via `getDisplayMedia`.
    ///
    /// Uses `RTCRtpSender.replaceTrack` when a video sender already exists (preserving its
    /// attached E2EE transform with zero renegotiation), or adds a new video sender and returns
    /// `Ok(true)` when SDP renegotiation is needed.
    pub async fn start_screen_share(&self) -> Result<bool, String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise = self.with_controller(JsCallController::start_screen_share)?;
            let value = JsFuture::from(promise).await.map_err(js_error)?;
            Ok(value.as_bool().unwrap_or(false))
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

    /// Stop an active screen share and restore the camera track (if active) via `replaceTrack`.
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
}
