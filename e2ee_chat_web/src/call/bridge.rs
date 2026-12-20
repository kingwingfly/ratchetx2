//! Thin Rust/WASM bridge over browser WebRTC, MediaDevices, WebRTC Encoded Transform
//! (`call-crypto-worker.js`), and Web Audio ringtone/speaking-level APIs.
//!
//! Uses strictly ONE `#[wasm_bindgen(inline_js = ...)]` block on `wasm32` so `wasm-bindgen`
//! emits a single `inline0.js` snippet bundled into the content-hashed main JS asset under strict
//! CSP (`script-src 'self' 'wasm-unsafe-eval'`, `worker-src 'self'`) without enabling
//! `--cfg=web_sys_unstable_apis`.

// Phase 2 integrates this bridge into the call engine and Leptos UI.
#![allow(dead_code)]

mod browser;
#[cfg(target_arch = "wasm32")]
mod callbacks;
mod crypto;
mod lifecycle;
mod media;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod mock;
mod presentation;
mod signaling;
mod stats;
mod types;
mod wire;

#[cfg(test)]
mod tests;

pub use browser::*;
#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) use mock::TestCallBridgeMock;
pub use types::*;

#[cfg(target_arch = "wasm32")]
use std::cell::{Cell, RefCell};
#[cfg(all(test, not(target_arch = "wasm32")))]
use std::rc::Rc;

#[cfg(target_arch = "wasm32")]
use js_sys::{Function, Promise};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::{JsValue, prelude::wasm_bindgen};

/// Worker manifest key injected by `scripts/post_build.sh` for `call-crypto-worker.js`.
pub const CALL_CRYPTO_WORKER_KEY: &str = "call-crypto";

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen(inline_js = r#"
const SPEAKING_THRESHOLD = 0.03;
const SPEAKING_POLL_MS = 150;
const MAX_PENDING_CANDIDATES = 128;
const MAX_PENDING_CANDIDATE_UFRAGS = 8;
const WORKER_RPC_TIMEOUT_MS = 5000;
const ORIENTATION_RESYNC_DEBOUNCE_MS = 250;
const POST_CAPTURE_ORIENTATION_AUDIT_MS = 350;
const MAX_POST_CAPTURE_ORIENTATION_REPAIRS = 3;
const VIDEO_LONG_EDGE_IDEAL = 1280;
const VIDEO_SHORT_EDGE_IDEAL = 720;
const VIDEO_MAX_EDGE = 1920;
const VIDEO_FRAME_RATE_CAPS = { ideal: 30 };
const PORTRAIT_ASPECT_IDEAL = VIDEO_SHORT_EDGE_IDEAL / VIDEO_LONG_EDGE_IDEAL;
const LANDSCAPE_ASPECT_IDEAL = VIDEO_LONG_EDGE_IDEAL / VIDEO_SHORT_EDGE_IDEAL;
const PORTRAIT_ASPECT_MAX = 0.99;
const LANDSCAPE_ASPECT_MIN = 1.01;
const ORIENTATION_REPAIR_STRATEGIES = ['native', 'swapped', 'bounded', 'viewport', 'uncropped'];

function isCoarsePointerDevice() {
  if (typeof globalThis.matchMedia === 'function') {
    try {
      if (
        globalThis.matchMedia('(pointer: coarse)').matches ||
        globalThis.matchMedia('(any-pointer: coarse)').matches
      ) {
        return true;
      }
    } catch {
      // Ignore partial matchMedia shims.
    }
  }
  return false;
}

function getViewportOrientation() {
  if (
    typeof globalThis.innerWidth === 'number' &&
    typeof globalThis.innerHeight === 'number' &&
    globalThis.innerWidth > 0 &&
    globalThis.innerHeight > 0
  ) {
    return globalThis.innerHeight > globalThis.innerWidth ? 'portrait' : 'landscape';
  }
  if (typeof globalThis.matchMedia === 'function') {
    try {
      if (globalThis.matchMedia('(orientation: portrait)').matches) {
        return 'portrait';
      }
      if (globalThis.matchMedia('(orientation: landscape)').matches) {
        return 'landscape';
      }
    } catch {
      // Ignore partial matchMedia shims.
    }
  }
  return null;
}

function getDeviceOrientation() {
  // On touch/mobile devices, the viewport directly reflects the physical posture and avoids
  // stale or inverted `screen.orientation.type` quirks seen in some iOS/Android PWAs & WebViews.
  if (isCoarsePointerDevice()) {
    const viewportOrient = getViewportOrientation();
    if (viewportOrient) {
      return viewportOrient;
    }
  }
  // On desktop browsers, prefer Screen Orientation API so a narrow portrait browser window on a
  // landscape monitor keeps landscape webcam capture, while phones without coarse-pointer match
  // still report their actual physical orientation (`portrait-primary`, `landscape-primary`, etc.).
  const screenType =
    typeof globalThis.screen !== 'undefined' &&
    typeof globalThis.screen?.orientation?.type === 'string'
      ? globalThis.screen.orientation.type
      : '';
  if (screenType.startsWith('portrait')) {
    return 'portrait';
  }
  if (screenType.startsWith('landscape')) {
    return 'landscape';
  }
  // Legacy iOS Safari `window.orientation` (`0` / `180` = portrait, `90` / `-90` = landscape).
  if (typeof globalThis.orientation === 'number') {
    return Math.abs(globalThis.orientation) === 90 ? 'landscape' : 'portrait';
  }
  return getViewportOrientation() || 'landscape';
}

function buildVideoUncroppedCaps(orientation = getDeviceOrientation()) {
  // Prefer `resizeMode: 'none'` without forcing `aspectRatio` so Android Chrome does not crop an
  // unrotated landscape sensor to `405x720` before 90° portrait rotation (which produces a
  // `720x405` horizontal strip), while iOS Safari still receives `720x1280` vertical HD ideal caps.
  if (orientation === 'portrait') {
    return {
      width: { ideal: VIDEO_SHORT_EDGE_IDEAL, max: VIDEO_MAX_EDGE },
      height: { ideal: VIDEO_LONG_EDGE_IDEAL, max: VIDEO_MAX_EDGE },
      resizeMode: 'none',
      frameRate: VIDEO_FRAME_RATE_CAPS,
    };
  }
  return {
    width: { ideal: VIDEO_LONG_EDGE_IDEAL, max: VIDEO_MAX_EDGE },
    height: { ideal: VIDEO_SHORT_EDGE_IDEAL, max: VIDEO_MAX_EDGE },
    resizeMode: 'none',
    frameRate: VIDEO_FRAME_RATE_CAPS,
  };
}

function buildVideoSwappedSensorCaps(orientation = getDeviceOrientation()) {
  // For mobile HALs that evaluate width/height in unrotated landscape sensor coordinates prior to
  // 90° portrait rotation, requesting `1280x720` uncropped yields full `720x1280` portrait output.
  return buildVideoUncroppedCaps(orientation === 'portrait' ? 'landscape' : 'portrait');
}

function buildVideoIdealCaps(orientation = getDeviceOrientation()) {
  if (orientation === 'portrait') {
    return {
      width: { ideal: VIDEO_SHORT_EDGE_IDEAL, max: VIDEO_MAX_EDGE },
      height: { ideal: VIDEO_LONG_EDGE_IDEAL, max: VIDEO_MAX_EDGE },
      aspectRatio: { ideal: PORTRAIT_ASPECT_IDEAL },
      frameRate: VIDEO_FRAME_RATE_CAPS,
    };
  }
  return {
    width: { ideal: VIDEO_LONG_EDGE_IDEAL, max: VIDEO_MAX_EDGE },
    height: { ideal: VIDEO_SHORT_EDGE_IDEAL, max: VIDEO_MAX_EDGE },
    aspectRatio: { ideal: LANDSCAPE_ASPECT_IDEAL },
    frameRate: VIDEO_FRAME_RATE_CAPS,
  };
}

function buildVideoBoundedOrientationCaps(orientation = getDeviceOrientation()) {
  if (orientation === 'portrait') {
    return {
      width: { ideal: VIDEO_SHORT_EDGE_IDEAL, max: VIDEO_MAX_EDGE },
      height: { ideal: VIDEO_LONG_EDGE_IDEAL, max: VIDEO_MAX_EDGE },
      aspectRatio: { ideal: PORTRAIT_ASPECT_IDEAL, max: PORTRAIT_ASPECT_MAX },
      frameRate: VIDEO_FRAME_RATE_CAPS,
    };
  }
  return {
    width: { ideal: VIDEO_LONG_EDGE_IDEAL, max: VIDEO_MAX_EDGE },
    height: { ideal: VIDEO_SHORT_EDGE_IDEAL, max: VIDEO_MAX_EDGE },
    aspectRatio: { ideal: LANDSCAPE_ASPECT_IDEAL, min: LANDSCAPE_ASPECT_MIN },
    frameRate: VIDEO_FRAME_RATE_CAPS,
  };
}

function buildVideoCapsForStrategy(strategy, orientation = getDeviceOrientation()) {
  switch (strategy) {
    case 'native':
      return { resizeMode: 'none', frameRate: VIDEO_FRAME_RATE_CAPS };
    case 'swapped':
      return buildVideoSwappedSensorCaps(orientation);
    case 'viewport':
      return buildVideoIdealCaps(orientation);
    case 'bounded':
      return buildVideoBoundedOrientationCaps(orientation);
    case 'uncropped':
    default:
      return buildVideoUncroppedCaps(orientation);
  }
}

function buildSelectorVideoPresets(
  selector,
  orientation = getDeviceOrientation(),
  strategy = 'uncropped',
) {
  return [
    { ...selector, ...buildVideoCapsForStrategy(strategy, orientation) },
    { ...selector, frameRate: VIDEO_FRAME_RATE_CAPS },
    { ...selector },
  ];
}

function getTrackDimensions(track) {
  if (!track || typeof track.getSettings !== 'function') {
    return null;
  }
  const settings = track.getSettings();
  const width = typeof settings?.width === 'number' ? settings.width : 0;
  const height = typeof settings?.height === 'number' ? settings.height : 0;
  if (width > 0 && height > 0) {
    return { width, height };
  }
  return null;
}

function dimsMatchOrientation(dims, orientation) {
  if (!dims || !(dims.width > 0) || !(dims.height > 0)) {
    return false;
  }
  return orientation === 'portrait' ? dims.height > dims.width : dims.width > dims.height;
}

function trackMatchesOrientation(track, orientation) {
  return dimsMatchOrientation(getTrackDimensions(track), orientation);
}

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
let nextRingtoneToken = 1;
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

function stopRingtoneOwnedBy(token) {
  if (!activeRingtone || token === null || token === undefined) {
    return;
  }
  if (activeRingtone.token !== token) {
    return;
  }
  js_stop_all_ringtones();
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
    return 0;
  }
  resumeAudioContextIfNeeded(ctx);
  const token = nextRingtoneToken++;
  const state = {
    token,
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
  return token;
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
    const res = ms.setMicrophoneActive(Boolean(active));
    if (res && typeof res.catch === 'function') {
      res.catch(() => {});
    }
  } catch {
    // Feature-detected individually for Safari/Firefox compatibility.
  }
}

function safeSetCameraActive(ms, active) {
  if (!ms || typeof ms.setCameraActive !== 'function') {
    return;
  }
  try {
    const res = ms.setCameraActive(Boolean(active));
    if (res && typeof res.catch === 'function') {
      res.catch(() => {});
    }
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

function isAuxCodecMime(lower) {
  return (
    lower === 'video/rtx' ||
    lower === 'video/red' ||
    lower === 'video/ulpfec' ||
    lower === 'video/flexfec-03' ||
    lower === 'audio/cn' ||
    lower === 'audio/telephone-event'
  );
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
    if (!lower.startsWith(prefix) || isAuxCodecMime(lower)) {
      continue;
    }
    return mime;
  }
  return typeof codecs[0]?.mimeType === 'string' ? codecs[0].mimeType.trim() : '';
}

function extractPayloadTypeCodecMap(params, kind) {
  const codecs = params?.codecs;
  if (!Array.isArray(codecs) || codecs.length === 0) {
    return null;
  }
  const prefix = `${kind}/`;
  const map = {};
  let count = 0;
  for (const codec of codecs) {
    const mime = typeof codec?.mimeType === 'string' ? codec.mimeType.trim() : '';
    const lower = mime.toLowerCase();
    const pt = codec?.payloadType;
    if (
      !lower.startsWith(prefix) ||
      isAuxCodecMime(lower) ||
      !Number.isInteger(pt) ||
      pt < 0
    ) {
      continue;
    }
    map[pt] = mime;
    count += 1;
  }
  return count > 0 ? map : null;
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

function isUsableTransceiver(transceiver, retiredSet = null) {
  return Boolean(
    transceiver &&
      (!retiredSet || !retiredSet.has(transceiver)) &&
      transceiver.stopped !== true &&
      transceiver.direction !== 'stopped' &&
      transceiver.currentDirection !== 'stopped',
  );
}

function isVideoTransceiver(transceiver, retiredSet = null) {
  return Boolean(
    isUsableTransceiver(transceiver, retiredSet) &&
      getTransceiverMediaKind(transceiver) === 'video',
  );
}

function extractIceUfragFromSdp(sdp) {
  if (typeof sdp !== 'string' || sdp.length === 0) {
    return null;
  }
  for (const rawLine of sdp.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line.startsWith('a=ice-ufrag:')) {
      const val = line.slice(12).trim();
      if (val.length > 0) {
        return val;
      }
    }
  }
  return null;
}

function extractIceUfragFromCandidate(candidate) {
  if (typeof candidate !== 'string' || candidate.length === 0) {
    return null;
  }
  const match = /(?:^|\s)ufrag\s+([^\s]+)/i.exec(candidate);
  return match && match[1] ? match[1] : null;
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
    this.mediaEncryptionFailed = false;
    this.transformMode = caps.transformMode;
    this.callbacks = callbacks || {};
    this.callbackErrors = 0;
    this.ringtoneToken = null;
    this.nextReqId = 1;
    this.nextTransformId = 1;
    this.keyClearGen = 0;
    this.pendingWorkerReqs = new Map();
    this.transformedSenders = new WeakSet();
    this.transformedReceivers = new WeakSet();
    this.senderTransformIds = new WeakMap();
    this.receiverTransformIds = new WeakMap();
    this.transformOwners = new Map();
    this.intentionallyStoppedTransforms = new Set();
    this.retiredTransceivers = new WeakSet();
    this.pendingTracks = new Set();
    this.pendingScreenTracks = new Set();
    this.pendingMixers = new Set();
    this.liveMicTracks = new Set();
    this._disposeRejectors = new Set();
    this.pendingRemoteCandidatesByUfrag = new Map();
    this.acceptedRemoteUfrag = null;
    this.ignoredRemoteUfrags = new Set();
    this.retiredRemoteUfrags = new Set();
    this.pendingRemoteSdp = null;
    this.makingOffer = false;
    this.ignoreOffer = false;
    this.negotiationGen = 0;
    this.remoteOfferOpGen = 0;
    this.audioSenderBroken = false;
    this.screenAudioMixerOpGen = 0;
    this.boundAudioElement = null;
    this.boundLegacyVideoElement = null;
    this.sdpOpQueue = Promise.resolve();
    this.iceOpQueue = Promise.resolve();
    this.sinkOpQueue = Promise.resolve();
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
    this.desiredAudioOutputDeviceId = null;
    this.confirmedAudioOutputDeviceId = null;
    this.pendingAudioOutputDeviceId = null;
    this.sinkOpGen = 0;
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
    this.remoteLegacyCombinedStream = null;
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
    this.pipOpGen = 0;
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
    this.lastCameraOrientation = getDeviceOrientation();
    this.orientationSyncTimer = null;
    this.orientationCleanupFns = [];
    this.orientationAuditTimer = null;
    this.orientationAuditCleanup = null;
    this.orientationAuditTrack = null;
    this.orientationAuditElement = null;
    this.orientationRepairedTracks = new WeakSet();
    this.learnedOrientationStrategy = { portrait: null, landscape: null };
    this.trackCaptureStrategy = new WeakMap();
    this.orientationRepairFailedStrategies = new Set();
    this.orientationRepairOrientation = null;
    this.orientationRepairCount = 0;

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

    this._installOrientationListener();

    this.pc.onicecandidate = (event) => {
      if (this.disposed) {
        return;
      }
      if (!event.candidate || !event.candidate.candidate) {
        // Round 8f H4: Preserve generation-specific usernameFragment on outbound end-of-candidates
        // so Rust never misattributes EOC to a previous gathering cycle's remembered ufrag.
        const eocUfrag =
          (typeof event.candidate?.usernameFragment === 'string' &&
            event.candidate.usernameFragment.length > 0 &&
            event.candidate.usernameFragment) ||
          extractIceUfragFromSdp(this.pc?.localDescription?.sdp) ||
          null;
        this._call(
          'onIceCandidate',
          eocUfrag ? JSON.stringify({ candidate: '', usernameFragment: eocUfrag }) : '',
        );
        return;
      }
      const payload = {
        candidate: event.candidate.candidate,
        sdpMid: event.candidate.sdpMid ?? null,
        sdpMLineIndex:
          typeof event.candidate.sdpMLineIndex === 'number'
            ? event.candidate.sdpMLineIndex
            : null,
      };
      const candidateUfrag =
        (typeof event.candidate.usernameFragment === 'string' &&
          event.candidate.usernameFragment.length > 0 &&
          event.candidate.usernameFragment) ||
        extractIceUfragFromCandidate(event.candidate.candidate) ||
        extractIceUfragFromSdp(this.pc?.localDescription?.sdp);
      if (candidateUfrag) {
        payload.usernameFragment = candidateUfrag;
      }
      this._call('onIceCandidate', JSON.stringify(payload));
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
      if (this.disposed || this.mediaStopped || this.mediaEncryptionFailed) {
        return;
      }
      const track = event.track;
      if (!track) {
        return;
      }
      const transceiver =
        event.transceiver ||
        (event.receiver && this.pc
          ? this.pc
              .getTransceivers()
              .find((t) => isUsableTransceiver(t, this.retiredTransceivers) && t.receiver === event.receiver)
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
        try {
          this._attachReceiverTransform(event.receiver, mediaKind);
        } catch (err) {
          stopTracks([track]);
          const reason =
            err instanceof Error ? err.message : String(err || 'receiver transform attach failed');
          this._failMediaEncryption(`Call encryption receiver setup failed (${mediaKind}): ${reason}`);
          return;
        }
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
        this.callbackErrors += 1;
        // Never let callback errors crash browser event dispatch.
      }
    }
  }

  _emitError(message) {
    this._call('onError', String(message));
  }

  _failMediaEncryption(message) {
    if (this.mediaEncryptionFailed) {
      return;
    }
    this.mediaEncryptionFailed = true;
    this._emitError(message || 'Call encryption transform setup failed.');
  }

  _registerPendingTrack(track, isScreen = false) {
    if (!track) {
      return;
    }
    this.pendingTracks.add(track);
    if (isScreen) {
      this.pendingScreenTracks.add(track);
    }
  }

  _unregisterPendingTrack(track) {
    if (!track) {
      return;
    }
    this.pendingTracks.delete(track);
    this.pendingScreenTracks.delete(track);
  }

  _registerPendingMixer(mixer) {
    if (mixer) {
      this.pendingMixers.add(mixer);
    }
  }

  _unregisterPendingMixer(mixer) {
    if (mixer) {
      this.pendingMixers.delete(mixer);
    }
  }

  _cancelPendingOps(reason = 'call bridge is disposed') {
    if (this._disposeRejectors.size === 0) {
      return;
    }
    const err = new Error(reason);
    const rejectors = Array.from(this._disposeRejectors);
    this._disposeRejectors.clear();
    for (const rej of rejectors) {
      try {
        rej(err);
      } catch {
        // Ignore rejector errors.
      }
    }
  }

  _raceDisposed(promise, label = 'operation') {
    if (this.disposed || this.mediaStopped) {
      if (promise && typeof promise.catch === 'function') {
        promise.catch(() => {});
      }
      return Promise.reject(new Error(`call bridge is disposed (${label})`));
    }
    return new Promise((resolve, reject) => {
      let settled = false;
      const onDispose = (err) => {
        if (settled) {
          return;
        }
        settled = true;
        reject(err);
      };
      this._disposeRejectors.add(onDispose);
      Promise.resolve(promise).then(
        (val) => {
          this._disposeRejectors.delete(onDispose);
          if (!settled) {
            settled = true;
            resolve(val);
          }
        },
        (err) => {
          this._disposeRejectors.delete(onDispose);
          if (!settled) {
            settled = true;
            reject(err);
          }
        },
      );
    });
  }

  playRingtone(incoming) {
    if (this.disposed || this.mediaStopped) {
      return;
    }
    this.ringtoneToken = js_play_ringtone(Boolean(incoming));
  }

  stopRingtone() {
    if (this.ringtoneToken !== null) {
      const token = this.ringtoneToken;
      this.ringtoneToken = null;
      stopRingtoneOwnedBy(token);
    }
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
    return this.pc.getTransceivers().filter((t) => isVideoTransceiver(t, this.retiredTransceivers));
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
    if (!transceiver || !isVideoTransceiver(transceiver, this.retiredTransceivers)) {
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
    try {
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
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err || 'sender transform failed');
      this._failMediaEncryption(`Call encryption sender setup failed (${mediaKind}): ${reason}`);
      throw err;
    }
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
    try {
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
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err || 'receiver transform failed');
      this._failMediaEncryption(`Call encryption receiver setup failed (${mediaKind}): ${reason}`);
      throw err;
    }
  }

  _attachAllCurrentReceiverTransforms() {
    if (!this.pc) {
      return;
    }
    for (const transceiver of this.pc.getTransceivers()) {
      if (!isUsableTransceiver(transceiver, this.retiredTransceivers)) {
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

  _postCodecHint(operation, mediaKind, mimeType, payloadTypes = null) {
    if (this.disposed || !this.worker || (!mimeType && !payloadTypes)) {
      return;
    }
    const key = `${operation}:${mediaKind}`;
    const fingerprint = `${mimeType || ''}|${payloadTypes ? JSON.stringify(payloadTypes) : ''}`;
    if (this.lastCodecHints.get(key) === fingerprint) {
      return;
    }
    this.lastCodecHints.set(key, fingerprint);
    try {
      this.worker.postMessage({
        type: 'setCodecHint',
        operation,
        mediaKind,
        mimeType: mimeType || '',
        payloadTypes,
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
      if (!isUsableTransceiver(transceiver, this.retiredTransceivers)) {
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
          const sendParams = transceiver.sender.getParameters();
          const sendMime = pickPrimaryCodecMime(sendParams, rawKind);
          const sendPts = extractPayloadTypeCodecMap(sendParams, rawKind);
          if (sendMime || sendPts) {
            this._postCodecHint('encrypt', hintKind, sendMime, sendPts);
          }
        }
      } catch {
        // getParameters is best-effort.
      }
      try {
        if (transceiver.receiver && typeof transceiver.receiver.getParameters === 'function') {
          const recvParams = transceiver.receiver.getParameters();
          const recvMime = pickPrimaryCodecMime(recvParams, rawKind);
          const recvPts = extractPayloadTypeCodecMap(recvParams, rawKind);
          if (recvMime || recvPts) {
            this._postCodecHint('decrypt', hintKind, recvMime, recvPts);
          }
        }
      } catch {
        // getParameters is best-effort.
      }
    }
  }

  _acquireWakeLock() {
    if (this.wakeLock && this.wakeLock.released === true) {
      this.wakeLock = null;
    }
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
        if (
          this.disposed ||
          this.mediaStopped ||
          reqId !== this.wakeLockRequestId ||
          sentinel?.released === true
        ) {
          sentinel?.release?.().catch(() => {});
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
        if (el.isConnected === false || this.pipVideoEl !== el) {
          this.pendingAutoPip = false;
          this.autoEnteredPip = false;
          void this._exitOurPip(el);
          return;
        }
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
        this.pipOpGen += 1;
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
    // P2.15: Invalidate any pending PiP entry targeting the detaching/unmounting element so a
    // late-resolving `requestPictureInPicture()` immediately exits instead of stranding PiP.
    this.pipOpGen += 1;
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
      const myPipGen = ++this.pipOpGen;
      this.pendingAutoPip = true;
      this._bindPipElementListeners(el);
      try {
        await el.requestPictureInPicture();
      } catch {
        // Swallow NotAllowedError / InvalidStateError cleanly so auto-PiP never rejects unhandled.
        this.pendingAutoPip = false;
        if (myPipGen === this.pipOpGen && !this._isOurVideoInPip()) {
          this._unbindPipElementListeners();
        }
        return;
      }
      const wasPendingAuto = this.pendingAutoPip;
      this.pendingAutoPip = false;
      const elStillConnected =
        el.isConnected !== false &&
        (!el.id ||
          typeof document.getElementById !== 'function' ||
          document.getElementById(el.id) === el);
      const staleOrDetached =
        this.disposed ||
        this.mediaStopped ||
        myPipGen !== this.pipOpGen ||
        !elStillConnected ||
        this.pipVideoEl !== el;
      if (staleOrDetached) {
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
        if (!this.disposed && !this.mediaStopped && !this._isOurVideoInPip()) {
          if (this.pipVideoEl === el) {
            this._unbindPipElementListeners();
          }
          this._setPipActive(false);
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
      if (document.pictureInPictureElement !== el) {
        this._setPipActive(this._isOurVideoInPip());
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
    const hasLiveMic = Boolean(this.localAudioTrack && this.localAudioTrack.readyState === 'live');
    safeSetMicrophoneActive(ms, hasLiveMic && !this.audioMuted);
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
    const hasLiveMic = Boolean(this.localAudioTrack && this.localAudioTrack.readyState === 'live');
    safeSetMicrophoneActive(ms, hasLiveMic && !Boolean(audioMuted));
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
        if (document.visibilityState === 'visible') {
          this._acquireWakeLock();
          if (this.autoEnteredPip) {
            this.autoEnteredPip = false;
            if (this._isOurVideoInPip()) {
              void this._exitOurPip();
            } else {
              this._setPipActive(false);
            }
          }
        }
      };
      document.addEventListener('visibilitychange', this.boundOnVisibilityChange);
    }
  }

  _deactivateCallMediaSession() {
    this.pipOpGen += 1;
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
        const myPipGen = ++this.pipOpGen;
        this.pendingAutoPip = false;
        this._bindPipElementListeners(el);
        try {
          await el.requestPictureInPicture();
        } catch (err) {
          if (myPipGen === this.pipOpGen && !this._isOurVideoInPip()) {
            this._unbindPipElementListeners();
          }
          throw err;
        }
        const elStillConnected =
          el.isConnected !== false &&
          (!el.id ||
            typeof document.getElementById !== 'function' ||
            document.getElementById(el.id) === el);
        if (
          this.disposed ||
          this.mediaStopped ||
          myPipGen !== this.pipOpGen ||
          !elStillConnected ||
          this.pipVideoEl !== el
        ) {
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
          if (!this.disposed && !this.mediaStopped) {
            if (this.pipVideoEl === el) {
              this._unbindPipElementListeners();
            }
            this._setPipActive(this._isOurVideoInPip());
          }
          return false;
        }
        if (document.pictureInPictureElement !== el) {
          const activeNow = this._isOurVideoInPip();
          this._setPipActive(activeNow);
          return activeNow;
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
    if (msg.type === 'transformClosed') {
      const tid = msg.transformId;
      if (tid != null) {
        const entry = this.transformOwners.get(tid);
        this.transformOwners.delete(tid);
        this.intentionallyStoppedTransforms.delete(tid);
        if (entry) {
          if (entry.kind === 'sender') {
            this.transformedSenders.delete(entry.owner);
            this.senderTransformIds.delete(entry.owner);
          } else if (entry.kind === 'receiver') {
            this.transformedReceivers.delete(entry.owner);
            this.receiverTransformIds.delete(entry.owner);
          }
        }
      }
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
        pending.reject(new Error(msg.error || 'worker key operation failed'));
      } else if (pending.validate && !pending.validate(msg)) {
        pending.reject(
          new Error(
            `unexpected worker response type '${String(msg.type)}' for request ${pending.kind || 'rpc'}`,
          ),
        );
      } else {
        pending.resolve(msg);
      }
    }
  }

  _rejectPendingWorkerReqs(reason, filterKind = null) {
    const err = new Error(reason);
    for (const [reqId, pending] of Array.from(this.pendingWorkerReqs.entries())) {
      if (filterKind && !filterKind.has(pending.kind)) {
        continue;
      }
      this.pendingWorkerReqs.delete(reqId);
      clearTimeout(pending.timer);
      pending.reject(err);
    }
  }

  _workerRequest(message, transfer = [], validate = null) {
    if (this.disposed || !this.worker) {
      return Promise.reject(new Error('call bridge is disposed'));
    }
    const requestId = this.nextReqId++;
    const kind = message?.type || 'rpc';
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this.pendingWorkerReqs.delete(requestId)) {
          reject(new Error(`call crypto worker request '${kind}' timed out`));
        }
      }, WORKER_RPC_TIMEOUT_MS);
      this.pendingWorkerReqs.set(requestId, { resolve, reject, timer, kind, validate });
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
    const normalizedEpoch = epoch >>> 0;
    const deferSend = Boolean(deferSendActivation);
    let sk = null;
    let si = null;
    let rk = null;
    let ri = null;
    const zeroUntransferred = () => {
      if (sk && sk.byteLength > 0) sk.fill(0);
      if (si && si.byteLength > 0) si.fill(0);
      if (rk && rk.byteLength > 0) rk.fill(0);
      if (ri && ri.byteLength > 0) ri.fill(0);
    };
    let req;
    try {
      sk = new Uint8Array(32);
      sk.set(sendKey);
      si = new Uint8Array(12);
      si.set(sendIv);
      rk = new Uint8Array(32);
      rk.set(recvKey);
      ri = new Uint8Array(12);
      ri.set(recvIv);
      req = this._workerRequest(
        {
          type: 'setKeys',
          epoch: normalizedEpoch,
          sendKey: sk,
          sendIv: si,
          recvKey: rk,
          recvIv: ri,
          deferSendActivation: deferSend,
        },
        [sk.buffer, si.buffer, rk.buffer, ri.buffer],
        (msg) =>
          msg.type === 'keysInstalled' &&
          msg.epoch === normalizedEpoch &&
          msg.sendActivated === !deferSend,
      );
    } catch (err) {
      return Promise.reject(err);
    } finally {
      zeroUntransferred();
    }
    return req.then(() => undefined);
  }

  activateSendEpoch(epoch) {
    if (this.disposed || this.mediaStopped || !this.worker) {
      return;
    }
    const normalizedEpoch = epoch >>> 0;
    const clearGen = this.keyClearGen;
    this._workerRequest(
      {
        type: 'activateSendEpoch',
        epoch: normalizedEpoch,
      },
      [],
      (msg) => msg.type === 'sendEpochActivated' && msg.epoch === normalizedEpoch,
    ).catch((err) => {
      // P3 #9: Standalone `clearKeys()` intentionally cancels prior in-flight activations; do not
      // convert that expected cancellation into a fatal call error.
      if (!this.disposed && !this.mediaStopped && clearGen === this.keyClearGen) {
        this._emitError(
          `Call send key activation failed for epoch ${normalizedEpoch}: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    });
  }

  clearKeys() {
    this.keyClearGen += 1;
    this.lastCodecHints.clear();
    this._rejectPendingWorkerReqs(
      'call keys cleared before completion',
      new Set(['setKeys', 'activateSendEpoch']),
    );
    if (this.disposed || !this.worker) {
      return;
    }
    this._workerRequest(
      { type: 'clearKeys', shutdown: false },
      [],
      (msg) => msg.type === 'keysCleared',
    ).catch(() => {
      // Standalone key clear failure is best-effort if worker terminates concurrently.
    });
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

  _enqueueSinkOp(fn) {
    const run = async () => await fn();
    const next = this.sinkOpQueue.then(run, run);
    this.sinkOpQueue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  _currentDesiredAudioSink() {
    if (
      this.pendingAudioOutputDeviceId !== null &&
      this.pendingAudioOutputDeviceId !== undefined
    ) {
      return this.pendingAudioOutputDeviceId;
    }
    if (
      this.confirmedAudioOutputDeviceId !== null &&
      this.confirmedAudioOutputDeviceId !== undefined
    ) {
      return this.confirmedAudioOutputDeviceId;
    }
    return null;
  }

  _needsAudioSinkRouting(el) {
    if (!el || !canSetAudioOutput() || typeof el.setSinkId !== 'function') {
      return false;
    }
    const desiredSink = this._currentDesiredAudioSink();
    if (desiredSink === null) {
      return false;
    }
    return this.appliedSinkByElement.get(el) !== desiredSink;
  }

  _isCurrentMountedElement(el, elementId) {
    if (!el || typeof document === 'undefined') {
      return false;
    }
    if (el.isConnected === false) {
      return false;
    }
    if (elementId && document.getElementById(elementId) !== el) {
      return false;
    }
    return true;
  }

  _detachStaleElement(el) {
    if (!el) {
      return;
    }
    try {
      el.muted = true;
    } catch {
      // Ignore.
    }
    try {
      if (typeof el.pause === 'function') {
        el.pause();
      }
    } catch {
      // Ignore.
    }
    try {
      el.srcObject = null;
    } catch {
      // Ignore.
    }
  }

  _maybeApplyPreferredAudioSink(el, isAudible = false, expectedElementId = null) {
    if (!el || !canSetAudioOutput() || typeof el.setSinkId !== 'function') {
      return Promise.resolve({ ok: true, desiredSink: null });
    }
    // P2 #6 + P1.3 + Round 8f M9 / P2-7: Serialize opportunistic sink refreshes with explicit
    // `setAudioOutputDevice()` calls. Verify element identity before confirming routing, return
    // `{ ok, desiredSink }`, and surface audible routing errors explicitly.
    return this._enqueueSinkOp(async () => {
      if (this.disposed || this.mediaStopped) {
        return { ok: false, desiredSink: null };
      }
      if (expectedElementId && !this._isCurrentMountedElement(el, expectedElementId)) {
        return { ok: false, desiredSink: null };
      }
      const hasPending =
        this.pendingAudioOutputDeviceId !== null && this.pendingAudioOutputDeviceId !== undefined;
      const desiredSink = hasPending
        ? this.pendingAudioOutputDeviceId
        : this.confirmedAudioOutputDeviceId;
      if (desiredSink === null || desiredSink === undefined) {
        return { ok: true, desiredSink: null };
      }
      if (this.appliedSinkByElement.get(el) === desiredSink) {
        if (isAudible && hasPending) {
          this.confirmedAudioOutputDeviceId = desiredSink;
          this.selectedAudioOutputDeviceId = desiredSink || null;
          this.pendingAudioOutputDeviceId = null;
          this._call('onAudioOutputConfirmed', this.selectedAudioOutputDeviceId || '');
        }
        return { ok: true, desiredSink };
      }
      const opGen = this.sinkOpGen;
      try {
        await this._raceDisposed(el.setSinkId(desiredSink), 'applyPreferredAudioSink');
        if (
          !this.disposed &&
          !this.mediaStopped &&
          opGen === this.sinkOpGen &&
          (!expectedElementId || this._isCurrentMountedElement(el, expectedElementId))
        ) {
          const stillDesired = hasPending
            ? this.pendingAudioOutputDeviceId === desiredSink
            : this.confirmedAudioOutputDeviceId === desiredSink;
          if (stillDesired) {
            this.appliedSinkByElement.set(el, desiredSink);
            if (isAudible && hasPending) {
              this.confirmedAudioOutputDeviceId = desiredSink;
              this.selectedAudioOutputDeviceId = desiredSink || null;
              this.pendingAudioOutputDeviceId = null;
              this._call('onAudioOutputConfirmed', this.selectedAudioOutputDeviceId || '');
            }
            return { ok: true, desiredSink };
          }
        }
        return { ok: false, desiredSink };
      } catch (err) {
        if (this.appliedSinkByElement.get(el) === desiredSink) {
          this.appliedSinkByElement.delete(el);
        }
        if (
          isAudible &&
          !this.disposed &&
          !this.mediaStopped &&
          opGen === this.sinkOpGen &&
          (!expectedElementId || this._isCurrentMountedElement(el, expectedElementId))
        ) {
          const detail = err?.message ? String(err.message) : '';
          this._call(
            'onAudioOutputError',
            detail
              ? `Could not route call audio to the selected speaker: ${detail}`
              : 'Could not route call audio to the selected speaker. Choose another speaker in Devices.',
          );
        }
        return { ok: false, desiredSink };
      }
    });
  }

  _syncVideoElement(elementId, stream, { muted = true, forcePlay = false, applySink = false } = {}) {
    if (!elementId || typeof document === 'undefined') {
      return;
    }
    const el = document.getElementById(elementId);
    if (!el) {
      return;
    }
    if (applySink && !muted) {
      if (this.boundLegacyVideoElement && this.boundLegacyVideoElement !== el) {
        this._detachStaleElement(this.boundLegacyVideoElement);
      }
      this.boundLegacyVideoElement = el;
    }
    el.playsInline = true;
    const needsSinkRouting = applySink && !muted && this._needsAudioSinkRouting(el);
    const expectedSinkGen = this.sinkOpGen;
    el.muted = muted || needsSinkRouting;
    const sinkReady = applySink
      ? this._maybeApplyPreferredAudioSink(el, !muted, elementId)
      : null;
    const srcChanged = el.srcObject !== stream;
    if (srcChanged) {
      el.srcObject = stream;
    }
    const startPlayback = () => {
      if (
        this.disposed ||
        this.mediaStopped ||
        el.srcObject !== stream ||
        !this._isCurrentMountedElement(el, elementId) ||
        (applySink && !muted && this.boundLegacyVideoElement !== el)
      ) {
        return;
      }
      el.muted = muted;
      if (stream && typeof el.play === 'function') {
        el.play().catch(() => {});
      }
    };
    if (needsSinkRouting && sinkReady) {
      void sinkReady.then((res) => {
        if (
          !res?.ok ||
          this.disposed ||
          this.mediaStopped ||
          this.sinkOpGen !== expectedSinkGen ||
          !this._isCurrentMountedElement(el, elementId) ||
          this.boundLegacyVideoElement !== el
        ) {
          return;
        }
        const latestDesired = this._currentDesiredAudioSink();
        if (latestDesired !== null && this.appliedSinkByElement.get(el) !== latestDesired) {
          return;
        }
        startPlayback();
      });
    } else if (stream && typeof el.play === 'function' && (forcePlay || srcChanged || el.paused)) {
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

    const prevCamEl =
      this.localCameraElementId &&
      typeof document !== 'undefined' &&
      typeof document.getElementById === 'function'
        ? document.getElementById(this.localCameraElementId)
        : null;
    const camSrcChanged = Boolean(prevCamEl && prevCamEl.srcObject !== localCamStream);

    this._syncVideoElement(this.localCameraElementId, localCamStream, {
      muted: true,
      forcePlay,
    });
    this._syncVideoElement(this.localScreenElementId, localScrStream, {
      muted: true,
      forcePlay,
    });
    if (
      camLive &&
      localCamStream === this.localCameraStream &&
      !this.initialMediaInFlight &&
      this.videoEnabled &&
      this.localVideoTrack &&
      !this.orientationRepairedTracks.has(this.localVideoTrack)
    ) {
      this._schedulePostCaptureOrientationAudit(this.localVideoTrack, {
        deferElementRead: camSrcChanged,
      });
    }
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
    if (!muteRemoteVideo && this.remoteCameraElementId && audioTracks.length > 0) {
      // P3.13: Legacy video-only attachment (`attachRemoteMedia(videoId, null)`) has no dedicated
      // audio sink; combine active remote video and live remote audio tracks so playback has audio.
      const combinedTracks = [];
      if (remCamStream && typeof remCamStream.getVideoTracks === 'function') {
        for (const vt of remCamStream.getVideoTracks()) {
          if (vt && vt.readyState === 'live') {
            combinedTracks.push(vt);
          }
        }
      }
      for (const at of audioTracks) {
        combinedTracks.push(at);
      }
      const existingTracks =
        this.remoteLegacyCombinedStream &&
        typeof this.remoteLegacyCombinedStream.getTracks === 'function'
          ? this.remoteLegacyCombinedStream.getTracks()
          : [];
      const sameCombined =
        existingTracks.length === combinedTracks.length &&
        combinedTracks.every((t, idx) => existingTracks[idx] === t);
      if (!sameCombined) {
        this.remoteLegacyCombinedStream = new MediaStream(combinedTracks);
      }
      remCamStream = this.remoteLegacyCombinedStream;
    } else {
      this.remoteLegacyCombinedStream = null;
    }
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
      if (this.boundAudioElement && this.boundAudioElement !== audioEl) {
        // Round 8f P2-7: Synchronously mute, pause, and detach any replaced `#call-remote-audio`
        // DOM instance so an asynchronous `setSinkId()` callback on the old element can never
        // unmute or start dual playback.
        this._detachStaleElement(this.boundAudioElement);
      }
      this.boundAudioElement = audioEl || null;
      if (audioEl) {
        const expectedAudioId = this.remoteAudioElementId;
        const needsSinkRouting = this._needsAudioSinkRouting(audioEl);
        const expectedSinkGen = this.sinkOpGen;
        if (needsSinkRouting) {
          // Round 8f M9: Keep `#call-remote-audio` muted until `setSinkId()` succeeds on this
          // specific element so a remounted element never leaks onto the wrong default speaker.
          audioEl.muted = true;
        }
        const sinkReady = this._maybeApplyPreferredAudioSink(audioEl, true, expectedAudioId);
        const audioSrcChanged = audioEl.srcObject !== this.remoteAudioStream;
        if (audioSrcChanged) {
          audioEl.srcObject = this.remoteAudioStream;
        }
        const shouldPlay =
          this.remoteAudioStream &&
          typeof audioEl.play === 'function' &&
          (forcePlay ||
            audioSrcChanged ||
            needsSinkRouting ||
            audioEl.muted ||
            (!this.autoplayBlocked && audioEl.paused));
        if (shouldPlay) {
          const startPlayback = () => {
            if (
              this.disposed ||
              this.mediaStopped ||
              audioEl.srcObject !== this.remoteAudioStream ||
              this.boundAudioElement !== audioEl ||
              !this._isCurrentMountedElement(audioEl, expectedAudioId)
            ) {
              return;
            }
            audioEl.muted = false;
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
          };
          if (needsSinkRouting) {
            // Gate audible playback behind successful `setSinkId()` routing for this element and
            // sink generation; if routing fails, stay muted rather than leaking on default output.
            void sinkReady.then((res) => {
              if (
                !res?.ok ||
                this.disposed ||
                this.mediaStopped ||
                this.sinkOpGen !== expectedSinkGen ||
                this.boundAudioElement !== audioEl ||
                !this._isCurrentMountedElement(audioEl, expectedAudioId)
              ) {
                return;
              }
              const latestDesired = this._currentDesiredAudioSink();
              if (
                latestDesired !== null &&
                this.appliedSinkByElement.get(audioEl) !== latestDesired
              ) {
                return;
              }
              startPlayback();
            });
          } else {
            startPlayback();
          }
        } else if (!needsSinkRouting) {
          audioEl.muted = false;
        }
      }
    } else if (this.boundAudioElement) {
      this._detachStaleElement(this.boundAudioElement);
      this.boundAudioElement = null;
    }
  }

  _syncMediaElements(forcePlay = false) {
    this._syncLocalElements(forcePlay);
    this._syncRemoteElements(forcePlay);
  }

  _wireLocalAudioTrackLifecycle(track) {
    if (!track) {
      return;
    }
    track.onended = () => {
      this.liveMicTracks.delete(track);
      if (this.disposed || this.mediaStopped || this.localAudioTrack !== track) {
        return;
      }
      // P2 #2: Serialize sender detachment through `_enqueueAudioSenderOp` and recheck track &
      // sender ownership inside the queue so an old mic ending during `switchAudioDevice()` can
      // never overwrite the replacement track with `replaceTrack(null)`.
      void this._enqueueAudioSenderOp(async () => {
        if (this.disposed || this.mediaStopped || this.localAudioTrack !== track) {
          return;
        }
        // P1 privacy invariant: align bridge mute state with Rust's forced-mute on unexpected
        // microphone disconnect so any subsequent `switchAudioDevice()` inherits `audioMuted = true`
        // and never transmits while the UI reports muted.
        this.audioMuted = true;
        // Round 8f M6: Apply mute through `_applyAudioMuteState()` (updating `micGain.gain.value`)
        // instead of calling a nonexistent method on the plain mixer object, and guard mixer-node
        // errors so track/analyser cleanup and `onLocalAudioEnded` always run.
        try {
          this._applyAudioMuteState();
        } catch {
          // Best-effort mixer mute; never abort lifecycle cleanup.
        }
        this.localStream.removeTrack(track);
        this.localAudioTrack = null;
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
        if (!this.screenAudioMixer && this.audioSender && this.audioSender.track === track) {
          try {
            await this._raceDisposed(this.audioSender.replaceTrack(null), 'detachEndedMic');
          } catch {
            // Ignore sender failure on closed peer connection.
          }
        }
        if (!this.disposed && !this.mediaStopped) {
          this._syncMediaSessionStates();
          this._call('onLocalAudioEnded');
        }
      });
    };
  }

  _wireLocalVideoTrackLifecycle(track) {
    if (!track) {
      return;
    }
    track.onended = () => {
      if (this.disposed || this.mediaStopped || this.localVideoTrack !== track) {
        return;
      }
      this._clearPostCaptureOrientationAudit();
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

  _recordCameraTrack(track, fallbackFacing, explicitDeviceId = null, capturedOrientation = null) {
    const info = detectTrackCameraInfo(track, fallbackFacing || this.preferredFacingMode || 'user');
    if (!info.deviceId && explicitDeviceId) {
      info.deviceId = explicitDeviceId;
    }
    this.currentCameraInfo = info;
    this.preferredFacingMode = info.facingMode;
    this.lastCameraOrientation = capturedOrientation || getDeviceOrientation();
    if (info.deviceId) {
      this.selectedVideoDeviceId = info.deviceId;
    }
    return info;
  }

  _preferredCaptureStrategy(orientation = getDeviceOrientation()) {
    return this.learnedOrientationStrategy[orientation] || 'uncropped';
  }

  _resetOrientationRepairState(orientation = getDeviceOrientation()) {
    this.orientationRepairOrientation = orientation;
    this.orientationRepairFailedStrategies.clear();
    this.orientationRepairCount = 0;
  }

  _recordCaptureStrategy(track, strategy) {
    if (track && strategy) {
      this.trackCaptureStrategy.set(track, strategy);
    }
  }

  _nextRepairStrategy(orientation, failedSet) {
    const order = ORIENTATION_REPAIR_STRATEGIES;
    for (const candidate of order) {
      if (!failedSet.has(candidate)) {
        return candidate;
      }
    }
    return null;
  }

  _videoConstraintPresets(
    videoDeviceId,
    facingMode,
    orientation = getDeviceOrientation(),
    strategy = this._preferredCaptureStrategy(orientation),
  ) {
    const idealFacing = facingMode === 'environment' ? 'environment' : 'user';
    const presets = [];
    if (videoDeviceId) {
      presets.push(
        ...buildSelectorVideoPresets({ deviceId: { ideal: videoDeviceId } }, orientation, strategy),
      );
    }
    presets.push(
      ...buildSelectorVideoPresets({ facingMode: { ideal: idealFacing } }, orientation, strategy),
    );
    presets.push(true);
    return presets;
  }

  _installOrientationListener() {
    if (this.disposed || this.mediaStopped || this.orientationCleanupFns.length > 0) {
      return;
    }
    const onChange = () => this._scheduleOrientationSync();
    if (
      typeof globalThis.screen !== 'undefined' &&
      globalThis.screen?.orientation &&
      typeof globalThis.screen.orientation.addEventListener === 'function'
    ) {
      try {
        globalThis.screen.orientation.addEventListener('change', onChange);
        this.orientationCleanupFns.push(() => {
          globalThis.screen?.orientation?.removeEventListener?.('change', onChange);
        });
      } catch {
        // Ignore partial screen.orientation shims.
      }
    }
    if (typeof globalThis.addEventListener === 'function') {
      try {
        globalThis.addEventListener('orientationchange', onChange);
        this.orientationCleanupFns.push(() => {
          globalThis.removeEventListener?.('orientationchange', onChange);
        });
      } catch {
        // Ignore partial window event shims.
      }
      try {
        globalThis.addEventListener('resize', onChange);
        this.orientationCleanupFns.push(() => {
          globalThis.removeEventListener?.('resize', onChange);
        });
      } catch {
        // Ignore partial window resize shims.
      }
    }
    if (typeof globalThis.matchMedia === 'function') {
      try {
        const mql = globalThis.matchMedia('(orientation: portrait)');
        if (mql && typeof mql.addEventListener === 'function') {
          mql.addEventListener('change', onChange);
          this.orientationCleanupFns.push(() => {
            mql.removeEventListener?.('change', onChange);
          });
        } else if (mql && typeof mql.addListener === 'function') {
          mql.addListener(onChange);
          this.orientationCleanupFns.push(() => {
            mql.removeListener?.(onChange);
          });
        }
      } catch {
        // Ignore partial matchMedia shims.
      }
    }
  }

  _clearPostCaptureOrientationAudit() {
    if (this.orientationAuditTimer !== null) {
      clearTimeout(this.orientationAuditTimer);
      this.orientationAuditTimer = null;
    }
    const cleanup = this.orientationAuditCleanup;
    this.orientationAuditCleanup = null;
    this.orientationAuditTrack = null;
    this.orientationAuditElement = null;
    if (typeof cleanup === 'function') {
      try {
        cleanup();
      } catch {
        // Ignore cleanup errors.
      }
    }
  }

  _getLiveLocalCameraDimensions(track) {
    if (
      this.localCameraElementId &&
      typeof document !== 'undefined' &&
      typeof document.getElementById === 'function'
    ) {
      const el = document.getElementById(this.localCameraElementId);
      if (el && el.srcObject === this.localCameraStream && Number(el.readyState) >= 1) {
        const vw = Number(el.videoWidth) || 0;
        const vh = Number(el.videoHeight) || 0;
        if (vw > 0 && vh > 0) {
          return { width: vw, height: vh, fromElement: true };
        }
      }
    }
    const dims = getTrackDimensions(track);
    return dims ? { ...dims, fromElement: false } : null;
  }

  _needsImmediateOrientationEnforce(track, targetOrientation) {
    if (
      !track ||
      track.readyState !== 'live' ||
      typeof track.applyConstraints !== 'function'
    ) {
      return false;
    }
    const dims = getTrackDimensions(track);
    return Boolean(dims && !dimsMatchOrientation(dims, targetOrientation));
  }

  async _enforceTrackOrientation(
    track,
    targetOrientation,
    isActive = null,
    { requireKnownMismatch = false, excludeStrategies = null, preferredStrategy = null } = {},
  ) {
    if (
      !track ||
      track.readyState !== 'live' ||
      typeof track.applyConstraints !== 'function' ||
      this.disposed ||
      this.mediaStopped ||
      (isActive && !isActive())
    ) {
      return false;
    }
    const initialDims = getTrackDimensions(track);
    if (dimsMatchOrientation(initialDims, targetOrientation)) {
      return true;
    }
    if (requireKnownMismatch && !initialDims) {
      return false;
    }
    const candidates = [];
    const pushStrategy = (strategy) => {
      if (
        strategy &&
        !candidates.includes(strategy) &&
        (!excludeStrategies || !excludeStrategies.has(strategy))
      ) {
        candidates.push(strategy);
      }
    };
    pushStrategy(preferredStrategy);
    for (const strategy of ORIENTATION_REPAIR_STRATEGIES) {
      pushStrategy(strategy);
    }
    let anySucceeded = false;
    for (const strategy of candidates) {
      if (
        this.disposed ||
        this.mediaStopped ||
        track.readyState !== 'live' ||
        (isActive && !isActive())
      ) {
        return false;
      }
      const caps = buildVideoCapsForStrategy(strategy, targetOrientation);
      try {
        await this._raceDisposed(track.applyConstraints(caps), 'applyConstraints');
        anySucceeded = true;
      } catch {
        continue;
      }
      if (
        this.disposed ||
        this.mediaStopped ||
        track.readyState !== 'live' ||
        (isActive && !isActive())
      ) {
        return false;
      }
      if (
        trackMatchesOrientation(track, targetOrientation) ||
        (track === this.localVideoTrack &&
          dimsMatchOrientation(this._getLiveLocalCameraDimensions(track), targetOrientation))
      ) {
        this._recordCaptureStrategy(track, strategy);
        this.learnedOrientationStrategy[targetOrientation] = strategy;
        return true;
      }
    }
    const knownDims =
      track === this.localVideoTrack
        ? this._getLiveLocalCameraDimensions(track)
        : getTrackDimensions(track);
    return anySucceeded && !knownDims;
  }

  _schedulePostCaptureOrientationAudit(track, { deferElementRead = false } = {}) {
    if (
      !track ||
      this.disposed ||
      this.mediaStopped ||
      this.initialMediaInFlight ||
      !this.pc ||
      !this.videoEnabled ||
      this.localVideoTrack !== track ||
      track.readyState !== 'live' ||
      this.orientationRepairedTracks.has(track)
    ) {
      return;
    }

    const el =
      this.localCameraElementId &&
      typeof document !== 'undefined' &&
      typeof document.getElementById === 'function'
        ? document.getElementById(this.localCameraElementId)
        : null;

    if (
      this.orientationAuditTrack === track &&
      this.orientationAuditElement === el &&
      (this.orientationAuditTimer !== null || this.orientationAuditCleanup !== null)
    ) {
      return;
    }

    const triggerAuditRepair = (targetOrientation) => {
      this.orientationRepairedTracks.add(track);
      this._clearPostCaptureOrientationAudit();
      if (this.orientationRepairOrientation !== targetOrientation) {
        this._resetOrientationRepairState(targetOrientation);
      }
      const failedStrategy =
        this.trackCaptureStrategy.get(track) || this._preferredCaptureStrategy(targetOrientation);
      if (failedStrategy) {
        this.orientationRepairFailedStrategies.add(failedStrategy);
      }
      if (this.orientationRepairCount >= MAX_POST_CAPTURE_ORIENTATION_REPAIRS) {
        return;
      }
      if (!this._nextRepairStrategy(targetOrientation, this.orientationRepairFailedStrategies)) {
        return;
      }
      this.orientationRepairCount += 1;
      this._syncCameraOrientation({ force: true, failedStrategy }).catch(() => {});
    };

    const evaluate = () => {
      if (
        this.disposed ||
        this.mediaStopped ||
        this.initialMediaInFlight ||
        !this.pc ||
        !this.videoEnabled ||
        this.localVideoTrack !== track ||
        track.readyState !== 'live' ||
        this.orientationRepairedTracks.has(track)
      ) {
        return true;
      }
      const targetOrientation = getDeviceOrientation();
      const liveDims = this._getLiveLocalCameraDimensions(track);
      if (!liveDims) {
        return false;
      }
      if (dimsMatchOrientation(liveDims, targetOrientation)) {
        if (liveDims.fromElement) {
          const winningStrategy = this.trackCaptureStrategy.get(track);
          if (winningStrategy) {
            this.learnedOrientationStrategy[targetOrientation] = winningStrategy;
          }
          return true;
        }
        return false;
      }
      triggerAuditRepair(targetOrientation);
      return true;
    };

    const elHasDims = Boolean(
      !deferElementRead &&
        el &&
        el.srcObject === this.localCameraStream &&
        Number(el.readyState) >= 1 &&
        Number(el.videoWidth) > 0 &&
        Number(el.videoHeight) > 0,
    );
    if (elHasDims) {
      this._clearPostCaptureOrientationAudit();
      evaluate();
      return;
    }

    const initialDims = getTrackDimensions(track);
    if (!el && !initialDims) {
      return;
    }
    if (!el && initialDims && dimsMatchOrientation(initialDims, getDeviceOrientation())) {
      return;
    }
    if (!el && initialDims && !dimsMatchOrientation(initialDims, getDeviceOrientation())) {
      triggerAuditRepair(getDeviceOrientation());
      return;
    }

    this._clearPostCaptureOrientationAudit();
    this.orientationAuditTrack = track;
    this.orientationAuditElement = el;
    if (el && typeof el.addEventListener === 'function') {
      const onMeta = () => {
        if (evaluate()) {
          this._clearPostCaptureOrientationAudit();
        }
      };
      el.addEventListener('loadedmetadata', onMeta);
      el.addEventListener('loadeddata', onMeta);
      el.addEventListener('resize', onMeta);
      el.addEventListener('playing', onMeta);
      this.orientationAuditCleanup = () => {
        el.removeEventListener?.('loadedmetadata', onMeta);
        el.removeEventListener?.('loadeddata', onMeta);
        el.removeEventListener?.('resize', onMeta);
        el.removeEventListener?.('playing', onMeta);
      };
    }
    this.orientationAuditTimer = setTimeout(() => {
      this.orientationAuditTimer = null;
      const done = evaluate();
      if (done || !el) {
        this._clearPostCaptureOrientationAudit();
      }
    }, POST_CAPTURE_ORIENTATION_AUDIT_MS);
  }

  _uninstallOrientationListener() {
    if (this.orientationSyncTimer !== null) {
      clearTimeout(this.orientationSyncTimer);
      this.orientationSyncTimer = null;
    }
    this._clearPostCaptureOrientationAudit();
    const cleanups = this.orientationCleanupFns.splice(0);
    for (const cleanup of cleanups) {
      try {
        cleanup();
      } catch {
        // Ignore cleanup errors.
      }
    }
  }

  _scheduleOrientationSync() {
    if (this.disposed || this.mediaStopped || !this.pc) {
      return;
    }
    if (this.orientationSyncTimer !== null) {
      clearTimeout(this.orientationSyncTimer);
      this.orientationSyncTimer = null;
    }
    this.orientationSyncTimer = setTimeout(() => {
      this.orientationSyncTimer = null;
      if (this.disposed || this.mediaStopped || !this.pc) {
        return;
      }
      this._syncCameraOrientation().catch(() => {});
    }, ORIENTATION_RESYNC_DEBOUNCE_MS);
  }

  _syncCameraOrientation({ force = false, failedStrategy = null } = {}) {
    const run = async () => {
      if (this.disposed || this.mediaStopped || !this.pc || this.initialMediaInFlight) {
        return;
      }
      const targetOrientation = getDeviceOrientation();
      const track = this.localVideoTrack;
      if (!this.videoEnabled || !track || track.readyState !== 'live') {
        if (!track || track.readyState !== 'live') {
          this.lastCameraOrientation = targetOrientation;
        }
        return;
      }
      if (!force && targetOrientation === this.lastCameraOrientation) {
        return;
      }
      if (!force) {
        this._resetOrientationRepairState(targetOrientation);
      } else {
        if (this.orientationRepairOrientation !== targetOrientation) {
          this._resetOrientationRepairState(targetOrientation);
        }
        if (failedStrategy) {
          this.orientationRepairFailedStrategies.add(failedStrategy);
        }
        const trackStrat = this.trackCaptureStrategy.get(track);
        if (trackStrat) {
          this.orientationRepairFailedStrategies.add(trackStrat);
        }
      }
      const liveDims = this._getLiveLocalCameraDimensions(track);
      if (dimsMatchOrientation(liveDims, targetOrientation)) {
        this.lastCameraOrientation = targetOrientation;
        const winningStrategy = this.trackCaptureStrategy.get(track);
        if (winningStrategy && liveDims?.fromElement) {
          this.learnedOrientationStrategy[targetOrientation] = winningStrategy;
        }
        this._syncLocalElements();
        return;
      }

      // Capture the current user camera op generation WITHOUT incrementing it so a background
      // rotation resync never supersedes an explicit flip/switch/off request, while any newer user
      // camera action cleanly supersedes this resync across awaits.
      const expectedOpGen = this.cameraOpGen;
      const trackSettingsClaimedMatch =
        Boolean(liveDims?.fromElement) && trackMatchesOrientation(track, targetOrientation);

      // Phase 1: Try seamless in-place `applyConstraints` first (zero camera blink when supported),
      // unless decoded `<video>` pixels already disagreed with `track.getSettings()`.
      if (!trackSettingsClaimedMatch) {
        const appliedOk = await this._enforceTrackOrientation(
          track,
          targetOrientation,
          () =>
            expectedOpGen === this.cameraOpGen &&
            this.videoEnabled &&
            this.localVideoTrack === track,
          {
            preferredStrategy: force ? null : this._preferredCaptureStrategy(targetOrientation),
            excludeStrategies: force ? this.orientationRepairFailedStrategies : null,
          },
        );
        if (
          this.disposed ||
          this.mediaStopped ||
          !this.pc ||
          expectedOpGen !== this.cameraOpGen ||
          !this.videoEnabled ||
          this.localVideoTrack !== track ||
          track.readyState !== 'live'
        ) {
          return;
        }
        if (appliedOk) {
          this.lastCameraOrientation = targetOrientation;
          this._syncLocalElements();
          return;
        }
      }

      // Phase 2: Mobile drivers (notably iOS Safari & some Android devices) frequently ignore or
      // reject mid-stream aspect changes on `applyConstraints`. Release the hardware lock cleanly,
      // re-capture the same camera with the next untried orientation strategy, and swap the sender
      // track seamlessly via `replaceTrack()` without SDP renegotiation.
      const captureStrategy = force
        ? this._nextRepairStrategy(targetOrientation, this.orientationRepairFailedStrategies)
        : this._preferredCaptureStrategy(targetOrientation);
      if (!captureStrategy) {
        return;
      }
      const prevDeviceId =
        this.selectedVideoDeviceId ||
        this.currentCameraInfo?.deviceId ||
        track.getSettings?.()?.deviceId ||
        null;
      const prevFacing = this.currentCameraInfo?.facingMode || this.preferredFacingMode || 'user';
      this._releaseLocalCameraForSwitch();

      const presets = prevDeviceId
        ? [
            ...buildSelectorVideoPresets(
              { deviceId: { exact: prevDeviceId } },
              targetOrientation,
              captureStrategy,
            ),
            ...buildSelectorVideoPresets(
              { facingMode: { ideal: prevFacing } },
              targetOrientation,
              captureStrategy,
            ),
          ]
        : this._videoConstraintPresets(null, prevFacing, targetOrientation, captureStrategy);

      let newTrack = null;
      let committed = false;
      let prevToStop = null;
      try {
        try {
          const stream = await this._getUserMediaWithVideoPresets(
            false,
            presets,
            () => expectedOpGen === this.cameraOpGen,
          );
          newTrack = stream.getVideoTracks()[0] || null;
          const unused = stream.getTracks().filter((t) => t !== newTrack);
          if (unused.length > 0) {
            stopTracks(unused);
          }
          if (newTrack) {
            this._registerPendingTrack(newTrack);
            this._recordCaptureStrategy(newTrack, captureStrategy);
          }
          if (
            this.disposed ||
            this.mediaStopped ||
            !this.pc ||
            expectedOpGen !== this.cameraOpGen ||
            !this.videoEnabled
          ) {
            return;
          }
          if (!newTrack || newTrack.readyState !== 'live') {
            throw new Error(
              !newTrack
                ? 'no camera track returned on orientation change'
                : 'camera track ended during orientation change',
            );
          }
          if (this._needsImmediateOrientationEnforce(newTrack, targetOrientation)) {
            const exclude = new Set(this.orientationRepairFailedStrategies);
            exclude.add(captureStrategy);
            await this._enforceTrackOrientation(
              newTrack,
              targetOrientation,
              () => expectedOpGen === this.cameraOpGen && this.videoEnabled,
              { requireKnownMismatch: true, excludeStrategies: exclude },
            );
          }
          if (
            this.disposed ||
            this.mediaStopped ||
            !this.pc ||
            expectedOpGen !== this.cameraOpGen ||
            !this.videoEnabled ||
            newTrack.readyState !== 'live'
          ) {
            return;
          }
          newTrack.enabled = this.videoEnabled;
          await this._attachOrReplaceCameraTrack(newTrack);
          if (
            this.disposed ||
            this.mediaStopped ||
            !this.pc ||
            expectedOpGen !== this.cameraOpGen ||
            !this.videoEnabled ||
            newTrack.readyState !== 'live'
          ) {
            return;
          }
          this._unregisterPendingTrack(newTrack);
          const prev = this.localVideoTrack;
          this.localVideoTrack = newTrack;
          if (prev && prev !== newTrack) {
            this.localStream.removeTrack(prev);
            this.localCameraStream.removeTrack(prev);
            prevToStop = prev;
          }
          if (!this.localStream.getTrackById(newTrack.id)) {
            this.localStream.addTrack(newTrack);
          }
          replaceSingleStreamTrack(this.localCameraStream, newTrack);
          this._wireLocalVideoTrackLifecycle(newTrack);
          this._recordCameraTrack(newTrack, prevFacing, prevDeviceId, targetOrientation);
          const finalStrategy = this.trackCaptureStrategy.get(newTrack) || captureStrategy;
          if (trackMatchesOrientation(newTrack, targetOrientation)) {
            this.learnedOrientationStrategy[targetOrientation] = finalStrategy;
          }
          if (
            force &&
            (trackMatchesOrientation(newTrack, targetOrientation) ||
              this.orientationRepairCount >= MAX_POST_CAPTURE_ORIENTATION_REPAIRS)
          ) {
            this.orientationRepairedTracks.add(newTrack);
          }
          committed = true;
          this._syncLocalElements();
        } finally {
          if (newTrack) {
            this._unregisterPendingTrack(newTrack);
          }
          if (prevToStop) {
            stopTracks([prevToStop]);
          }
          if (
            newTrack &&
            (!committed ||
              this.disposed ||
              this.mediaStopped ||
              expectedOpGen !== this.cameraOpGen)
          ) {
            this._cleanupAbandonedCameraTrack(newTrack);
          }
        }
      } catch {
        if (
          !this.disposed &&
          !this.mediaStopped &&
          expectedOpGen === this.cameraOpGen &&
          this.videoEnabled
        ) {
          const restored = await this._restorePreviousCamera(
            prevDeviceId,
            prevFacing,
            true,
            expectedOpGen,
          );
          if (restored) {
            this.lastCameraOrientation = targetOrientation;
          } else if (
            !this.disposed &&
            !this.mediaStopped &&
            expectedOpGen === this.cameraOpGen
          ) {
            this._handleLostLocalCamera();
          }
        }
      }
    };
    const next = this.cameraOpQueue.then(run, run);
    this.cameraOpQueue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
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
    this._clearPostCaptureOrientationAudit();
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

  _cleanupAbandonedCameraTrack(track) {
    if (!track) {
      return;
    }
    this._unregisterPendingTrack(track);
    if (this.localVideoTrack === track) {
      this.localStream.removeTrack(track);
      this.localCameraStream.removeTrack(track);
      this.localVideoTrack = null;
    }
    if (this.videoSender?.track === track) {
      this.videoSender.replaceTrack(null).catch(() => {});
    }
    stopTracks([track]);
  }

  async _restorePreviousCamera(prevDeviceId, prevFacing, wasVideoEnabled, opGen) {
    if (this.disposed || this.mediaStopped || !this.pc || opGen !== this.cameraOpGen) {
      return false;
    }
    let track = null;
    let committed = false;
    let prevToStop = null;
    const captureOrientation = getDeviceOrientation();
    const captureStrategy = this._preferredCaptureStrategy(captureOrientation);
    try {
      const stream = await this._getUserMediaWithVideoPresets(
        false,
        this._videoConstraintPresets(
          prevDeviceId,
          prevFacing,
          captureOrientation,
          captureStrategy,
        ),
        () => opGen === this.cameraOpGen,
      );
      track = stream.getVideoTracks()[0] || null;
      const unused = stream.getTracks().filter((t) => t !== track);
      if (unused.length > 0) {
        stopTracks(unused);
      }
      if (track) {
        this._registerPendingTrack(track);
        this._recordCaptureStrategy(track, captureStrategy);
      }
      if (
        !track ||
        track.readyState !== 'live' ||
        this.disposed ||
        this.mediaStopped ||
        !this.pc ||
        opGen !== this.cameraOpGen
      ) {
        return false;
      }
      if (this._needsImmediateOrientationEnforce(track, captureOrientation)) {
        await this._enforceTrackOrientation(
          track,
          captureOrientation,
          () => opGen === this.cameraOpGen,
          { requireKnownMismatch: true, excludeStrategies: new Set([captureStrategy]) },
        );
      }
      if (
        track.readyState !== 'live' ||
        this.disposed ||
        this.mediaStopped ||
        !this.pc ||
        opGen !== this.cameraOpGen
      ) {
        return false;
      }
      track.enabled = wasVideoEnabled;
      await this._attachOrReplaceCameraTrack(track);
      if (
        track.readyState !== 'live' ||
        this.disposed ||
        this.mediaStopped ||
        !this.pc ||
        opGen !== this.cameraOpGen
      ) {
        return false;
      }
      this._unregisterPendingTrack(track);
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
      this._recordCameraTrack(track, prevFacing, prevDeviceId, captureOrientation);
      committed = true;
      this._syncLocalElements();
      if (wasVideoEnabled && getDeviceOrientation() !== this.lastCameraOrientation) {
        this._scheduleOrientationSync();
      }
      return true;
    } catch {
      if (!this.disposed && !this.mediaStopped && opGen === this.cameraOpGen) {
        this._syncLocalElements();
      }
      return false;
    } finally {
      if (track) {
        this._unregisterPendingTrack(track);
      }
      if (prevToStop) {
        stopTracks([prevToStop]);
      }
      if (
        track &&
        (!committed || this.disposed || this.mediaStopped || opGen !== this.cameraOpGen)
      ) {
        this._cleanupAbandonedCameraTrack(track);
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
        .find((t) => isUsableTransceiver(t, this.retiredTransceivers) && t.sender === this.audioSender);
      if (existingTransceiver) {
        this._attachSenderTransform(this.audioSender, 'audio');
        if (existingTransceiver.receiver) {
          this._attachReceiverTransform(existingTransceiver.receiver, 'audio');
        }
        await this._raceDisposed(this.audioSender.replaceTrack(track), 'replaceAudioTrack');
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
      if (!isUsableTransceiver(t, this.retiredTransceivers) || !t.sender) {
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
      await this._raceDisposed(sender.replaceTrack(track), 'attachAudioTrack');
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
      const transceiver = this.pc
        .getTransceivers()
        .find((t) => isUsableTransceiver(t, this.retiredTransceivers) && t.sender === sender);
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
          .find((t) => isUsableTransceiver(t, this.retiredTransceivers) && t.sender === this.videoSender) ||
        null;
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
      await this._raceDisposed(sender.replaceTrack(track), 'replaceCameraTrack');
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
        .find((t) => isUsableTransceiver(t, this.retiredTransceivers) && t.sender === sender);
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
      await this._raceDisposed(sender.replaceTrack(track), 'replaceScreenTrack');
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
    const setGain = (node, value) => {
      if (node?.gain) {
        try {
          node.gain.value = value;
        } catch {
          // Ignore gain errors on closed/detached AudioContext nodes.
        }
      }
    };
    setGain(this.pendingAudioMixer?.micGain, this.audioMuted ? 0 : 1);
    for (const pendingMixer of this.pendingMixers) {
      setGain(pendingMixer?.micGain, this.audioMuted ? 0 : 1);
    }
    if (this.pendingAudioTrack) {
      this.pendingAudioTrack.enabled = !this.audioMuted;
    }
    for (const rawMic of this.liveMicTracks) {
      if (!rawMic || rawMic.readyState !== 'live') {
        this.liveMicTracks.delete(rawMic);
        continue;
      }
      if (this.screenAudioMixer && rawMic === this.localAudioTrack) {
        // When the mixer owns outbound audio, mute is enforced via `screenAudioMixer.micGain`.
        rawMic.enabled = true;
      } else if (this.pendingAudioMixer && rawMic === this.pendingAudioMixer.micTrack) {
        // Keep raw track gated by mute until the mixer is committed on the sender.
        rawMic.enabled = !this.audioMuted;
      } else {
        rawMic.enabled = !this.audioMuted;
      }
    }
    if (this.screenAudioMixer) {
      setGain(this.screenAudioMixer.micGain, this.audioMuted ? 0 : 1);
      if (this.localAudioTrack && this.localAudioTrack.readyState === 'live') {
        this.localAudioTrack.enabled = true;
      }
    } else if (this.localAudioTrack) {
      this.localAudioTrack.enabled = !this.audioMuted;
    }
    this._syncMediaSessionStates();
  }

  async _ensureRunningAudioContext(ctx, timeoutMs = 1500) {
    if (!ctx || ctx.state === 'closed') {
      return false;
    }
    if (ctx.state === 'running') {
      return true;
    }
    if (ctx.state === 'suspended' || ctx.state === 'interrupted') {
      let timer = null;
      try {
        const resumePromise = ctx.resume();
        if (resumePromise && typeof resumePromise.then === 'function') {
          await Promise.race([
            this._raceDisposed(resumePromise, 'audioContextResume'),
            new Promise((resolve) => {
              timer = setTimeout(resolve, timeoutMs);
            }),
          ]);
        }
      } catch {
        return false;
      } finally {
        if (timer !== null) {
          clearTimeout(timer);
        }
      }
    }
    return !this.disposed && !this.mediaStopped && ctx.state === 'running';
  }

  _buildScreenAudioMixer(micTrack, screenAudioTrack) {
    const ctx = getSharedAudioContext(true);
    if (
      !ctx ||
      ctx.state !== 'running' ||
      !this.audioSender ||
      typeof ctx.createMediaStreamDestination !== 'function'
    ) {
      return null;
    }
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
        micTrack: micTrack || null,
        screenAudioTrack,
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
      if (mixDest?.stream && typeof mixDest.stream.getTracks === 'function') {
        stopTracks(mixDest.stream.getTracks());
      }
      return null;
    }
  }

  _disposeMixerNodes(mixer) {
    if (!mixer) {
      return;
    }
    this._unregisterPendingMixer(mixer);
    if (mixer.micGain?.gain) {
      try {
        mixer.micGain.gain.value = 0;
      } catch {
        // Ignore.
      }
    }
    if (mixer.screenGain?.gain) {
      try {
        mixer.screenGain.gain.value = 0;
      } catch {
        // Ignore.
      }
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
    if (mixer.mixDest?.stream && typeof mixer.mixDest.stream.getTracks === 'function') {
      stopTracks(mixer.mixDest.stream.getTracks());
    }
  }

  async _restoreRawAudioSenderUnlocked() {
    this._applyAudioMuteState();
    if (!this.disposed && !this.mediaStopped && this.audioSender) {
      const fallback =
        this.localAudioTrack && this.localAudioTrack.readyState === 'live'
          ? this.localAudioTrack
          : null;
      if (fallback) {
        fallback.enabled = !this.audioMuted;
      }
      let restored = false;
      try {
        await this._raceDisposed(this.audioSender.replaceTrack(fallback), 'restoreRawAudio');
        restored = true;
      } catch {
        // Round 8f M7: One bounded retry when restoring a still-live microphone after mixer
        // teardown before falling back to an explicit muted/device-error state.
        if (
          !this.disposed &&
          !this.mediaStopped &&
          this.audioSender &&
          fallback &&
          fallback.readyState === 'live'
        ) {
          try {
            await this._raceDisposed(
              this.audioSender.replaceTrack(fallback),
              'restoreRawAudioRetry',
            );
            restored = true;
          } catch {
            restored = false;
          }
        }
      }
      if (!this.disposed && !this.mediaStopped) {
        if (!restored && fallback && fallback.readyState === 'live') {
          // Round 8f P2-6: Record broken sender state so subsequent unmute/PTT cannot claim to
          // unmute over an ended sender until a live microphone is successfully reattached.
          this.audioSenderBroken = true;
          this.audioMuted = true;
          fallback.enabled = false;
          this._applyAudioMuteState();
          this._call('onLocalAudioEnded');
        } else {
          if (restored) {
            this.audioSenderBroken = false;
          }
          this._applyAudioMuteState();
        }
      }
      return restored;
    }
    return true;
  }

  async _setupScreenAudioMixer(screenAudioTrack, expectedScreenTrack, expectedOpGen) {
    if (!screenAudioTrack) {
      return false;
    }
    this._registerPendingTrack(screenAudioTrack, true);
    return await this._enqueueAudioSenderOp(async () => {
      const isValid = () =>
        !this.disposed &&
        !this.mediaStopped &&
        this.screenTrack === expectedScreenTrack &&
        expectedScreenTrack?.readyState === 'live' &&
        expectedOpGen === this.screenShareOpGen &&
        screenAudioTrack.readyState === 'live' &&
        Boolean(this.audioSender);

      if (!isValid()) {
        this._unregisterPendingTrack(screenAudioTrack);
        stopTracks([screenAudioTrack]);
        await this._teardownScreenAudioMixerUnlocked(true, null, expectedOpGen);
        return false;
      }

      const ctx = getSharedAudioContext(true);
      const running = await this._ensureRunningAudioContext(ctx);
      if (!running || !isValid()) {
        this._unregisterPendingTrack(screenAudioTrack);
        stopTracks([screenAudioTrack]);
        await this._teardownScreenAudioMixerUnlocked(true, null, expectedOpGen);
        return false;
      }

      const mixer = this._buildScreenAudioMixer(this.localAudioTrack, screenAudioTrack);
      if (!mixer) {
        this._unregisterPendingTrack(screenAudioTrack);
        stopTracks([screenAudioTrack]);
        await this._teardownScreenAudioMixerUnlocked(true, null, expectedOpGen);
        return false;
      }

      let committed = false;
      let replacedSender = false;
      this.pendingAudioMixer = mixer;
      this._registerPendingMixer(mixer);
      this._registerPendingTrack(mixer.mixedTrack, true);
      try {
        await this._raceDisposed(
          this.audioSender.replaceTrack(mixer.mixedTrack),
          'attachScreenAudioMixer',
        );
        replacedSender = true;
        if (!isValid()) {
          throw new Error('screen share superseded while attaching screen audio mix');
        }
        const prevMixer = this.screenAudioMixer;
        const prevAudio = this.screenAudioTrack;
        this.pendingAudioMixer = null;
        this._unregisterPendingMixer(mixer);
        this._unregisterPendingTrack(mixer.mixedTrack);
        this._unregisterPendingTrack(screenAudioTrack);
        this.screenAudioMixer = mixer;
        this.screenAudioTrack = screenAudioTrack;
        this.screenAudioMixerOpGen = expectedOpGen;
        this.audioSenderBroken = false;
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
          void this._teardownScreenAudioMixer(true, screenAudioTrack, expectedOpGen).finally(() => {
            this._call('onScreenAudioEnded');
          });
        };
        return true;
      } catch {
        if (this.pendingAudioMixer === mixer) {
          this.pendingAudioMixer = null;
        }
        this._unregisterPendingMixer(mixer);
        this._unregisterPendingTrack(mixer.mixedTrack);
        this._unregisterPendingTrack(screenAudioTrack);
        if (!committed) {
          this._disposeMixerNodes(mixer);
          stopTracks([screenAudioTrack]);
          const hadPrevMixer = Boolean(this.screenAudioMixer || this.screenAudioTrack);
          if (hadPrevMixer && this.screenAudioMixerOpGen === expectedOpGen) {
            await this._teardownScreenAudioMixerUnlocked(true, null, expectedOpGen);
          } else if (replacedSender && this.audioSender?.track === mixer.mixedTrack) {
            await this._restoreRawAudioSenderUnlocked();
          } else {
            this._applyAudioMuteState();
          }
        }
        return false;
      }
    });
  }

  async _teardownScreenAudioMixerUnlocked(
    restoreSender = true,
    expectedScreenAudio = null,
    expectedOpGen = null,
  ) {
    if (expectedScreenAudio && this.screenAudioTrack !== expectedScreenAudio) {
      return;
    }
    if (expectedOpGen !== null && this.screenAudioMixerOpGen !== expectedOpGen) {
      return;
    }
    const mixer = this.screenAudioMixer;
    const screenAudio = this.screenAudioTrack;
    this.screenAudioMixer = null;
    this.screenAudioTrack = null;
    this.screenAudioMixerOpGen = 0;

    // Round 8f M7 + P2-1: Silence display audio immediately, keep `mixer` registered in
    // `pendingMixers` across the awaited sender restore so `stopMediaAndKeys()` still stops
    // `mixer.mixedTrack` synchronously on abrupt teardown, and restore raw mic BEFORE disposing.
    if (mixer) {
      this._registerPendingMixer(mixer);
    }
    if (mixer?.screenGain?.gain) {
      try {
        mixer.screenGain.gain.value = 0;
      } catch {
        // Ignore gain errors on closed AudioContext nodes.
      }
    }
    if (screenAudio) {
      stopTracks([screenAudio]);
    }
    if (restoreSender) {
      await this._restoreRawAudioSenderUnlocked();
    }
    this._disposeMixerNodes(mixer);
    if (!this.disposed && !this.mediaStopped) {
      this._applyAudioMuteState();
    }
  }

  async _teardownScreenAudioMixer(
    restoreSender = true,
    expectedScreenAudio = null,
    expectedOpGen = null,
  ) {
    return await this._enqueueAudioSenderOp(() =>
      this._teardownScreenAudioMixerUnlocked(restoreSender, expectedScreenAudio, expectedOpGen),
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
      const startOrientation = getDeviceOrientation();
      const startStrategy = this._preferredCaptureStrategy(startOrientation);
      if (video) {
        this._resetOrientationRepairState(startOrientation);
      }
      let stream;
      if (video) {
        try {
          stream = await this._getUserMediaWithVideoPresets(
            preferredAudioConstraint,
            this._videoConstraintPresets(
              targetVideoDevice,
              this.preferredFacingMode,
              startOrientation,
              startStrategy,
            ),
            () => !audio || audioOpGen === this.audioOpGen || videoOpGen === this.cameraOpGen,
          );
        } catch (err) {
          if (audio && audioDeviceId && isOverconstrainedError(err)) {
            stream = await this._getUserMediaWithVideoPresets(
              true,
              this._videoConstraintPresets(
                targetVideoDevice,
                this.preferredFacingMode,
                startOrientation,
                startStrategy,
              ),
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
            if (this.disposed || this.mediaStopped || audioOpGen !== this.audioOpGen) {
              throw new Error(
                this.disposed || this.mediaStopped
                  ? 'call bridge was disposed while acquiring media'
                  : 'audio operation superseded',
              );
            }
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
      if (newAudio) {
        this._registerPendingTrack(newAudio);
        this.liveMicTracks.add(newAudio);
      }
      if (newVideo) {
        this._registerPendingTrack(newVideo);
        this._recordCaptureStrategy(newVideo, startStrategy);
      }

      let audioCommitted = false;
      let videoCommitted = false;
      let startedOk = false;
      let prevAudioToStop = null;
      let prevVideoToStop = null;
      try {
        // P2 #7: Fail closed when a requested capture track is missing or already ended instead
        // of resolving `startLocalMedia()` successfully with dead media.
        if (audio && (!newAudio || newAudio.readyState !== 'live')) {
          throw new Error('Microphone track ended before call media could start.');
        }
        if (video && (!newVideo || newVideo.readyState !== 'live')) {
          throw new Error('Camera track ended before call media could start.');
        }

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
          if (audioOpGen !== this.audioOpGen) {
            throw new Error('microphone startup superseded');
          }
          if (newAudio.readyState !== 'live') {
            throw new Error('Microphone track ended while starting call.');
          }
          this._unregisterPendingTrack(newAudio);
          const prev = this.localAudioTrack;
          this.localAudioTrack = newAudio;
          this.audioSenderBroken = false;
          const actualAudioId =
            typeof newAudio.getSettings === 'function' ? newAudio.getSettings()?.deviceId : null;
          this.selectedAudioDeviceId = actualAudioId || audioDeviceId || null;
          if (prev && prev !== newAudio) {
            this.localStream.removeTrack(prev);
            this.liveMicTracks.delete(prev);
            prevAudioToStop = prev;
          }
          if (!this.localStream.getTrackById(newAudio.id)) {
            this.localStream.addTrack(newAudio);
          }
          this._wireLocalAudioTrackLifecycle(newAudio);
          audioCommitted = true;
          this._applyAudioMuteState();
          this._setupLocalAnalyser();
        } else if (audio) {
          throw new Error('microphone startup superseded');
        }

        if (newVideo && videoOpGen === this.cameraOpGen) {
          if (this._needsImmediateOrientationEnforce(newVideo, startOrientation)) {
            await this._enforceTrackOrientation(
              newVideo,
              startOrientation,
              () => videoOpGen === this.cameraOpGen,
              { requireKnownMismatch: true, excludeStrategies: new Set([startStrategy]) },
            );
          }
          if (this.disposed || this.mediaStopped) {
            throw new Error('call bridge was disposed while attaching video');
          }
          if (videoOpGen !== this.cameraOpGen) {
            throw new Error('camera startup superseded');
          }
          if (newVideo.readyState !== 'live') {
            throw new Error('Camera track ended while starting call.');
          }
          newVideo.enabled = true;
          await this._attachOrReplaceCameraTrack(newVideo);
          if (this.disposed || this.mediaStopped) {
            throw new Error('call bridge was disposed while attaching video');
          }
          if (videoOpGen !== this.cameraOpGen) {
            throw new Error('camera startup superseded');
          }
          if (newVideo.readyState !== 'live') {
            throw new Error('Camera track ended while starting call.');
          }
          this._unregisterPendingTrack(newVideo);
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
          this._recordCameraTrack(
            newVideo,
            this.preferredFacingMode,
            targetVideoDevice,
            startOrientation,
          );
          videoCommitted = true;
          this._syncLocalElements();
        } else if (video) {
          throw new Error('camera startup superseded');
        }

        if (audioOutputDeviceId && canSetAudioOutput() && !this.disposed && !this.mediaStopped) {
          // Round 8f P1-4: Establish the preferred output as pending BEFORE attempting initial
          // routing so a failed `setSinkId()` on an already-mounted element retains the pending
          // preference, keeps the element muted, and notifies via `onAudioOutputError` instead of
          // silently playing remote audio through the default speaker.
          if (this.confirmedAudioOutputDeviceId === null) {
            this.pendingAudioOutputDeviceId = audioOutputDeviceId;
          }
          try {
            await this.setAudioOutputDevice(audioOutputDeviceId);
          } catch (err) {
            if (!this.disposed && !this.mediaStopped) {
              if (this.confirmedAudioOutputDeviceId === null) {
                this.pendingAudioOutputDeviceId = audioOutputDeviceId;
                const audibleEl =
                  typeof document !== 'undefined'
                    ? document.getElementById(
                        this.remoteAudioElementId || this.remoteCameraElementId || '',
                      )
                    : null;
                if (audibleEl) {
                  audibleEl.muted = true;
                }
              }
              const detail = err?.message ? String(err.message) : '';
              this._call(
                'onAudioOutputError',
                detail
                  ? `Could not route call audio to the selected speaker: ${detail}`
                  : 'Could not route call audio to the selected speaker. Choose another speaker in Devices.',
              );
            }
          }
        }
        if (this.disposed || this.mediaStopped) {
          throw new Error('call bridge was disposed while starting local media');
        }
        startedOk = true;
        this._activateCallMediaSession();
      } finally {
        if (newAudio) {
          this._unregisterPendingTrack(newAudio);
        }
        if (newVideo) {
          this._unregisterPendingTrack(newVideo);
        }
        if (prevAudioToStop) {
          stopTracks([prevAudioToStop]);
        }
        if (prevVideoToStop) {
          stopTracks([prevVideoToStop]);
        }
        if (
          newAudio &&
          (!startedOk ||
            !audioCommitted ||
            this.disposed ||
            this.mediaStopped ||
            audioOpGen !== this.audioOpGen)
        ) {
          this.liveMicTracks.delete(newAudio);
          if (this.localAudioTrack === newAudio) {
            this.localStream.removeTrack(newAudio);
            this.localAudioTrack = null;
          }
          if (!this.disposed && !this.mediaStopped && this.audioSender?.track === newAudio) {
            try {
              await this._raceDisposed(this.audioSender.replaceTrack(null), 'unwindStartupAudio');
            } catch {
              // Ignore unwind failure on closed peer connection.
            }
          }
          stopTracks([newAudio]);
        }
        if (
          newVideo &&
          (!startedOk ||
            !videoCommitted ||
            this.disposed ||
            this.mediaStopped ||
            videoOpGen !== this.cameraOpGen)
        ) {
          if (this.localVideoTrack === newVideo) {
            this.localStream.removeTrack(newVideo);
            this.localCameraStream.removeTrack(newVideo);
            this.localVideoTrack = null;
            this.videoEnabled = false;
          }
          if (!this.disposed && !this.mediaStopped && this.videoSender?.track === newVideo) {
            try {
              await this._raceDisposed(this.videoSender.replaceTrack(null), 'unwindStartupVideo');
            } catch {
              // Ignore unwind failure on closed peer connection.
            }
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
      if (
        !this.disposed &&
        !this.mediaStopped &&
        this.videoEnabled &&
        this.localVideoTrack &&
        this.localVideoTrack.readyState === 'live'
      ) {
        if (getDeviceOrientation() !== this.lastCameraOrientation) {
          this._scheduleOrientationSync();
        } else {
          this._schedulePostCaptureOrientationAudit(this.localVideoTrack);
        }
      }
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

  _enqueueSdpOp(fn) {
    const run = async () => await fn();
    const next = this.sdpOpQueue.then(run, run);
    this.sdpOpQueue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  async createOffer(iceRestart, createControlChannel = false) {
    if (this.disposed || this.mediaStopped || !this.pc) {
      throw new Error('call bridge is disposed');
    }
    if (this.mediaEncryptionFailed) {
      throw new Error('call encryption transform failed');
    }
    if (!iceRestart && this.pc.signalingState && this.pc.signalingState !== 'stable') {
      throw new Error(`cannot create offer in signaling state ${this.pc.signalingState}`);
    }
    const myGen = ++this.negotiationGen;
    this.makingOffer = true;
    try {
      if (createControlChannel && !this.controlChannel) {
        const channel = this.pc.createDataChannel('e2ee-call-ctrl', { ordered: true });
        this._wireControlChannel(channel);
      }
      for (const transceiver of this.pc.getTransceivers()) {
        if (isVideoTransceiver(transceiver, this.retiredTransceivers)) {
          preferVp8CodecOnTransceiver(transceiver);
        }
      }
      const offer = await this._raceDisposed(
        this.pc.createOffer(iceRestart ? { iceRestart: true } : undefined),
        'createOffer',
      );
      if (this.disposed || this.mediaStopped || !this.pc) {
        throw new Error('call bridge is disposed');
      }
      // P2.4 & P2 #5: If a polite remote offer arrived and preempted us while `createOffer()` was
      // pending, return the explicit empty superseded sentinel instead of installing stale SDP or
      // forcing the caller to tear down local video/screen capture.
      if (myGen !== this.negotiationGen) {
        return '';
      }
      // P1 #1: Serialize SDP state mutations (`setLocalDescription`, `setRemoteDescription`,
      // rollback, `createAnswer`) through `_enqueueSdpOp` so the winning polite negotiation has
      // exclusive ownership of rollback and a superseded continuation can NEVER issue a stale
      // rollback into `have-remote-offer`.
      return await this._enqueueSdpOp(async () => {
        if (this.disposed || this.mediaStopped || !this.pc) {
          throw new Error('call bridge is disposed');
        }
        if (this.mediaEncryptionFailed) {
          throw new Error('call encryption transform failed');
        }
        if (myGen !== this.negotiationGen) {
          return '';
        }
        if (
          this.pc.signalingState &&
          this.pc.signalingState !== 'stable' &&
          !(iceRestart && this.pc.signalingState === 'have-local-offer')
        ) {
          throw new Error(`cannot install local offer in signaling state ${this.pc.signalingState}`);
        }
        await this._raceDisposed(this.pc.setLocalDescription(offer), 'setLocalDescription');
        if (this.disposed || this.mediaStopped || !this.pc) {
          throw new Error('call bridge is disposed');
        }
        if (myGen !== this.negotiationGen) {
          // Do NOT roll back here: the winning polite `handleOfferAndCreateAnswer` (or explicit
          // `rollbackLocalOffer`) queued strictly behind us in `sdpOpQueue` owns rollback.
          return '';
        }
        this._syncCodecHints();
        return this.pc.localDescription?.sdp || offer.sdp || '';
      });
    } finally {
      if (myGen === this.negotiationGen) {
        this.makingOffer = false;
      }
    }
  }

  async rollbackLocalOffer() {
    if (this.disposed || this.mediaStopped || !this.pc) {
      return;
    }
    this.negotiationGen += 1;
    this.makingOffer = false;
    this.ignoreOffer = false;
    await this._enqueueSdpOp(async () => {
      if (this.disposed || this.mediaStopped || !this.pc) {
        return;
      }
      if (this.pc.signalingState === 'have-local-offer') {
        const preRollbackVideoTransceivers = new Set(this._getVideoTransceivers());
        await this._raceDisposed(this.pc.setLocalDescription({ type: 'rollback' }), 'rollback');
        if (this.disposed || this.mediaStopped || !this.pc) {
          return;
        }
        await this._cleanupOrphanedVideoTransceivers(preRollbackVideoTransceivers);
        this._syncCodecHints();
      }
    });
  }

  _enqueueIceOp(fn) {
    const run = async () => await fn();
    const next = this.iceOpQueue.then(run, run);
    this.iceOpQueue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  get pendingRemoteCandidates() {
    const out = [];
    for (const bucket of this.pendingRemoteCandidatesByUfrag.values()) {
      for (const c of bucket.candidates) {
        out.push(c);
      }
    }
    return out;
  }

  get pendingRemoteEoc() {
    for (const bucket of this.pendingRemoteCandidatesByUfrag.values()) {
      if (bucket.eoc) {
        return true;
      }
    }
    return false;
  }

  _totalPendingRemoteCandidates() {
    let total = 0;
    for (const bucket of this.pendingRemoteCandidatesByUfrag.values()) {
      total += bucket.candidates.length;
    }
    return total;
  }

  _rememberIgnoredRemoteUfrag(ufrag) {
    if (!ufrag || ufrag === this.acceptedRemoteUfrag) {
      return;
    }
    this.pendingRemoteCandidatesByUfrag.delete(ufrag);
    this.ignoredRemoteUfrags.add(ufrag);
    while (this.ignoredRemoteUfrags.size > 16) {
      const oldest = this.ignoredRemoteUfrags.values().next().value;
      this.ignoredRemoteUfrags.delete(oldest);
    }
  }

  _acceptRemoteUfrag(nextUfrag) {
    if (!nextUfrag) {
      return;
    }
    const prevUfrag = this.acceptedRemoteUfrag;
    if (prevUfrag && prevUfrag !== nextUfrag) {
      this.pendingRemoteCandidatesByUfrag.delete(prevUfrag);
      this.pendingRemoteCandidatesByUfrag.delete('');
      this.retiredRemoteUfrags.add(prevUfrag);
      while (this.retiredRemoteUfrags.size > 16) {
        const oldest = this.retiredRemoteUfrags.values().next().value;
        this.retiredRemoteUfrags.delete(oldest);
      }
    }
    this.acceptedRemoteUfrag = nextUfrag;
    this.ignoredRemoteUfrags.delete(nextUfrag);
    this.retiredRemoteUfrags.delete(nextUfrag);
  }

  _bufferRemoteIce(normUfrag, init) {
    const key = normUfrag || '';
    let bucket = this.pendingRemoteCandidatesByUfrag.get(key);
    if (!bucket) {
      while (this.pendingRemoteCandidatesByUfrag.size >= MAX_PENDING_CANDIDATE_UFRAGS) {
        let evictKey = null;
        for (const k of this.pendingRemoteCandidatesByUfrag.keys()) {
          if (k !== this.acceptedRemoteUfrag) {
            evictKey = k;
            break;
          }
        }
        if (evictKey === null) {
          break;
        }
        this.pendingRemoteCandidatesByUfrag.delete(evictKey);
      }
      bucket = { candidates: [], eoc: false };
      this.pendingRemoteCandidatesByUfrag.set(key, bucket);
    }
    if (init === null) {
      // Preserve EOC separately from candidate buffer capacity so 128 buffered candidates
      // can never evict EOC (`P2-5` / `P2.7` / `Round 8f H4`).
      bucket.eoc = true;
      return;
    }
    if (this._totalPendingRemoteCandidates() < MAX_PENDING_CANDIDATES) {
      bucket.candidates.push(init);
    }
  }

  async _deliverEndOfCandidatesUnlocked(ufrag, label) {
    if (ufrag) {
      try {
        await this._raceDisposed(
          this.pc.addIceCandidate({ candidate: '', usernameFragment: ufrag }),
          label,
        );
        return;
      } catch (err) {
        if (err?.name === 'TypeError' && ufrag === this.acceptedRemoteUfrag) {
          try {
            await this._raceDisposed(this.pc.addIceCandidate(null), `${label}Fallback`);
          } catch (fallbackErr) {
            if (typeof console !== 'undefined' && typeof console.warn === 'function') {
              console.warn(`[call] ${label} fallback rejected:`, fallbackErr?.message || fallbackErr);
            }
          }
        } else if (typeof console !== 'undefined' && typeof console.warn === 'function') {
          console.warn(`[call] ${label} rejected for ufrag ${ufrag}:`, err?.message || err);
        }
        return;
      }
    }
    try {
      await this._raceDisposed(this.pc.addIceCandidate(null), label);
    } catch (err) {
      if (typeof console !== 'undefined' && typeof console.warn === 'function') {
        console.warn(`[call] ${label} rejected:`, err?.message || err);
      }
    }
  }

  async _flushPendingRemoteCandidatesUnlocked() {
    if (this.disposed || this.mediaStopped || !this.pc || !this.pc.remoteDescription) {
      return;
    }
    // Round 8f H4: Flush ONLY buckets belonging to the accepted remote description (plus any
    // untagged pre-SDP bucket before the first remote ufrag transition), keeping future-generation
    // ICE restart candidates queued until their matching SDP arrives!
    const flushKeys = [];
    if (this.acceptedRemoteUfrag && this.pendingRemoteCandidatesByUfrag.has(this.acceptedRemoteUfrag)) {
      flushKeys.push(this.acceptedRemoteUfrag);
    }
    if (this.retiredRemoteUfrags.size === 0 && this.pendingRemoteCandidatesByUfrag.has('')) {
      flushKeys.push('');
    }
    if (!this.acceptedRemoteUfrag) {
      for (const k of this.pendingRemoteCandidatesByUfrag.keys()) {
        if (!flushKeys.includes(k) && !this.ignoredRemoteUfrags.has(k) && !this.retiredRemoteUfrags.has(k)) {
          flushKeys.push(k);
        }
      }
    }
    for (const key of flushKeys) {
      const bucket = this.pendingRemoteCandidatesByUfrag.get(key);
      if (!bucket) {
        continue;
      }
      while (bucket.candidates.length > 0) {
        if (this.disposed || this.mediaStopped || !this.pc || !this.pc.remoteDescription) {
          return;
        }
        const init = bucket.candidates.shift();
        const ufrag = init?.usernameFragment || extractIceUfragFromCandidate(init?.candidate);
        if (
          ufrag &&
          ufrag !== this.acceptedRemoteUfrag &&
          (this.ignoredRemoteUfrags.has(ufrag) || this.retiredRemoteUfrags.has(ufrag))
        ) {
          continue;
        }
        try {
          await this._raceDisposed(this.pc.addIceCandidate(init), 'flushIceCandidate');
        } catch (err) {
          if (typeof console !== 'undefined' && typeof console.warn === 'function') {
            console.warn('[call] flushIceCandidate rejected:', err?.message || err);
          }
        }
      }
      if (
        bucket.eoc &&
        !this.disposed &&
        !this.mediaStopped &&
        this.pc &&
        this.pc.remoteDescription
      ) {
        bucket.eoc = false;
        const eocUfrag = key || null;
        if (
          !eocUfrag ||
          eocUfrag === this.acceptedRemoteUfrag ||
          (!this.ignoredRemoteUfrags.has(eocUfrag) && !this.retiredRemoteUfrags.has(eocUfrag))
        ) {
          await this._deliverEndOfCandidatesUnlocked(eocUfrag, 'flushIceEoc');
        }
      }
      if (bucket.candidates.length === 0 && !bucket.eoc) {
        this.pendingRemoteCandidatesByUfrag.delete(key);
      }
    }
  }

  async _flushPendingRemoteCandidates() {
    return await this._enqueueIceOp(() => this._flushPendingRemoteCandidatesUnlocked());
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
      this.retiredTransceivers.add(t);
      if (t.sender) {
        if (this.videoSender === t.sender) {
          this.videoSender = null;
        }
        if (this.screenSender === t.sender) {
          this.screenSender = null;
        }
        try {
          await this._raceDisposed(t.sender.replaceTrack(null), 'cleanupOrphanTrack');
        } catch {
          // Ignore if sender or peer connection already closed.
        }
      }
      const senderTid = t.sender ? this.senderTransformIds.get(t.sender) : null;
      if (senderTid != null) {
        this.intentionallyStoppedTransforms.add(senderTid);
        this.transformOwners.delete(senderTid);
        this.transformedSenders.delete(t.sender);
        this.senderTransformIds.delete(t.sender);
      }
      const receiverTid = t.receiver ? this.receiverTransformIds.get(t.receiver) : null;
      if (receiverTid != null) {
        this.intentionallyStoppedTransforms.add(receiverTid);
        this.transformOwners.delete(receiverTid);
        this.transformedReceivers.delete(t.receiver);
        this.receiverTransformIds.delete(t.receiver);
      }
      while (this.intentionallyStoppedTransforms.size > 64) {
        const oldest = this.intentionallyStoppedTransforms.values().next().value;
        this.intentionallyStoppedTransforms.delete(oldest);
      }
      try {
        if (typeof t.stop === 'function' && t.stopped !== true && t.direction !== 'stopped') {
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
    if (this.mediaEncryptionFailed) {
      throw new Error('call encryption transform failed');
    }
    const offerCollision =
      this.makingOffer || (Boolean(this.pc.signalingState) && this.pc.signalingState !== 'stable');
    this.ignoreOffer = !polite && offerCollision;
    if (this.ignoreOffer) {
      const ignoredUfrag = extractIceUfragFromSdp(sdp);
      this._rememberIgnoredRemoteUfrag(ignoredUfrag);
      return '';
    }
    // P2.4 & P1 #1: Immediately bump `negotiationGen` and clear `makingOffer` so any suspended
    // `createOffer()` aborts cleanly; then run SDP mutation inside `_enqueueSdpOp` so any
    // in-flight `setLocalDescription(offer)` completes first and WE have exclusive rollback control.
    const myGen = ++this.negotiationGen;
    const myRemoteGen = ++this.remoteOfferOpGen;
    this.makingOffer = false;
    const acceptedUfrag = extractIceUfragFromSdp(sdp);
    if (acceptedUfrag) {
      this.ignoredRemoteUfrags.delete(acceptedUfrag);
      this.retiredRemoteUfrags.delete(acceptedUfrag);
    }
    return await this._enqueueSdpOp(async () => {
      if (this.disposed || this.mediaStopped || !this.pc) {
        throw new Error('call bridge is disposed');
      }
      if (this.mediaEncryptionFailed) {
        throw new Error('call encryption transform failed');
      }
      let preRollbackVideoTransceivers = null;
      if (polite && this.pc.signalingState === 'have-local-offer') {
        preRollbackVideoTransceivers = new Set(this._getVideoTransceivers());
        await this._raceDisposed(this.pc.setLocalDescription({ type: 'rollback' }), 'politeRollback');
        if (this.disposed || this.mediaStopped || !this.pc || myGen !== this.negotiationGen) {
          throw new Error('call bridge is disposed');
        }
      }
      const prevAcceptedUfrag = this.acceptedRemoteUfrag;
      const preOfferVideoTransceivers = new Set(this._getVideoTransceivers());
      let remoteOfferApplied = false;
      this.pendingRemoteSdp = sdp;
      try {
        await this._raceDisposed(
          this.pc.setRemoteDescription({ type: 'offer', sdp }),
          'setRemoteOffer',
        );
        remoteOfferApplied = true;
      } finally {
        this.pendingRemoteSdp = null;
      }
      try {
        if (this.disposed || this.mediaStopped || !this.pc) {
          throw new Error('call bridge is disposed');
        }
        if (this.mediaEncryptionFailed) {
          throw new Error('call encryption receiver transform setup failed');
        }
        this._acceptRemoteUfrag(acceptedUfrag);
        this._attachAllCurrentReceiverTransforms();
        this._syncCodecHints();
        await this._flushPendingRemoteCandidates();
        if (this.disposed || this.mediaStopped || !this.pc) {
          throw new Error('call bridge is disposed');
        }
        const answer = await this._raceDisposed(this.pc.createAnswer(), 'createAnswer');
        if (this.disposed || this.mediaStopped || !this.pc) {
          throw new Error('call bridge is disposed');
        }
        await this._raceDisposed(this.pc.setLocalDescription(answer), 'setLocalAnswer');
        if (preRollbackVideoTransceivers) {
          await this._cleanupOrphanedVideoTransceivers(preRollbackVideoTransceivers);
        }
        this._syncCodecHints();
        return this.pc.localDescription?.sdp || answer.sdp || '';
      } catch (err) {
        // Round 8f H3 + P1-2: Recover from any post-`setRemoteDescription(offer)` failure via a
        // serialized remote rollback keyed by `remoteOfferOpGen` (independent of `negotiationGen`
        // so a timed-out previous local offer's `rollbackLocalOffer()` can never defeat remote
        // rollback and leave signaling wedged in `have-remote-offer`).
        if (
          remoteOfferApplied &&
          !this.disposed &&
          !this.mediaStopped &&
          this.pc &&
          myRemoteGen === this.remoteOfferOpGen
        ) {
          this.acceptedRemoteUfrag = prevAcceptedUfrag;
          if (acceptedUfrag && acceptedUfrag !== prevAcceptedUfrag) {
            this._rememberIgnoredRemoteUfrag(acceptedUfrag);
          }
          if (this.pc.signalingState === 'have-remote-offer') {
            let rollbackFailed = false;
            try {
              await this._raceDisposed(
                this.pc.setRemoteDescription({ type: 'rollback' }),
                'rollbackRemoteOffer',
              );
            } catch {
              rollbackFailed = true;
            }
            if (rollbackFailed || (this.pc && this.pc.signalingState !== 'stable')) {
              const reason = err?.message || String(err);
              throw new Error(
                `call negotiation state unrecoverable after remote offer failure: ${reason}`,
              );
            }
            await this._cleanupOrphanedVideoTransceivers();
            if (preOfferVideoTransceivers.size > 0) {
              await this._cleanupOrphanedVideoTransceivers(preOfferVideoTransceivers);
            }
            this._syncCodecHints();
          }
        }
        throw err;
      }
    });
  }

  async handleAnswer(sdp) {
    if (this.disposed || this.mediaStopped || !this.pc) {
      throw new Error('call bridge is disposed');
    }
    if (this.mediaEncryptionFailed) {
      throw new Error('call encryption transform failed');
    }
    this.ignoreOffer = false;
    const answerUfrag = extractIceUfragFromSdp(sdp);
    if (answerUfrag) {
      this.ignoredRemoteUfrags.delete(answerUfrag);
      this.retiredRemoteUfrags.delete(answerUfrag);
    }
    await this._enqueueSdpOp(async () => {
      if (this.disposed || this.mediaStopped || !this.pc) {
        throw new Error('call bridge is disposed');
      }
      if (this.mediaEncryptionFailed) {
        throw new Error('call encryption transform failed');
      }
      this.pendingRemoteSdp = sdp;
      try {
        await this._raceDisposed(
          this.pc.setRemoteDescription({ type: 'answer', sdp }),
          'setRemoteAnswer',
        );
      } finally {
        this.pendingRemoteSdp = null;
      }
      if (this.disposed || this.mediaStopped || !this.pc) {
        throw new Error('call bridge is disposed');
      }
      if (this.mediaEncryptionFailed) {
        throw new Error('call encryption receiver transform setup failed');
      }
      this._acceptRemoteUfrag(answerUfrag);
      this._attachAllCurrentReceiverTransforms();
      this._syncCodecHints();
      await this._flushPendingRemoteCandidates();
    });
  }

  async addIceCandidate(candidate, sdpMid, sdpMLineIndex, usernameFragment = null) {
    if (this.disposed || this.mediaStopped || !this.pc) {
      return;
    }
    const normUfrag =
      (typeof usernameFragment === 'string' && usernameFragment.length > 0
        ? usernameFragment
        : null) || extractIceUfragFromCandidate(candidate);
    // Empty candidate string signals end-of-candidates (`pc.addIceCandidate(null)`).
    const init = !candidate
      ? null
      : {
          candidate,
          sdpMid: sdpMid ?? null,
          sdpMLineIndex: sdpMLineIndex ?? null,
          ...(normUfrag ? { usernameFragment: normUfrag } : {}),
        };
    return await this._enqueueIceOp(async () => {
      if (this.disposed || this.mediaStopped || !this.pc) {
        return;
      }
      const matchesAccepted = Boolean(
        normUfrag && this.acceptedRemoteUfrag && normUfrag === this.acceptedRemoteUfrag,
      );
      if (
        normUfrag &&
        !matchesAccepted &&
        (this.ignoredRemoteUfrags.has(normUfrag) || this.retiredRemoteUfrags.has(normUfrag))
      ) {
        return;
      }
      // Round 8f P2-8: During an impolite-ignored colliding offer, drop ambiguous UNTAGGED
      // candidates/EOCs while STILL buffering explicitly tagged future-generation candidates/EOCs
      // (whose ufrag is neither ignored nor retired) so early candidates for the forthcoming
      // answer are preserved!
      if (this.ignoreOffer && !normUfrag) {
        return;
      }
      // Round 8f H4: Buffer BOTH pre-SDP candidates AND future-generation candidates/EOCs whose
      // `usernameFragment` does not yet match `acceptedRemoteUfrag` (e.g. arriving during an ICE
      // restart before the new remote SDP arrives) so they are flushed once the matching SDP lands
      // rather than being passed to `addIceCandidate()`, rejected, and lost!
      const isFutureGeneration = Boolean(
        normUfrag && this.acceptedRemoteUfrag && normUfrag !== this.acceptedRemoteUfrag,
      );
      if (!this.pc.remoteDescription || isFutureGeneration) {
        this._bufferRemoteIce(normUfrag, init);
        return;
      }
      if (this.pendingRemoteCandidatesByUfrag.size > 0) {
        await this._flushPendingRemoteCandidatesUnlocked();
        if (this.disposed || this.mediaStopped || !this.pc) {
          return;
        }
      }
      if (init === null) {
        await this._deliverEndOfCandidatesUnlocked(normUfrag, 'addIceEoc');
        return;
      }
      try {
        await this._raceDisposed(this.pc.addIceCandidate(init), 'addIceCandidate');
      } catch (err) {
        if (!this.ignoreOffer) {
          if (typeof console !== 'undefined' && typeof console.warn === 'function') {
            console.warn('[call] addIceCandidate rejected:', err?.message || err);
          }
          throw err;
        }
      }
    });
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
    const wantMuted = Boolean(muted);
    // Round 8f P2-6: Refuse unmuting while the audio sender is broken after a failed mixer
    // restoration so UI never reports unmuted over an ended sender.
    if (!wantMuted && this.audioSenderBroken) {
      throw new Error('Microphone audio output was lost. Select a microphone in Devices to unmute.');
    }
    this.audioMuted = wantMuted;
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

    // Round 8f H1: Camera Off is a synchronous, high-priority privacy operation. Disable the
    // committed camera track, active camera sender track (never touching screen share), local
    // camera preview tracks, and any pending camera tracks immediately BEFORE queued flips or
    // device switches finish awaiting `enumerateDevices()` / `getUserMedia()`.
    if (!want) {
      this._clearPostCaptureOrientationAudit();
      this.videoEnabled = false;
      if (this.localVideoTrack) {
        this.localVideoTrack.enabled = false;
      }
      if (this.videoSender?.track && this.videoSender.track !== this.screenTrack) {
        this.videoSender.track.enabled = false;
      }
      if (this.localCameraStream && typeof this.localCameraStream.getVideoTracks === 'function') {
        for (const t of this.localCameraStream.getVideoTracks()) {
          if (t && t !== this.screenTrack) {
            t.enabled = false;
          }
        }
      }
      for (const t of this.pendingTracks) {
        if (
          t &&
          t.kind === 'video' &&
          t !== this.screenTrack &&
          !this.pendingScreenTracks.has(t)
        ) {
          t.enabled = false;
        }
      }
      this._syncLocalElements();
      this._syncMediaSessionStates();
      return Promise.resolve(false);
    }

    return this._enqueueCameraOp(opGen, 'camera operation superseded', async () => {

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
        if (getDeviceOrientation() !== this.lastCameraOrientation) {
          this._scheduleOrientationSync();
        }
        return added;
      }

      const captureOrientation = getDeviceOrientation();
      const captureStrategy = this._preferredCaptureStrategy(captureOrientation);
      this._resetOrientationRepairState(captureOrientation);
      const stream = await this._getUserMediaWithVideoPresets(
        false,
        this._videoConstraintPresets(
          this.selectedVideoDeviceId,
          this.preferredFacingMode,
          captureOrientation,
          captureStrategy,
        ),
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
      this._registerPendingTrack(track);
      this._recordCaptureStrategy(track, captureStrategy);
      let committed = false;
      let prevToStop = null;
      let added = false;
      try {
        if (track.readyState !== 'live') {
          throw new Error('camera track ended before activation');
        }
        if (this._needsImmediateOrientationEnforce(track, captureOrientation)) {
          await this._enforceTrackOrientation(
            track,
            captureOrientation,
            () => opGen === this.cameraOpGen,
            { requireKnownMismatch: true, excludeStrategies: new Set([captureStrategy]) },
          );
        }
        if (
          this.disposed ||
          this.mediaStopped ||
          opGen !== this.cameraOpGen ||
          track.readyState !== 'live'
        ) {
          throw new Error(
            this.disposed || this.mediaStopped
              ? 'call bridge was disposed while enabling video'
              : opGen !== this.cameraOpGen
                ? 'camera operation superseded'
                : 'camera track ended while enabling video',
          );
        }
        track.enabled = true;
        added = await this._attachOrReplaceCameraTrack(track);
        if (
          this.disposed ||
          this.mediaStopped ||
          opGen !== this.cameraOpGen ||
          track.readyState !== 'live'
        ) {
          throw new Error(
            this.disposed || this.mediaStopped
              ? 'call bridge was disposed while enabling video'
              : opGen !== this.cameraOpGen
                ? 'camera operation superseded'
                : 'camera track ended while enabling video',
          );
        }
        this._unregisterPendingTrack(track);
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
        this._recordCameraTrack(
          track,
          this.preferredFacingMode,
          this.selectedVideoDeviceId,
          captureOrientation,
        );
        committed = true;
        this._syncLocalElements();
        this._syncMediaSessionStates();
        if (getDeviceOrientation() !== this.lastCameraOrientation) {
          this._scheduleOrientationSync();
        }
        return added;
      } finally {
        this._unregisterPendingTrack(track);
        if (prevToStop) {
          stopTracks([prevToStop]);
        }
        if (!committed || this.disposed || this.mediaStopped || opGen !== this.cameraOpGen) {
          this._cleanupAbandonedCameraTrack(track);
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
      // Round 8f M8: Check disposal and supersession before EVERY `getDisplayMedia()` attempt so
      // a canceled share request never triggers a fallback browser capture prompt.
      if (this.disposed || this.mediaStopped || opGen !== this.screenShareOpGen) {
        throw new Error(
          this.disposed || this.mediaStopped
            ? 'call bridge was disposed while starting screen share'
            : 'screen share superseded',
        );
      }
      try {
        stream = await navigator.mediaDevices.getDisplayMedia(displayMediaAttempts[i]);
        break;
      } catch (err) {
        if (this.disposed || this.mediaStopped || opGen !== this.screenShareOpGen) {
          throw new Error(
            this.disposed || this.mediaStopped
              ? 'call bridge was disposed while starting screen share'
              : 'screen share superseded',
          );
        }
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
    if (!track || track.readyState !== 'live') {
      stopTracks([track, screenAudioTrack]);
      throw new Error(!track ? 'no display track returned' : 'display track ended before starting');
    }
    this._registerPendingTrack(track, true);
    if (screenAudioTrack) {
      this._registerPendingTrack(screenAudioTrack, true);
    }
    let trackEndedDuringSetup = false;
    track.onended = () => {
      trackEndedDuringSetup = true;
      if (this.disposed || this.mediaStopped) {
        return;
      }
      if (this.screenTrack === track) {
        void this.stopScreenShare().finally(() => {
          this._call('onScreenShareEnded');
        });
      } else {
        stopTracks([screenAudioTrack]);
      }
    };
    let committed = false;
    let prevScreen = null;
    let screenAudioClaimed = false;
    try {
      const needsReneg = await this._attachOrReplaceScreenTrack(track);
      if (
        this.disposed ||
        this.mediaStopped ||
        opGen !== this.screenShareOpGen ||
        trackEndedDuringSetup ||
        track.readyState !== 'live'
      ) {
        if (
          !this.disposed &&
          !this.mediaStopped &&
          this.screenSender &&
          this.screenSender.track === track
        ) {
          try {
            await this._raceDisposed(this.screenSender.replaceTrack(null), 'revertScreenTrack');
          } catch {
            // Ignore cleanup failure on closed peer connection.
          }
        }
        throw new Error(
          this.disposed || this.mediaStopped
            ? 'call bridge was disposed while starting screen share'
            : opGen !== this.screenShareOpGen
              ? 'screen share superseded'
              : 'screen share ended before starting',
        );
      }
      this._unregisterPendingTrack(track);
      prevScreen = this.screenTrack;
      this.screenTrack = track;
      replaceSingleStreamTrack(this.localScreenStream, track);

      let hasAudio = false;
      if (screenAudioTrack && screenAudioTrack.readyState === 'live') {
        screenAudioClaimed = true;
        hasAudio = await this._setupScreenAudioMixer(screenAudioTrack, track, opGen);
      } else {
        if (screenAudioTrack) {
          this._unregisterPendingTrack(screenAudioTrack);
          stopTracks([screenAudioTrack]);
          screenAudioClaimed = true;
        }
        if (opGen === this.screenShareOpGen) {
          await this._teardownScreenAudioMixer(true);
        }
      }

      if (
        this.disposed ||
        this.mediaStopped ||
        this.screenTrack !== track ||
        opGen !== this.screenShareOpGen ||
        trackEndedDuringSetup ||
        track.readyState !== 'live'
      ) {
        if (!this.disposed && !this.mediaStopped) {
          if (this.screenSender && this.screenSender.track === track) {
            try {
              await this._raceDisposed(this.screenSender.replaceTrack(null), 'revertEndedScreen');
            } catch {
              // Ignore.
            }
          }
          // Round 8f P2-1: Scope mixer teardown to THIS share's `opGen` so a superseded share can
          // NEVER dismantle a newer replacement share's committed audio mixer!
          await this._teardownScreenAudioMixer(true, null, opGen);
        }
        throw new Error(
          this.disposed || this.mediaStopped
            ? 'call bridge was disposed while starting screen share'
            : opGen !== this.screenShareOpGen
              ? 'screen share superseded'
              : 'screen share ended before starting',
        );
      }

      committed = true;
      this._syncLocalElements();
      return { needsReneg: Boolean(needsReneg), hasAudio: Boolean(hasAudio) };
    } finally {
      this._unregisterPendingTrack(track);
      if (screenAudioTrack && !screenAudioClaimed) {
        this._unregisterPendingTrack(screenAudioTrack);
      }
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
    // P1.3: Revoke ALL screen video and screen audio capture SYNCHRONOUSLY before waiting on
    // `audioOpQueue` so a pending microphone `replaceTrack()` can never keep display audio live!
    const hadAnything = Boolean(
      this.screenTrack ||
        this.screenAudioTrack ||
        this.screenAudioMixer ||
        this.pendingAudioMixer ||
        this.pendingScreenTracks.size > 0 ||
        this.pendingMixers.size > 0,
    );
    const prevScreen = this.screenTrack;
    const prevScreenAudio = this.screenAudioTrack;
    this.screenTrack = null;
    this.screenAudioTrack = null;
    replaceSingleStreamTrack(this.localScreenStream, null);
    if (this.screenAudioMixer?.screenGain?.gain) {
      try {
        this.screenAudioMixer.screenGain.gain.value = 0;
      } catch {
        // Ignore.
      }
    }
    if (this.pendingAudioMixer?.screenGain?.gain) {
      try {
        this.pendingAudioMixer.screenGain.gain.value = 0;
      } catch {
        // Ignore.
      }
    }
    const pendingScreenTracksToStop = Array.from(this.pendingScreenTracks);
    for (const t of pendingScreenTracksToStop) {
      this._unregisterPendingTrack(t);
    }
    const pendingScreenMixerAudioTracks = [];
    for (const m of this.pendingMixers) {
      if (m?.screenGain?.gain) {
        try {
          m.screenGain.gain.value = 0;
        } catch {
          // Ignore.
        }
      }
      if (m?.screenAudioTrack) {
        pendingScreenMixerAudioTracks.push(m.screenAudioTrack);
      }
    }
    stopTracks([
      prevScreen,
      prevScreenAudio,
      this.pendingAudioMixer?.screenAudioTrack || null,
      ...pendingScreenTracksToStop,
      ...pendingScreenMixerAudioTracks,
    ]);
    if (!hadAnything) {
      return;
    }

    await this._teardownScreenAudioMixer(true);

    if (
      !this.disposed &&
      !this.mediaStopped &&
      stopGen === this.screenShareOpGen &&
      !this.screenTrack &&
      this.screenSender
    ) {
      try {
        await this._raceDisposed(this.screenSender.replaceTrack(null), 'stopScreenTrack');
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
          .find((t) => isUsableTransceiver(t, this.retiredTransceivers) && t.sender === this.screenSender);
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
      if (!track || track.readyState !== 'live') {
        stopTracks([track]);
        throw new Error(!track ? 'no audio track returned' : 'microphone track ended before switch');
      }
      this._registerPendingTrack(track);
      this.liveMicTracks.add(track);
      track.enabled = !this.audioMuted;

      try {
        await this._enqueueAudioSenderOp(async () => {
          if (
            this.disposed ||
            this.mediaStopped ||
            !this.pc ||
            opGen !== this.audioOpGen ||
            track.readyState !== 'live'
          ) {
            throw new Error(
              this.disposed || this.mediaStopped || !this.pc
                ? 'call bridge was disposed while switching microphone'
                : opGen !== this.audioOpGen
                  ? 'microphone switch superseded'
                  : 'microphone track ended before switch',
            );
          }

          let committed = false;
          let prevToStop = null;
          let newMixer = null;
          let prevMixerToDispose = null;
          let senderMutated = false;
          const hadScreenAudioBefore = Boolean(this.screenAudioTrack || this.screenAudioMixer);
          let lostScreenAudioDuringSwitch = false;
          try {
            const currentScreenAudio =
              this.screenAudioTrack && this.screenAudioTrack.readyState === 'live'
                ? this.screenAudioTrack
                : null;
            if (currentScreenAudio) {
              const ctx = getSharedAudioContext(true);
              const ctxRunning = await this._ensureRunningAudioContext(ctx);
              if (
                this.disposed ||
                this.mediaStopped ||
                !this.pc ||
                opGen !== this.audioOpGen
              ) {
                throw new Error(
                  this.disposed || this.mediaStopped || !this.pc
                    ? 'call bridge was disposed while switching microphone'
                    : 'microphone switch superseded',
                );
              }
              track.enabled = !this.audioMuted;
              const liveScreenAudio =
                this.screenAudioTrack === currentScreenAudio &&
                currentScreenAudio.readyState === 'live'
                  ? currentScreenAudio
                  : null;
              newMixer =
                ctxRunning && liveScreenAudio
                  ? this._buildScreenAudioMixer(track, liveScreenAudio)
                  : null;
              if (newMixer) {
                this.pendingAudioMixer = newMixer;
                this._registerPendingMixer(newMixer);
                this._registerPendingTrack(newMixer.mixedTrack, true);
                await this._attachOrReplaceAudioTrack(newMixer.mixedTrack);
                senderMutated = true;
              } else {
                if (this.screenAudioMixer) {
                  senderMutated = true;
                }
                await this._teardownScreenAudioMixerUnlocked(false);
                if (hadScreenAudioBefore && this.screenTrack && this.screenTrack.readyState === 'live') {
                  lostScreenAudioDuringSwitch = true;
                }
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
                if (hadScreenAudioBefore && this.screenTrack && this.screenTrack.readyState === 'live') {
                  lostScreenAudioDuringSwitch = true;
                }
              }
              track.enabled = !this.audioMuted;
              this.pendingAudioTrack = track;
              await this._attachOrReplaceAudioTrack(track);
              senderMutated = true;
            }

            if (
              this.disposed ||
              this.mediaStopped ||
              !this.pc ||
              opGen !== this.audioOpGen ||
              track.readyState !== 'live'
            ) {
              throw new Error(
                this.disposed || this.mediaStopped || !this.pc
                  ? 'call bridge was disposed while switching microphone'
                  : opGen !== this.audioOpGen
                    ? 'microphone switch superseded'
                    : 'microphone track ended during switch',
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
              this._unregisterPendingMixer(staleMixer);
              this._unregisterPendingTrack(staleMixer.mixedTrack);
              this._disposeMixerNodes(staleMixer);
              await this._teardownScreenAudioMixerUnlocked(false);
              if (hadScreenAudioBefore && this.screenTrack && this.screenTrack.readyState === 'live') {
                lostScreenAudioDuringSwitch = true;
              }
              track.enabled = !this.audioMuted;
              this.pendingAudioTrack = track;
              await this._attachOrReplaceAudioTrack(track);
              senderMutated = true;
              if (
                this.disposed ||
                this.mediaStopped ||
                !this.pc ||
                opGen !== this.audioOpGen ||
                track.readyState !== 'live'
              ) {
                throw new Error(
                  this.disposed || this.mediaStopped || !this.pc
                    ? 'call bridge was disposed while switching microphone'
                    : opGen !== this.audioOpGen
                      ? 'microphone switch superseded'
                      : 'microphone track ended during switch',
                );
              }
            }

            this._unregisterPendingTrack(track);
            if (newMixer) {
              this._unregisterPendingMixer(newMixer);
              this._unregisterPendingTrack(newMixer.mixedTrack);
            }
            const prev = this.localAudioTrack;
            this.pendingAudioTrack = null;
            this.pendingAudioMixer = null;
            this.localAudioTrack = track;
            this.audioSenderBroken = false;
            if (newMixer) {
              prevMixerToDispose = this.screenAudioMixer;
              this.screenAudioMixer = newMixer;
            }
            const actualAudioId =
              typeof track.getSettings === 'function' ? track.getSettings()?.deviceId : null;
            this.selectedAudioDeviceId = actualAudioId || deviceId || null;
            if (prev && prev !== track) {
              this.localStream.removeTrack(prev);
              this.liveMicTracks.delete(prev);
              prevToStop = prev;
            }
            if (!this.localStream.getTrackById(track.id)) {
              this.localStream.addTrack(track);
            }
            this._wireLocalAudioTrackLifecycle(track);
            committed = true;
            this._applyAudioMuteState();
            this._setupLocalAnalyser();
            if (lostScreenAudioDuringSwitch && this.screenTrack && this.screenTrack.readyState === 'live') {
              this._call('onScreenAudioEnded');
            }
          } finally {
            if (prevMixerToDispose) {
              this._disposeMixerNodes(prevMixerToDispose);
            }
            if (prevToStop) {
              stopTracks([prevToStop]);
            }
            if (!committed || this.disposed || this.mediaStopped || opGen !== this.audioOpGen) {
              // P1.2: Immediately mute the outgoing replacement track and pending mixer BEFORE
              // awaiting sender restoration so a mute toggle during rollback can never leak audio!
              try {
                track.enabled = false;
              } catch {
                // Ignore.
              }
              if (newMixer?.micGain?.gain) {
                try {
                  newMixer.micGain.gain.value = 0;
                } catch {
                  // Ignore.
                }
              }
              if (senderMutated && !this.disposed && !this.mediaStopped && this.audioSender) {
                const restoreTrack =
                  this.screenAudioMixer?.mixedTrack &&
                  this.screenAudioMixer.mixedTrack.readyState === 'live'
                    ? this.screenAudioMixer.mixedTrack
                    : this.localAudioTrack && this.localAudioTrack.readyState === 'live'
                      ? this.localAudioTrack
                      : null;
                if (restoreTrack && restoreTrack === this.localAudioTrack) {
                  restoreTrack.enabled = !this.audioMuted;
                }
                try {
                  await this._raceDisposed(
                    this.audioSender.replaceTrack(restoreTrack),
                    'rollbackAudioSwitch',
                  );
                } catch {
                  // Ignore restore failure on closed peer connection.
                }
                if (!this.disposed && !this.mediaStopped) {
                  this._applyAudioMuteState();
                }
              }
              if (this.pendingAudioTrack === track) {
                this.pendingAudioTrack = null;
              }
              if (newMixer && this.pendingAudioMixer === newMixer) {
                this.pendingAudioMixer = null;
              }
              if (newMixer && this.screenAudioMixer !== newMixer) {
                this._unregisterPendingMixer(newMixer);
                this._unregisterPendingTrack(newMixer.mixedTrack);
                this._disposeMixerNodes(newMixer);
              }
              this._unregisterPendingTrack(track);
              this.liveMicTracks.delete(track);
              if (this.localAudioTrack === track) {
                this.localStream.removeTrack(track);
                this.localAudioTrack = null;
              }
              stopTracks([track]);
              if (
                lostScreenAudioDuringSwitch &&
                !this.disposed &&
                !this.mediaStopped &&
                this.screenTrack &&
                this.screenTrack.readyState === 'live' &&
                !this.screenAudioTrack
              ) {
                this._call('onScreenAudioEnded');
              }
            } else {
              if (this.pendingAudioTrack === track) {
                this.pendingAudioTrack = null;
              }
              if (newMixer && this.pendingAudioMixer === newMixer) {
                this.pendingAudioMixer = null;
              }
            }
          }
        });
      } catch (err) {
        this._unregisterPendingTrack(track);
        if (this.localAudioTrack !== track) {
          this.liveMicTracks.delete(track);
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

      // P3.4: Audio-only / camera-off call: whenever video is currently disabled, persist the
      // preferred camera ID and inferred facing/mirroring (releasing any lingering disabled local
      // camera track) without acquiring new camera hardware until video is actually re-enabled!
      if (!wasVideoEnabled) {
        if (hadLiveLocalVideo) {
          this._releaseLocalCameraForSwitch();
          if (this.videoSender) {
            this.videoSender.replaceTrack(null).catch(() => {});
          }
        }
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

      const captureOrientation = getDeviceOrientation();
      const captureStrategy = this._preferredCaptureStrategy(captureOrientation);
      this._resetOrientationRepairState(captureOrientation);
      const presets = deviceId
        ? buildSelectorVideoPresets(
            { deviceId: { exact: deviceId } },
            captureOrientation,
            captureStrategy,
          )
        : this._videoConstraintPresets(null, prevFacing, captureOrientation, captureStrategy);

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
          if (track) {
            this._registerPendingTrack(track);
            this._recordCaptureStrategy(track, captureStrategy);
          }
          if (this.disposed || this.mediaStopped || opGen !== this.cameraOpGen) {
            throw new Error(
              this.disposed || this.mediaStopped
                ? 'call bridge was disposed while switching camera'
                : 'camera switch superseded',
            );
          }
          if (!track || track.readyState !== 'live') {
            throw new Error(!track ? 'no video track returned' : 'camera track ended before switch');
          }
          if (this._needsImmediateOrientationEnforce(track, captureOrientation)) {
            await this._enforceTrackOrientation(
              track,
              captureOrientation,
              () => opGen === this.cameraOpGen,
              { requireKnownMismatch: true, excludeStrategies: new Set([captureStrategy]) },
            );
          }
          if (
            this.disposed ||
            this.mediaStopped ||
            opGen !== this.cameraOpGen ||
            track.readyState !== 'live'
          ) {
            throw new Error(
              this.disposed || this.mediaStopped
                ? 'call bridge was disposed while switching camera'
                : opGen !== this.cameraOpGen
                  ? 'camera switch superseded'
                  : 'camera track ended during switch',
            );
          }
          track.enabled = this.videoEnabled;
          await this._attachOrReplaceCameraTrack(track);
          if (
            this.disposed ||
            this.mediaStopped ||
            opGen !== this.cameraOpGen ||
            track.readyState !== 'live'
          ) {
            throw new Error(
              this.disposed || this.mediaStopped
                ? 'call bridge was disposed while switching camera'
                : opGen !== this.cameraOpGen
                  ? 'camera switch superseded'
                  : 'camera track ended during switch',
            );
          }
          this._unregisterPendingTrack(track);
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
          this._recordCameraTrack(track, prevFacing, deviceId || null, captureOrientation);
          committed = true;
          this._syncLocalElements();
          if (getDeviceOrientation() !== this.lastCameraOrientation) {
            this._scheduleOrientationSync();
          }
        } finally {
          if (track) {
            this._unregisterPendingTrack(track);
          }
          if (prevToStop) {
            stopTracks([prevToStop]);
          }
          if (
            track &&
            (!committed || this.disposed || this.mediaStopped || opGen !== this.cameraOpGen)
          ) {
            this._cleanupAbandonedCameraTrack(track);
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
          const captureOrientation = getDeviceOrientation();
          const captureStrategy = this._preferredCaptureStrategy(captureOrientation);
          this._resetOrientationRepairState(captureOrientation);
          // 1. Try exact facingMode first (most reliable on iOS Safari & Android phones).
          try {
            const s = await this._getUserMediaWithVideoPresets(
              false,
              buildSelectorVideoPresets(
                { facingMode: { exact: nextFacing } },
                captureOrientation,
                captureStrategy,
              ),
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
                buildSelectorVideoPresets(
                  { facingMode: { ideal: nextFacing } },
                  captureOrientation,
                  captureStrategy,
                ),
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
                  // P2 #3: Single-camera restore path uses the same pending-track registration and
                  // liveness checks as the primary flip branch so `stopMediaAndKeys()` synchronously
                  // stops the track and an ended track is never committed as live local camera.
                  if (candidate.readyState !== 'live') {
                    stopTracks([candidate]);
                    throw new Error('camera track ended before flip');
                  }
                  track = candidate;
                  this._registerPendingTrack(track);
                  this._recordCaptureStrategy(track, captureStrategy);
                  if (this._needsImmediateOrientationEnforce(track, captureOrientation)) {
                    await this._enforceTrackOrientation(track, captureOrientation, isCurrentOp, {
                      requireKnownMismatch: true,
                      excludeStrategies: new Set([captureStrategy]),
                    });
                  }
                  if (
                    this.disposed ||
                    this.mediaStopped ||
                    opGen !== this.cameraOpGen ||
                    track.readyState !== 'live'
                  ) {
                    throw new Error(
                      this.disposed || this.mediaStopped
                        ? 'call bridge was disposed while flipping camera'
                        : opGen !== this.cameraOpGen
                          ? 'camera flip superseded'
                          : 'camera track ended during flip',
                    );
                  }
                  track.enabled = this.videoEnabled;
                  await this._attachOrReplaceCameraTrack(track);
                  if (
                    this.disposed ||
                    this.mediaStopped ||
                    opGen !== this.cameraOpGen ||
                    track.readyState !== 'live'
                  ) {
                    throw new Error(
                      this.disposed || this.mediaStopped
                        ? 'call bridge was disposed while flipping camera'
                        : opGen !== this.cameraOpGen
                          ? 'camera flip superseded'
                          : 'camera track ended during flip',
                    );
                  }
                  this._unregisterPendingTrack(track);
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
                  this._recordCameraTrack(track, prevFacing, prevDeviceId, captureOrientation);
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
                buildSelectorVideoPresets(
                  { deviceId: { exact: altId } },
                  captureOrientation,
                  captureStrategy,
                ),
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
          if (!track || track.readyState !== 'live') {
            throw new Error(
              !track
                ? 'No alternate camera is available on this device.'
                : 'camera track ended before flip',
            );
          }
          this._registerPendingTrack(track);
          this._recordCaptureStrategy(track, captureStrategy);

          if (this._needsImmediateOrientationEnforce(track, captureOrientation)) {
            await this._enforceTrackOrientation(track, captureOrientation, isCurrentOp, {
              requireKnownMismatch: true,
              excludeStrategies: new Set([captureStrategy]),
            });
          }
          if (
            this.disposed ||
            this.mediaStopped ||
            opGen !== this.cameraOpGen ||
            track.readyState !== 'live'
          ) {
            throw new Error(
              this.disposed || this.mediaStopped
                ? 'call bridge was disposed while flipping camera'
                : opGen !== this.cameraOpGen
                  ? 'camera flip superseded'
                  : 'camera track ended during flip',
            );
          }
          track.enabled = this.videoEnabled;
          await this._attachOrReplaceCameraTrack(track);
          if (
            this.disposed ||
            this.mediaStopped ||
            opGen !== this.cameraOpGen ||
            track.readyState !== 'live'
          ) {
            throw new Error(
              this.disposed || this.mediaStopped
                ? 'call bridge was disposed while flipping camera'
                : opGen !== this.cameraOpGen
                  ? 'camera flip superseded'
                  : 'camera track ended during flip',
            );
          }
          this._unregisterPendingTrack(track);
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
          const info = this._recordCameraTrack(
            track,
            fallbackFacing,
            explicitDeviceId,
            captureOrientation,
          );
          committed = true;
          this._syncLocalElements();
          if (getDeviceOrientation() !== this.lastCameraOrientation) {
            this._scheduleOrientationSync();
          }
          return JSON.stringify(info);
        } finally {
          if (track) {
            this._unregisterPendingTrack(track);
          }
          if (prevToStop) {
            stopTracks([prevToStop]);
          }
          if (
            track &&
            (!committed || this.disposed || this.mediaStopped || opGen !== this.cameraOpGen)
          ) {
            this._cleanupAbandonedCameraTrack(track);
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

  getConfirmedAudioOutputDeviceId() {
    return this.confirmedAudioOutputDeviceId;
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
    if (
      this.videoEnabled &&
      this.localVideoTrack &&
      this.localVideoTrack.readyState === 'live' &&
      getDeviceOrientation() !== this.lastCameraOrientation
    ) {
      this._scheduleOrientationSync();
    }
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
    if (this.disposed || this.mediaStopped || typeof document === 'undefined') {
      return;
    }
    if (!canSetAudioOutput()) {
      throw new Error('Selecting audio output device is not supported in this browser.');
    }
    const target = deviceId || '';
    const opGen = ++this.sinkOpGen;
    this.desiredAudioOutputDeviceId = target || null;

    await this._enqueueSinkOp(async () => {
      if (this.disposed || this.mediaStopped || opGen !== this.sinkOpGen) {
        return;
      }

      // P2.10: Identify the actual audible element(s) separately from muted video elements so a
      // muted `<video>` accepting `setSinkId()` can NEVER mask failure on `#call-remote-audio`!
      const audibleElements = [];
      const auxiliaryElements = [];
      const seen = new Set();
      const pushEl = (id, bucket) => {
        if (!id || seen.has(id)) {
          return;
        }
        seen.add(id);
        const el = document.getElementById(id);
        if (el && typeof el.setSinkId === 'function') {
          bucket.push(el);
        }
      };
      if (this.remoteAudioElementId) {
        pushEl(this.remoteAudioElementId, audibleElements);
        pushEl(this.remoteCameraElementId, auxiliaryElements);
        pushEl(this.remoteScreenElementId, auxiliaryElements);
      } else {
        // Legacy single-element mode: remote camera element carries unmuted audio.
        pushEl(this.remoteCameraElementId, audibleElements);
        pushEl(this.remoteScreenElementId, auxiliaryElements);
      }

      if (audibleElements.length === 0) {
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
          if (this.disposed || this.mediaStopped || opGen !== this.sinkOpGen) {
            return;
          }
          if (outputs && outputs.length > 0 && !outputs.some((d) => d.deviceId === target)) {
            throw new Error('Requested audio output device is not available.');
          }
        }
        // P1.3: Do not mark a speaker selection confirmed until an audible element actually
        // accepts `setSinkId()`; retain it as pending so `_maybeApplyPreferredAudioSink` applies
        // and confirms it as soon as `#call-remote-audio` mounts.
        if (!this.disposed && !this.mediaStopped && opGen === this.sinkOpGen) {
          this.pendingAudioOutputDeviceId = target;
        }
        return;
      }

      for (const el of audibleElements) {
        await this._raceDisposed(el.setSinkId(target), 'setAudioOutputDevice');
        if (this.disposed || this.mediaStopped || opGen !== this.sinkOpGen) {
          return;
        }
        this.appliedSinkByElement.set(el, target);
        if (el.muted && this._isCurrentMountedElement(el, el.id || null)) {
          el.muted = false;
          if (el.srcObject && el.paused && typeof el.play === 'function') {
            el.play().catch(() => {});
          }
        }
      }
      // P2 #6: Commit the confirmed output IMMEDIATELY once audible routing succeeds so any
      // concurrent DOM element refresh cannot see the previous speaker ID while auxiliary muted
      // elements are still updating.
      this.confirmedAudioOutputDeviceId = target;
      this.selectedAudioOutputDeviceId = target || null;
      this.pendingAudioOutputDeviceId = null;

      for (const el of auxiliaryElements) {
        try {
          await this._raceDisposed(el.setSinkId(target), 'setAuxAudioOutputDevice');
          if (!this.disposed && !this.mediaStopped && opGen === this.sinkOpGen) {
            this.appliedSinkByElement.set(el, target);
          }
        } catch {
          // Muted auxiliary video elements are best-effort once audible routing succeeded.
        }
      }
    });
  }

  async getStats() {
    if (this.disposed || !this.pc) {
      throw new Error('call bridge is disposed');
    }
    const [workerStats, pcReport] = await Promise.all([
      this._workerRequest(
        { type: 'getStats' },
        [],
        (msg) => msg.type === 'stats',
      ),
      this._raceDisposed(this.pc.getStats(), 'getStats'),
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
    this._uninstallOrientationListener();
    this.cameraOpGen += 1;
    this.audioOpGen += 1;
    this.screenShareOpGen += 1;
    this.negotiationGen += 1;
    this.pipOpGen += 1;
    this.sinkOpGen += 1;
    this.keyClearGen += 1;
    this.makingOffer = false;
    this.ignoreOffer = false;
    this.audioSenderBroken = false;
    this.screenAudioMixerOpGen = 0;
    this.remoteOfferOpGen += 1;
    if (this.boundAudioElement) {
      this._detachStaleElement(this.boundAudioElement);
      this.boundAudioElement = null;
    }
    if (this.boundLegacyVideoElement) {
      this._detachStaleElement(this.boundLegacyVideoElement);
      this.boundLegacyVideoElement = null;
    }
    this.acceptedRemoteUfrag = null;
    this.pendingRemoteCandidatesByUfrag.clear();
    this.retiredRemoteUfrags.clear();

    // P1.5: Synchronously abort any pending WebRTC / replaceTrack / setSinkId promises so an
    // unsettled browser operation cannot stall the Rust signaling drain or teardown!
    this._cancelPendingOps('call bridge media stopped');

    this._deactivateCallMediaSession();
    this.callbacks = {};

    // P3-1: Stop only the ringtone owned by THIS controller so a draining bridge's delayed
    // disposal can never silence a replacement incoming call's ringtone.
    this.stopRingtone();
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

    // P1.1: Synchronously dispose EVERY committed AND pending mixer BEFORE clearing references!
    const pendingMixersToDispose = Array.from(this.pendingMixers);
    this.pendingMixers.clear();
    const pendingMixer = this.pendingAudioMixer;
    this.pendingAudioMixer = null;
    const mixerToDispose = this.screenAudioMixer;
    this.screenAudioMixer = null;
    const pendingMixerAudioTracks = [];
    for (const m of [mixerToDispose, pendingMixer, ...pendingMixersToDispose]) {
      if (m?.screenAudioTrack) {
        pendingMixerAudioTracks.push(m.screenAudioTrack);
      }
      this._disposeMixerNodes(m);
    }

    // P1.1: Synchronously stop EVERY committed AND pending capture track BEFORE clearing references!
    const pendingTracksToStop = Array.from(this.pendingTracks);
    this.pendingTracks.clear();
    this.pendingScreenTracks.clear();
    const liveMicsToStop = Array.from(this.liveMicTracks);
    this.liveMicTracks.clear();
    const pendingAudio = this.pendingAudioTrack;
    this.pendingAudioTrack = null;

    stopTracks([
      this.localAudioTrack,
      this.localVideoTrack,
      this.screenTrack,
      this.screenAudioTrack,
      pendingAudio,
      this.remoteCameraTrack,
      this.remoteScreenTrack,
      ...pendingTracksToStop,
      ...liveMicsToStop,
      ...pendingMixerAudioTracks,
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
    this.remoteLegacyCombinedStream = null;
    this.lastRemoteAudioTrackIds = '';
    this.autoplayBlocked = false;
    this.lastCodecHints.clear();
    this.transformOwners.clear();
    this.intentionallyStoppedTransforms.clear();
    this.ignoredRemoteUfrags.clear();
    this.retiredRemoteUfrags.clear();
    this.pendingRemoteCandidatesByUfrag.clear();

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
        this.worker.postMessage({ type: 'clearKeys', shutdown: true });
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
    this.pendingRemoteCandidatesByUfrag.clear();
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
const VOICE_MAX_RECORDED_BYTES = 50 * 1024 * 1024;
const VOICE_FINALIZE_TIMEOUT_MS = 3000;
const VOICE_INACTIVE_FLUSH_GRACE_MS = 150;
const VOICE_TIMESLICE_MS = 1000;
const VOICE_WAVEFORM_BARS = 40;
const VOICE_TICK_MS = 100;

let activeVoiceRec = null;
let voiceRecSeq = 0;

function supportedVoiceMimes(candidates) {
  if (typeof globalThis.MediaRecorder !== 'function') {
    return [];
  }
  const list = Array.isArray(candidates) ? candidates : [];
  if (list.length === 0) {
    return [];
  }
  const hasIsType = typeof globalThis.MediaRecorder.isTypeSupported === 'function';
  if (!hasIsType) {
    return list.filter((m) => typeof m === 'string' && m.length > 0);
  }
  const supported = [];
  for (const mime of list) {
    try {
      if (typeof mime === 'string' && mime.length > 0 && globalThis.MediaRecorder.isTypeSupported(mime)) {
        supported.push(mime);
      }
    } catch {
      // Probe next candidate.
    }
  }
  return supported;
}

function pickVoiceMime(candidates) {
  const supported = supportedVoiceMimes(candidates);
  return supported.length > 0 ? supported[0] : null;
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

function releaseVoiceMonitorResources(rec) {
  if (rec.timer !== null) {
    clearInterval(rec.timer);
    rec.timer = null;
  }
  if (
    rec.onVisibilityChange &&
    typeof document !== 'undefined' &&
    typeof document.removeEventListener === 'function'
  ) {
    document.removeEventListener('visibilitychange', rec.onVisibilityChange);
  }
  rec.onVisibilityChange = null;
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
}

function releaseVoiceResources(rec) {
  releaseVoiceMonitorResources(rec);
  if (rec.stopWatchdog !== null) {
    clearTimeout(rec.stopWatchdog);
    rec.stopWatchdog = null;
  }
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
  return Boolean(
    activeVoiceRec &&
      !activeVoiceRec.cancelled &&
      !activeVoiceRec.maxFired &&
      !activeVoiceRec.unexpectedStop,
  );
}

export function js_voice_is_paused() {
  return Boolean(
    activeVoiceRec &&
      !activeVoiceRec.cancelled &&
      !activeVoiceRec.maxFired &&
      !activeVoiceRec.unexpectedStop &&
      !activeVoiceRec.stopPromise &&
      activeVoiceRec.paused,
  );
}

export function js_voice_is_finalizing() {
  const rec = activeVoiceRec;
  return Boolean(
    rec && !rec.cancelled && (rec.stopRequested || rec.unexpectedStop || rec.stopPromise !== null),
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
      const fallbackMime = rec.fallbackMime || '';
      const done = rec.resolveStop;
      const fail = rec.rejectStop;
      rec.resolveStop = null;
      rec.rejectStop = null;
      let blob = null;
      let waveform = null;
      try {
        blob = new Blob(rec.chunks);
        waveform = downsampleVoicePeaks(rec.samples, VOICE_WAVEFORM_BARS);
      } catch (err) {
        if (activeVoiceRec === rec) {
          activeVoiceRec = null;
        }
        if (fail) {
          fail(err instanceof Error ? err : new Error(String(err || 'Voice finalization failed.')));
        }
        return;
      } finally {
        rec.chunks.length = 0;
        rec.samples.length = 0;
        releaseVoiceResources(rec);
        rec.recorder = null;
      }
      const effectiveObservedMime =
        observedMime || (typeof blob.type === 'string' && blob.type.trim() ? blob.type.trim() : '');
      // P2 #8: Enforce the 50 MiB size cap even on single terminal chunks emitted after `stop()`.
      if (rec.exceededMaxBytes || blob.size > VOICE_MAX_RECORDED_BYTES) {
        if (activeVoiceRec === rec) {
          activeVoiceRec = null;
        }
        if (fail) {
          fail(new Error('Voice recording exceeded the 50 MiB size limit.'));
        }
        return;
      }
      if (blob.size === 0) {
        if (activeVoiceRec === rec) {
          activeVoiceRec = null;
        }
        if (fail) {
          fail(
            new Error(
              timedOut
                ? 'Voice recording timed out while finishing.'
                : failedStop
                  ? 'Voice recorder failed while stopping.'
                  : 'Recorded voice message was empty.',
            ),
          );
        }
        return;
      }
      if (done) {
        done({
          blob,
          observedMime: effectiveObservedMime,
          fallbackMime,
          durationMs,
          waveform,
          stopStatus,
        });
      }
    };

    if (rec.timer !== null) {
      clearInterval(rec.timer);
      rec.timer = null;
    }
    const recorder = rec.recorder;
    if (!recorder || rec.stopEventFired) {
      // Only classify an already-stopped recorder as complete when stop was explicitly
      // requested and completed cleanly without an unsolicited stop; unsolicited inactivity
      // must be treated as incomplete so callers force preview rather than auto-sending.
      finish(
        rec.stopRequested && rec.stoppedCleanly && !rec.unexpectedStop ? 'complete' : 'stop_error',
      );
      return;
    }
    const alreadyInactiveUnexpectedly = !rec.stopRequested && recorder.state === 'inactive';
    if (alreadyInactiveUnexpectedly) {
      // P1-01: Recorder transitioned to `inactive` before the user requested stop (and before
      // its queued terminal `ondataavailable` / `onstop` fired). Mark incomplete so even if
      // `onstop` arrives during the flush grace window, callers force Preview (`stop_error`)
      // rather than auto-sending partial audio as `'complete'`.
      rec.unexpectedStop = true;
    }
    rec.stopRequested = true;
    rec.finishStop = finish;
    recorder.onstop = () => {
      if (rec.cancelled) {
        return;
      }
      rec.stopEventFired = true;
      rec.stoppedCleanly = !rec.unexpectedStop;
      finish(rec.unexpectedStop ? 'stop_error' : 'complete');
    };
    if (recorder.state === 'inactive') {
      // P1-01: Recorder transitioned to `inactive` before delivering its queued terminal
      // `ondataavailable` / `onstop` events. Keep listeners attached briefly so the final chunk
      // is retained before falling back to `stop_error`.
      rec.stopWatchdog = setTimeout(() => {
        rec.stopWatchdog = null;
        finish('stop_error');
      }, VOICE_INACTIVE_FLUSH_GRACE_MS);
      return;
    }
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
  const candidateList = supportedVoiceMimes(candidates);
  if (candidateList.length === 0) {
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
    fallbackMime: '',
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
    recordedBytes: 0,
    exceededMaxBytes: false,
    samples: [],
    timer: null,
    onVisibilityChange: null,
    stopWatchdog: null,
    stopPromise: null,
    resolveStop: null,
    rejectStop: null,
    finishStop: null,
    stopRequested: false,
    unexpectedStop: false,
    stoppedCleanly: false,
    stopEventFired: false,
    maxFired: false,
    interruptedNotified: false,
  };
  activeVoiceRec = rec;

  const notifyErrorOnce = (msg) => {
    if (rec.interruptedNotified) {
      return;
    }
    rec.interruptedNotified = true;
    if (typeof onError === 'function') {
      try {
        onError(String(msg));
      } catch {
        // Ignore callback errors.
      }
    }
  };

  const triggerMaxReached = (unexpected = false) => {
    if (rec.maxFired || rec.cancelled) {
      return;
    }
    rec.maxFired = true;
    void finalizeVoiceRecording(rec).catch(() => {});
    if (typeof onMaxReached === 'function') {
      try {
        onMaxReached(Boolean(unexpected));
      } catch {
        // Ignore callback errors.
      }
    }
  };

  const finalizeInterruptedVoiceRecording = (fallbackErrorMsg) => {
    if (
      rec.cancelled ||
      activeVoiceRec !== rec ||
      rec.unexpectedStop ||
      rec.stopRequested
    ) {
      return;
    }
    // P1-01: Idempotent interrupted-finalization path shared by `track.onended`, `recorder.onerror`,
    // and observed unexpected inactivity. Keeps `ondataavailable` / `onstop` alive until terminal
    // chunks flush so recoverable audio enters Preview (`stopStatus: 'stop_error'`) instead of
    // being destroyed by `js_voice_cancel_active()`.
    rec.unexpectedStop = true;
    rec.paused = false;
    rec.accumulatedMs = computeVoiceElapsedMs(rec);
    rec.segmentStartedAt = null;
    releaseVoiceMonitorResources(rec);
    const pendingFinal = finalizeVoiceRecording(rec);
    pendingFinal.then(
      (res) => {
        if (rec.cancelled) {
          return;
        }
        if (res && res.blob && res.blob.size > 0) {
          triggerMaxReached(true);
        } else {
          if (activeVoiceRec === rec) {
            activeVoiceRec = null;
          }
          notifyErrorOnce(fallbackErrorMsg);
        }
      },
      (err) => {
        if (rec.cancelled) {
          return;
        }
        if (activeVoiceRec === rec) {
          activeVoiceRec = null;
        }
        const msg =
          err instanceof Error && err.message && err.message.includes('50 MiB')
            ? err.message
            : fallbackErrorMsg;
        notifyErrorOnce(msg);
      },
    );
  };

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
      finalizeInterruptedVoiceRecording('Microphone capture was interrupted.');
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

    // P2.13: Try Rust's ordered candidate list across BOTH constructor AND synchronous `start()`,
    // detaching handlers from failed recorders and reusing the same live microphone stream.
    const startAttempts = [];
    for (const mime of candidateList) {
      startAttempts.push({ options: { mimeType: mime, audioBitsPerSecond: 32000 }, fallback: mime });
      startAttempts.push({ options: { mimeType: mime }, fallback: mime });
    }
    startAttempts.push({ options: null, fallback: '' });

    let startedRecorder = null;
    let lastStartErr = null;
    for (const attempt of startAttempts) {
      let candidateRecorder = null;
      try {
        candidateRecorder = attempt.options
          ? new MediaRecorder(stream, attempt.options)
          : new MediaRecorder(stream);
        candidateRecorder.ondataavailable = (event) => {
          if (!rec.cancelled && event.data && event.data.size > 0) {
            if (
              !rec.actualMime &&
              typeof event.data.type === 'string' &&
              event.data.type.trim()
            ) {
              rec.actualMime = event.data.type.trim();
            }
            rec.chunks.push(event.data);
            rec.recordedBytes += event.data.size;
            if (rec.recordedBytes > VOICE_MAX_RECORDED_BYTES) {
              rec.exceededMaxBytes = true;
            }
            if (
              (rec.recordedBytes >= VOICE_MAX_RECORDED_BYTES ||
                computeVoiceElapsedMs(rec) >= VOICE_MAX_DURATION_MS) &&
              !rec.maxFired &&
              !rec.stopRequested
            ) {
              triggerMaxReached(false);
            }
          }
        };
        candidateRecorder.onstop = () => {
          if (rec.cancelled) {
            return;
          }
          rec.stopEventFired = true;
          if (!rec.stopRequested) {
            // `onstop` has already fired (after any terminal `ondataavailable`), so we can
            // synchronously release mic resources and notify preview/error immediately (`P2.11`).
            if (rec.unexpectedStop) {
              return;
            }
            rec.unexpectedStop = true;
            rec.paused = false;
            rec.accumulatedMs = computeVoiceElapsedMs(rec);
            rec.segmentStartedAt = null;
            if (rec.recorder) {
              rec.recorder.ondataavailable = null;
              rec.recorder.onstop = null;
              rec.recorder.onerror = null;
              rec.recorder = null;
            }
            releaseVoiceResources(rec);
            if (rec.chunks.length > 0) {
              triggerMaxReached(true);
            } else {
              if (activeVoiceRec === rec) {
                activeVoiceRec = null;
              }
              rec.samples.length = 0;
              notifyErrorOnce('Voice recording stopped unexpectedly.');
            }
            return;
          }
          rec.stoppedCleanly = !rec.unexpectedStop;
          if (typeof rec.finishStop === 'function') {
            rec.finishStop(rec.unexpectedStop ? 'stop_error' : 'complete');
          }
        };
        candidateRecorder.onerror = (event) => {
          if (rec.cancelled) {
            return;
          }
          if (rec.stopRequested) {
            // P1-01: Any encoder error — including after an explicit stop request while awaiting
            // terminal `onstop` — marks the recording incomplete so callers force Preview.
            rec.unexpectedStop = true;
            rec.stoppedCleanly = false;
            return;
          }
          const msg = event?.error?.message || 'Voice recording failed.';
          // P1-01: Recover previously flushed / terminal chunks into Preview instead of
          // destructively discarding them via `js_voice_cancel_active()`.
          finalizeInterruptedVoiceRecording(msg);
        };
        rec.paused = false;
        rec.accumulatedMs = 0;
        rec.segmentStartedAt = voiceMonotonicNow();
        // Periodically flush positively identified WebM/Ogg chunks every 1s so mid-recording
        // errors can recover audio; omit timeslice for MP4 and unknown/default MIME constructors
        // (which Safari can resolve to MP4 after start()) to avoid fMP4 fragmentation (`P1-01`).
        const attemptMime = (attempt.fallback || candidateRecorder.mimeType || '').toLowerCase();
        const useTimeslice = attemptMime.includes('webm') || attemptMime.includes('ogg');
        if (useTimeslice) {
          candidateRecorder.start(VOICE_TIMESLICE_MS);
        } else {
          candidateRecorder.start();
        }
        rec.fallbackMime = attempt.fallback;
        if (
          typeof candidateRecorder.mimeType === 'string' &&
          candidateRecorder.mimeType.trim()
        ) {
          rec.actualMime = candidateRecorder.mimeType.trim();
        }
        startedRecorder = candidateRecorder;
        break;
      } catch (err) {
        lastStartErr = err;
        if (candidateRecorder) {
          candidateRecorder.ondataavailable = null;
          candidateRecorder.onstop = null;
          candidateRecorder.onerror = null;
          try {
            if (candidateRecorder.state !== 'inactive') {
              candidateRecorder.stop();
            }
          } catch {
            // Ignore cleanup failure on unstarted recorder.
          }
        }
      }
    }
    if (!startedRecorder) {
      throw lastStartErr || new Error('Voice recording could not start in this browser.');
    }
    rec.recorder = startedRecorder;

    if (
      typeof document !== 'undefined' &&
      typeof document.addEventListener === 'function'
    ) {
      rec.onVisibilityChange = () => {
        if (rec.cancelled || activeVoiceRec !== rec || rec.paused || rec.stopPromise) {
          return;
        }
        if (rec.recorder && rec.recorder.state === 'inactive' && !rec.stopRequested) {
          finalizeInterruptedVoiceRecording('Voice recording stopped unexpectedly.');
          return;
        }
        if (computeVoiceElapsedMs(rec) >= VOICE_MAX_DURATION_MS && !rec.maxFired) {
          triggerMaxReached(false);
        }
      };
      document.addEventListener('visibilitychange', rec.onVisibilityChange);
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
        finalizeInterruptedVoiceRecording('Voice recording stopped unexpectedly.');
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
        triggerMaxReached(false);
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
    fn js_play_ringtone(incoming: bool) -> u32;
    fn js_stop_all_ringtones();
    fn js_unlock_audio_context();
    fn js_resume_audio_context();
    pub(crate) fn js_voice_is_supported(candidates: &js_sys::Array) -> bool;
    #[wasm_bindgen(catch)]
    pub(crate) fn js_voice_make_file(
        blob: &web_sys::Blob,
        filename: &str,
        mime: &str,
    ) -> Result<web_sys::File, JsValue>;
    pub(crate) fn js_voice_is_recording() -> bool;
    pub(crate) fn js_voice_pause() -> bool;
    pub(crate) fn js_voice_resume() -> bool;
    pub(crate) fn js_voice_is_paused() -> bool;
    pub(crate) fn js_voice_is_finalizing() -> bool;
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

    #[wasm_bindgen(method, js_name = activateSendEpoch, catch)]
    fn activate_send_epoch(this: &JsCallController, epoch: u32) -> Result<(), JsValue>;

    #[wasm_bindgen(method, js_name = clearKeys, catch)]
    fn clear_keys(this: &JsCallController) -> Result<(), JsValue>;

    #[wasm_bindgen(method, js_name = playRingtone, catch)]
    fn play_ringtone(this: &JsCallController, incoming: bool) -> Result<(), JsValue>;

    #[wasm_bindgen(method, js_name = stopRingtone, catch)]
    fn stop_ringtone(this: &JsCallController) -> Result<(), JsValue>;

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
        username_fragment: Option<&str>,
    ) -> Promise;

    #[wasm_bindgen(method, js_name = sendControlBytes, catch)]
    fn send_control_bytes(this: &JsCallController, bytes: &[u8]) -> Result<(), JsValue>;

    #[wasm_bindgen(method, js_name = setAudioMuted, catch)]
    fn set_audio_muted(this: &JsCallController, muted: bool) -> Result<(), JsValue>;

    #[wasm_bindgen(method, js_name = setVideoEnabled)]
    fn set_video_enabled(this: &JsCallController, enabled: bool) -> Promise;

    #[wasm_bindgen(method, js_name = togglePictureInPicture)]
    fn toggle_picture_in_picture(this: &JsCallController, video_el_id: &str) -> Promise;

    #[wasm_bindgen(method, js_name = exitPipIfDetached, catch)]
    fn exit_pip_if_detached(
        this: &JsCallController,
        unmounting_el_id: Option<&str>,
    ) -> Result<(), JsValue>;

    #[wasm_bindgen(method, js_name = syncMediaSessionState, catch)]
    fn sync_media_session_state(
        this: &JsCallController,
        audio_muted: bool,
        video_enabled: bool,
    ) -> Result<(), JsValue>;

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

    #[wasm_bindgen(method, js_name = getConfirmedAudioOutputDeviceId)]
    fn get_confirmed_audio_output_device_id(this: &JsCallController) -> Option<String>;

    #[wasm_bindgen(method, js_name = resumeMedia, catch)]
    fn resume_media(this: &JsCallController) -> Result<(), JsValue>;

    #[wasm_bindgen(method, js_name = needsIceRestart)]
    fn needs_ice_restart(this: &JsCallController, allow_supersede_offer: bool) -> bool;

    #[wasm_bindgen(method, js_name = recoverRolledBackVideo)]
    fn recover_rolled_back_video(this: &JsCallController) -> Promise;

    #[wasm_bindgen(method, js_name = onForegroundReturn)]
    fn on_foreground_return(this: &JsCallController) -> bool;

    #[wasm_bindgen(method, js_name = attachMediaStreams, catch)]
    fn attach_media_streams(
        this: &JsCallController,
        remote_camera_el_id: Option<&str>,
        remote_screen_el_id: Option<&str>,
        local_camera_el_id: Option<&str>,
        local_screen_el_id: Option<&str>,
        remote_audio_el_id: Option<&str>,
    ) -> Result<(), JsValue>;

    #[wasm_bindgen(method, js_name = attachLocalVideo, catch)]
    fn attach_local_video(this: &JsCallController, element_id: &str) -> Result<(), JsValue>;

    #[wasm_bindgen(method, js_name = attachRemoteMedia, catch)]
    fn attach_remote_media(
        this: &JsCallController,
        video_element_id: Option<&str>,
        audio_element_id: Option<&str>,
    ) -> Result<(), JsValue>;

    #[wasm_bindgen(method, js_name = setAudioOutputDevice)]
    fn set_audio_output_device(this: &JsCallController, device_id: &str) -> Promise;

    #[wasm_bindgen(method, js_name = getStats)]
    fn get_stats(this: &JsCallController) -> Promise;

    #[wasm_bindgen(method, js_name = stopMediaAndKeys, catch)]
    fn stop_media_and_keys(this: &JsCallController) -> Result<(), JsValue>;

    #[wasm_bindgen(method, js_name = waitControlFlush)]
    fn wait_control_flush(this: &JsCallController, timeout_ms: u32) -> Promise;

    #[wasm_bindgen(method, catch)]
    fn dispose(this: &JsCallController) -> Result<(), JsValue>;
}

/// Active WebRTC + E2EE Encoded Transform controller for a single 1:1 call.
///
/// Calling [`CallBridge::dispose`] (or dropping the bridge) synchronously stops this bridge's
/// ringtone, media tracks, audio analysers, clears & terminates the encryption worker, closes the
/// `RTCPeerConnection` and `RTCDataChannel`, and detaches media DOM elements.
pub struct CallBridge {
    #[cfg(target_arch = "wasm32")]
    disposed: Cell<bool>,
    #[cfg(target_arch = "wasm32")]
    inner: RefCell<Option<lifecycle::ActiveBridge>>,
    #[cfg(all(test, not(target_arch = "wasm32")))]
    test_mock: Option<Rc<TestCallBridgeMock>>,
}
