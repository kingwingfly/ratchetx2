//! Public types, wire enums, DTOs, and callback interface for [`super::CallBridge`].

use std::rc::Rc;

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
    pub(super) fn from_wire(value: &str) -> Self {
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

/// Trickle ICE candidate emitted by `RTCPeerConnection.onicecandidate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IceCandidateInfo {
    pub candidate: String,
    pub sdp_mid: Option<String>,
    pub sdp_mline_index: Option<u32>,
    pub username_fragment: Option<String>,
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
    pub(super) fn from_wire(value: &str) -> Self {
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
    pub(super) fn from_wire(value: &str) -> Self {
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

/// Result returned by [`super::CallBridge::start_screen_share`].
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
    pub(super) fn from_wire(value: &str) -> Option<Self> {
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

/// Outcome of [`super::CallBridge::create_offer_checked`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfferOutcome {
    /// Local SDP offer was created and installed as the local description.
    Created(String),
    /// A colliding polite remote offer preempted local offer creation; the caller should preserve
    /// desired local media state and let the winning remote negotiation + rollback recovery finish.
    Superseded,
}

/// Event callbacks delivered from [`super::CallBridge`] to the Rust call state machine.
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
    /// Fired when the OS unexpectedly terminates the local microphone track.
    pub on_local_audio_ended: Rc<dyn Fn()>,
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
    /// Fired when deferred preferred speaker routing (`setSinkId`) succeeds on the audible call
    /// audio element after initial mount (`P1.3`).
    pub on_audio_output_confirmed: Rc<dyn Fn(String)>,
    /// Fired when preferred speaker routing (`setSinkId`) fails on an audible call element so
    /// the user is explicitly notified instead of silently leaking audio onto the wrong speaker.
    pub on_audio_output_error: Rc<dyn Fn(String)>,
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
            on_local_audio_ended: Rc::new(|| {}),
            on_local_video_ended: Rc::new(|| {}),
            on_autoplay_blocked: Rc::new(|_| {}),
            on_speaking_levels: Rc::new(|_| {}),
            on_media_session_action: Rc::new(|_| {}),
            on_pip_state_changed: Rc::new(|_| {}),
            on_audio_output_confirmed: Rc::new(|_| {}),
            on_audio_output_error: Rc::new(|_| {}),
            on_error: Rc::new(|_| {}),
        }
    }
}
