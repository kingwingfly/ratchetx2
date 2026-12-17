//! 1:1 Pure-PQC WebRTC Call UI: persistent remote audio sink, top-layer incoming call popover,
//! full active call overlay (with E2EE SAS verification & live stats drawer, device picker,
//! speaking rings, local PiP, and fullscreen toggle), and minimized call top bar.

use leptos::{ev, html, prelude::*, task::spawn_local};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;

use crate::{
    call::bridge::{CallCapabilities, MediaDeviceInfo, MediaDeviceKind},
    icon::{Icon, icon},
    state::{CallPhase, ContactView, Dialog, Phase, Ui, format_duration_secs},
    util::{Timeout, monotonic_now_ms},
};

use super::{
    common::{act_while, avatar_letters},
    composer::is_touch_device,
    engine, history,
    media::cancel_pending_previews,
    ui,
};

/// Which top-layer host should mount [`IncomingCallPopover`] so the incoming call card is always a
/// DOM descendant of the topmost active modal `<dialog>` (preventing modal inertness from blocking
/// Accept/Decline clicks) and strictly one `[data-testid="incoming-call-card"]` exists at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum IncomingCallLayer {
    Root,
    Dialog,
    Viewer,
}

/// Determine which layer should host [`IncomingCallPopover`] given unlock and modal state.
pub(super) fn active_incoming_call_layer(
    unlocked: bool,
    viewer_open: bool,
    dialog_open: bool,
) -> Option<IncomingCallLayer> {
    if !unlocked {
        None
    } else if viewer_open {
        Some(IncomingCallLayer::Viewer)
    } else if dialog_open {
        Some(IncomingCallLayer::Dialog)
    } else {
        Some(IncomingCallLayer::Root)
    }
}

/// Resolve the `<select>` value for a device list: returns `selected` when it matches one of
/// `devices`, otherwise defaults to the first device's `device_id` so dropdowns never open blank.
pub(super) fn resolved_device_selection(
    devices: &[MediaDeviceInfo],
    selected: Option<&str>,
) -> String {
    if let Some(sel) = selected
        && !sel.is_empty()
        && devices.iter().any(|d| d.device_id == sel)
    {
        return sel.to_string();
    }
    devices
        .first()
        .map(|d| d.device_id.clone())
        .unwrap_or_default()
}

/// Return a human-readable tooltip explaining why calling `contact` is currently unavailable,
/// or `None` when audio/video calls can be started.
pub(super) fn call_disabled_reason(
    contact: Option<&ContactView>,
    has_active_or_incoming: bool,
    caps: &CallCapabilities,
) -> Option<String> {
    if !caps.supported {
        return Some(caps.reason.clone().unwrap_or_else(|| {
            "End-to-end encrypted calls are not supported in this browser.".to_string()
        }));
    }
    if has_active_or_incoming {
        return Some("Another call is already in progress.".to_string());
    }
    let Some(contact) = contact else {
        return Some("Chat is unavailable.".to_string());
    };
    if contact.request {
        return Some("Accept this chat request before calling.".to_string());
    }
    if contact.greeting_unsent || contact.greeting_uncertain {
        return Some("Chat request is still sending.".to_string());
    }
    if contact.awaiting_acceptance {
        return Some("Waiting for peer to accept chat request.".to_string());
    }
    if contact.has_critical_alert() {
        return Some("Calls are disabled while a critical security alert is active.".to_string());
    }
    if !contact.has_active_session {
        return Some("Send a message first to start an encrypted session.".to_string());
    }
    None
}

/// Concise status text for an active call phase (switching to `M:SS` timer once connected).
pub(super) fn call_phase_label(phase: CallPhase, elapsed_secs: u64) -> String {
    match phase {
        CallPhase::Calling => "Calling…".to_string(),
        CallPhase::Ringing => "Ringing…".to_string(),
        CallPhase::Connecting => "Connecting…".to_string(),
        CallPhase::Connected => format_duration_secs(elapsed_secs),
        CallPhase::Reconnecting => "Reconnecting…".to_string(),
        CallPhase::Ended => "Ended".to_string(),
    }
}

/// Friendly label for a media device when the browser omits device labels.
pub(super) fn device_display_label(kind: MediaDeviceKind, label: &str, index: usize) -> String {
    let trimmed = label.trim();
    if !trimmed.is_empty() {
        return trimmed.to_string();
    }
    match kind {
        MediaDeviceKind::AudioInput => format!("Microphone {}", index + 1),
        MediaDeviceKind::VideoInput => format!("Camera {}", index + 1),
        MediaDeviceKind::AudioOutput => format!("Speaker {}", index + 1),
    }
}

/// Display text for the active ICE candidate pair type.
pub(super) fn candidate_pair_label(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        "Negotiating…".to_string()
    } else {
        trimmed.to_string()
    }
}

fn is_popover_open(element: &web_sys::Element) -> bool {
    element.matches(":popover-open").unwrap_or(false)
}

fn call_popover_method(element: &web_sys::Element, method_name: &str) {
    if let Ok(prop) = js_sys::Reflect::get(element, &JsValue::from_str(method_name))
        && let Ok(func) = prop.dyn_into::<js_sys::Function>()
    {
        let _ = func.call0(element);
    }
}

fn show_popover(element: &web_sys::Element) {
    if !is_popover_open(element) {
        call_popover_method(element, "showPopover");
    }
}

fn hide_popover(element: &web_sys::Element) {
    if is_popover_open(element) {
        call_popover_method(element, "hidePopover");
    }
}

/// Whether any camera hardware transition (toggle, front/rear flip, or device switch) is in
/// flight, so all camera controls cross-disable together and never open concurrent `getUserMedia`
/// streams on single-camera mobile hardware.
pub(super) fn is_camera_busy(video_busy: bool, flip_busy: bool, device_busy: bool) -> bool {
    video_busy || flip_busy || device_busy
}

/// Whether call media controls that may renegotiate SDP or switch active video tracks
/// (camera toggle, camera flip, screen share) are permitted in `phase`.
pub(super) fn can_toggle_call_media(phase: CallPhase) -> bool {
    phase == CallPhase::Connected
}

/// Whether the camera dock toggle (`call-camera-btn`) must be disabled.
///
/// Turning the camera **OFF** (`video_enabled == true`) needs no SDP renegotiation and is
/// permitted during `Calling`/`Ringing`/`Connecting`/`Connected`/`Reconnecting` once initial local
/// media is ready (`media_ready == true`). Turning the camera **ON** remains strictly gated on
/// `CallPhase::Connected`.
pub(super) fn is_camera_control_disabled(
    phase: CallPhase,
    video_enabled: bool,
    media_ready: bool,
    video_busy: bool,
    flip_busy: bool,
    device_busy: bool,
) -> bool {
    if !media_ready || is_camera_busy(video_busy, flip_busy, device_busy) {
        return true;
    }
    if video_enabled {
        !matches!(
            phase,
            CallPhase::Calling
                | CallPhase::Ringing
                | CallPhase::Connecting
                | CallPhase::Connected
                | CallPhase::Reconnecting
        )
    } else {
        !can_toggle_call_media(phase)
    }
}

/// Whether the Flip Camera dock control (`call-flip-camera-btn`) must be disabled.
pub(super) fn is_flip_camera_disabled(
    phase: CallPhase,
    media_ready: bool,
    video_busy: bool,
    flip_busy: bool,
    device_busy: bool,
) -> bool {
    !can_toggle_call_media(phase)
        || !media_ready
        || is_camera_busy(video_busy, flip_busy, device_busy)
}

/// Whether the screen-share dock control (`call-screen-share-btn`) must be disabled.
pub(super) fn is_screen_share_disabled(
    phase: CallPhase,
    media_ready: bool,
    share_busy: bool,
) -> bool {
    !can_toggle_call_media(phase) || !media_ready || share_busy
}

/// Whether an audio/video device `<select>` picker must be disabled (locked until initial
/// `start_local_media` resolves so device switches cannot race with initial track setup).
pub(super) fn is_device_picker_disabled(media_ready: bool, busy: bool) -> bool {
    !media_ready || busy
}

/// Whether the manual "Rekey now" control (`call-rekey-btn`) must be disabled.
pub(super) fn is_rekey_button_disabled(
    phase: CallPhase,
    rekey_busy: bool,
    rekey_in_flight: bool,
) -> bool {
    phase != CallPhase::Connected || rekey_busy || rekey_in_flight
}

/// Whether the dedicated one-tap Flip Camera control should be shown in `.call-dock`.
///
/// Shown whenever the local camera is active (including while simultaneously screen sharing, since
/// camera and screen share run on independent streams) AND either the browser reports at least two
/// video inputs or the device is touch-first (so phones/iOS Safari always get a one-tap front/rear
/// flip button even before full multi-camera enumeration completes).
pub(super) fn should_show_flip_camera(
    video_enabled: bool,
    _screen_sharing: bool,
    video_input_count: usize,
    touch_device: bool,
) -> bool {
    video_enabled && (video_input_count >= 2 || touch_device)
}

/// Accessible label and tooltip for the Flip Camera button based on the current facing mode.
pub(super) fn flip_camera_label(camera_facing: &str, local_video_mirrored: bool) -> &'static str {
    if camera_facing.eq_ignore_ascii_case("environment") || !local_video_mirrored {
        "Switch to front camera"
    } else {
        "Switch to rear camera"
    }
}

/// Which independent video stream occupies a call stage or floating PiP slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CallVideoSlot {
    RemoteCamera,
    RemoteScreen,
    LocalCamera,
    LocalScreen,
}

/// Active media flags and optional user-selected focus used to compute [`CallVideoLayout`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct CallVideoInputs {
    pub has_remote_video: bool,
    pub remote_video_enabled: bool,
    pub has_remote_screen: bool,
    pub remote_screen_sharing: bool,
    pub local_video_enabled: bool,
    pub local_screen_sharing: bool,
    pub focused_slot: Option<CallVideoSlot>,
}

/// Deterministic assignment of live call video streams across the main stage and floating PiP
/// tiles. Every [`CallVideoSlot`] appears in at most one field so `Engine::attach_call_streams`
/// always receives a disjoint element mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct CallVideoLayout {
    /// Stream shown on `#call-remote-video` (main stage), or `None` for the avatar stage.
    pub main: Option<CallVideoSlot>,
    /// Stream shown on `#call-remote-secondary-video` (`.call-remote-secondary-pip`).
    pub remote_secondary: Option<CallVideoSlot>,
    /// Stream shown on `#call-local-video` (`.call-local-pip`).
    pub local_pip: Option<CallVideoSlot>,
    /// Stream shown on `#call-local-screen-video` (`.call-local-screen-pip`).
    pub local_screen_pip: Option<CallVideoSlot>,
    /// Non-default stream currently pinned to main stage by the user (`None` when using default
    /// layout or after a focused stream stops).
    pub effective_focus: Option<CallVideoSlot>,
}

impl CallVideoLayout {
    /// Return the DOM `<video>` element ID assigned to `slot`, or `None` when not displayed.
    pub(super) fn element_for(self, slot: CallVideoSlot) -> Option<&'static str> {
        if self.main == Some(slot) {
            Some("call-remote-video")
        } else if self.remote_secondary == Some(slot) {
            Some("call-remote-secondary-video")
        } else if self.local_pip == Some(slot) {
            Some("call-local-video")
        } else if self.local_screen_pip == Some(slot) {
            Some("call-local-screen-video")
        } else {
            None
        }
    }
}

/// Compute the deterministic main-stage and floating PiP video layout for simultaneous remote
/// camera, remote screen, local camera, and local screen streams.
pub(super) fn resolve_call_video_layout(inputs: CallVideoInputs) -> CallVideoLayout {
    let rem_scr = inputs.has_remote_screen && inputs.remote_screen_sharing;
    let rem_cam = inputs.has_remote_video && inputs.remote_video_enabled;
    let loc_cam = inputs.local_video_enabled;
    let loc_scr = inputs.local_screen_sharing;

    let is_live = |slot: CallVideoSlot| match slot {
        CallVideoSlot::RemoteScreen => rem_scr,
        CallVideoSlot::RemoteCamera => rem_cam,
        CallVideoSlot::LocalCamera => loc_cam,
        CallVideoSlot::LocalScreen => loc_scr,
    };

    let default_main = if rem_scr {
        Some(CallVideoSlot::RemoteScreen)
    } else if rem_cam {
        Some(CallVideoSlot::RemoteCamera)
    } else if loc_scr {
        Some(CallVideoSlot::LocalScreen)
    } else {
        None
    };

    let (main, effective_focus) = match inputs.focused_slot {
        Some(slot) if is_live(slot) => {
            let focus = (Some(slot) != default_main).then_some(slot);
            (Some(slot), focus)
        }
        _ => (default_main, None),
    };

    let remote_secondary = if rem_scr && main != Some(CallVideoSlot::RemoteScreen) {
        Some(CallVideoSlot::RemoteScreen)
    } else if rem_cam && main != Some(CallVideoSlot::RemoteCamera) {
        Some(CallVideoSlot::RemoteCamera)
    } else {
        None
    };

    let local_pip = if loc_cam && main != Some(CallVideoSlot::LocalCamera) {
        Some(CallVideoSlot::LocalCamera)
    } else if !loc_cam && loc_scr && main != Some(CallVideoSlot::LocalScreen) {
        Some(CallVideoSlot::LocalScreen)
    } else {
        None
    };

    let local_screen_pip = if loc_cam && loc_scr && main != Some(CallVideoSlot::LocalScreen) {
        Some(CallVideoSlot::LocalScreen)
    } else {
        None
    };

    CallVideoLayout {
        main,
        remote_secondary,
        local_pip,
        local_screen_pip,
        effective_focus,
    }
}

/// Choose which remote stream renders inside the minimized PiP (`#call-mini-video`), preferring
/// live remote screen share over remote camera.
pub(super) fn resolve_minimized_video_slot(
    has_remote_video: bool,
    remote_video_enabled: bool,
    has_remote_screen: bool,
    remote_screen_sharing: bool,
) -> Option<CallVideoSlot> {
    if has_remote_screen && remote_screen_sharing {
        Some(CallVideoSlot::RemoteScreen)
    } else if has_remote_video && remote_video_enabled {
        Some(CallVideoSlot::RemoteCamera)
    } else {
        None
    }
}

/// Mirroring invariant: ONLY whichever `<video>` currently displays [`CallVideoSlot::LocalCamera`]
/// gets horizontally mirrored (and only when `local_video_mirrored` is true for front camera).
/// Never mirror `RemoteCamera`, `RemoteScreen`, or `LocalScreen`.
pub(super) fn should_mirror_slot(slot: Option<CallVideoSlot>, local_video_mirrored: bool) -> bool {
    slot == Some(CallVideoSlot::LocalCamera) && local_video_mirrored
}

/// Top-bar pill text for local screen sharing (distinguishing screen+audio vs screen-only).
pub(super) fn local_share_pill_label(
    screen_sharing: bool,
    screen_audio_sharing: bool,
) -> Option<&'static str> {
    if !screen_sharing {
        None
    } else if screen_audio_sharing {
        Some("Sharing screen + audio")
    } else {
        Some("Sharing screen")
    }
}

/// Whether the main stage `<video>` should use `object-fit: contain` (showing the full uncropped
/// frame) rather than `object-fit: cover`. Defaults to `contain` for screen shares and `cover` for
/// camera feeds while honoring any explicit user toggle override.
pub(super) fn resolve_video_fit_contain(
    main_slot: Option<CallVideoSlot>,
    fit_override: Option<bool>,
) -> bool {
    if let Some(contain) = fit_override {
        return contain;
    }
    matches!(
        main_slot,
        Some(CallVideoSlot::RemoteScreen | CallVideoSlot::LocalScreen)
    )
}

/// Quantization resolution (`0..=50`, 2% steps) for strict-CSP `data-pip-x`/`data-pip-y` positioning.
pub(super) const PIP_GRID_STEPS: u8 = 50;

/// Pointer movement threshold in CSS pixels before a floating PiP press becomes a drag rather
/// than a tap/click.
pub(super) const PIP_DRAG_THRESHOLD_PX: f64 = 8.0;

/// Quantize `value` within `[min, max]` into an integer strict-CSP CSS grid step in `0..=50`.
pub(super) fn quantize_pip_step(value: f64, min: f64, max: f64) -> u8 {
    if !value.is_finite() || !min.is_finite() || !max.is_finite() {
        return PIP_GRID_STEPS;
    }
    let span = max - min;
    if span <= 0.0 {
        return PIP_GRID_STEPS / 2;
    }
    let ratio = ((value - min) / span).clamp(0.0, 1.0);
    (ratio * f64::from(PIP_GRID_STEPS)).round() as u8
}

/// Discrete floating PiP size preset mapped via static CSS `[data-pip-size="sm|md|lg"]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum PipSize {
    Sm,
    #[default]
    Md,
    Lg,
}

impl PipSize {
    pub(super) const fn as_attr(self) -> &'static str {
        match self {
            Self::Sm => "sm",
            Self::Md => "md",
            Self::Lg => "lg",
        }
    }

    pub(super) const fn badge_text(self) -> &'static str {
        match self {
            Self::Sm => "S",
            Self::Md => "M",
            Self::Lg => "L",
        }
    }

    /// Cycle `md -> lg -> sm -> md`.
    pub(super) const fn next(self) -> Self {
        match self {
            Self::Md => Self::Lg,
            Self::Lg => Self::Sm,
            Self::Sm => Self::Md,
        }
    }

    pub(super) const fn next_label(self) -> &'static str {
        match self {
            Self::Md => "Larger preview",
            Self::Lg => "Smaller preview",
            Self::Sm => "Medium preview",
        }
    }
}

/// Valid travel range in client coordinates for a draggable floating PiP's top-left corner.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct PipBounds {
    pub min_x: f64,
    pub max_x: f64,
    pub min_y: f64,
    pub max_y: f64,
}

/// Pure pointer gesture state machine distinguishing clean clicks (`<= 8 px`) from smooth
/// quantized PiP drags (`> 8 px`) with zero inline styles.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum PipDragState {
    Idle,
    Pending {
        pointer_id: i32,
        start_client_x: f64,
        start_client_y: f64,
        start_el_left: f64,
        start_el_top: f64,
        bounds: PipBounds,
    },
    Dragging {
        pointer_id: i32,
        start_client_x: f64,
        start_client_y: f64,
        start_el_left: f64,
        start_el_top: f64,
        bounds: PipBounds,
    },
}

/// Side effect returned by a [`PipDragState`] transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PipDragAction {
    None,
    StartDrag { x: u8, y: u8 },
    Move { x: u8, y: u8 },
    EndDrag,
    Click,
}

impl PipDragState {
    #[cfg(test)]
    pub(super) fn is_dragging(self) -> bool {
        matches!(self, Self::Dragging { .. })
    }

    pub(super) fn active_pointer_id(self) -> Option<i32> {
        match self {
            Self::Idle => None,
            Self::Pending { pointer_id, .. } | Self::Dragging { pointer_id, .. } => {
                Some(pointer_id)
            }
        }
    }

    /// Force-reset any pending or active drag back to [`Self::Idle`] (e.g. when a PiP tile
    /// becomes hidden mid-drag). Returns `true` if a drag was actively in progress.
    pub(super) fn reset(&mut self) -> bool {
        let was_dragging = matches!(*self, Self::Dragging { .. });
        *self = Self::Idle;
        was_dragging
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn on_pointerdown(
        &mut self,
        pointer_id: i32,
        is_primary: bool,
        button: i16,
        client_x: f64,
        client_y: f64,
        el_left: f64,
        el_top: f64,
        bounds: PipBounds,
    ) -> PipDragAction {
        if !matches!(*self, Self::Idle) || !is_primary || button != 0 {
            return PipDragAction::None;
        }
        *self = Self::Pending {
            pointer_id,
            start_client_x: client_x,
            start_client_y: client_y,
            start_el_left: el_left,
            start_el_top: el_top,
            bounds,
        };
        PipDragAction::None
    }

    pub(super) fn on_pointermove(
        &mut self,
        pointer_id: i32,
        buttons: u16,
        client_x: f64,
        client_y: f64,
    ) -> PipDragAction {
        if buttons == 0 {
            return self.on_pointercancel(pointer_id);
        }
        match *self {
            Self::Idle => PipDragAction::None,
            Self::Pending {
                pointer_id: active,
                start_client_x,
                start_client_y,
                start_el_left,
                start_el_top,
                bounds,
            } => {
                if active != pointer_id {
                    return PipDragAction::None;
                }
                let dx = client_x - start_client_x;
                let dy = client_y - start_client_y;
                if dx * dx + dy * dy > PIP_DRAG_THRESHOLD_PX * PIP_DRAG_THRESHOLD_PX {
                    *self = Self::Dragging {
                        pointer_id: active,
                        start_client_x,
                        start_client_y,
                        start_el_left,
                        start_el_top,
                        bounds,
                    };
                    let x = quantize_pip_step(start_el_left + dx, bounds.min_x, bounds.max_x);
                    let y = quantize_pip_step(start_el_top + dy, bounds.min_y, bounds.max_y);
                    PipDragAction::StartDrag { x, y }
                } else {
                    PipDragAction::None
                }
            }
            Self::Dragging {
                pointer_id: active,
                start_client_x,
                start_client_y,
                start_el_left,
                start_el_top,
                bounds,
            } => {
                if active != pointer_id {
                    return PipDragAction::None;
                }
                let dx = client_x - start_client_x;
                let dy = client_y - start_client_y;
                let x = quantize_pip_step(start_el_left + dx, bounds.min_x, bounds.max_x);
                let y = quantize_pip_step(start_el_top + dy, bounds.min_y, bounds.max_y);
                PipDragAction::Move { x, y }
            }
        }
    }

    pub(super) fn on_pointerup(
        &mut self,
        pointer_id: i32,
        client_x: f64,
        client_y: f64,
    ) -> PipDragAction {
        match *self {
            Self::Idle => PipDragAction::None,
            Self::Pending {
                pointer_id: active,
                start_client_x,
                start_client_y,
                ..
            } => {
                if active != pointer_id {
                    return PipDragAction::None;
                }
                *self = Self::Idle;
                let dx = client_x - start_client_x;
                let dy = client_y - start_client_y;
                if dx * dx + dy * dy <= PIP_DRAG_THRESHOLD_PX * PIP_DRAG_THRESHOLD_PX {
                    PipDragAction::Click
                } else {
                    PipDragAction::None
                }
            }
            Self::Dragging {
                pointer_id: active, ..
            } => {
                if active != pointer_id {
                    return PipDragAction::None;
                }
                *self = Self::Idle;
                PipDragAction::EndDrag
            }
        }
    }

    pub(super) fn on_pointercancel(&mut self, pointer_id: i32) -> PipDragAction {
        match *self {
            Self::Idle => PipDragAction::None,
            Self::Pending {
                pointer_id: active, ..
            } => {
                if active != pointer_id {
                    return PipDragAction::None;
                }
                *self = Self::Idle;
                PipDragAction::None
            }
            Self::Dragging {
                pointer_id: active, ..
            } => {
                if active != pointer_id {
                    return PipDragAction::None;
                }
                *self = Self::Idle;
                PipDragAction::EndDrag
            }
        }
    }

    #[cfg(test)]
    pub(super) fn on_lostpointercapture(&mut self, pointer_id: i32) -> PipDragAction {
        self.on_pointercancel(pointer_id)
    }
}

/// Inactivity delay (ms) before active-call topbar and dock fade away during live video.
pub(super) const CALL_CHROME_AUTO_HIDE_MS: i32 = 4_000;

/// Minimum interval (ms) between timer resets on continuous pointer movement when chrome is
/// already visible.
const CHROME_MOVE_THROTTLE_MS: u64 = 250;

/// Whether the expanded active call overlay may auto-hide its topbar and dock after inactivity.
#[allow(clippy::too_many_arguments)]
pub(super) fn can_auto_hide_call_chrome(
    phase: CallPhase,
    has_main_video: bool,
    stats_open: bool,
    devices_open: bool,
    has_call_error: bool,
    audio_playback_blocked: bool,
    is_dragging: bool,
    ptt_active: bool,
) -> bool {
    phase == CallPhase::Connected
        && has_main_video
        && !stats_open
        && !devices_open
        && !has_call_error
        && !audio_playback_blocked
        && !is_dragging
        && !ptt_active
}

/// Actions triggered by in-call keyboard shortcuts inside [`ActiveCallOverlay`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CallShortcutAction {
    CloseDrawer,
    ToggleMute,
    ToggleCamera,
    ToggleScreenShare,
    ToggleFullscreen,
    PushToTalkDown,
}

/// Whether an in-call keyboard shortcut must be ignored (modal dialog open, modifier keys held,
/// or focus inside an editable / interactive form control).
///
/// Space is exempted on focused `<button>` targets EXCEPT inside `.call-overlay` while muted (or
/// actively holding push-to-talk), so clicking Mute and then holding Space triggers push-to-talk
/// instead of activating the focused dock button on `keyup`.
#[allow(clippy::too_many_arguments)]
pub(super) fn should_ignore_call_shortcut(
    key: &str,
    dialog_open: bool,
    ctrl_key: bool,
    meta_key: bool,
    alt_key: bool,
    target_tag: Option<&str>,
    target_content_editable: bool,
    target_in_call_overlay: bool,
    audio_muted_or_ptt: bool,
) -> bool {
    if dialog_open || ctrl_key || meta_key || alt_key || target_content_editable {
        return true;
    }
    let tag = target_tag.unwrap_or_default();
    if tag.eq_ignore_ascii_case("INPUT")
        || tag.eq_ignore_ascii_case("TEXTAREA")
        || tag.eq_ignore_ascii_case("SELECT")
    {
        return true;
    }
    if key == " " {
        if tag.eq_ignore_ascii_case("A") || tag.eq_ignore_ascii_case("SUMMARY") {
            return true;
        }
        if tag.eq_ignore_ascii_case("BUTTON") && !(target_in_call_overlay && audio_muted_or_ptt) {
            return true;
        }
    }
    false
}

/// Map a keyboard event's `key` and `repeat` flag to an in-call shortcut action.
pub(super) fn map_call_shortcut_key(key: &str, repeat: bool) -> Option<CallShortcutAction> {
    match key {
        "Escape" => Some(CallShortcutAction::CloseDrawer),
        "m" | "M" if !repeat => Some(CallShortcutAction::ToggleMute),
        "v" | "V" if !repeat => Some(CallShortcutAction::ToggleCamera),
        "s" | "S" if !repeat => Some(CallShortcutAction::ToggleScreenShare),
        "f" | "F" if !repeat => Some(CallShortcutAction::ToggleFullscreen),
        " " if !repeat => Some(CallShortcutAction::PushToTalkDown),
        _ => None,
    }
}

/// Unread badge count for the in-call Chat button: prioritizes the active call peer's unread
/// messages, falling back to total unread messages across all chats when the peer has none.
pub(super) fn in_call_chat_unread_count(peer_unread: u32, total_unread: u32) -> u32 {
    if peer_unread > 0 {
        peer_unread
    } else {
        total_unread
    }
}

fn viewport_size() -> (f64, f64) {
    let win = window();
    let w = win
        .inner_width()
        .ok()
        .and_then(|v| v.as_f64())
        .filter(|v| v.is_finite() && *v > 0.0)
        .unwrap_or(1280.0);
    let h = win
        .inner_height()
        .ok()
        .and_then(|v| v.as_f64())
        .filter(|v| v.is_finite() && *v > 0.0)
        .unwrap_or(800.0);
    (w, h)
}

/// Parse a resolved CSS pixel length (e.g. `"16px"`, `"63.5px"`) from `getComputedStyle`.
pub(super) fn parse_css_px(raw: &str) -> Option<f64> {
    let num = raw.trim().strip_suffix("px")?.trim();
    let value = num.parse::<f64>().ok()?;
    (value.is_finite() && value >= 0.0).then_some(value)
}

fn read_computed_pip_pads(
    tile: &web_sys::Element,
    stage: Option<&web_sys::Element>,
    fallback: (f64, f64, f64, f64),
) -> (f64, f64, f64, f64) {
    let win = window();
    let tile_style = win.get_computed_style(tile).ok().flatten();
    let stage_style = stage.and_then(|el| win.get_computed_style(el).ok().flatten());
    let resolve = |var_name: &str, stage_prop: &str, default: f64| -> f64 {
        if let Some(val) = tile_style
            .as_ref()
            .and_then(|s| s.get_property_value(var_name).ok())
            .and_then(|v| parse_css_px(&v))
        {
            return val;
        }
        if let Some(val) = stage_style
            .as_ref()
            .and_then(|s| s.get_property_value(stage_prop).ok())
            .and_then(|v| parse_css_px(&v))
        {
            return val;
        }
        default
    };
    (
        resolve("--pip-pad-l", "padding-left", fallback.0),
        resolve("--pip-pad-r", "padding-right", fallback.1),
        resolve("--pip-pad-t", "padding-top", fallback.2),
        resolve("--pip-pad-b", "padding-bottom", fallback.3),
    )
}

fn stage_pip_bounds(stage: &web_sys::Element, tile: &web_sys::Element) -> (f64, f64, PipBounds) {
    let stage_rect = stage.get_bounding_client_rect();
    let tile_rect = tile.get_bounding_client_rect();
    let (vw, vh) = viewport_size();
    let fallback = if vh <= 500.0 && vw > vh {
        (12.0, 12.0, 8.0, 10.0)
    } else if vw <= 720.0 {
        (10.0, 10.0, 10.0, 10.0)
    } else {
        (16.0, 16.0, 16.0, 16.0)
    };
    let (pad_l, pad_r, pad_t, pad_b) = read_computed_pip_pads(tile, Some(stage), fallback);
    let bounds = PipBounds {
        min_x: stage_rect.left() + pad_l,
        max_x: stage_rect.right() - pad_r - tile_rect.width(),
        min_y: stage_rect.top() + pad_t,
        max_y: stage_rect.bottom() - pad_b - tile_rect.height(),
    };
    (tile_rect.left(), tile_rect.top(), bounds)
}

fn viewport_pip_bounds(tile: &web_sys::Element) -> (f64, f64, PipBounds) {
    let tile_rect = tile.get_bounding_client_rect();
    let (vw, vh) = viewport_size();
    let fallback = if vw <= 720.0 {
        (12.0, 12.0, 58.0, 88.0)
    } else {
        (16.0, 16.0, 64.0, 78.0)
    };
    let (pad_l, pad_r, pad_t, pad_b) = read_computed_pip_pads(tile, None, fallback);
    let bounds = PipBounds {
        min_x: pad_l,
        max_x: vw - pad_r - tile_rect.width(),
        min_y: pad_t,
        max_y: vh - pad_b - tile_rect.height(),
    };
    (tile_rect.left(), tile_rect.top(), bounds)
}

fn event_target_shortcut_info(event: &ev::KeyboardEvent) -> (Option<String>, bool, bool) {
    let Some(target) = event.target() else {
        return (None, false, false);
    };
    let Ok(el) = target.dyn_into::<web_sys::Element>() else {
        return (None, false, false);
    };
    let tag = el.tag_name();
    let editable = el
        .dyn_ref::<web_sys::HtmlElement>()
        .is_some_and(|html| html.is_content_editable())
        || el
            .closest("[contenteditable=\"\"], [contenteditable=\"true\"], [contenteditable=\"plaintext-only\"]")
            .ok()
            .flatten()
            .is_some();
    let in_overlay = el.closest(".call-overlay").ok().flatten().is_some();
    (Some(tag), editable, in_overlay)
}

fn blur_clicked_button(event: &ev::MouseEvent) {
    if event.detail() > 0
        && let Some(target) = event.target()
        && let Ok(el) = target.dyn_into::<web_sys::Element>()
        && let Ok(Some(btn)) = el.closest("button")
        && let Ok(html_btn) = btn.dyn_into::<web_sys::HtmlElement>()
    {
        let _ = html_btn.blur();
    }
}

/// Reusable strict-CSP draggable PiP state bound to `data-pip-x`/`data-pip-y` attributes.
#[derive(Clone, Copy)]
struct PipDragBinding {
    tile_ref: NodeRef<html::Div>,
    x: RwSignal<u8>,
    y: RwSignal<u8>,
    dragging: RwSignal<bool>,
    state: StoredValue<PipDragState>,
    suppress_click: StoredValue<bool>,
    shared_drags: Option<RwSignal<u8>>,
}

impl PipDragBinding {
    fn new(default_x: u8, default_y: u8, shared_drags: Option<RwSignal<u8>>) -> Self {
        Self {
            tile_ref: NodeRef::new(),
            x: RwSignal::new(default_x),
            y: RwSignal::new(default_y),
            dragging: RwSignal::new(false),
            state: StoredValue::new(PipDragState::Idle),
            suppress_click: StoredValue::new(false),
            shared_drags,
        }
    }

    fn release_capture(self, pointer_id: i32) {
        if let Some(tile) = self.tile_ref.try_get_untracked().flatten()
            && tile.has_pointer_capture(pointer_id)
        {
            let _ = tile.release_pointer_capture(pointer_id);
        }
    }

    fn cancel_active_drag(self) {
        let active_pid = self
            .state
            .try_update_value(|state| {
                let pid = state.active_pointer_id();
                state.reset();
                pid
            })
            .flatten();
        if let Some(pid) = active_pid {
            self.release_capture(pid);
        }
        self.set_dragging(false);
        let _ = self.suppress_click.try_set_value(false);
    }

    fn reset_position(self, default_x: u8, default_y: u8) {
        self.cancel_active_drag();
        let _ = self.x.try_set(default_x);
        let _ = self.y.try_set(default_y);
    }

    fn set_dragging(self, active: bool) {
        let prev = self.dragging.try_get_untracked().unwrap_or(false);
        if prev == active {
            return;
        }
        let _ = self.dragging.try_set(active);
        if let Some(shared) = self.shared_drags {
            let _ = shared.try_update(|count| {
                if active {
                    *count = count.saturating_add(1);
                } else {
                    *count = count.saturating_sub(1);
                }
            });
        }
    }

    fn handle_pointerdown(self, event: ev::PointerEvent, stage_ref: Option<NodeRef<html::Div>>) {
        let Some(tile) = self.tile_ref.try_get_untracked().flatten() else {
            return;
        };
        let (el_left, el_top, bounds) = match stage_ref {
            Some(stage_node) => {
                let Some(stage) = stage_node.try_get_untracked().flatten() else {
                    return;
                };
                stage_pip_bounds(&stage, &tile)
            }
            None => viewport_pip_bounds(&tile),
        };
        let pointer_id = event.pointer_id();
        let _ = self.suppress_click.try_set_value(false);
        let captured = self
            .state
            .try_update_value(|state| {
                state.on_pointerdown(
                    pointer_id,
                    event.is_primary(),
                    event.button(),
                    f64::from(event.client_x()),
                    f64::from(event.client_y()),
                    el_left,
                    el_top,
                    bounds,
                );
                state.active_pointer_id() == Some(pointer_id)
            })
            .unwrap_or(false);
        if captured {
            let _ = tile.set_pointer_capture(pointer_id);
        }
    }

    fn handle_pointermove(self, event: ev::PointerEvent) {
        let pointer_id = event.pointer_id();
        let buttons = event.buttons();
        let (action, was_active) = self
            .state
            .try_update_value(|state| {
                let was_active = state.active_pointer_id() == Some(pointer_id);
                let action = state.on_pointermove(
                    pointer_id,
                    buttons,
                    f64::from(event.client_x()),
                    f64::from(event.client_y()),
                );
                (action, was_active)
            })
            .unwrap_or((PipDragAction::None, false));
        match action {
            PipDragAction::StartDrag { x, y } => {
                event.prevent_default();
                let _ = self.suppress_click.try_set_value(true);
                self.set_dragging(true);
                if let Some(tile) = self.tile_ref.try_get_untracked().flatten()
                    && !tile.has_pointer_capture(pointer_id)
                {
                    let _ = tile.set_pointer_capture(pointer_id);
                }
                let _ = self.x.try_set(x);
                let _ = self.y.try_set(y);
            }
            PipDragAction::Move { x, y } => {
                event.prevent_default();
                let _ = self.x.try_set(x);
                let _ = self.y.try_set(y);
            }
            PipDragAction::EndDrag => {
                self.set_dragging(false);
                self.release_capture(pointer_id);
            }
            PipDragAction::None if was_active && buttons == 0 => {
                self.release_capture(pointer_id);
            }
            _ => {}
        }
    }

    fn handle_pointerup(self, event: ev::PointerEvent) {
        let pointer_id = event.pointer_id();
        let (action, was_active) = self
            .state
            .try_update_value(|state| {
                let was_active = state.active_pointer_id() == Some(pointer_id);
                let action = state.on_pointerup(
                    pointer_id,
                    f64::from(event.client_x()),
                    f64::from(event.client_y()),
                );
                (action, was_active)
            })
            .unwrap_or((PipDragAction::None, false));
        if action == PipDragAction::EndDrag {
            self.set_dragging(false);
        }
        if was_active {
            self.release_capture(pointer_id);
        }
    }

    fn handle_pointercancel(self, event: ev::PointerEvent) {
        let pointer_id = event.pointer_id();
        let (action, was_active) = self
            .state
            .try_update_value(|state| {
                let was_active = state.active_pointer_id() == Some(pointer_id);
                let action = state.on_pointercancel(pointer_id);
                (action, was_active)
            })
            .unwrap_or((PipDragAction::None, false));
        if action == PipDragAction::EndDrag {
            self.set_dragging(false);
        }
        if was_active {
            self.release_capture(pointer_id);
        }
    }

    /// Consume click suppression after a completed drag (`true` = was a drag, skip click action).
    fn consume_suppressed_click(self) -> bool {
        let was_drag = self.suppress_click.try_get_value().unwrap_or(false);
        let _ = self.suppress_click.try_set_value(false);
        was_drag
    }
}

/// Whether the Speaker `<select>` picker should render inside `.call-devices-panel`.
pub(super) fn should_show_speaker_picker(can_set_audio_output: bool, speaker_count: usize) -> bool {
    can_set_audio_output && speaker_count > 0
}

/// Pure capability gate for showing the Fullscreen toggle button (requires either standard or
/// prefixed WebKit fullscreen support AND a requestFullscreen method).
pub(super) fn is_fullscreen_supported(
    std_enabled: bool,
    webkit_enabled: bool,
    has_request_method: bool,
) -> bool {
    (std_enabled || webkit_enabled) && has_request_method
}

fn document_fullscreen_enabled(doc: &web_sys::Document) -> bool {
    let std_enabled = doc.fullscreen_enabled();
    let webkit_enabled = js_sys::Reflect::get(doc, &JsValue::from_str("webkitFullscreenEnabled"))
        .ok()
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let has_request_method = doc.document_element().is_some_and(|el| {
        js_sys::Reflect::get(&el, &JsValue::from_str("requestFullscreen"))
            .ok()
            .is_some_and(|v| v.is_function())
            || js_sys::Reflect::get(&el, &JsValue::from_str("webkitRequestFullscreen"))
                .ok()
                .is_some_and(|v| v.is_function())
    });
    is_fullscreen_supported(std_enabled, webkit_enabled, has_request_method)
}

fn current_fullscreen_element(doc: &web_sys::Document) -> Option<web_sys::Element> {
    if let Some(el) = doc.fullscreen_element() {
        return Some(el);
    }
    js_sys::Reflect::get(doc, &JsValue::from_str("webkitFullscreenElement"))
        .ok()
        .and_then(|v| v.dyn_into::<web_sys::Element>().ok())
}

fn overlay_in_fullscreen(element: &web_sys::Element) -> bool {
    current_fullscreen_element(&document()).is_some_and(|fs| fs == *element)
}

fn exit_fullscreen_any(doc: &web_sys::Document) {
    if doc.fullscreen_element().is_some()
        && let Ok(prop) = js_sys::Reflect::get(doc, &JsValue::from_str("exitFullscreen"))
        && let Ok(func) = prop.dyn_into::<js_sys::Function>()
    {
        let _ = func.call0(doc);
        return;
    }
    if let Ok(prop) = js_sys::Reflect::get(doc, &JsValue::from_str("webkitExitFullscreen"))
        && let Ok(func) = prop.dyn_into::<js_sys::Function>()
    {
        let _ = func.call0(doc);
        return;
    }
    if let Ok(prop) = js_sys::Reflect::get(doc, &JsValue::from_str("exitFullscreen"))
        && let Ok(func) = prop.dyn_into::<js_sys::Function>()
    {
        let _ = func.call0(doc);
    }
}

fn request_fullscreen_promise(
    element: &web_sys::Element,
) -> Result<Option<js_sys::Promise>, JsValue> {
    let method = js_sys::Reflect::get(element, &JsValue::from_str("requestFullscreen"))
        .ok()
        .and_then(|v| v.dyn_into::<js_sys::Function>().ok())
        .or_else(|| {
            js_sys::Reflect::get(element, &JsValue::from_str("webkitRequestFullscreen"))
                .ok()
                .and_then(|v| v.dyn_into::<js_sys::Function>().ok())
        })
        .ok_or_else(|| JsValue::from_str("Fullscreen API is unavailable"))?;
    let result = method.call0(element)?;
    if result.is_undefined() || result.is_null() {
        Ok(None)
    } else {
        Ok(result.dyn_into::<js_sys::Promise>().ok())
    }
}

fn devices_of_kind(devices: &[MediaDeviceInfo], kind: MediaDeviceKind) -> Vec<MediaDeviceInfo> {
    devices.iter().filter(|d| d.kind == kind).cloned().collect()
}

/// Dismiss any unlocked modal `<dialog>` or file viewer when accepting a call so the newly opened
/// `ActiveCallOverlay` (`z-index: 80`) is never obscured by a top-layer modal.
fn dismiss_unlocked_modals(ui: Ui) {
    cancel_pending_previews();
    if ui.viewer.with_untracked(Option::is_some) {
        ui.viewer.set(None);
    }
    if ui.opening.with_untracked(Option::is_some) {
        ui.opening.set(None);
    }
    if ui.streaming.with_untracked(Option::is_some) {
        ui.streaming.set(None);
    }
    if ui.phase.get_untracked() == Phase::Unlocked {
        let (is_startup, is_sign_in) = ui.dialog.with_untracked(|d| {
            (
                matches!(d, Some(Dialog::NewChat { .. } | Dialog::SignIn)),
                matches!(d, Some(Dialog::SignIn)),
            )
        });
        if is_startup {
            engine().cancel_active_startup_submission();
            if is_sign_in {
                engine().decline_sign_in_prompts();
            }
            history::cancel_active_reservation();
        }
        if ui.dialog.with_untracked(Option::is_some) {
            ui.dialog.set(None);
        }
    }
}

/// Persistent remote audio sink mounted at root level whenever a call is active so audio never
/// drops across minimize/expand or chat navigation transitions, plus the minimized-mode media
/// attachment `Effect` for `#call-remote-audio` and `#call-mini-video`. When expanded,
/// [`ActiveCallOverlayBody`] owns multi-stream attachment so the two effects never fight.
#[component]
pub(super) fn CallMediaSink() -> impl IntoView {
    let ui = ui();
    let attach_gen = StoredValue::new(0u64);
    let media_key = Memo::new(move |_| {
        if ui.phase.get() != Phase::Unlocked {
            return None;
        }
        ui.call.with(|call| {
            call.as_ref().map(|c| {
                (
                    c.call_id_hex.clone(),
                    c.minimized,
                    c.has_remote_video,
                    c.remote_video_enabled,
                    c.has_remote_screen,
                    c.remote_screen_sharing,
                )
            })
        })
    });

    Effect::new(move || {
        let current = media_key.get();
        let req_gen = attach_gen.with_value(|g| g.wrapping_add(1).max(1));
        attach_gen.set_value(req_gen);
        let Some((
            _call_id,
            minimized,
            has_remote_video,
            remote_video_enabled,
            has_remote_screen,
            remote_screen_sharing,
        )) = current
        else {
            return;
        };
        if !minimized {
            return;
        }
        let mini_slot = resolve_minimized_video_slot(
            has_remote_video,
            remote_video_enabled,
            has_remote_screen,
            remote_screen_sharing,
        );
        let rem_cam_el =
            (mini_slot == Some(CallVideoSlot::RemoteCamera)).then_some("call-mini-video");
        let rem_scr_el =
            (mini_slot == Some(CallVideoSlot::RemoteScreen)).then_some("call-mini-video");
        let attach = move || {
            let _ = engine().attach_call_streams(
                rem_cam_el,
                rem_scr_el,
                None,
                None,
                Some("call-remote-audio"),
            );
        };
        attach();
        request_animation_frame(move || {
            if attach_gen.try_get_value() == Some(req_gen)
                && ui.phase.try_get_untracked() == Some(Phase::Unlocked)
                && ui
                    .call
                    .try_with_untracked(|c| c.as_ref().is_some_and(|c| c.minimized))
                    == Some(true)
            {
                attach();
            }
        });
    });

    view! {
        <Show when=move || ui.phase.get() == Phase::Unlocked && ui.call.with(Option::is_some)>
            <audio
                id="call-remote-audio"
                class="call-audio-sink"
                autoplay
            ></audio>
        </Show>
    }
}

/// Top-layer floating incoming call card (`popover="manual"`), mounted inside whichever layer
/// (`Viewer`, `VaultDialog`, or root `App`) is currently topmost so it is never made inert by an
/// open modal `<dialog>` and strictly one `[data-testid="incoming-call-card"]` exists in the DOM.
#[component]
pub(super) fn IncomingCallPopover(layer: IncomingCallLayer) -> impl IntoView {
    let ui = ui();
    let active_here = Memo::new(move |_| {
        let unlocked = ui.phase.get() == Phase::Unlocked;
        let has_incoming = ui.incoming_call.with(Option::is_some);
        if !unlocked || !has_incoming {
            return false;
        }
        let viewer_open = ui.viewer.with(Option::is_some)
            || ui.opening.with(Option::is_some)
            || ui.streaming.with(Option::is_some);
        let dialog_open = ui.dialog.with(Option::is_some);
        active_incoming_call_layer(unlocked, viewer_open, dialog_open) == Some(layer)
    });

    view! {
        <Show when=move || active_here.get()>
            <IncomingCallPopoverHost />
        </Show>
    }
}

#[component]
fn IncomingCallPopoverHost() -> impl IntoView {
    let ui = ui();
    let popover_ref = NodeRef::<html::Div>::new();
    let action_busy = RwSignal::new(false);
    let alive = StoredValue::new(true);

    Effect::new(move || {
        let Some(el) = popover_ref.get() else {
            return;
        };
        show_popover(&el);
        // Re-promote after the current frame so if the hosting `<dialog>` called `show_modal()`
        // in the same reactive flush, this popover always sits above it in the top layer.
        request_animation_frame(move || {
            if alive.try_get_value() == Some(true)
                && let Some(el) = popover_ref.try_get_untracked().flatten()
            {
                if is_popover_open(&el) {
                    hide_popover(&el);
                }
                show_popover(&el);
            }
        });
    });

    on_cleanup(move || {
        let _ = alive.try_set_value(false);
        if let Some(el) = popover_ref.try_get_untracked().flatten() {
            hide_popover(&el);
        }
    });

    view! {
        <div
            class="incoming-call-popover"
            popover="manual"
            node_ref=popover_ref
            role="alertdialog"
            aria-label="Incoming call"
            data-testid="incoming-call-card"
        >
            {move || {
                let incoming = ui.incoming_call.get()?;
                let peer = incoming.peer;
                let letters = ui
                    .contact(&peer)
                    .map(|c| avatar_letters(&c.name, &peer))
                    .unwrap_or_else(|| avatar_letters(&incoming.peer_label, &peer));
                let peer_label = incoming.peer_label.clone();
                let is_video = incoming.video;
                let kind_text = if is_video {
                    "Incoming video call"
                } else {
                    "Incoming voice call"
                };
                Some(view! {
                    <div class="incoming-call-inner">
                        <div class="incoming-call-head">
                            <span class="incoming-call-avatar-wrap">
                                <span class="avatar">{letters}</span>
                            </span>
                            <div class="incoming-call-meta">
                                <strong class="incoming-call-name">{peer_label}</strong>
                                <div class="incoming-call-kind">
                                    {icon(Icon::PhoneIncoming)}
                                    <span>{kind_text}</span>
                                </div>
                                <span class="sec-badge pq incoming-call-badge">
                                    {icon(Icon::ShieldCheck)}
                                    <span>"Pure-PQC E2EE"</span>
                                </span>
                            </div>
                        </div>
                        <div class="incoming-call-actions">
                            <button
                                type="button"
                                class="btn danger"
                                data-testid="call-decline-btn"
                                aria-label="Decline call"
                                disabled=move || action_busy.get()
                                on:click=move |_| {
                                    act_while(action_busy, async move {
                                        engine().decline_call().await
                                    });
                                }
                            >
                                {icon(Icon::PhoneOff)}
                                <span>"Decline"</span>
                            </button>
                            {if is_video {
                                view! {
                                    <button
                                        type="button"
                                        class="btn"
                                        data-testid="call-accept-audio-btn"
                                        aria-label="Accept voice only"
                                        disabled=move || action_busy.get()
                                        on:click=move |_| {
                                            act_while(action_busy, async move {
                                                dismiss_unlocked_modals(ui);
                                                engine().accept_call(false).await
                                            });
                                        }
                                    >
                                        {icon(Icon::Phone)}
                                        <span>"Audio"</span>
                                    </button>
                                    <button
                                        type="button"
                                        class="btn primary"
                                        data-testid="call-accept-video-btn"
                                        aria-label="Accept video call"
                                        disabled=move || action_busy.get()
                                        on:click=move |_| {
                                            act_while(action_busy, async move {
                                                dismiss_unlocked_modals(ui);
                                                engine().accept_call(true).await
                                            });
                                        }
                                    >
                                        {icon(Icon::Video)}
                                        <span>"Accept"</span>
                                    </button>
                                }
                                .into_any()
                            } else {
                                view! {
                                    <button
                                        type="button"
                                        class="btn primary"
                                        data-testid="call-accept-audio-btn"
                                        aria-label="Accept voice call"
                                        disabled=move || action_busy.get()
                                        on:click=move |_| {
                                            act_while(action_busy, async move {
                                                dismiss_unlocked_modals(ui);
                                                engine().accept_call(false).await
                                            });
                                        }
                                    >
                                        {icon(Icon::Phone)}
                                        <span>"Accept"</span>
                                    </button>
                                }
                                .into_any()
                            }}
                        </div>
                    </div>
                })
            }}
        </div>
    }
}

/// Slim live call strip rendered directly beneath `<TopBar />` when a call is minimized so users
/// can keep messaging and switching chats without dropping call audio or controls.
#[component]
pub(super) fn MinimizedCallBar() -> impl IntoView {
    let ui = ui();
    let is_minimized = move || {
        ui.phase.get() == Phase::Unlocked
            && ui
                .call
                .with(|call| call.as_ref().is_some_and(|c| c.minimized))
    };

    view! {
        <Show when=is_minimized>
            <MinimizedCallBarBody />
        </Show>
    }
}

#[component]
fn MinimizedCallBarBody() -> impl IntoView {
    let ui = ui();
    let hangup_busy = RwSignal::new(false);
    let mini_pip = PipDragBinding::new(PIP_GRID_STEPS, PIP_GRID_STEPS, None);
    let mini_pip_size = RwSignal::new(PipSize::Md);

    let peer_label = move || {
        ui.call
            .with(|c| c.as_ref().map(|c| c.peer_label.clone()).unwrap_or_default())
    };
    let phase_text = move || {
        ui.call.with(|c| {
            c.as_ref()
                .map(|c| call_phase_label(c.phase, c.elapsed_secs))
                .unwrap_or_default()
        })
    };
    let sas_text = move || {
        ui.call.with(|c| {
            c.as_ref()
                .and_then(|c| c.sas_digits.clone())
                .unwrap_or_else(|| "Pure-PQC E2EE".to_string())
        })
    };
    let audio_muted = move || ui.call.with(|c| c.as_ref().is_some_and(|c| c.audio_muted));
    let mini_video_slot = move || {
        ui.call.with(|c| {
            c.as_ref().and_then(|c| {
                resolve_minimized_video_slot(
                    c.has_remote_video,
                    c.remote_video_enabled,
                    c.has_remote_screen,
                    c.remote_screen_sharing,
                )
            })
        })
    };
    let show_mini_video = move || mini_video_slot().is_some();

    Effect::new(move || {
        if !show_mini_video() {
            mini_pip.cancel_active_drag();
        }
    });

    view! {
        <div
            class="call-mini-bar"
            role="region"
            aria-label="Minimized call"
            data-testid="call-minimized-bar"
        >
            <button
                type="button"
                class="call-mini-info"
                aria-label="Expand call"
                title="Expand call"
                on:click=move |_| engine().set_call_minimized(false)
            >
                <span class="dot call-live-dot" aria-hidden="true"></span>
                <strong class="call-mini-peer">{peer_label}</strong>
                <span class="call-mini-timer" data-testid="call-mini-timer">
                    {phase_text}
                </span>
                <span
                    class="sec-badge pq call-mini-sas"
                    title="Pure-PQC end-to-end encrypted call"
                >
                    {icon(Icon::ShieldCheck)}
                    <span>{sas_text}</span>
                </span>
            </button>
            <div class="call-mini-actions">
                <button
                    type="button"
                    class="btn icon small call-mini-ctrl"
                    class:off=audio_muted
                    data-testid="call-mini-mute-btn"
                    aria-pressed=move || audio_muted().to_string()
                    aria-label=move || {
                        if audio_muted() {
                            "Unmute microphone"
                        } else {
                            "Mute microphone"
                        }
                    }
                    title=move || {
                        if audio_muted() {
                            "Unmute microphone"
                        } else {
                            "Mute microphone"
                        }
                    }
                    on:click=move |_| {
                        if let Err(err) = engine().toggle_call_mute() {
                            ui.notify(err);
                        }
                    }
                >
                    {move || icon(if audio_muted() { Icon::MicOff } else { Icon::Mic })}
                </button>
                <button
                    type="button"
                    class="btn small primary"
                    data-testid="call-expand-btn"
                    aria-label="Expand call"
                    title="Expand call"
                    on:click=move |_| engine().set_call_minimized(false)
                >
                    {icon(Icon::Maximize)}
                    <span>"Expand"</span>
                </button>
                <button
                    type="button"
                    class="btn icon small danger"
                    data-testid="call-mini-hangup-btn"
                    aria-label="Hang up"
                    title="Hang up"
                    disabled=move || hangup_busy.get()
                    on:click=move |_| {
                        act_while(hangup_busy, async move {
                            engine().hangup_call().await
                        });
                    }
                >
                    {icon(Icon::PhoneOff)}
                </button>
            </div>
        </div>
        <div
            class="call-mini-pip call-pip-draggable"
            class:dragging=move || mini_pip.dragging.get()
            node_ref=mini_pip.tile_ref
            attr:data-pip-x=move || mini_pip.x.get().to_string()
            attr:data-pip-y=move || mini_pip.y.get().to_string()
            attr:data-pip-size=move || mini_pip_size.get().as_attr()
            hidden=move || !show_mini_video()
            data-testid="call-mini-pip"
            title="Click to expand · Drag to move"
            on:pointerdown=move |ev: ev::PointerEvent| mini_pip.handle_pointerdown(ev, None)
            on:pointermove=move |ev: ev::PointerEvent| mini_pip.handle_pointermove(ev)
            on:pointerup=move |ev: ev::PointerEvent| mini_pip.handle_pointerup(ev)
            on:pointercancel=move |ev: ev::PointerEvent| mini_pip.handle_pointercancel(ev)
            on:lostpointercapture=move |ev: ev::PointerEvent| mini_pip.handle_pointercancel(ev)
            on:click=move |_| {
                if !mini_pip.consume_suppressed_click() {
                    engine().set_call_minimized(false);
                }
            }
        >
            <video
                id="call-mini-video"
                class="call-mini-video"
                class:screen-share=move || mini_video_slot() == Some(CallVideoSlot::RemoteScreen)
                autoplay
                playsinline
                webkit-playsinline=""
                muted
            ></video>
            <div class="call-pip-controls">
                <button
                    type="button"
                    class="call-pip-btn call-pip-size-btn"
                    data-testid="call-pip-size-btn"
                    aria-label=move || mini_pip_size.get().next_label()
                    title=move || mini_pip_size.get().next_label()
                    on:pointerdown=move |ev: ev::PointerEvent| ev.stop_propagation()
                    on:click=move |ev: ev::MouseEvent| {
                        ev.stop_propagation();
                        mini_pip_size.update(|size| *size = size.next());
                    }
                >
                    <span>{move || mini_pip_size.get().badge_text()}</span>
                </button>
                <button
                    type="button"
                    class="call-pip-btn call-mini-pip-expand"
                    aria-label="Expand video call"
                    title="Expand call"
                    on:pointerdown=move |ev: ev::PointerEvent| ev.stop_propagation()
                    on:click=move |ev: ev::MouseEvent| {
                        ev.stop_propagation();
                        engine().set_call_minimized(false);
                    }
                >
                    {icon(Icon::Maximize)}
                </button>
            </div>
        </div>
    }
}

/// Full-viewport non-modal active call overlay (`z-index: 80`), visible whenever a call is active
/// and not minimized.
#[component]
pub(super) fn ActiveCallOverlay() -> impl IntoView {
    let ui = ui();
    let is_expanded = move || {
        ui.phase.get() == Phase::Unlocked
            && ui
                .call
                .with(|call| call.as_ref().is_some_and(|c| !c.minimized))
    };

    view! {
        <Show when=is_expanded>
            <ActiveCallOverlayBody />
        </Show>
    }
}

#[component]
fn ActiveCallOverlayBody() -> impl IntoView {
    let ui = ui();
    let overlay_ref = NodeRef::<html::Section>::new();
    let stage_ref = NodeRef::<html::Div>::new();
    let stats_open = RwSignal::new(false);
    let devices_open = RwSignal::new(false);
    let is_fullscreen = RwSignal::new(false);
    let rekey_busy = RwSignal::new(false);
    let video_busy = RwSignal::new(false);
    let flip_busy = RwSignal::new(false);
    let share_busy = RwSignal::new(false);
    let hangup_busy = RwSignal::new(false);
    let device_busy = RwSignal::new(false);
    let pip_busy = RwSignal::new(false);
    let focused_slot = RwSignal::new(None::<CallVideoSlot>);
    let local_pip_size = RwSignal::new(PipSize::Md);
    let local_pip_hidden = RwSignal::new(false);
    let video_fit_override = RwSignal::new(None::<bool>);
    let chrome_hidden = RwSignal::new(false);
    let ptt_active = RwSignal::new(false);
    let active_drags = RwSignal::new(0u8);
    let is_dragging = move || active_drags.get() > 0;

    let local_pip_drag = PipDragBinding::new(PIP_GRID_STEPS, PIP_GRID_STEPS, Some(active_drags));
    let remote_secondary_drag = PipDragBinding::new(PIP_GRID_STEPS, 0, Some(active_drags));
    let local_screen_drag = PipDragBinding::new(0, PIP_GRID_STEPS, Some(active_drags));

    let alive = StoredValue::new(true);
    let attach_gen = StoredValue::new(0u64);
    let chrome_timer = StoredValue::new_local(None::<Timeout>);
    let last_chrome_reset_ms = StoredValue::new(0u64);
    let chrome_revealed_on_pointerdown = StoredValue::new(false);

    let camera_busy = move || is_camera_busy(video_busy.get(), flip_busy.get(), device_busy.get());
    let fullscreen_supported = StoredValue::new(document_fullscreen_enabled(&document()));
    let touch_device = StoredValue::new(is_touch_device());

    // Reset sub-panels, focus overrides, and PiP positions if a different call takes over.
    Effect::new(move |prev_id: Option<Option<String>>| {
        let cur_id = ui.call.with(|c| c.as_ref().map(|c| c.call_id_hex.clone()));
        if prev_id.as_ref().is_some_and(|prev| *prev != cur_id) {
            stats_open.set(false);
            devices_open.set(false);
            focused_slot.set(None);
            local_pip_hidden.set(false);
            video_fit_override.set(None);
            chrome_hidden.set(false);
            local_pip_drag.reset_position(PIP_GRID_STEPS, PIP_GRID_STEPS);
            remote_secondary_drag.reset_position(PIP_GRID_STEPS, 0);
            local_screen_drag.reset_position(0, PIP_GRID_STEPS);
        }
        cur_id
    });

    let toggle_fullscreen_action = move || {
        let Some(el) = overlay_ref.try_get_untracked().flatten() else {
            return;
        };
        let doc = document();
        if overlay_in_fullscreen(&el) {
            exit_fullscreen_any(&doc);
        } else if is_fullscreen.try_get_untracked() == Some(true) {
            let _ = is_fullscreen.try_set(false);
        } else if document_fullscreen_enabled(&doc) {
            match request_fullscreen_promise(&el) {
                Ok(Some(promise)) => {
                    spawn_local(async move {
                        let _ = JsFuture::from(promise).await;
                        let active = overlay_ref
                            .try_get_untracked()
                            .flatten()
                            .is_some_and(|el| overlay_in_fullscreen(&el));
                        let _ = is_fullscreen.try_set(active);
                    });
                }
                Ok(None) => {
                    let _ = is_fullscreen.try_set(overlay_in_fullscreen(&el));
                }
                Err(_) => {
                    let _ = is_fullscreen.try_set(false);
                }
            }
        }
    };

    let toggle_fullscreen = move |_| toggle_fullscreen_action();

    let exit_fullscreen_if_active = move || {
        if let Some(el) = overlay_ref.try_get_untracked().flatten()
            && overlay_in_fullscreen(&el)
        {
            exit_fullscreen_any(&document());
        }
    };

    let minimize_call = move |_| {
        exit_fullscreen_if_active();
        engine().set_call_minimized(true);
    };

    let open_call_chat = move |_| {
        exit_fullscreen_if_active();
        let peer = ui.call.with_untracked(|c| c.as_ref().map(|c| c.peer));
        engine().set_call_minimized(true);
        if let Some(peer) = peer
            && ui.open.get_untracked() != Some(peer)
        {
            history::navigate(Some(peer));
        }
    };

    let peer_label = move || {
        ui.call
            .with(|c| c.as_ref().map(|c| c.peer_label.clone()).unwrap_or_default())
    };
    let peer_letters = move || {
        ui.call.with(|c| {
            let Some(c) = c.as_ref() else {
                return String::new();
            };
            ui.contact(&c.peer)
                .map(|contact| avatar_letters(&contact.name, &c.peer))
                .unwrap_or_else(|| avatar_letters(&c.peer_label, &c.peer))
        })
    };
    let phase = move || {
        ui.call
            .with(|c| c.as_ref().map(|c| c.phase).unwrap_or(CallPhase::Ended))
    };
    let elapsed_secs = move || ui.call.with(|c| c.as_ref().map_or(0, |c| c.elapsed_secs));
    let sas_digits = move || {
        ui.call
            .with(|c| c.as_ref().and_then(|c| c.sas_digits.clone()))
    };
    let epoch = move || ui.call.with(|c| c.as_ref().map_or(0, |c| c.epoch));
    let rekey_in_flight = move || {
        ui.call
            .with(|c| c.as_ref().is_some_and(|c| c.rekey_in_flight))
    };
    let media_ready = move || ui.call.with(|c| c.as_ref().is_some_and(|c| c.media_ready));
    let audio_muted = move || ui.call.with(|c| c.as_ref().is_some_and(|c| c.audio_muted));
    let video_enabled = move || {
        ui.call
            .with(|c| c.as_ref().is_some_and(|c| c.video_enabled))
    };
    let screen_sharing = move || {
        ui.call
            .with(|c| c.as_ref().is_some_and(|c| c.screen_sharing))
    };
    let screen_audio_sharing = move || {
        ui.call
            .with(|c| c.as_ref().is_some_and(|c| c.screen_audio_sharing))
    };
    let screen_share_supported = move || {
        ui.call
            .with(|c| c.as_ref().is_some_and(|c| c.screen_share_supported))
    };
    let pip_supported = move || {
        ui.call
            .with(|c| c.as_ref().is_some_and(|c| c.pip_supported))
    };
    let remote_audio_muted = move || {
        ui.call
            .with(|c| c.as_ref().is_some_and(|c| c.remote_audio_muted))
    };
    let remote_screen_sharing = move || {
        ui.call
            .with(|c| c.as_ref().is_some_and(|c| c.remote_screen_sharing))
    };
    let local_speaking = move || {
        ui.call
            .with(|c| c.as_ref().is_some_and(|c| c.local_speaking))
    };
    let remote_speaking = move || {
        ui.call
            .with(|c| c.as_ref().is_some_and(|c| c.remote_speaking))
    };
    let local_video_mirrored = move || {
        ui.call
            .with(|c| c.as_ref().is_some_and(|c| c.local_video_mirrored))
    };
    let camera_facing = move || {
        ui.call.with(|c| {
            c.as_ref()
                .map(|c| c.camera_facing.clone())
                .unwrap_or_default()
        })
    };
    let audio_playback_blocked = move || {
        ui.call
            .with(|c| c.as_ref().is_some_and(|c| c.audio_playback_blocked))
    };
    let can_set_audio_output = Memo::new(move |_| {
        ui.call
            .with(|c| c.as_ref().is_some_and(|c| c.can_set_audio_output))
    });
    let relay_used = move || ui.call.with(|c| c.as_ref().is_some_and(|c| c.relay_used));
    let call_error = move || ui.call.with(|c| c.as_ref().and_then(|c| c.error.clone()));

    let layout_key = Memo::new(move |_| {
        let focus = focused_slot.get();
        ui.call.with(|c| {
            c.as_ref().map(|c| {
                (
                    c.call_id_hex.clone(),
                    CallVideoInputs {
                        has_remote_video: c.has_remote_video,
                        remote_video_enabled: c.remote_video_enabled,
                        has_remote_screen: c.has_remote_screen,
                        remote_screen_sharing: c.remote_screen_sharing,
                        local_video_enabled: c.video_enabled,
                        local_screen_sharing: c.screen_sharing,
                        focused_slot: focus,
                    },
                )
            })
        })
    });

    let layout_memo = Memo::new(move |_| {
        layout_key
            .with(|k| {
                k.as_ref()
                    .map(|(_, inputs)| resolve_call_video_layout(*inputs))
            })
            .unwrap_or_default()
    });
    let show_main_video = move || layout_memo.get().main.is_some();
    let main_fit_contain =
        move || resolve_video_fit_contain(layout_memo.get().main, video_fit_override.get());
    let has_any_local_video = move || video_enabled() || screen_sharing();

    // Expanded multi-stream attachment: binds all four independent video streams + remote audio
    // without 1-second timer/stats churn, and auto-clears stale user focus if a stream stops.
    Effect::new(move || {
        let current = layout_key.get();
        let req_gen = attach_gen.with_value(|g| g.wrapping_add(1).max(1));
        attach_gen.set_value(req_gen);
        let Some((_call_id, inputs)) = current else {
            return;
        };
        let layout = resolve_call_video_layout(inputs);
        if inputs.focused_slot.is_some() && layout.effective_focus.is_none() {
            let _ = focused_slot.try_set(None);
        }
        let rem_cam_el = layout.element_for(CallVideoSlot::RemoteCamera);
        let rem_scr_el = layout.element_for(CallVideoSlot::RemoteScreen);
        let loc_cam_el = layout.element_for(CallVideoSlot::LocalCamera);
        let loc_scr_el = layout.element_for(CallVideoSlot::LocalScreen);
        let attach = move || {
            let _ = engine().attach_call_streams(
                rem_cam_el,
                rem_scr_el,
                loc_cam_el,
                loc_scr_el,
                Some("call-remote-audio"),
            );
        };
        attach();
        request_animation_frame(move || {
            if alive.try_get_value() == Some(true)
                && attach_gen.try_get_value() == Some(req_gen)
                && ui.phase.try_get_untracked() == Some(Phase::Unlocked)
                && ui
                    .call
                    .try_with_untracked(|c| c.as_ref().is_some_and(|c| !c.minimized))
                    == Some(true)
            {
                attach();
            }
        });
    });

    // Clear any active PiP drag immediately when its tile becomes hidden (e.g. peer stops screen
    // share or user hides self-view mid-drag) so `active_drags` never permanently disables chrome
    // auto-hide or leaves a tile stuck on hover when it reappears.
    Effect::new(move || {
        let layout = layout_memo.get();
        if layout.remote_secondary.is_none() {
            remote_secondary_drag.cancel_active_drag();
        }
        if layout.local_pip.is_none() || local_pip_hidden.get() {
            local_pip_drag.cancel_active_drag();
        }
        if layout.local_screen_pip.is_none() {
            local_screen_drag.cancel_active_drag();
        }
    });

    // Auto-hide call chrome after 4 seconds of inactivity during live video calls.
    let auto_hide_eligible = Memo::new(move |_| {
        can_auto_hide_call_chrome(
            phase(),
            show_main_video(),
            stats_open.get(),
            devices_open.get(),
            call_error().is_some(),
            audio_playback_blocked(),
            is_dragging(),
            ptt_active.get(),
        )
    });

    let reset_chrome_timer = move |force: bool| {
        let was_hidden = chrome_hidden.try_get_untracked() == Some(true);
        if was_hidden {
            let _ = chrome_hidden.try_set(false);
        }
        let eligible = auto_hide_eligible.try_get_untracked() == Some(true);
        if !eligible {
            let _ = chrome_timer.try_set_value(None);
            return;
        }
        let now_ms = monotonic_now_ms();
        let last_ms = last_chrome_reset_ms.try_get_value().unwrap_or(0);
        if !force
            && !was_hidden
            && chrome_timer.try_with_value(Option::is_some) == Some(true)
            && now_ms.saturating_sub(last_ms) < CHROME_MOVE_THROTTLE_MS
        {
            return;
        }
        let _ = last_chrome_reset_ms.try_set_value(now_ms);
        let timer = Timeout::new(CALL_CHROME_AUTO_HIDE_MS, move || {
            if alive.try_get_value() == Some(true)
                && auto_hide_eligible.try_get_untracked() == Some(true)
            {
                let _ = chrome_hidden.try_set(true);
            }
        });
        let _ = chrome_timer.try_set_value(Some(timer));
    };

    Effect::new(move || {
        if auto_hide_eligible.get() {
            reset_chrome_timer(true);
        } else {
            let _ = chrome_hidden.try_set(false);
            let _ = chrome_timer.try_set_value(None);
        }
    });

    let focus_tile_slot = move |slot: CallVideoSlot| {
        let default_main = ui.call.with_untracked(|c| {
            c.as_ref().and_then(|c| {
                resolve_call_video_layout(CallVideoInputs {
                    has_remote_video: c.has_remote_video,
                    remote_video_enabled: c.remote_video_enabled,
                    has_remote_screen: c.has_remote_screen,
                    remote_screen_sharing: c.remote_screen_sharing,
                    local_video_enabled: c.video_enabled,
                    local_screen_sharing: c.screen_sharing,
                    focused_slot: None,
                })
                .main
            })
        });
        if Some(slot) == default_main {
            focused_slot.set(None);
        } else {
            focused_slot.set(Some(slot));
        }
        reset_chrome_timer(true);
    };

    let release_ptt = move || {
        if ptt_active.try_get_untracked() == Some(true) {
            let _ = ptt_active.try_set(false);
            let currently_muted = ui
                .call
                .try_with_untracked(|c| c.as_ref().is_some_and(|c| c.audio_muted))
                .unwrap_or(true);
            if !currently_muted {
                let _ = engine().toggle_call_mute();
            }
        }
    };

    // Track browser fullscreen transitions (standard + Safari <16.4 prefixed events).
    let sync_fullscreen = move || {
        let active = overlay_ref
            .try_get_untracked()
            .flatten()
            .is_some_and(|el| overlay_in_fullscreen(&el));
        let _ = is_fullscreen.try_set(active);
    };
    let fs_listener = window_event_listener_untyped("fullscreenchange", move |_| {
        sync_fullscreen();
    });
    let webkit_fs_listener = window_event_listener_untyped("webkitfullscreenchange", move |_| {
        sync_fullscreen();
    });

    // In-call keyboard shortcuts (Escape, M, V, S, F, and hold Space for push-to-talk).
    let keydown_listener = window_event_listener(ev::keydown, move |event: ev::KeyboardEvent| {
        let key = event.key();
        let dialog_open = ui.dialog.with_untracked(Option::is_some);
        if key == " " && ptt_active.try_get_untracked() == Some(true) {
            event.prevent_default();
            return;
        }
        let (target_tag, target_editable, target_in_overlay) = event_target_shortcut_info(&event);
        let audio_muted_or_ptt = ptt_active.try_get_untracked() == Some(true)
            || ui
                .call
                .with_untracked(|c| c.as_ref().is_some_and(|c| c.audio_muted));
        if should_ignore_call_shortcut(
            &key,
            dialog_open,
            event.ctrl_key(),
            event.meta_key(),
            event.alt_key(),
            target_tag.as_deref(),
            target_editable,
            target_in_overlay,
            audio_muted_or_ptt,
        ) {
            return;
        }
        reset_chrome_timer(true);
        let Some(action) = map_call_shortcut_key(&key, event.repeat()) else {
            return;
        };
        match action {
            CallShortcutAction::CloseDrawer => {
                if stats_open.get_untracked() {
                    event.prevent_default();
                    stats_open.set(false);
                } else if devices_open.get_untracked() {
                    event.prevent_default();
                    devices_open.set(false);
                }
            }
            CallShortcutAction::ToggleMute => {
                event.prevent_default();
                if let Err(err) = engine().toggle_call_mute() {
                    ui.notify(err);
                }
            }
            CallShortcutAction::ToggleCamera => {
                let (cur_phase, cur_video, cur_media_ready) = ui.call.with_untracked(|c| {
                    c.as_ref().map_or((CallPhase::Ended, false, false), |c| {
                        (c.phase, c.video_enabled, c.media_ready)
                    })
                });
                if !is_camera_control_disabled(
                    cur_phase,
                    cur_video,
                    cur_media_ready,
                    video_busy.get_untracked(),
                    flip_busy.get_untracked(),
                    device_busy.get_untracked(),
                ) {
                    event.prevent_default();
                    act_while(video_busy, async move {
                        engine().toggle_call_video().await.map(|_| ())
                    });
                }
            }
            CallShortcutAction::ToggleScreenShare => {
                let (cur_phase, cur_media_ready, cur_supported) = ui.call.with_untracked(|c| {
                    c.as_ref().map_or((CallPhase::Ended, false, false), |c| {
                        (c.phase, c.media_ready, c.screen_share_supported)
                    })
                });
                if cur_supported
                    && !is_screen_share_disabled(
                        cur_phase,
                        cur_media_ready,
                        share_busy.get_untracked(),
                    )
                {
                    event.prevent_default();
                    act_while(share_busy, async move {
                        engine().toggle_screen_share().await.map(|_| ())
                    });
                }
            }
            CallShortcutAction::ToggleFullscreen => {
                if fullscreen_supported.get_value() {
                    event.prevent_default();
                    toggle_fullscreen_action();
                }
            }
            CallShortcutAction::PushToTalkDown => {
                let is_muted = ui
                    .call
                    .with_untracked(|c| c.as_ref().is_some_and(|c| c.audio_muted));
                if is_muted {
                    event.prevent_default();
                    ptt_active.set(true);
                    if let Err(err) = engine().toggle_call_mute() {
                        ptt_active.set(false);
                        ui.notify(err);
                    }
                }
            }
        }
    });

    let keyup_listener = window_event_listener(ev::keyup, move |event: ev::KeyboardEvent| {
        if event.key() == " " && ptt_active.try_get_untracked() == Some(true) {
            event.prevent_default();
            release_ptt();
        }
    });

    let blur_listener = window_event_listener(ev::blur, move |_| {
        release_ptt();
    });

    on_cleanup(move || {
        let _ = alive.try_set_value(false);
        let _ = chrome_timer.try_set_value(None);
        release_ptt();
        fs_listener.remove();
        webkit_fs_listener.remove();
        keydown_listener.remove();
        keyup_listener.remove();
        blur_listener.remove();
        exit_fullscreen_if_active();
    });

    let chat_unread = Memo::new(move |_| {
        let call_peer = ui.call.with(|c| c.as_ref().map(|c| c.peer));
        ui.contacts.with(|contacts| {
            let peer_unread = call_peer
                .and_then(|peer| contacts.iter().find(|c| c.peer == peer))
                .map_or(0, |c| c.unread);
            let total_unread = contacts
                .iter()
                .fold(0u32, |acc, c| acc.saturating_add(c.unread));
            in_call_chat_unread_count(peer_unread, total_unread)
        })
    });

    // Memoized so 1-second timer/stats updates never remount open `<select>` device dropdowns.
    let devices_memo = Memo::new(move |_| {
        ui.call
            .with(|c| c.as_ref().map(|c| c.devices.clone()).unwrap_or_default())
    });
    let show_flip_camera = move || {
        let cam_count = devices_memo.with(|devs| {
            devs.iter()
                .filter(|d| d.kind == MediaDeviceKind::VideoInput)
                .count()
        });
        should_show_flip_camera(
            video_enabled(),
            screen_sharing(),
            cam_count,
            touch_device.get_value(),
        )
    };
    let on_stage_click = move |_| {
        if chrome_revealed_on_pointerdown.try_get_value() == Some(true)
            || chrome_hidden.try_get_untracked() == Some(true)
        {
            let _ = chrome_revealed_on_pointerdown.try_set_value(false);
            reset_chrome_timer(true);
            return;
        }
        if stats_open.get_untracked() {
            stats_open.set(false);
        }
        if devices_open.get_untracked() {
            devices_open.set(false);
        }
    };
    let sel_mic = Memo::new(move |_| {
        ui.call
            .with(|c| c.as_ref().and_then(|c| c.selected_audio_in.clone()))
    });
    let sel_cam = Memo::new(move |_| {
        ui.call
            .with(|c| c.as_ref().and_then(|c| c.selected_video_in.clone()))
    });
    let sel_spk = Memo::new(move |_| {
        ui.call
            .with(|c| c.as_ref().and_then(|c| c.selected_audio_out.clone()))
    });

    let toggle_devices = move |_| {
        let next = !devices_open.get_untracked();
        devices_open.set(next);
        if next {
            stats_open.set(false);
            spawn_local(async move {
                if let Err(err) = engine().refresh_call_devices().await {
                    ui.notify(err);
                }
            });
        }
    };

    view! {
        <section
            class="call-overlay"
            class:fullscreen=move || is_fullscreen.get()
            class:chrome-hidden=move || chrome_hidden.get()
            node_ref=overlay_ref
            role="region"
            aria-label="Active call"
            data-testid="call-overlay"
            on:pointermove=move |_| reset_chrome_timer(false)
            on:pointerdown=move |_| {
                let was_hidden = chrome_hidden.try_get_untracked() == Some(true);
                let _ = chrome_revealed_on_pointerdown.try_set_value(was_hidden);
                reset_chrome_timer(true);
            }
            on:focusin=move |_| reset_chrome_timer(true)
        >
            <header class="call-topbar" on:click=move |ev: ev::MouseEvent| blur_clicked_button(&ev)>
                <div class="call-topbar-peer">
                    <span class="avatar call-topbar-avatar">{peer_letters}</span>
                    <div class="call-peer-meta">
                        <strong>{peer_label}</strong>
                        <div class="call-peer-sub">
                            {move || {
                                let p = phase();
                                if p == CallPhase::Connected {
                                    view! {
                                        <span class="call-timer" data-testid="call-timer">
                                            {format_duration_secs(elapsed_secs())}
                                        </span>
                                    }
                                    .into_any()
                                } else {
                                    view! {
                                        <span class="call-phase" data-testid="call-phase">
                                            {call_phase_label(p, elapsed_secs())}
                                        </span>
                                    }
                                    .into_any()
                                }
                            }}
                            <Show when=relay_used>
                                <span
                                    class="call-pill relay"
                                    title="Call media routed through TURN relay"
                                >
                                    "TURN relay"
                                </span>
                            </Show>
                            {move || {
                                local_share_pill_label(screen_sharing(), screen_audio_sharing())
                                    .map(|text| {
                                        view! {
                                            <span
                                                class="call-pill sharing"
                                                data-testid="call-local-share-pill"
                                            >
                                                {text}
                                            </span>
                                        }
                                    })
                            }}
                            <Show when=remote_screen_sharing>
                                <span class="call-pill" data-testid="call-remote-share-pill">
                                    {move || {
                                        if screen_sharing() {
                                            "Peer sharing screen"
                                        } else {
                                            "Sharing screen"
                                        }
                                    }}
                                </span>
                            </Show>
                        </div>
                    </div>
                </div>

                <button
                    type="button"
                    class="sec-badge pq call-sas-btn"
                    class:open=move || stats_open.get()
                    data-testid="call-sas-badge"
                    aria-expanded=move || stats_open.get().to_string()
                    aria-label="Pure-PQC E2EE verification and live stats"
                    title="Inspect Pure-PQC E2EE verification code, key epoch, and live stats"
                    on:click=move |_| {
                        let next = !stats_open.get_untracked();
                        stats_open.set(next);
                        if next {
                            devices_open.set(false);
                        }
                    }
                >
                    {icon(Icon::ShieldCheck)}
                    <span>"Pure-PQC E2EE"</span>
                    {move || {
                        sas_digits().map(|sas| {
                            view! {
                                <span class="call-sas-code" data-testid="call-sas-digits">
                                    {sas}
                                </span>
                            }
                        })
                    }}
                </button>

                <div class="call-topbar-actions">
                    <Show when=show_main_video>
                        <button
                            type="button"
                            class="btn icon"
                            data-testid="call-fit-btn"
                            aria-pressed=move || main_fit_contain().to_string()
                            aria-label=move || {
                                if main_fit_contain() {
                                    "Fill frame"
                                } else {
                                    "Fit whole frame"
                                }
                            }
                            title=move || {
                                if main_fit_contain() {
                                    "Fill frame"
                                } else {
                                    "Fit whole frame"
                                }
                            }
                            on:click=move |_| {
                                let cur = resolve_video_fit_contain(
                                    layout_memo.get_untracked().main,
                                    video_fit_override.get_untracked(),
                                );
                                video_fit_override.set(Some(!cur));
                            }
                        >
                            {move || {
                                icon(if main_fit_contain() {
                                    Icon::FitCover
                                } else {
                                    Icon::FitContain
                                })
                            }}
                        </button>
                    </Show>
                    <Show when=move || pip_supported() && show_main_video()>
                        <button
                            type="button"
                            class="btn icon"
                            data-testid="call-browser-pip-btn"
                            aria-label="Picture-in-Picture"
                            title="Picture-in-Picture"
                            disabled=move || pip_busy.get()
                            on:click=move |_| {
                                act_while(pip_busy, async move {
                                    engine()
                                        .toggle_call_browser_pip("call-remote-video")
                                        .await
                                        .map(|_| ())
                                });
                            }
                        >
                            {icon(Icon::Pip)}
                        </button>
                    </Show>
                    <button
                        type="button"
                        class="btn icon"
                        data-testid="call-minimize-btn"
                        aria-label="Minimize call"
                        title="Minimize call"
                        on:click=minimize_call
                    >
                        {icon(Icon::Minimize)}
                    </button>
                    <Show when=move || fullscreen_supported.get_value()>
                        <button
                            type="button"
                            class="btn icon"
                            data-testid="call-fullscreen-btn"
                            aria-label=move || {
                                if is_fullscreen.get() {
                                    "Exit fullscreen"
                                } else {
                                    "Enter fullscreen"
                                }
                            }
                            title=move || {
                                if is_fullscreen.get() {
                                    "Exit fullscreen (F)"
                                } else {
                                    "Fullscreen (F)"
                                }
                            }
                            on:click=toggle_fullscreen
                        >
                            {move || {
                                icon(if is_fullscreen.get() {
                                    Icon::LeaveFullScreen
                                } else {
                                    Icon::FullScreen
                                })
                            }}
                        </button>
                    </Show>
                </div>
            </header>

            <div class="call-stage" node_ref=stage_ref on:click=on_stage_click>
                <div class="call-stage-banners">
                    {move || {
                        call_error().map(|err| {
                            view! {
                                <div
                                    class="call-error-banner"
                                    role="alert"
                                    on:click=move |ev: ev::MouseEvent| ev.stop_propagation()
                                >
                                    {err}
                                </div>
                            }
                        })
                    }}
                    <Show when=audio_playback_blocked>
                        <button
                            type="button"
                            class="call-resume-audio-banner"
                            data-testid="call-resume-audio-btn"
                            aria-label="Tap to unmute call audio"
                            on:click=move |ev: ev::MouseEvent| {
                                ev.stop_propagation();
                                engine().resume_call_media();
                            }
                        >
                            {icon(Icon::Resume)}
                            <span>"Audio paused — tap to unmute"</span>
                        </button>
                    </Show>
                    <Show when=move || ptt_active.get()>
                        <div class="call-ptt-badge" data-testid="call-ptt-badge" role="status">
                            {icon(Icon::Mic)}
                            <span>"Push-to-talk"</span>
                        </div>
                    </Show>
                </div>

                <video
                    id="call-remote-video"
                    class="call-remote-video"
                    class:fit-contain=main_fit_contain
                    class:fit-cover=move || !main_fit_contain()
                    class:mirrored=move || {
                        should_mirror_slot(layout_memo.get().main, local_video_mirrored())
                    }
                    hidden=move || !show_main_video()
                    autoplay
                    playsinline
                    webkit-playsinline=""
                    muted
                    data-testid="call-remote-video"
                    on:dblclick=move |_| {
                        if fullscreen_supported.get_value() {
                            toggle_fullscreen_action();
                        }
                    }
                ></video>

                <Show when=move || !show_main_video()>
                    <div class="call-avatar-stage" data-testid="call-remote-avatar">
                        <div class="call-avatar-ring" class:speaking=remote_speaking>
                            <span class="avatar call-avatar-lg">{peer_letters}</span>
                        </div>
                        <div class="call-avatar-name">{peer_label}</div>
                        <div class="call-avatar-status">
                            {move || {
                                if remote_audio_muted() {
                                    view! {
                                        <span class="call-muted-pill">
                                            {icon(Icon::MicOff)}
                                            <span>"Peer muted"</span>
                                        </span>
                                    }
                                    .into_any()
                                } else {
                                    let p = phase();
                                    let text = match p {
                                        CallPhase::Connected => "Voice connected".to_string(),
                                        other => call_phase_label(other, elapsed_secs()),
                                    };
                                    view! { <span>{text}</span> }.into_any()
                                }
                            }}
                        </div>
                    </div>
                </Show>

                <Show when=move || show_main_video() && remote_audio_muted()>
                    <div class="call-remote-muted-badge" data-testid="call-remote-muted">
                        {icon(Icon::MicOff)}
                        <span>"Peer muted"</span>
                    </div>
                </Show>

                <Show when=move || layout_memo.get().effective_focus.is_some()>
                    <button
                        type="button"
                        class="call-reset-focus-btn"
                        data-testid="call-reset-focus-btn"
                        aria-label="Reset video layout"
                        title="Return to default stage view"
                        on:click=move |ev: ev::MouseEvent| {
                            ev.stop_propagation();
                            focused_slot.set(None);
                            reset_chrome_timer(true);
                        }
                    >
                        {icon(Icon::Swap)}
                        <span>"Reset view"</span>
                    </button>
                </Show>

                <div
                    class="call-stage-pip call-remote-secondary-pip call-pip-draggable"
                    class:speaking=move || {
                        layout_memo.get().remote_secondary == Some(CallVideoSlot::RemoteCamera)
                            && remote_speaking()
                    }
                    class:dragging=move || remote_secondary_drag.dragging.get()
                    node_ref=remote_secondary_drag.tile_ref
                    attr:data-pip-x=move || remote_secondary_drag.x.get().to_string()
                    attr:data-pip-y=move || remote_secondary_drag.y.get().to_string()
                    hidden=move || layout_memo.get().remote_secondary.is_none()
                    data-testid="call-remote-secondary-pip"
                    title="Click to swap to main stage · Drag to move"
                    on:pointerdown=move |ev: ev::PointerEvent| {
                        remote_secondary_drag.handle_pointerdown(ev, Some(stage_ref));
                    }
                    on:pointermove=move |ev: ev::PointerEvent| {
                        remote_secondary_drag.handle_pointermove(ev);
                    }
                    on:pointerup=move |ev: ev::PointerEvent| {
                        remote_secondary_drag.handle_pointerup(ev);
                    }
                    on:pointercancel=move |ev: ev::PointerEvent| {
                        remote_secondary_drag.handle_pointercancel(ev);
                    }
                    on:lostpointercapture=move |ev: ev::PointerEvent| {
                        remote_secondary_drag.handle_pointercancel(ev);
                    }
                    on:click=move |ev: ev::MouseEvent| {
                        ev.stop_propagation();
                        if !remote_secondary_drag.consume_suppressed_click()
                            && let Some(slot) = layout_memo.get_untracked().remote_secondary
                        {
                            focus_tile_slot(slot);
                        }
                    }
                >
                    <video
                        id="call-remote-secondary-video"
                        class="call-pip-video"
                        class:screen-share=move || {
                            layout_memo.get().remote_secondary == Some(CallVideoSlot::RemoteScreen)
                        }
                        autoplay
                        playsinline
                        webkit-playsinline=""
                        muted
                        data-testid="call-remote-secondary-video"
                    ></video>
                    <span class="call-pip-swap-hint" aria-hidden="true">
                        {icon(Icon::Swap)}
                    </span>
                    <div class="call-local-pip-tag">
                        <Show when=remote_audio_muted>
                            {icon(Icon::MicOff)}
                        </Show>
                        <span>
                            {move || {
                                if layout_memo.get().remote_secondary
                                    == Some(CallVideoSlot::RemoteScreen)
                                {
                                    "Shared screen".to_string()
                                } else {
                                    peer_label()
                                }
                            }}
                        </span>
                    </div>
                </div>

                <div
                    class="call-stage-pip call-local-pip call-pip-draggable"
                    class:speaking=local_speaking
                    class:dragging=move || local_pip_drag.dragging.get()
                    node_ref=local_pip_drag.tile_ref
                    attr:data-pip-x=move || local_pip_drag.x.get().to_string()
                    attr:data-pip-y=move || local_pip_drag.y.get().to_string()
                    attr:data-pip-size=move || local_pip_size.get().as_attr()
                    hidden=move || layout_memo.get().local_pip.is_none() || local_pip_hidden.get()
                    data-testid="call-local-pip"
                    title="Click to swap to main stage · Drag to move"
                    on:pointerdown=move |ev: ev::PointerEvent| {
                        local_pip_drag.handle_pointerdown(ev, Some(stage_ref));
                    }
                    on:pointermove=move |ev: ev::PointerEvent| {
                        local_pip_drag.handle_pointermove(ev);
                    }
                    on:pointerup=move |ev: ev::PointerEvent| {
                        local_pip_drag.handle_pointerup(ev);
                    }
                    on:pointercancel=move |ev: ev::PointerEvent| {
                        local_pip_drag.handle_pointercancel(ev);
                    }
                    on:lostpointercapture=move |ev: ev::PointerEvent| {
                        local_pip_drag.handle_pointercancel(ev);
                    }
                    on:click=move |ev: ev::MouseEvent| {
                        ev.stop_propagation();
                        if !local_pip_drag.consume_suppressed_click()
                            && let Some(slot) = layout_memo.get_untracked().local_pip
                        {
                            focus_tile_slot(slot);
                        }
                    }
                >
                    <video
                        id="call-local-video"
                        class="call-local-video call-pip-video"
                        class:mirrored=move || {
                            should_mirror_slot(layout_memo.get().local_pip, local_video_mirrored())
                        }
                        class:screen-share=move || {
                            layout_memo.get().local_pip == Some(CallVideoSlot::LocalScreen)
                        }
                        autoplay
                        playsinline
                        webkit-playsinline=""
                        muted
                        data-testid="call-local-video"
                    ></video>
                    <div class="call-pip-controls">
                        <button
                            type="button"
                            class="call-pip-btn call-pip-size-btn"
                            data-testid="call-pip-size-btn"
                            aria-label=move || local_pip_size.get().next_label()
                            title=move || local_pip_size.get().next_label()
                            on:pointerdown=move |ev: ev::PointerEvent| ev.stop_propagation()
                            on:click=move |ev: ev::MouseEvent| {
                                ev.stop_propagation();
                                local_pip_size.update(|size| *size = size.next());
                            }
                        >
                            <span>{move || local_pip_size.get().badge_text()}</span>
                        </button>
                        <button
                            type="button"
                            class="call-pip-btn call-pip-hide-btn"
                            data-testid="call-pip-hide-btn"
                            aria-label="Hide self-view preview"
                            title="Hide preview"
                            on:pointerdown=move |ev: ev::PointerEvent| ev.stop_propagation()
                            on:click=move |ev: ev::MouseEvent| {
                                ev.stop_propagation();
                                local_pip_hidden.set(true);
                            }
                        >
                            {icon(Icon::EyeOff)}
                        </button>
                    </div>
                    <div class="call-local-pip-tag">
                        <Show when=audio_muted>
                            {icon(Icon::MicOff)}
                        </Show>
                        <span>
                            {move || {
                                if layout_memo.get().local_pip == Some(CallVideoSlot::LocalScreen) {
                                    "Screen"
                                } else {
                                    "You"
                                }
                            }}
                        </span>
                    </div>
                </div>

                <Show when=move || local_pip_hidden.get() && layout_memo.get().local_pip.is_some()>
                    <button
                        type="button"
                        class="call-pip-show-btn"
                        data-testid="call-pip-show-btn"
                        aria-label="Show self-view preview"
                        title="Show preview"
                        on:click=move |ev: ev::MouseEvent| {
                            ev.stop_propagation();
                            local_pip_hidden.set(false);
                        }
                    >
                        {icon(Icon::Eye)}
                        <span>"Show preview"</span>
                    </button>
                </Show>

                <div
                    class="call-stage-pip call-local-screen-pip call-pip-draggable"
                    class:dragging=move || local_screen_drag.dragging.get()
                    node_ref=local_screen_drag.tile_ref
                    attr:data-pip-x=move || local_screen_drag.x.get().to_string()
                    attr:data-pip-y=move || local_screen_drag.y.get().to_string()
                    hidden=move || layout_memo.get().local_screen_pip.is_none()
                    data-testid="call-local-screen-pip"
                    title="Click to swap to main stage · Drag to move"
                    on:pointerdown=move |ev: ev::PointerEvent| {
                        local_screen_drag.handle_pointerdown(ev, Some(stage_ref));
                    }
                    on:pointermove=move |ev: ev::PointerEvent| {
                        local_screen_drag.handle_pointermove(ev);
                    }
                    on:pointerup=move |ev: ev::PointerEvent| {
                        local_screen_drag.handle_pointerup(ev);
                    }
                    on:pointercancel=move |ev: ev::PointerEvent| {
                        local_screen_drag.handle_pointercancel(ev);
                    }
                    on:lostpointercapture=move |ev: ev::PointerEvent| {
                        local_screen_drag.handle_pointercancel(ev);
                    }
                    on:click=move |ev: ev::MouseEvent| {
                        ev.stop_propagation();
                        if !local_screen_drag.consume_suppressed_click()
                            && let Some(slot) = layout_memo.get_untracked().local_screen_pip
                        {
                            focus_tile_slot(slot);
                        }
                    }
                >
                    <video
                        id="call-local-screen-video"
                        class="call-pip-video screen-share"
                        autoplay
                        playsinline
                        webkit-playsinline=""
                        muted
                        data-testid="call-local-screen-video"
                    ></video>
                    <span class="call-pip-swap-hint" aria-hidden="true">
                        {icon(Icon::Swap)}
                    </span>
                    <div class="call-local-pip-tag">
                        <span>"Your screen"</span>
                    </div>
                </div>

                <Show when=move || !has_any_local_video() && (local_speaking() || audio_muted())>
                    <div
                        class="call-local-status-pill"
                        class:speaking=local_speaking
                        class:muted=audio_muted
                    >
                        {move || icon(if audio_muted() { Icon::MicOff } else { Icon::Mic })}
                        <span>
                            {move || if audio_muted() { "You (muted)" } else { "Speaking" }}
                        </span>
                    </div>
                </Show>

                <Show when=move || stats_open.get()>
                    <div
                        class="call-stats-drawer"
                        role="region"
                        aria-label="Call encryption verification and live stats"
                        data-testid="call-stats-panel"
                        on:click=move |ev: ev::MouseEvent| ev.stop_propagation()
                    >
                        <div class="call-panel-head">
                            <div class="call-panel-title">
                                {icon(Icon::ShieldCheck)}
                                <strong>"Pure-PQC Call Verification & Telemetry"</strong>
                            </div>
                            <button
                                type="button"
                                class="btn icon small quiet"
                                aria-label="Close verification panel"
                                on:click=move |_| stats_open.set(false)
                            >
                                {icon(Icon::Close)}
                            </button>
                        </div>
                        <div class="call-stats-sas-block">
                            <div class="call-stats-sas-row">
                                <span class="call-stats-label">"Per-call SAS"</span>
                                <span class="call-stats-sas-value" data-testid="call-stats-sas">
                                    {move || {
                                        sas_digits()
                                            .unwrap_or_else(|| "Deriving ML-KEM-1024 keys…".to_string())
                                    }}
                                </span>
                            </div>
                            <p class="call-stats-hint">
                                "Compare these 10 digits aloud with your peer. Matching codes verify \
                                 this call's ML-KEM-1024 frame keys with zero classical fallback."
                            </p>
                            <div class="call-stats-actions">
                                <button
                                    type="button"
                                    class="btn small"
                                    data-testid="call-safety-number-btn"
                                    on:click=move |_| {
                                        if let Some(peer) = ui.call.with_untracked(|c| c.as_ref().map(|c| c.peer)) {
                                            ui.dialog.set(Some(Dialog::Contact(peer)));
                                        }
                                    }
                                >
                                    "View Safety Number"
                                </button>
                                <button
                                    type="button"
                                    class="btn small primary"
                                    data-testid="call-rekey-btn"
                                    disabled=move || {
                                        is_rekey_button_disabled(
                                            phase(),
                                            rekey_busy.get(),
                                            rekey_in_flight(),
                                        )
                                    }
                                    on:click=move |_| {
                                        act_while(rekey_busy, async move {
                                            engine().rekey_call_now().await.map(|_| ())
                                        });
                                    }
                                >
                                    {move || {
                                        if rekey_busy.get() || rekey_in_flight() {
                                            "Rekeying…"
                                        } else {
                                            "Rekey now"
                                        }
                                    }}
                                </button>
                            </div>
                        </div>
                        <dl class="call-stats-grid">
                            <dt>"PQC Key Epoch"</dt>
                            <dd data-testid="call-epoch">{move || format!("Epoch #{}", epoch())}</dd>

                            <dt>"ICE Path"</dt>
                            <dd class="call-stats-ice">
                                <span data-testid="call-ice-type">
                                    {move || {
                                        ui.call.with(|c| {
                                            candidate_pair_label(
                                                c.as_ref()
                                                    .map(|c| c.candidate_pair_type.as_str())
                                                    .unwrap_or_default(),
                                            )
                                        })
                                    }}
                                </span>
                                <Show when=relay_used>
                                    <span class="sec-badge pq">"Relay"</span>
                                </Show>
                            </dd>

                            <dt>"Round-trip time"</dt>
                            <dd data-testid="call-rtt">
                                {move || {
                                    ui.call.with(|c| {
                                        c.as_ref()
                                            .and_then(|c| c.rtt_ms)
                                            .map(|ms| format!("{ms} ms"))
                                            .unwrap_or_else(|| "—".to_string())
                                    })
                                }}
                            </dd>

                            <dt>"Frames encrypted"</dt>
                            <dd data-testid="call-stat-encrypted">
                                {move || {
                                    ui.call.with(|c| {
                                        c.as_ref().map_or(0, |c| c.e2ee_encrypted_frames)
                                    })
                                }}
                            </dd>

                            <dt>"Frames decrypted"</dt>
                            <dd data-testid="call-stat-decrypted">
                                {move || {
                                    ui.call.with(|c| {
                                        c.as_ref().map_or(0, |c| c.e2ee_decrypted_frames)
                                    })
                                }}
                            </dd>

                            <dt>"Frames dropped"</dt>
                            <dd data-testid="call-stat-dropped">
                                {move || {
                                    ui.call.with(|c| {
                                        c.as_ref().map_or(0, |c| c.e2ee_dropped_frames)
                                    })
                                }}
                            </dd>
                        </dl>
                    </div>
                </Show>

                <Show when=move || devices_open.get()>
                    <div
                        class="call-devices-panel"
                        role="region"
                        aria-label="Audio and video devices"
                        data-testid="call-devices-panel"
                        on:click=move |ev: ev::MouseEvent| ev.stop_propagation()
                    >
                        <div class="call-panel-head">
                            <div class="call-panel-title">
                                {icon(Icon::Sliders)}
                                <strong>"Devices"</strong>
                            </div>
                            <button
                                type="button"
                                class="btn icon small quiet"
                                aria-label="Close device picker"
                                on:click=move |_| devices_open.set(false)
                            >
                                {icon(Icon::Close)}
                            </button>
                        </div>
                        {move || {
                            let all_devices = devices_memo.get();
                            let can_pick_speaker = can_set_audio_output.get();
                            let mics = devices_of_kind(&all_devices, MediaDeviceKind::AudioInput);
                            let cams = devices_of_kind(&all_devices, MediaDeviceKind::VideoInput);
                            let speakers = if can_pick_speaker {
                                devices_of_kind(&all_devices, MediaDeviceKind::AudioOutput)
                            } else {
                                Vec::new()
                            };

                            if mics.is_empty() && cams.is_empty() && speakers.is_empty() {
                                return view! {
                                    <p class="call-devices-empty">
                                        "No selectable devices reported by browser."
                                    </p>
                                }
                                .into_any();
                            }

                            view! {
                                <div class="call-devices-fields">
                                    {(!mics.is_empty()).then(|| {
                                        let mics_for_val = mics.clone();
                                        let mics_for_err = mics.clone();
                                        view! {
                                            <label class="call-device-field">
                                                <span>"Microphone"</span>
                                                <select
                                                    data-testid="call-select-mic"
                                                    disabled=move || {
                                                        is_device_picker_disabled(
                                                            media_ready(),
                                                            device_busy.get(),
                                                        )
                                                    }
                                                    prop:value=move || {
                                                        resolved_device_selection(
                                                            &mics_for_val,
                                                            sel_mic.get().as_deref(),
                                                        )
                                                    }
                                                    on:change=move |event| {
                                                        let select: web_sys::HtmlSelectElement =
                                                            event_target(&event);
                                                        let id = select.value();
                                                        let prev = resolved_device_selection(
                                                            &mics_for_err,
                                                            sel_mic
                                                                .try_get_untracked()
                                                                .flatten()
                                                                .as_deref(),
                                                        );
                                                        act_while(device_busy, async move {
                                                            let res = engine()
                                                                .switch_call_audio_input(id)
                                                                .await;
                                                            if res.is_err() {
                                                                select.set_value(&prev);
                                                            }
                                                            res
                                                        });
                                                    }
                                                >
                                                    {mics
                                                        .into_iter()
                                                        .enumerate()
                                                        .map(|(i, d)| {
                                                            let text = device_display_label(
                                                                d.kind, &d.label, i,
                                                            );
                                                            view! {
                                                                <option value=d.device_id>{text}</option>
                                                            }
                                                        })
                                                        .collect_view()}
                                                </select>
                                            </label>
                                        }
                                    })}
                                    {(!cams.is_empty()).then(|| {
                                        let cams_for_val = cams.clone();
                                        let cams_for_err = cams.clone();
                                        view! {
                                            <label class="call-device-field">
                                                <span>"Camera"</span>
                                                <select
                                                    data-testid="call-select-cam"
                                                    disabled=move || {
                                                        is_device_picker_disabled(
                                                            media_ready(),
                                                            camera_busy(),
                                                        )
                                                    }
                                                    prop:value=move || {
                                                        resolved_device_selection(
                                                            &cams_for_val,
                                                            sel_cam.get().as_deref(),
                                                        )
                                                    }
                                                    on:change=move |event| {
                                                        let select: web_sys::HtmlSelectElement =
                                                            event_target(&event);
                                                        let id = select.value();
                                                        let prev = resolved_device_selection(
                                                            &cams_for_err,
                                                            sel_cam
                                                                .try_get_untracked()
                                                                .flatten()
                                                                .as_deref(),
                                                        );
                                                        act_while(device_busy, async move {
                                                            let res = engine()
                                                                .switch_call_video_input(id)
                                                                .await;
                                                            if res.is_err() {
                                                                select.set_value(&prev);
                                                            }
                                                            res
                                                        });
                                                    }
                                                >
                                                    {cams
                                                        .into_iter()
                                                        .enumerate()
                                                        .map(|(i, d)| {
                                                            let text = device_display_label(
                                                                d.kind, &d.label, i,
                                                            );
                                                            view! {
                                                                <option value=d.device_id>{text}</option>
                                                            }
                                                        })
                                                        .collect_view()}
                                                </select>
                                            </label>
                                        }
                                    })}
                                    {should_show_speaker_picker(can_pick_speaker, speakers.len()).then(|| {
                                        let spk_for_val = speakers.clone();
                                        let spk_for_err = speakers.clone();
                                        view! {
                                            <label class="call-device-field">
                                                <span>"Speaker"</span>
                                                <select
                                                    data-testid="call-select-speaker"
                                                    disabled=move || {
                                                        is_device_picker_disabled(
                                                            media_ready(),
                                                            device_busy.get(),
                                                        )
                                                    }
                                                    prop:value=move || {
                                                        resolved_device_selection(
                                                            &spk_for_val,
                                                            sel_spk.get().as_deref(),
                                                        )
                                                    }
                                                    on:change=move |event| {
                                                        let select: web_sys::HtmlSelectElement =
                                                            event_target(&event);
                                                        let id = select.value();
                                                        let prev = resolved_device_selection(
                                                            &spk_for_err,
                                                            sel_spk
                                                                .try_get_untracked()
                                                                .flatten()
                                                                .as_deref(),
                                                        );
                                                        act_while(device_busy, async move {
                                                            let res = engine()
                                                                .switch_call_audio_output(id)
                                                                .await;
                                                            if res.is_err() {
                                                                select.set_value(&prev);
                                                            }
                                                            res
                                                        });
                                                    }
                                                >
                                                    {speakers
                                                        .into_iter()
                                                        .enumerate()
                                                        .map(|(i, d)| {
                                                            let text = device_display_label(
                                                                d.kind, &d.label, i,
                                                            );
                                                            view! {
                                                                <option value=d.device_id>{text}</option>
                                                            }
                                                        })
                                                        .collect_view()}
                                                </select>
                                            </label>
                                        }
                                    })}
                                </div>
                            }
                            .into_any()
                        }}
                    </div>
                </Show>
            </div>

            <footer class="call-dock-wrap">
                <div
                    class="call-dock"
                    role="toolbar"
                    aria-label="Call controls"
                    on:click=move |ev: ev::MouseEvent| blur_clicked_button(&ev)
                >
                    <button
                        type="button"
                        class="btn icon call-ctrl"
                        class:off=audio_muted
                        data-testid="call-mute-btn"
                        aria-pressed=move || audio_muted().to_string()
                        aria-label=move || {
                            if audio_muted() {
                                "Unmute microphone"
                            } else {
                                "Mute microphone"
                            }
                        }
                        title=move || {
                            if audio_muted() {
                                "Unmute microphone (M) · Hold Space to talk"
                            } else {
                                "Mute microphone (M)"
                            }
                        }
                        on:click=move |_| {
                            if let Err(err) = engine().toggle_call_mute() {
                                ui.notify(err);
                            }
                        }
                    >
                        {move || icon(if audio_muted() { Icon::MicOff } else { Icon::Mic })}
                    </button>

                    <button
                        type="button"
                        class="btn icon call-ctrl"
                        class:off=move || !video_enabled()
                        data-testid="call-camera-btn"
                        aria-pressed=move || video_enabled().to_string()
                        aria-label=move || {
                            if video_enabled() {
                                "Turn camera off"
                            } else {
                                "Turn camera on"
                            }
                        }
                        title=move || {
                            if video_enabled() {
                                "Turn camera off (V)"
                            } else {
                                "Turn camera on (V)"
                            }
                        }
                        disabled=move || {
                            is_camera_control_disabled(
                                phase(),
                                video_enabled(),
                                media_ready(),
                                video_busy.get(),
                                flip_busy.get(),
                                device_busy.get(),
                            )
                        }
                        on:click=move |_| {
                            act_while(video_busy, async move {
                                engine().toggle_call_video().await.map(|_| ())
                            });
                        }
                    >
                        {move || icon(if video_enabled() { Icon::Video } else { Icon::VideoOff })}
                    </button>

                    <Show when=show_flip_camera>
                        <button
                            type="button"
                            class="btn icon call-ctrl"
                            data-testid="call-flip-camera-btn"
                            aria-label=move || {
                                flip_camera_label(&camera_facing(), local_video_mirrored())
                            }
                            title=move || {
                                flip_camera_label(&camera_facing(), local_video_mirrored())
                            }
                            disabled=move || {
                                is_flip_camera_disabled(
                                    phase(),
                                    media_ready(),
                                    video_busy.get(),
                                    flip_busy.get(),
                                    device_busy.get(),
                                )
                            }
                            on:click=move |_| {
                                act_while(flip_busy, async move {
                                    engine().flip_call_camera().await.map(|_| ())
                                });
                            }
                        >
                            {icon(Icon::SwitchCamera)}
                        </button>
                    </Show>

                    <Show when=screen_share_supported>
                        <button
                            type="button"
                            class="btn icon call-ctrl"
                            class:active=screen_sharing
                            data-testid="call-screen-share-btn"
                            aria-pressed=move || screen_sharing().to_string()
                            aria-label=move || {
                                if screen_sharing() {
                                    "Stop screen sharing"
                                } else {
                                    "Share screen"
                                }
                            }
                            title=move || {
                                if screen_sharing() {
                                    "Stop screen sharing (S)"
                                } else {
                                    "Share screen (S)"
                                }
                            }
                            disabled=move || {
                                is_screen_share_disabled(phase(), media_ready(), share_busy.get())
                            }
                            on:click=move |_| {
                                act_while(share_busy, async move {
                                    engine().toggle_screen_share().await.map(|_| ())
                                });
                            }
                        >
                            {move || {
                                icon(if screen_sharing() {
                                    Icon::ScreenShareOff
                                } else {
                                    Icon::ScreenShare
                                })
                            }}
                        </button>
                    </Show>

                    <button
                        type="button"
                        class="btn icon call-ctrl call-chat-btn"
                        data-testid="call-chat-btn"
                        aria-label=move || {
                            let count = chat_unread.get();
                            if count > 0 {
                                format!("Open chat ({count} unread)")
                            } else {
                                "Open chat".to_string()
                            }
                        }
                        title="Open chat"
                        on:click=open_call_chat
                    >
                        {icon(Icon::Chat)}
                        <Show when=move || chat_unread.get() != 0>
                            <span class="call-chat-unread" data-testid="call-chat-unread">
                                {move || {
                                    let count = chat_unread.get();
                                    if count > 99 {
                                        "99+".to_string()
                                    } else {
                                        count.to_string()
                                    }
                                }}
                            </span>
                        </Show>
                    </button>

                    <button
                        type="button"
                        class="btn icon call-ctrl"
                        class:active=move || devices_open.get()
                        data-testid="call-devices-btn"
                        aria-expanded=move || devices_open.get().to_string()
                        aria-label="Audio and video devices"
                        title="Audio and video devices"
                        on:click=toggle_devices
                    >
                        {icon(Icon::Sliders)}
                    </button>

                    <button
                        type="button"
                        class="btn icon danger call-ctrl call-hangup"
                        data-testid="call-hangup-btn"
                        aria-label="Hang up"
                        title="Hang up"
                        disabled=move || hangup_busy.get()
                        on:click=move |_| {
                            act_while(hangup_busy, async move {
                                engine().hangup_call().await
                            });
                        }
                    >
                        {icon(Icon::PhoneOff)}
                    </button>
                </div>
            </footer>
        </section>
    }
}
