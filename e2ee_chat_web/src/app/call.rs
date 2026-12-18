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
    common::{act, act_while, avatar_letters},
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

/// Resolve the active device ID for a device picker: returns `selected` when it matches one of
/// `devices`, otherwise defaults to the first device's `device_id` so pickers never show blank.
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

/// Resolve the visible display label for the currently selected device in `devices`.
pub(super) fn resolved_device_display_label(
    devices: &[MediaDeviceInfo],
    selected: Option<&str>,
) -> String {
    let resolved_id = resolved_device_selection(devices, selected);
    devices
        .iter()
        .enumerate()
        .find(|(_, d)| d.device_id == resolved_id)
        .or_else(|| devices.first().map(|d| (0, d)))
        .map(|(i, d)| device_display_label(d.kind, &d.label, i))
        .unwrap_or_default()
}

/// Step keyboard focus across `count` options in a custom device listbox, wrapping cleanly.
pub(super) fn next_device_option_index(
    current: usize,
    count: usize,
    delta: isize,
) -> Option<usize> {
    if count == 0 {
        return None;
    }
    let cur = (current % count) as isize;
    let next = (cur + delta).rem_euclid(count as isize);
    Some(next as usize)
}

/// Layer `Escape` dismissal across the stats drawer, an expanded device dropdown, and the
/// devices panel itself so `Escape` collapses an open device list before closing the panel.
pub(super) fn next_escape_panel_state(
    stats_open: bool,
    devices_open: bool,
    open_picker: Option<MediaDeviceKind>,
) -> (bool, bool, Option<MediaDeviceKind>) {
    if stats_open {
        (false, devices_open, open_picker)
    } else if devices_open && open_picker.is_some() {
        (false, true, None)
    } else {
        (false, false, None)
    }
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
/// Turning the camera **OFF** (`video_enabled == true`) takes priority independent of connection
/// phase and any in-flight start renegotiation (`video_busy`) once initial local media is ready
/// (`P2-11`). Turning the camera **ON** remains gated on `CallPhase::Connected` and camera-busy
/// cross-locks.
pub(super) fn is_camera_control_disabled(
    phase: CallPhase,
    video_enabled: bool,
    media_ready: bool,
    video_busy: bool,
    flip_busy: bool,
    device_busy: bool,
) -> bool {
    if !media_ready {
        return true;
    }
    if video_enabled {
        if flip_busy || device_busy {
            return true;
        }
        !matches!(
            phase,
            CallPhase::Calling
                | CallPhase::Ringing
                | CallPhase::Connecting
                | CallPhase::Connected
                | CallPhase::Reconnecting
        )
    } else {
        !can_toggle_call_media(phase) || is_camera_busy(video_busy, flip_busy, device_busy)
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
///
/// Stopping an active screen share (`screen_sharing == true`) takes priority independent of
/// connection phase (`Connected` or `Reconnecting`) and any pending start renegotiation
/// (`share_busy`) (`P2-11`). Starting screen share remains gated on `CallPhase::Connected`.
pub(super) fn is_screen_share_disabled(
    phase: CallPhase,
    screen_sharing: bool,
    media_ready: bool,
    share_busy: bool,
) -> bool {
    if !media_ready {
        return true;
    }
    if screen_sharing {
        !matches!(
            phase,
            CallPhase::Calling
                | CallPhase::Ringing
                | CallPhase::Connecting
                | CallPhase::Connected
                | CallPhase::Reconnecting
        )
    } else {
        !can_toggle_call_media(phase) || share_busy
    }
}

/// Whether an audio/video device picker must be disabled (locked until initial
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

/// Accessible label and tooltip for the browser Picture-in-Picture button.
pub(super) fn browser_pip_label(pip_active: bool) -> &'static str {
    if pip_active {
        "Exit Picture-in-Picture"
    } else {
        "Picture-in-Picture"
    }
}

/// Independent video media sources that can occupy the main stage or any of the 3 preview windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum CallVideoSource {
    RemoteScreen,
    RemoteCamera,
    LocalCamera,
    LocalScreen,
}

impl CallVideoSource {
    pub(super) const fn is_screen(self) -> bool {
        matches!(self, Self::RemoteScreen | Self::LocalScreen)
    }

    pub(super) const fn is_local(self) -> bool {
        matches!(self, Self::LocalCamera | Self::LocalScreen)
    }

    #[cfg(test)]
    pub(super) const fn is_remote(self) -> bool {
        matches!(self, Self::RemoteCamera | Self::RemoteScreen)
    }

    pub(super) const fn as_attr(self) -> &'static str {
        match self {
            Self::RemoteScreen => "remote-screen",
            Self::RemoteCamera => "remote-camera",
            Self::LocalCamera => "local-camera",
            Self::LocalScreen => "local-screen",
        }
    }

    pub(super) fn display_label(self, peer_label: &str, screen_audio_sharing: bool) -> String {
        match self {
            Self::LocalCamera => "You".to_string(),
            Self::LocalScreen => {
                if screen_audio_sharing {
                    "Your screen · audio".to_string()
                } else {
                    "Your screen".to_string()
                }
            }
            Self::RemoteCamera => {
                let peer = peer_label.trim();
                if peer.is_empty() {
                    "Peer".to_string()
                } else {
                    peer.to_string()
                }
            }
            Self::RemoteScreen => {
                let peer = peer_label.trim();
                if peer.is_empty() {
                    "Shared screen".to_string()
                } else {
                    format!("{peer}'s screen")
                }
            }
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::RemoteScreen => 0,
            Self::RemoteCamera => 1,
            Self::LocalCamera => 2,
            Self::LocalScreen => 3,
        }
    }

    const fn preferred_slots(self) -> [usize; PREVIEW_WINDOW_COUNT] {
        match self {
            Self::LocalCamera => [0, 1, 2],
            Self::RemoteCamera | Self::RemoteScreen => [1, 2, 0],
            Self::LocalScreen => [2, 1, 0],
        }
    }
}

/// Snapshot of which independent video streams are currently live in the active call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct AvailableVideoSources {
    pub remote_screen: bool,
    pub remote_camera: bool,
    pub local_camera: bool,
    pub local_screen: bool,
}

impl AvailableVideoSources {
    pub(super) const fn contains(self, source: CallVideoSource) -> bool {
        match source {
            CallVideoSource::RemoteScreen => self.remote_screen,
            CallVideoSource::RemoteCamera => self.remote_camera,
            CallVideoSource::LocalCamera => self.local_camera,
            CallVideoSource::LocalScreen => self.local_screen,
        }
    }

    pub(super) const fn from_call_flags(
        has_remote_video: bool,
        remote_video_enabled: bool,
        has_remote_screen: bool,
        remote_screen_sharing: bool,
        local_video_enabled: bool,
        local_screen_sharing: bool,
    ) -> Self {
        Self {
            remote_screen: has_remote_screen && remote_screen_sharing,
            remote_camera: has_remote_video && remote_video_enabled,
            local_camera: local_video_enabled,
            local_screen: local_screen_sharing,
        }
    }
}

/// Default main-stage video priority: `RemoteScreen > RemoteCamera > LocalScreen > None`.
pub(super) const fn default_main_source(avail: AvailableVideoSources) -> Option<CallVideoSource> {
    if avail.remote_screen {
        Some(CallVideoSource::RemoteScreen)
    } else if avail.remote_camera {
        Some(CallVideoSource::RemoteCamera)
    } else if avail.local_screen {
        Some(CallVideoSource::LocalScreen)
    } else {
        None
    }
}

/// Number of identical persistent floating preview window slots on the expanded call stage.
pub(super) const PREVIEW_WINDOW_COUNT: usize = 3;

/// Fixed DOM `<video>` element ID for the expanded main stage.
pub(super) const MAIN_VIDEO_ELEMENT_ID: &str = "call-remote-video";

/// Fixed DOM `<video>` element IDs for preview window slots `0`, `1`, and `2`.
pub(super) const PREVIEW_VIDEO_ELEMENT_IDS: [&str; PREVIEW_WINDOW_COUNT] = [
    "call-preview-video-0",
    "call-preview-video-1",
    "call-preview-video-2",
];

/// Default corner `(x, y)` grid coordinates for each of the 3 persistent preview window slots.
pub(super) const fn default_preview_corner(slot: usize) -> (u8, u8) {
    match slot {
        0 => (PIP_GRID_STEPS, PIP_GRID_STEPS),
        1 => (PIP_GRID_STEPS, 0),
        _ => (0, PIP_GRID_STEPS),
    }
}

/// Persistent floating preview window slot. Coordinates `(x, y)`, width step `w_step`, `hidden`,
/// and `z_rank` belong to this window slot itself rather than to whichever media source currently
/// occupies it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PreviewWindow {
    pub source: Option<CallVideoSource>,
    pub x: u8,
    pub y: u8,
    pub w_step: u8,
    pub hidden: bool,
    pub z_rank: u8,
}

impl PreviewWindow {
    pub(super) const fn is_visible(self) -> bool {
        self.source.is_some() && !self.hidden
    }
}

/// Disjoint DOM `<video>` element ID assignment for `Engine::attach_call_streams`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct StreamElementIds {
    pub remote_camera: Option<&'static str>,
    pub remote_screen: Option<&'static str>,
    pub local_camera: Option<&'static str>,
    pub local_screen: Option<&'static str>,
}

/// Unified pure state machine for the expanded call window compositor (`1 Main Stage + 3 identical
/// Preview Window slots`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CallCompositorState {
    pub main: Option<CallVideoSource>,
    pub previews: [PreviewWindow; PREVIEW_WINDOW_COUNT],
    pub custom_focus: bool,
}

impl Default for CallCompositorState {
    fn default() -> Self {
        Self::new()
    }
}

impl CallCompositorState {
    pub(super) const fn new() -> Self {
        let (x0, y0) = default_preview_corner(0);
        let (x1, y1) = default_preview_corner(1);
        let (x2, y2) = default_preview_corner(2);
        Self {
            main: None,
            previews: [
                // Slot 0: bottom-right
                PreviewWindow {
                    source: None,
                    x: x0,
                    y: y0,
                    w_step: DEFAULT_PIP_W_STEP,
                    hidden: false,
                    z_rank: 1,
                },
                // Slot 1: top-right
                PreviewWindow {
                    source: None,
                    x: x1,
                    y: y1,
                    w_step: DEFAULT_PIP_W_STEP,
                    hidden: false,
                    z_rank: 2,
                },
                // Slot 2: bottom-left
                PreviewWindow {
                    source: None,
                    x: x2,
                    y: y2,
                    w_step: DEFAULT_PIP_W_STEP,
                    hidden: false,
                    z_rank: 3,
                },
            ],
            custom_focus: false,
        }
    }

    /// Swap ONLY the media content between `previews[slot]` and `main`, leaving the preview
    /// window's `x`, `y`, `w_step`, and `hidden` state completely untouched.
    pub(super) fn swap_with_main(&mut self, slot: usize) {
        if slot >= PREVIEW_WINDOW_COUNT {
            return;
        }
        let Some(preview_src) = self.previews[slot].source else {
            return;
        };
        let old_main = self.main;
        self.main = Some(preview_src);
        self.previews[slot].source = old_main;
        self.custom_focus = true;
        if old_main.is_some() {
            self.raise_preview(slot);
        }
    }

    /// Move preview window `slot` to quantized grid coordinates `(x, y)` in `0..=50` and bring it
    /// to the front of the preview stacking order.
    pub(super) fn move_preview(&mut self, slot: usize, x: u8, y: u8) {
        if slot >= PREVIEW_WINDOW_COUNT {
            return;
        }
        self.previews[slot].x = x.min(PIP_GRID_STEPS);
        self.previews[slot].y = y.min(PIP_GRID_STEPS);
        self.raise_preview(slot);
    }

    /// Resize preview window `slot` atomically to quantized width step `w_step` (`0..=24`) and
    /// anchored grid coordinates `(x, y)` (`0..=50`), bringing it to the front.
    pub(super) fn resize_preview(&mut self, slot: usize, w_step: u8, x: u8, y: u8) {
        if slot >= PREVIEW_WINDOW_COUNT {
            return;
        }
        self.previews[slot].w_step = w_step.min(PIP_W_STEPS);
        self.previews[slot].x = x.min(PIP_GRID_STEPS);
        self.previews[slot].y = y.min(PIP_GRID_STEPS);
        self.raise_preview(slot);
    }

    /// Bring preview window `slot` to top `z_rank` (`3`) while preserving the relative stacking
    /// order of the remaining slots in `1..=2`.
    pub(super) fn raise_preview(&mut self, slot: usize) {
        if slot >= PREVIEW_WINDOW_COUNT {
            return;
        }
        let top = PREVIEW_WINDOW_COUNT as u8;
        let old_rank = self.previews[slot].z_rank;
        if old_rank == top {
            return;
        }
        for preview in &mut self.previews {
            if preview.z_rank > old_rank {
                preview.z_rank = preview.z_rank.saturating_sub(1).max(1);
            }
        }
        self.previews[slot].z_rank = top;
    }

    /// Hide or restore preview window `slot` while preserving its `x`, `y`, `w_step`, and `source`.
    pub(super) fn set_preview_hidden(&mut self, slot: usize, hidden: bool) {
        if slot >= PREVIEW_WINDOW_COUNT {
            return;
        }
        self.previews[slot].hidden = hidden;
        if !hidden {
            self.raise_preview(slot);
        }
    }

    /// Whether the user has customized the call layout away from defaults (swapped main focus,
    /// permuted preview slot sources, moved or resized any preview slot including vacated slots,
    /// or hidden a preview window). Ignores z-order (`z_rank`).
    pub(super) fn is_customized(&self, avail: AvailableVideoSources) -> bool {
        let mut def = Self::new();
        def.reconcile(avail);
        if self.main != def.main {
            return true;
        }
        self.previews
            .iter()
            .zip(def.previews.iter())
            .any(|(cur, exp)| {
                cur.source != exp.source
                    || cur.x != exp.x
                    || cur.y != exp.y
                    || cur.w_step != exp.w_step
                    || cur.hidden != exp.hidden
            })
    }

    /// Reset main focus, all preview window positions/sizes/visibility/z-order, and reconcile
    /// against `avail` in one click.
    pub(super) fn reset_all(&mut self, avail: AvailableVideoSources) {
        *self = Self::new();
        self.reconcile(avail);
    }

    /// Reconcile compositor slots against the currently live video streams without disturbing
    /// preview window coordinates, sizes, or explicit user focus.
    pub(super) fn reconcile(&mut self, avail: AvailableVideoSources) {
        // 1. Remove any stream that is no longer live (preserving preview slot x/y/size).
        if let Some(src) = self.main
            && !avail.contains(src)
        {
            self.main = None;
        }
        for preview in &mut self.previews {
            if let Some(src) = preview.source
                && !avail.contains(src)
            {
                preview.source = None;
                preview.hidden = false;
            }
        }

        // 2. Defensive deduplication across main and all 3 preview slots.
        let mut seen = [false; 4];
        if let Some(src) = self.main {
            seen[src.index()] = true;
        }
        for preview in &mut self.previews {
            if let Some(src) = preview.source {
                if seen[src.index()] {
                    preview.source = None;
                    preview.hidden = false;
                } else {
                    seen[src.index()] = true;
                }
            }
        }

        // 3. Determine default main source (`RemoteScreen > RemoteCamera > LocalScreen > None`).
        let default_main = default_main_source(avail);

        // 4. Main stage promotion.
        if self.main.is_none() {
            if let Some(target) = default_main {
                self.vacate_preview_holding(target);
                self.main = Some(target);
            }
            self.custom_focus = false;
        } else if !self.custom_focus
            && let Some(target) = default_main
            && self.main != Some(target)
        {
            let displaced = self.main.replace(target);
            self.vacate_preview_holding(target);
            if let Some(old_main) = displaced {
                self.place_in_preferred_empty_preview(old_main);
            }
        }

        // 5. Place any remaining live sources into unoccupied preview slots only (never moving an
        // already-occupied preview).
        for src in [
            CallVideoSource::LocalCamera,
            CallVideoSource::RemoteCamera,
            CallVideoSource::RemoteScreen,
            CallVideoSource::LocalScreen,
        ] {
            if avail.contains(src) && !self.contains_source(src) {
                self.place_in_preferred_empty_preview(src);
            }
        }

        // 6. Returning to the default main stream clears custom focus.
        if self.main == default_main {
            self.custom_focus = false;
        }
    }

    /// Map each of the 4 media sources to its active fixed `<video>` DOM element ID (or `None`
    /// when absent or currently hidden in a preview window).
    pub(super) fn stream_element_ids(&self) -> StreamElementIds {
        let mut ids = StreamElementIds::default();
        let mut assign = |source: CallVideoSource, element_id: &'static str| match source {
            CallVideoSource::RemoteCamera => ids.remote_camera = Some(element_id),
            CallVideoSource::RemoteScreen => ids.remote_screen = Some(element_id),
            CallVideoSource::LocalCamera => ids.local_camera = Some(element_id),
            CallVideoSource::LocalScreen => ids.local_screen = Some(element_id),
        };
        if let Some(src) = self.main {
            assign(src, MAIN_VIDEO_ELEMENT_ID);
        }
        for (slot, preview) in self.previews.iter().enumerate() {
            if !preview.hidden
                && let Some(src) = preview.source
            {
                assign(src, PREVIEW_VIDEO_ELEMENT_IDS[slot]);
            }
        }
        ids
    }

    fn contains_source(&self, source: CallVideoSource) -> bool {
        self.main == Some(source) || self.previews.iter().any(|p| p.source == Some(source))
    }

    fn vacate_preview_holding(&mut self, source: CallVideoSource) {
        for preview in &mut self.previews {
            if preview.source == Some(source) {
                preview.source = None;
                preview.hidden = false;
            }
        }
    }

    fn place_in_preferred_empty_preview(&mut self, source: CallVideoSource) -> Option<usize> {
        for slot in source.preferred_slots() {
            if self.previews[slot].source.is_none() {
                self.previews[slot].source = Some(source);
                self.previews[slot].hidden = false;
                return Some(slot);
            }
        }
        None
    }
}

/// Synchronize a call-scoped [`CallCompositorState`] against the active `call_id` and live
/// [`AvailableVideoSources`].
///
/// - When `cur_call_id` differs from `*tracked_call_id` (new call, glare replacement, or call
///   ended -> `None`), resets `*tracked_call_id` and replaces `*state` with a fresh compositor
///   reconciled against `cur_avail` (or default empty state when `cur_call_id` is `None`).
/// - When `cur_call_id` matches `*tracked_call_id` (`Some(same_id)`), preserves every user layout
///   customization (`x`, `y`, `w_step`, `hidden`, swapped `main` / `previews`) across minimize ->
///   expand transitions and reconciles only stream availability changes.
///
/// Returns `true` when `*state` changed.
pub(super) fn sync_call_compositor_state(
    state: &mut CallCompositorState,
    tracked_call_id: &mut Option<String>,
    cur_call_id: Option<&str>,
    cur_avail: AvailableVideoSources,
) -> bool {
    if tracked_call_id.as_deref() != cur_call_id {
        *tracked_call_id = cur_call_id.map(str::to_owned);
        let mut fresh = CallCompositorState::default();
        if cur_call_id.is_some() {
            fresh.reconcile(cur_avail);
        }
        if *state != fresh {
            *state = fresh;
            true
        } else {
            false
        }
    } else if cur_call_id.is_some() {
        let mut next = state.clone();
        next.reconcile(cur_avail);
        if next != *state {
            *state = next;
            true
        } else {
            false
        }
    } else {
        false
    }
}

/// Choose which remote stream renders inside the minimized PiP (`#call-mini-video`), preferring
/// live remote screen share over remote camera.
pub(super) fn resolve_minimized_video_source(
    has_remote_video: bool,
    remote_video_enabled: bool,
    has_remote_screen: bool,
    remote_screen_sharing: bool,
) -> Option<CallVideoSource> {
    if has_remote_screen && remote_screen_sharing {
        Some(CallVideoSource::RemoteScreen)
    } else if has_remote_video && remote_video_enabled {
        Some(CallVideoSource::RemoteCamera)
    } else {
        None
    }
}

/// Mirroring invariant: ONLY whichever `<video>` currently displays [`CallVideoSource::LocalCamera`]
/// gets horizontally mirrored (and only when `local_video_mirrored` is true for front camera).
/// Never mirror `RemoteCamera`, `RemoteScreen`, or `LocalScreen`.
pub(super) fn should_mirror_source(
    source: Option<CallVideoSource>,
    local_video_mirrored: bool,
) -> bool {
    source == Some(CallVideoSource::LocalCamera) && local_video_mirrored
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
    main_source: Option<CallVideoSource>,
    fit_override: Option<bool>,
) -> bool {
    if let Some(contain) = fit_override {
        return contain;
    }
    main_source.is_some_and(CallVideoSource::is_screen)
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

/// Quantization resolution (`0..=24`) for strict-CSP continuous `data-pip-w` width sizing.
pub(super) const PIP_W_STEPS: u8 = 24;

/// Default quantized width step (`7 / 24`, ~220 px on desktop / ~113 px on mobile).
pub(super) const DEFAULT_PIP_W_STEP: u8 = 7;

/// Corner handle of a floating preview window dragged to perform aspect-ratio-preserving resize.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PipResizeCorner {
    Nw,
    Ne,
    Sw,
    Se,
}

impl PipResizeCorner {
    const ALL: [Self; 4] = [Self::Nw, Self::Ne, Self::Sw, Self::Se];

    const fn index(self) -> usize {
        match self {
            Self::Nw => 0,
            Self::Ne => 1,
            Self::Sw => 2,
            Self::Se => 3,
        }
    }

    const fn suffix(self) -> &'static str {
        match self {
            Self::Nw => "nw",
            Self::Ne => "ne",
            Self::Sw => "sw",
            Self::Se => "se",
        }
    }
}

/// Padded client-coordinate bounding rectangle in which floating PiP windows travel and resize.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct StageRect {
    pub left: f64,
    pub top: f64,
    pub right: f64,
    pub bottom: f64,
}

/// 2D point in CSS client coordinates.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct ClientPoint {
    pub x: f64,
    pub y: f64,
}

/// Compute quantized `(w_step, x, y)` for continuous aspect-ratio-preserving corner resize while
/// keeping `anchor` (the opposite corner) pinned inside `stage_box`.
#[allow(clippy::too_many_arguments)]
pub(super) fn compute_corner_resize(
    corner: PipResizeCorner,
    client_x: f64,
    client_y: f64,
    anchor: ClientPoint,
    aspect: f64,
    stage_box: StageRect,
    min_w: f64,
    max_w: f64,
) -> (u8, u8, u8) {
    let safe_aspect = if aspect.is_finite() && aspect > 0.0 {
        aspect
    } else {
        16.0 / 9.0
    };
    let safe_min_w = if min_w.is_finite() && min_w > 0.0 {
        min_w
    } else {
        120.0
    };
    let safe_max_w = if max_w.is_finite() && max_w >= safe_min_w {
        max_w
    } else {
        safe_min_w
    };
    let cx = if client_x.is_finite() {
        client_x
    } else {
        anchor.x
    };
    let cy = if client_y.is_finite() {
        client_y
    } else {
        anchor.y
    };

    let (dx, dy, avail_w, avail_h) = match corner {
        PipResizeCorner::Se => (
            cx - anchor.x,
            cy - anchor.y,
            (stage_box.right - anchor.x).max(0.0),
            (stage_box.bottom - anchor.y).max(0.0),
        ),
        PipResizeCorner::Nw => (
            anchor.x - cx,
            anchor.y - cy,
            (anchor.x - stage_box.left).max(0.0),
            (anchor.y - stage_box.top).max(0.0),
        ),
        PipResizeCorner::Sw => (
            anchor.x - cx,
            cy - anchor.y,
            (anchor.x - stage_box.left).max(0.0),
            (stage_box.bottom - anchor.y).max(0.0),
        ),
        PipResizeCorner::Ne => (
            cx - anchor.x,
            anchor.y - cy,
            (stage_box.right - anchor.x).max(0.0),
            (anchor.y - stage_box.top).max(0.0),
        ),
    };

    // Orthogonal projection onto the aspect ray `(w, w / aspect)` grows and shrinks smoothly
    // along diagonals as well as horizontal or vertical corner drags.
    let desired_w = ((dx * safe_aspect + dy) / (safe_aspect * safe_aspect + 1.0)) * safe_aspect;
    let stage_cap_w = avail_w.min(avail_h * safe_aspect);
    let upper_w = safe_max_w.min(stage_cap_w).max(safe_min_w);
    let clamped_w = desired_w.clamp(safe_min_w, upper_w);

    let span = safe_max_w - safe_min_w;
    let (w_step, snapped_w) = if span <= 0.0 {
        (0, safe_min_w)
    } else {
        let max_allowed_step = (((upper_w - safe_min_w) / span).clamp(0.0, 1.0)
            * f64::from(PIP_W_STEPS))
        .floor() as u8;
        let raw_step = (((clamped_w - safe_min_w) / span).clamp(0.0, 1.0) * f64::from(PIP_W_STEPS))
            .round() as u8;
        let step = raw_step.min(max_allowed_step).min(PIP_W_STEPS);
        let width = safe_min_w + (f64::from(step) / f64::from(PIP_W_STEPS)) * span;
        (step, width)
    };
    let snapped_h = snapped_w / safe_aspect;

    let (new_left, new_top) = match corner {
        PipResizeCorner::Se => (anchor.x, anchor.y),
        PipResizeCorner::Nw => (anchor.x - snapped_w, anchor.y - snapped_h),
        PipResizeCorner::Sw => (anchor.x - snapped_w, anchor.y),
        PipResizeCorner::Ne => (anchor.x, anchor.y - snapped_h),
    };

    let x = quantize_pip_step(new_left, stage_box.left, stage_box.right - snapped_w);
    let y = quantize_pip_step(new_top, stage_box.top, stage_box.bottom - snapped_h);
    (w_step, x, y)
}

/// Pure pointer gesture state machine for aspect-ratio-preserving corner drag-to-resize.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum PipResizeState {
    Idle,
    Active {
        corner: PipResizeCorner,
        pointer_id: i32,
        anchor: ClientPoint,
        grab_dx: f64,
        grab_dy: f64,
        aspect: f64,
        stage_box: StageRect,
        min_w: f64,
        max_w: f64,
    },
}

/// Side effect returned by a [`PipResizeState`] transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PipResizeAction {
    None,
    Resize { w_step: u8, x: u8, y: u8 },
    EndResize,
}

impl PipResizeState {
    #[cfg(test)]
    pub(super) fn is_resizing(self) -> bool {
        matches!(self, Self::Active { .. })
    }

    pub(super) fn active_corner_and_pointer(self) -> Option<(PipResizeCorner, i32)> {
        match self {
            Self::Idle => None,
            Self::Active {
                corner, pointer_id, ..
            } => Some((corner, pointer_id)),
        }
    }

    pub(super) fn reset(&mut self) -> bool {
        let was_active = matches!(*self, Self::Active { .. });
        *self = Self::Idle;
        was_active
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn on_pointerdown(
        &mut self,
        corner: PipResizeCorner,
        pointer_id: i32,
        is_primary: bool,
        button: i16,
        client_x: f64,
        client_y: f64,
        tile_left: f64,
        tile_top: f64,
        tile_width: f64,
        tile_height: f64,
        stage_box: StageRect,
        min_w: f64,
        max_w: f64,
    ) -> bool {
        if !matches!(*self, Self::Idle) || !is_primary || button != 0 {
            return false;
        }
        let tile_right = tile_left + tile_width;
        let tile_bottom = tile_top + tile_height;
        let (anchor, dragged_corner) = match corner {
            PipResizeCorner::Nw => (
                ClientPoint {
                    x: tile_right,
                    y: tile_bottom,
                },
                ClientPoint {
                    x: tile_left,
                    y: tile_top,
                },
            ),
            PipResizeCorner::Ne => (
                ClientPoint {
                    x: tile_left,
                    y: tile_bottom,
                },
                ClientPoint {
                    x: tile_right,
                    y: tile_top,
                },
            ),
            PipResizeCorner::Sw => (
                ClientPoint {
                    x: tile_right,
                    y: tile_top,
                },
                ClientPoint {
                    x: tile_left,
                    y: tile_bottom,
                },
            ),
            PipResizeCorner::Se => (
                ClientPoint {
                    x: tile_left,
                    y: tile_top,
                },
                ClientPoint {
                    x: tile_right,
                    y: tile_bottom,
                },
            ),
        };
        let aspect = if tile_width.is_finite()
            && tile_height.is_finite()
            && tile_width > 0.0
            && tile_height > 0.0
        {
            tile_width / tile_height
        } else {
            16.0 / 9.0
        };
        *self = Self::Active {
            corner,
            pointer_id,
            anchor,
            grab_dx: dragged_corner.x - client_x,
            grab_dy: dragged_corner.y - client_y,
            aspect,
            stage_box,
            min_w,
            max_w,
        };
        true
    }

    pub(super) fn on_pointermove(
        &mut self,
        pointer_id: i32,
        buttons: u16,
        client_x: f64,
        client_y: f64,
    ) -> PipResizeAction {
        if buttons == 0 {
            return self.on_pointercancel(pointer_id);
        }
        let Self::Active {
            corner,
            pointer_id: active,
            anchor,
            grab_dx,
            grab_dy,
            aspect,
            stage_box,
            min_w,
            max_w,
        } = *self
        else {
            return PipResizeAction::None;
        };
        if active != pointer_id {
            return PipResizeAction::None;
        }
        let (w_step, x, y) = compute_corner_resize(
            corner,
            client_x + grab_dx,
            client_y + grab_dy,
            anchor,
            aspect,
            stage_box,
            min_w,
            max_w,
        );
        PipResizeAction::Resize { w_step, x, y }
    }

    pub(super) fn on_pointerup(&mut self, pointer_id: i32) -> PipResizeAction {
        self.on_pointercancel(pointer_id)
    }

    pub(super) fn on_pointercancel(&mut self, pointer_id: i32) -> PipResizeAction {
        match *self {
            Self::Active {
                pointer_id: active, ..
            } if active == pointer_id => {
                *self = Self::Idle;
                PipResizeAction::EndResize
            }
            _ => PipResizeAction::None,
        }
    }

    #[cfg(test)]
    pub(super) fn on_lostpointercapture(&mut self, pointer_id: i32) -> PipResizeAction {
        self.on_pointercancel(pointer_id)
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

/// Whether a button's `data-testid` identifies the in-call Mute button eligible for focused-button
/// Space push-to-talk while muted.
pub(super) fn is_call_mute_button_testid(testid: Option<&str>) -> bool {
    testid == Some("call-mute-btn")
}

/// Whether an in-call keyboard shortcut must be ignored (modal dialog open, modifier keys held,
/// or focus inside an editable / interactive form control).
///
/// Space is exempted on focused `<button>` targets EXCEPT strictly for the Mute button
/// (`data-testid="call-mute-btn"`) while muted (or actively holding push-to-talk), so clicking or
/// focusing Mute and holding Space triggers push-to-talk instead of activating Mute on `keyup`,
/// while Space on all other call buttons (Hang Up, Hide Preview, Camera, Screen Share,
/// Minimize, etc.) preserves standard accessible button activation.
#[allow(clippy::too_many_arguments)]
pub(super) fn should_ignore_call_shortcut(
    key: &str,
    dialog_open: bool,
    ctrl_key: bool,
    meta_key: bool,
    alt_key: bool,
    target_tag: Option<&str>,
    target_content_editable: bool,
    target_is_mute_button: bool,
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
        if tag.eq_ignore_ascii_case("BUTTON") && !(target_is_mute_button && audio_muted_or_ptt) {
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

fn read_computed_pip_width_range(tile: &web_sys::Element, is_mini: bool) -> (f64, f64) {
    let (vw, vh) = viewport_size();
    let (fallback_min, fallback_max) = if is_mini {
        if vw <= 720.0 {
            (92.0, (vw * 0.58).min(220.0))
        } else {
            (112.0, (vw * 0.60).min(360.0))
        }
    } else if vh <= 500.0 && vw > vh {
        (88.0, (vw * 0.42).min(260.0))
    } else if vw <= 720.0 {
        (76.0, (vw * 0.55).min(204.0))
    } else {
        (120.0, (vw * 0.55).min(460.0))
    };
    let tile_style = window().get_computed_style(tile).ok().flatten();
    let resolve = |var_name: &str, default: f64| -> f64 {
        tile_style
            .as_ref()
            .and_then(|s| s.get_property_value(var_name).ok())
            .and_then(|v| parse_css_px(&v))
            .filter(|v| *v > 0.0)
            .unwrap_or(default)
    };
    let min_w = resolve("--pip-w-min", fallback_min);
    let max_w = resolve("--pip-w-max", fallback_max).max(min_w);
    (min_w, max_w)
}

fn stage_pip_rect(
    stage: &web_sys::Element,
    tile: &web_sys::Element,
) -> (web_sys::DomRect, StageRect) {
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
    let box_rect = StageRect {
        left: stage_rect.left() + pad_l,
        right: stage_rect.right() - pad_r,
        top: stage_rect.top() + pad_t,
        bottom: stage_rect.bottom() - pad_b,
    };
    (tile_rect, box_rect)
}

fn viewport_pip_rect(tile: &web_sys::Element) -> (web_sys::DomRect, StageRect) {
    let tile_rect = tile.get_bounding_client_rect();
    let (vw, vh) = viewport_size();
    let fallback = if vw <= 720.0 {
        (12.0, 12.0, 58.0, 88.0)
    } else {
        (16.0, 16.0, 64.0, 78.0)
    };
    let (pad_l, pad_r, pad_t, pad_b) = read_computed_pip_pads(tile, None, fallback);
    let box_rect = StageRect {
        left: pad_l,
        right: vw - pad_r,
        top: pad_t,
        bottom: vh - pad_b,
    };
    (tile_rect, box_rect)
}

fn stage_pip_bounds(stage: &web_sys::Element, tile: &web_sys::Element) -> (f64, f64, PipBounds) {
    let (tile_rect, box_rect) = stage_pip_rect(stage, tile);
    let bounds = PipBounds {
        min_x: box_rect.left,
        max_x: box_rect.right - tile_rect.width(),
        min_y: box_rect.top,
        max_y: box_rect.bottom - tile_rect.height(),
    };
    (tile_rect.left(), tile_rect.top(), bounds)
}

fn viewport_pip_bounds(tile: &web_sys::Element) -> (f64, f64, PipBounds) {
    let (tile_rect, box_rect) = viewport_pip_rect(tile);
    let bounds = PipBounds {
        min_x: box_rect.left,
        max_x: box_rect.right - tile_rect.width(),
        min_y: box_rect.top,
        max_y: box_rect.bottom - tile_rect.height(),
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
    let closest_btn = el.closest("button").ok().flatten();
    let effective_tag = if closest_btn.is_some()
        && !tag.eq_ignore_ascii_case("INPUT")
        && !tag.eq_ignore_ascii_case("TEXTAREA")
        && !tag.eq_ignore_ascii_case("SELECT")
    {
        "BUTTON".to_string()
    } else {
        tag
    };
    let is_mute_button = closest_btn
        .as_ref()
        .is_some_and(|btn| is_call_mute_button_testid(btn.get_attribute("data-testid").as_deref()));
    (Some(effective_tag), editable, is_mute_button)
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

#[derive(Clone, Copy)]
enum PipDragTarget {
    Standalone {
        x: RwSignal<u8>,
        y: RwSignal<u8>,
    },
    CompositorSlot {
        compositor: RwSignal<CallCompositorState>,
        slot: usize,
    },
}

/// Reusable strict-CSP draggable PiP state bound to `data-pip-x`/`data-pip-y` attributes.
#[derive(Clone, Copy)]
struct PipDragBinding {
    tile_ref: NodeRef<html::Div>,
    target: PipDragTarget,
    dragging: RwSignal<bool>,
    state: StoredValue<PipDragState>,
    suppress_click: StoredValue<bool>,
    shared_drags: Option<RwSignal<u8>>,
}

impl PipDragBinding {
    fn new_standalone(
        tile_ref: NodeRef<html::Div>,
        x: RwSignal<u8>,
        y: RwSignal<u8>,
        shared_drags: Option<RwSignal<u8>>,
    ) -> Self {
        Self {
            tile_ref,
            target: PipDragTarget::Standalone { x, y },
            dragging: RwSignal::new(false),
            state: StoredValue::new(PipDragState::Idle),
            suppress_click: StoredValue::new(false),
            shared_drags,
        }
    }

    fn for_slot(
        tile_ref: NodeRef<html::Div>,
        compositor: RwSignal<CallCompositorState>,
        slot: usize,
        shared_drags: Option<RwSignal<u8>>,
    ) -> Self {
        Self {
            tile_ref,
            target: PipDragTarget::CompositorSlot { compositor, slot },
            dragging: RwSignal::new(false),
            state: StoredValue::new(PipDragState::Idle),
            suppress_click: StoredValue::new(false),
            shared_drags,
        }
    }

    fn pos_x(self) -> u8 {
        match self.target {
            PipDragTarget::Standalone { x, .. } => x.get(),
            PipDragTarget::CompositorSlot { compositor, slot } => {
                compositor.with(|c| c.previews[slot].x)
            }
        }
    }

    fn pos_y(self) -> u8 {
        match self.target {
            PipDragTarget::Standalone { y, .. } => y.get(),
            PipDragTarget::CompositorSlot { compositor, slot } => {
                compositor.with(|c| c.previews[slot].y)
            }
        }
    }

    fn apply_position(self, next_x: u8, next_y: u8) {
        match self.target {
            PipDragTarget::Standalone { x, y } => {
                let _ = x.try_set(next_x);
                let _ = y.try_set(next_y);
            }
            PipDragTarget::CompositorSlot { compositor, slot } => {
                let clamped_x = next_x.min(PIP_GRID_STEPS);
                let clamped_y = next_y.min(PIP_GRID_STEPS);
                let changed = compositor
                    .try_with_untracked(|c| {
                        let p = c.previews[slot];
                        p.x != clamped_x
                            || p.y != clamped_y
                            || p.z_rank != PREVIEW_WINDOW_COUNT as u8
                    })
                    .unwrap_or(false);
                if changed {
                    let _ = compositor.try_update(|c| c.move_preview(slot, clamped_x, clamped_y));
                }
            }
        }
    }

    fn raise_if_slotted(self) {
        if let PipDragTarget::CompositorSlot { compositor, slot } = self.target {
            let needs_raise = compositor
                .try_with_untracked(|c| c.previews[slot].z_rank != PREVIEW_WINDOW_COUNT as u8)
                .unwrap_or(false);
            if needs_raise {
                let _ = compositor.try_update(|c| c.raise_preview(slot));
            }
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

    fn recover_stale_drag(self) {
        let Some(old_pid) = self
            .state
            .try_with_value(|state| state.active_pointer_id())
            .flatten()
        else {
            return;
        };
        let still_captured = self
            .tile_ref
            .try_get_untracked()
            .flatten()
            .is_some_and(|tile| tile.has_pointer_capture(old_pid));
        if !still_captured {
            let _ = self.state.try_update_value(PipDragState::reset);
            self.set_dragging(false);
        }
    }

    fn handle_pointerdown(self, event: ev::PointerEvent, stage_ref: Option<NodeRef<html::Div>>) {
        if !event.is_primary() || event.button() != 0 {
            return;
        }
        let Some(tile) = self.tile_ref.try_get_untracked().flatten() else {
            return;
        };
        self.recover_stale_drag();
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
        let started = self
            .state
            .try_update_value(|state| {
                if state.active_pointer_id().is_some() {
                    return false;
                }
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
        if started {
            let _ = self.suppress_click.try_set_value(false);
            self.raise_if_slotted();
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
                self.apply_position(x, y);
            }
            PipDragAction::Move { x, y } => {
                event.prevent_default();
                self.apply_position(x, y);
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

#[derive(Clone, Copy)]
enum PipResizeTarget {
    Standalone {
        x: RwSignal<u8>,
        y: RwSignal<u8>,
        w_step: RwSignal<u8>,
    },
    CompositorSlot {
        compositor: RwSignal<CallCompositorState>,
        slot: usize,
    },
}

/// Reusable strict-CSP corner resize binding synced to `data-pip-w`, `data-pip-x`, and `data-pip-y`.
#[derive(Clone, Copy)]
struct PipResizeBinding {
    tile_ref: NodeRef<html::Div>,
    handle_refs: [NodeRef<html::Span>; 4],
    target: PipResizeTarget,
    resizing: RwSignal<bool>,
    state: StoredValue<PipResizeState>,
    suppress_click: StoredValue<bool>,
    shared_drags: Option<RwSignal<u8>>,
}

impl PipResizeBinding {
    fn new_standalone(
        tile_ref: NodeRef<html::Div>,
        x: RwSignal<u8>,
        y: RwSignal<u8>,
        w_step: RwSignal<u8>,
        shared_drags: Option<RwSignal<u8>>,
    ) -> Self {
        Self {
            tile_ref,
            handle_refs: [
                NodeRef::new(),
                NodeRef::new(),
                NodeRef::new(),
                NodeRef::new(),
            ],
            target: PipResizeTarget::Standalone { x, y, w_step },
            resizing: RwSignal::new(false),
            state: StoredValue::new(PipResizeState::Idle),
            suppress_click: StoredValue::new(false),
            shared_drags,
        }
    }

    fn for_slot(
        tile_ref: NodeRef<html::Div>,
        compositor: RwSignal<CallCompositorState>,
        slot: usize,
        shared_drags: Option<RwSignal<u8>>,
    ) -> Self {
        Self {
            tile_ref,
            handle_refs: [
                NodeRef::new(),
                NodeRef::new(),
                NodeRef::new(),
                NodeRef::new(),
            ],
            target: PipResizeTarget::CompositorSlot { compositor, slot },
            resizing: RwSignal::new(false),
            state: StoredValue::new(PipResizeState::Idle),
            suppress_click: StoredValue::new(false),
            shared_drags,
        }
    }

    fn handle_ref(self, corner: PipResizeCorner) -> NodeRef<html::Span> {
        self.handle_refs[corner.index()]
    }

    fn release_handle_capture(self, corner: PipResizeCorner, pointer_id: i32) {
        if let Some(handle) = self.handle_ref(corner).try_get_untracked().flatten()
            && handle.has_pointer_capture(pointer_id)
        {
            let _ = handle.release_pointer_capture(pointer_id);
        }
    }

    fn set_resizing(self, active: bool) {
        let prev = self.resizing.try_get_untracked().unwrap_or(false);
        if prev == active {
            return;
        }
        let _ = self.resizing.try_set(active);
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

    fn cancel_active_resize(self) {
        let active = self
            .state
            .try_update_value(|state| {
                let info = state.active_corner_and_pointer();
                state.reset();
                info
            })
            .flatten();
        if let Some((corner, pid)) = active {
            self.release_handle_capture(corner, pid);
        }
        self.set_resizing(false);
        let _ = self.suppress_click.try_set_value(false);
    }

    fn recover_stale_resize(self) {
        let Some((old_corner, old_pid)) = self
            .state
            .try_with_value(|state| state.active_corner_and_pointer())
            .flatten()
        else {
            return;
        };
        let still_captured = self
            .handle_ref(old_corner)
            .try_get_untracked()
            .flatten()
            .is_some_and(|handle| handle.has_pointer_capture(old_pid));
        if !still_captured {
            let _ = self.state.try_update_value(PipResizeState::reset);
            self.set_resizing(false);
        }
    }

    fn raise_if_slotted(self) {
        if let PipResizeTarget::CompositorSlot { compositor, slot } = self.target {
            let needs_raise = compositor
                .try_with_untracked(|c| c.previews[slot].z_rank != PREVIEW_WINDOW_COUNT as u8)
                .unwrap_or(false);
            if needs_raise {
                let _ = compositor.try_update(|c| c.raise_preview(slot));
            }
        }
    }

    fn apply_resize(self, next_w: u8, next_x: u8, next_y: u8) {
        let clamped_w = next_w.min(PIP_W_STEPS);
        let clamped_x = next_x.min(PIP_GRID_STEPS);
        let clamped_y = next_y.min(PIP_GRID_STEPS);
        match self.target {
            PipResizeTarget::Standalone { x, y, w_step } => {
                let _ = w_step.try_set(clamped_w);
                let _ = x.try_set(clamped_x);
                let _ = y.try_set(clamped_y);
            }
            PipResizeTarget::CompositorSlot { compositor, slot } => {
                let changed = compositor
                    .try_with_untracked(|c| {
                        let p = c.previews[slot];
                        p.w_step != clamped_w
                            || p.x != clamped_x
                            || p.y != clamped_y
                            || p.z_rank != PREVIEW_WINDOW_COUNT as u8
                    })
                    .unwrap_or(false);
                if changed {
                    let _ = compositor
                        .try_update(|c| c.resize_preview(slot, clamped_w, clamped_x, clamped_y));
                }
            }
        }
    }

    fn handle_pointerdown(
        self,
        corner: PipResizeCorner,
        event: ev::PointerEvent,
        stage_ref: Option<NodeRef<html::Div>>,
    ) {
        event.stop_propagation();
        if !event.is_primary() || event.button() != 0 {
            return;
        }
        let Some(tile) = self.tile_ref.try_get_untracked().flatten() else {
            return;
        };
        let Some(handle) = self.handle_ref(corner).try_get_untracked().flatten() else {
            return;
        };
        self.recover_stale_resize();
        let (tile_rect, stage_box, is_mini) = match stage_ref {
            Some(stage_node) => {
                let Some(stage) = stage_node.try_get_untracked().flatten() else {
                    return;
                };
                let (tr, sb) = stage_pip_rect(&stage, &tile);
                (tr, sb, false)
            }
            None => {
                let (tr, sb) = viewport_pip_rect(&tile);
                (tr, sb, true)
            }
        };
        let (min_w, max_w) = read_computed_pip_width_range(&tile, is_mini);
        let pointer_id = event.pointer_id();
        let started = self
            .state
            .try_update_value(|state| {
                state.on_pointerdown(
                    corner,
                    pointer_id,
                    event.is_primary(),
                    event.button(),
                    f64::from(event.client_x()),
                    f64::from(event.client_y()),
                    tile_rect.left(),
                    tile_rect.top(),
                    tile_rect.width(),
                    tile_rect.height(),
                    stage_box,
                    min_w,
                    max_w,
                )
            })
            .unwrap_or(false);
        if started {
            if handle.set_pointer_capture(pointer_id).is_ok() {
                event.prevent_default();
                let _ = self.suppress_click.try_set_value(false);
                self.raise_if_slotted();
                self.set_resizing(true);
            } else {
                let _ = self.state.try_update_value(PipResizeState::reset);
                self.set_resizing(false);
            }
        }
    }

    fn handle_pointermove(self, event: ev::PointerEvent) {
        event.stop_propagation();
        let pointer_id = event.pointer_id();
        let buttons = event.buttons();
        let (action, active_corner) = self
            .state
            .try_update_value(|state| {
                let active_corner = state
                    .active_corner_and_pointer()
                    .and_then(|(c, pid)| (pid == pointer_id).then_some(c));
                let action = state.on_pointermove(
                    pointer_id,
                    buttons,
                    f64::from(event.client_x()),
                    f64::from(event.client_y()),
                );
                (action, active_corner)
            })
            .unwrap_or((PipResizeAction::None, None));
        match action {
            PipResizeAction::Resize { w_step, x, y } => {
                event.prevent_default();
                let _ = self.suppress_click.try_set_value(true);
                self.apply_resize(w_step, x, y);
            }
            PipResizeAction::EndResize => {
                let _ = self.suppress_click.try_set_value(true);
                self.set_resizing(false);
                if let Some(corner) = active_corner {
                    self.release_handle_capture(corner, pointer_id);
                }
            }
            PipResizeAction::None => {}
        }
    }

    fn handle_pointerup(self, event: ev::PointerEvent) {
        event.stop_propagation();
        let pointer_id = event.pointer_id();
        let (action, active_corner) = self
            .state
            .try_update_value(|state| {
                let active_corner = state
                    .active_corner_and_pointer()
                    .and_then(|(c, pid)| (pid == pointer_id).then_some(c));
                let action = state.on_pointerup(pointer_id);
                (action, active_corner)
            })
            .unwrap_or((PipResizeAction::None, None));
        if action == PipResizeAction::EndResize {
            let _ = self.suppress_click.try_set_value(true);
            self.set_resizing(false);
            if let Some(corner) = active_corner {
                self.release_handle_capture(corner, pointer_id);
            }
        }
    }

    fn handle_pointercancel(self, event: ev::PointerEvent) {
        event.stop_propagation();
        let pointer_id = event.pointer_id();
        let (action, active_corner) = self
            .state
            .try_update_value(|state| {
                let active_corner = state
                    .active_corner_and_pointer()
                    .and_then(|(c, pid)| (pid == pointer_id).then_some(c));
                let action = state.on_pointercancel(pointer_id);
                (action, active_corner)
            })
            .unwrap_or((PipResizeAction::None, None));
        if action == PipResizeAction::EndResize {
            let _ = self.suppress_click.try_set_value(true);
            self.set_resizing(false);
            if let Some(corner) = active_corner {
                self.release_handle_capture(corner, pointer_id);
            }
        }
    }

    /// Consume click suppression after a completed resize (`true` = was a resize, skip click action).
    fn consume_suppressed_click(&self) -> bool {
        let was_resize = self.suppress_click.try_get_value().unwrap_or(false);
        let _ = self.suppress_click.try_set_value(false);
        was_resize
    }

    fn clear_suppressed_click(self) {
        let _ = self.suppress_click.try_set_value(false);
    }
}

fn render_resize_handles(
    resize: PipResizeBinding,
    stage_ref: Option<NodeRef<html::Div>>,
    slot_suffix: Option<usize>,
) -> impl IntoView {
    PipResizeCorner::ALL
        .into_iter()
        .map(move |corner| {
            let suffix = corner.suffix();
            let testid = match slot_suffix {
                Some(slot) => format!("call-preview-resize-{suffix}-{slot}"),
                None => format!("call-mini-pip-resize-{suffix}"),
            };
            view! {
                <span
                    class=format!("call-pip-resize call-pip-resize-{suffix}")
                    node_ref=resize.handle_ref(corner)
                    data-testid=testid
                    aria-hidden="true"
                    title="Drag corner to resize"
                    on:pointerdown=move |ev: ev::PointerEvent| {
                        resize.handle_pointerdown(corner, ev, stage_ref);
                    }
                    on:pointermove=move |ev: ev::PointerEvent| {
                        resize.handle_pointermove(ev);
                    }
                    on:pointerup=move |ev: ev::PointerEvent| {
                        resize.handle_pointerup(ev);
                    }
                    on:pointercancel=move |ev: ev::PointerEvent| {
                        resize.handle_pointercancel(ev);
                    }
                    on:lostpointercapture=move |ev: ev::PointerEvent| {
                        resize.handle_pointercancel(ev);
                    }
                    on:click=move |ev: ev::MouseEvent| {
                        ev.stop_propagation();
                        let _ = resize.consume_suppressed_click();
                    }
                ></span>
            }
        })
        .collect_view()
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
        let mini_source = resolve_minimized_video_source(
            has_remote_video,
            remote_video_enabled,
            has_remote_screen,
            remote_screen_sharing,
        );
        let rem_cam_el =
            (mini_source == Some(CallVideoSource::RemoteCamera)).then_some("call-mini-video");
        let rem_scr_el =
            (mini_source == Some(CallVideoSource::RemoteScreen)).then_some("call-mini-video");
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
    let mini_pip_ref = NodeRef::<html::Div>::new();
    let mini_pip_x = RwSignal::new(PIP_GRID_STEPS);
    let mini_pip_y = RwSignal::new(PIP_GRID_STEPS);
    let mini_pip_w = RwSignal::new(DEFAULT_PIP_W_STEP);
    let mini_pip = PipDragBinding::new_standalone(mini_pip_ref, mini_pip_x, mini_pip_y, None);
    let mini_pip_resize =
        PipResizeBinding::new_standalone(mini_pip_ref, mini_pip_x, mini_pip_y, mini_pip_w, None);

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
    let mini_video_source = move || {
        ui.call.with(|c| {
            c.as_ref().and_then(|c| {
                resolve_minimized_video_source(
                    c.has_remote_video,
                    c.remote_video_enabled,
                    c.has_remote_screen,
                    c.remote_screen_sharing,
                )
            })
        })
    };
    let show_mini_video = move || mini_video_source().is_some();

    Effect::new(move || {
        if !show_mini_video() {
            mini_pip.cancel_active_drag();
            mini_pip_resize.cancel_active_resize();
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
            class:resizing=move || mini_pip_resize.resizing.get()
            node_ref=mini_pip.tile_ref
            data-pip-x=move || mini_pip.pos_x().to_string()
            data-pip-y=move || mini_pip.pos_y().to_string()
            data-pip-w=move || mini_pip_w.get().to_string()
            hidden=move || !show_mini_video()
            data-testid="call-mini-pip"
            title="Click to expand · Drag to move · Drag corners to resize"
            on:pointerdown=move |ev: ev::PointerEvent| {
                if ev.is_primary() && ev.button() == 0 {
                    mini_pip_resize.recover_stale_resize();
                    mini_pip_resize.clear_suppressed_click();
                }
                mini_pip.handle_pointerdown(ev, None);
            }
            on:pointermove=move |ev: ev::PointerEvent| mini_pip.handle_pointermove(ev)
            on:pointerup=move |ev: ev::PointerEvent| mini_pip.handle_pointerup(ev)
            on:pointercancel=move |ev: ev::PointerEvent| mini_pip.handle_pointercancel(ev)
            on:lostpointercapture=move |ev: ev::PointerEvent| mini_pip.handle_pointercancel(ev)
            on:click=move |_| {
                let drag_suppressed = mini_pip.consume_suppressed_click();
                let resize_suppressed = mini_pip_resize.consume_suppressed_click();
                if !drag_suppressed && !resize_suppressed {
                    engine().set_call_minimized(false);
                }
            }
        >
            <video
                id="call-mini-video"
                class="call-mini-video"
                class:screen-share=move || mini_video_source() == Some(CallVideoSource::RemoteScreen)
                autoplay
                playsinline
                webkit-playsinline=""
                muted
            ></video>
            {render_resize_handles(mini_pip_resize, None, None)}
            <div class="call-pip-controls">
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

/// Unified persistent floating preview window tile used identically for all 3 preview slots.
/// Position (`x`, `y`), width (`w_step`), `hidden`, and `z_rank` belong to the window slot itself
/// while media content swaps cleanly with the main stage.
#[component]
fn PreviewWindowTile<F>(
    window_slot: usize,
    compositor: RwSignal<CallCompositorState>,
    avail: Memo<AvailableVideoSources>,
    drag: PipDragBinding,
    resize: PipResizeBinding,
    stage_ref: NodeRef<html::Div>,
    on_activity: F,
) -> impl IntoView
where
    F: Fn() + Copy + 'static,
{
    let slot = window_slot;
    let ui = ui();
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
    let audio_muted = move || ui.call.with(|c| c.as_ref().is_some_and(|c| c.audio_muted));
    let remote_audio_muted = move || {
        ui.call
            .with(|c| c.as_ref().is_some_and(|c| c.remote_audio_muted))
    };
    let screen_audio_sharing = move || {
        ui.call
            .with(|c| c.as_ref().is_some_and(|c| c.screen_audio_sharing))
    };
    let peer_label = move || {
        ui.call
            .with(|c| c.as_ref().map(|c| c.peer_label.clone()).unwrap_or_default())
    };

    let source_label = move || {
        compositor.with(|c| {
            c.previews[slot]
                .source
                .map(|src| src.display_label(&peer_label(), screen_audio_sharing()))
                .unwrap_or_default()
        })
    };

    let swap_hit_ref = NodeRef::<html::Div>::new();
    let do_swap = move || {
        let cur_avail = avail.get_untracked();
        compositor.update(|state| {
            state.swap_with_main(slot);
            state.reconcile(cur_avail);
        });
        on_activity();
    };

    view! {
        <div
            class="call-stage-pip call-preview-window call-pip-draggable"
            class:is-screen=move || {
                compositor.with(|c| {
                    c.previews[slot]
                        .source
                        .is_some_and(CallVideoSource::is_screen)
                })
            }
            class:speaking=move || {
                compositor.with(|c| match c.previews[slot].source {
                    Some(CallVideoSource::LocalCamera) => local_speaking(),
                    Some(CallVideoSource::RemoteCamera) => remote_speaking(),
                    _ => false,
                })
            }
            class:dragging=move || drag.dragging.get()
            class:resizing=move || resize.resizing.get()
            node_ref=drag.tile_ref
            role="group"
            aria-label=move || {
                let label = source_label();
                if label.is_empty() {
                    "Preview video".to_string()
                } else {
                    format!("{label} preview")
                }
            }
            data-testid=format!("call-preview-{slot}")
            data-preview-slot=slot.to_string()
            data-video-source=move || {
                compositor.with(|c| {
                    c.previews[slot]
                        .source
                        .map(CallVideoSource::as_attr)
                        .unwrap_or("")
                })
            }
            data-pip-x=move || compositor.with(|c| c.previews[slot].x.to_string())
            data-pip-y=move || compositor.with(|c| c.previews[slot].y.to_string())
            data-pip-w=move || compositor.with(|c| c.previews[slot].w_step.to_string())
            data-pip-z=move || compositor.with(|c| c.previews[slot].z_rank.to_string())
            hidden=move || compositor.with(|c| !c.previews[slot].is_visible())
            on:pointerdown=move |ev: ev::PointerEvent| {
                if ev.is_primary() && ev.button() == 0 {
                    resize.recover_stale_resize();
                    resize.clear_suppressed_click();
                }
                drag.handle_pointerdown(ev, Some(stage_ref));
            }
            on:pointermove=move |ev: ev::PointerEvent| {
                drag.handle_pointermove(ev);
            }
            on:pointerup=move |ev: ev::PointerEvent| {
                drag.handle_pointerup(ev);
            }
            on:pointercancel=move |ev: ev::PointerEvent| {
                drag.handle_pointercancel(ev);
            }
            on:lostpointercapture=move |ev: ev::PointerEvent| {
                drag.handle_pointercancel(ev);
            }
            on:click=move |ev: ev::MouseEvent| {
                ev.stop_propagation();
                if ev.detail() > 0
                    && let Some(hit) = swap_hit_ref.try_get_untracked().flatten()
                {
                    let _ = hit.blur();
                }
                let drag_suppressed = drag.consume_suppressed_click();
                let resize_suppressed = resize.consume_suppressed_click();
                if !drag_suppressed && !resize_suppressed {
                    do_swap();
                }
            }
        >
            <video
                id=PREVIEW_VIDEO_ELEMENT_IDS[slot]
                data-testid=PREVIEW_VIDEO_ELEMENT_IDS[slot]
                class="call-pip-video"
                class:mirrored=move || {
                    should_mirror_source(
                        compositor.with(|c| c.previews[slot].source),
                        local_video_mirrored(),
                    )
                }
                class:screen-share=move || {
                    compositor.with(|c| {
                        c.previews[slot]
                            .source
                            .is_some_and(CallVideoSource::is_screen)
                    })
                }
                autoplay
                playsinline
                webkit-playsinline=""
                disablepictureinpicture=""
                muted
            ></video>
            <div
                class="call-pip-swap-hit"
                node_ref=swap_hit_ref
                data-testid=format!("call-preview-swap-hit-{slot}")
                role="button"
                tabindex="0"
                aria-label=move || {
                    let label = source_label();
                    if label.is_empty() {
                        "Swap preview with main view".to_string()
                    } else {
                        format!("Swap {label} with main view")
                    }
                }
                aria-keyshortcuts="Enter"
                title="Click to swap to main stage · Drag to move · Drag corners to resize"
                on:keydown=move |ev: ev::KeyboardEvent| {
                    if ev.key() == "Enter"
                        && !ev.repeat()
                        && !ev.ctrl_key()
                        && !ev.meta_key()
                        && !ev.alt_key()
                    {
                        ev.prevent_default();
                        ev.stop_propagation();
                        do_swap();
                    }
                }
            ></div>
            {render_resize_handles(resize, Some(stage_ref), Some(slot))}
            <div class="call-pip-controls">
                <button
                    type="button"
                    class="call-pip-btn call-pip-hide-btn"
                    data-testid=format!("call-preview-hide-btn-{slot}")
                    aria-label="Hide preview"
                    title="Hide preview"
                    on:pointerdown=move |ev: ev::PointerEvent| ev.stop_propagation()
                    on:click=move |ev: ev::MouseEvent| {
                        ev.stop_propagation();
                        blur_clicked_button(&ev);
                        compositor.update(|c| c.set_preview_hidden(slot, true));
                        on_activity();
                    }
                >
                    {icon(Icon::EyeOff)}
                </button>
            </div>
            <div class="call-local-pip-tag">
                <Show when=move || {
                    compositor.with(|c| match c.previews[slot].source {
                        Some(src) if src.is_local() => audio_muted(),
                        Some(_) => remote_audio_muted(),
                        None => false,
                    })
                }>
                    {icon(Icon::MicOff)}
                </Show>
                <span>{source_label}</span>
            </div>
        </div>
    }
}

/// Full-viewport non-modal active call overlay (`z-index: 80`), visible whenever a call is active
/// and not minimized.
///
/// Owns the per-call [`CallCompositorState`] so custom preview positions, sizes, hidden flags, and
/// swapped main stage persist across minimize -> expand cycles within the same call, resetting
/// only when `ui.call` transitions to a different `call_id` or `None` (call ended / vault locked).
#[component]
pub(super) fn ActiveCallOverlay() -> impl IntoView {
    let ui = ui();
    let compositor = RwSignal::new(CallCompositorState::default());
    let compositor_call_id = StoredValue::new(None::<String>);

    let call_media_key = Memo::new(move |_| {
        if ui.phase.get() != Phase::Unlocked {
            return None;
        }
        ui.call.with(|c| {
            c.as_ref().map(|c| {
                (
                    c.call_id_hex.clone(),
                    AvailableVideoSources::from_call_flags(
                        c.has_remote_video,
                        c.remote_video_enabled,
                        c.has_remote_screen,
                        c.remote_screen_sharing,
                        c.video_enabled,
                        c.screen_sharing,
                    ),
                )
            })
        })
    });

    // Reset compositor state ONLY when `ui.call` transitions to a different `call_id` or `None`,
    // and reconcile active streams whenever media availability changes — including while minimized
    // — so expanding back preserves every user layout adjustment within the same call.
    Effect::new(move || {
        let current = call_media_key.get();
        let cur_id = current.as_ref().map(|(id, _)| id.as_str());
        let cur_avail = current
            .as_ref()
            .map_or_else(AvailableVideoSources::default, |(_, avail)| *avail);
        let mut next_state = compositor.get_untracked();
        let changed = compositor_call_id
            .try_update_value(|tracked| {
                sync_call_compositor_state(&mut next_state, tracked, cur_id, cur_avail)
            })
            .unwrap_or(false);
        if changed {
            compositor.set(next_state);
        }
    });

    let is_expanded = move || {
        ui.phase.get() == Phase::Unlocked
            && ui
                .call
                .with(|call| call.as_ref().is_some_and(|c| !c.minimized))
    };

    view! {
        <Show when=is_expanded>
            <ActiveCallOverlayBody
                compositor=compositor
                compositor_call_id=compositor_call_id
                call_media_key=call_media_key
            />
        </Show>
    }
}

#[component]
fn ActiveCallOverlayBody(
    compositor: RwSignal<CallCompositorState>,
    compositor_call_id: StoredValue<Option<String>>,
    call_media_key: Memo<Option<(String, AvailableVideoSources)>>,
) -> impl IntoView {
    let ui = ui();
    let overlay_ref = NodeRef::<html::Section>::new();
    let stage_ref = NodeRef::<html::Div>::new();
    let stats_open = RwSignal::new(false);
    let devices_open = RwSignal::new(false);
    let open_picker = RwSignal::new(None::<MediaDeviceKind>);
    let is_fullscreen = RwSignal::new(false);
    let rekey_busy = RwSignal::new(false);
    let video_busy = RwSignal::new(false);
    let flip_busy = RwSignal::new(false);
    let share_busy = RwSignal::new(false);
    let hangup_busy = RwSignal::new(false);
    let device_busy = RwSignal::new(false);
    let pip_busy = RwSignal::new(false);
    let video_fit_override = RwSignal::new(None::<bool>);
    let chrome_hidden = RwSignal::new(false);
    let ptt_active = RwSignal::new(false);
    let active_drags = RwSignal::new(0u8);
    let is_dragging = move || active_drags.get() > 0;

    // Synchronize the call-scoped compositor immediately on mount before rendering the stage DOM
    // (`<Show>` mounts children before user `Effect`s run): preserves committed layout across
    // minimize -> expand within the same call, and reconciles immediately for a brand-new call.
    let initial_media = call_media_key.get_untracked();
    let initial_id = initial_media.as_ref().map(|(id, _)| id.as_str());
    let initial_avail = initial_media
        .as_ref()
        .map_or_else(AvailableVideoSources::default, |(_, avail)| *avail);
    compositor.update_untracked(|state| {
        compositor_call_id.update_value(|tracked| {
            let _ = sync_call_compositor_state(state, tracked, initial_id, initial_avail);
        });
    });

    let preview_tile_refs = [
        NodeRef::<html::Div>::new(),
        NodeRef::<html::Div>::new(),
        NodeRef::<html::Div>::new(),
    ];
    let preview_drags = [
        PipDragBinding::for_slot(preview_tile_refs[0], compositor, 0, Some(active_drags)),
        PipDragBinding::for_slot(preview_tile_refs[1], compositor, 1, Some(active_drags)),
        PipDragBinding::for_slot(preview_tile_refs[2], compositor, 2, Some(active_drags)),
    ];
    let preview_resizes = [
        PipResizeBinding::for_slot(preview_tile_refs[0], compositor, 0, Some(active_drags)),
        PipResizeBinding::for_slot(preview_tile_refs[1], compositor, 1, Some(active_drags)),
        PipResizeBinding::for_slot(preview_tile_refs[2], compositor, 2, Some(active_drags)),
    ];

    let alive = StoredValue::new(true);
    let attach_gen = StoredValue::new(0u64);
    let chrome_timer = StoredValue::new_local(None::<Timeout>);
    let last_chrome_reset_ms = StoredValue::new(0u64);
    let chrome_revealed_on_pointerdown = StoredValue::new(false);

    let camera_busy = move || is_camera_busy(video_busy.get(), flip_busy.get(), device_busy.get());
    let fullscreen_supported = StoredValue::new(document_fullscreen_enabled(&document()));
    let touch_device = StoredValue::new(is_touch_device());

    let avail_memo = Memo::new(move |_| {
        call_media_key.with(|k| {
            k.as_ref()
                .map_or_else(AvailableVideoSources::default, |(_, avail)| *avail)
        })
    });

    // Reset overlay-local ephemeral UI state when a different call takes over while expanded
    // (compositor state itself is owned and reconciled by `ActiveCallOverlay`).
    Effect::new(move |prev_id: Option<Option<String>>| {
        let cur_id = call_media_key.with(|k| k.as_ref().map(|(id, _)| id.clone()));
        if prev_id.as_ref().is_some_and(|prev| *prev != cur_id) {
            stats_open.set(false);
            devices_open.set(false);
            open_picker.set(None);
            video_fit_override.set(None);
            chrome_hidden.set(false);
            for drag in preview_drags {
                drag.cancel_active_drag();
            }
            for resize in preview_resizes {
                resize.cancel_active_resize();
            }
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
    let screen_share_starting = move || {
        ui.call
            .with(|c| c.as_ref().is_some_and(|c| c.screen_share_starting))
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
    let pip_active = move || ui.call.with(|c| c.as_ref().is_some_and(|c| c.pip_active));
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

    let show_main_video = move || compositor.with(|c| c.main.is_some());
    let main_fit_contain =
        move || resolve_video_fit_contain(compositor.with(|c| c.main), video_fit_override.get());
    let has_any_local_video = move || video_enabled() || screen_sharing();
    let has_hidden_previews =
        move || compositor.with(|c| c.previews.iter().any(|p| p.source.is_some() && p.hidden));

    // Memoized on `(call_id, StreamElementIds)` so dragging, resizing, or z-reordering preview
    // windows never churns DOM `<video>` stream attachments.
    let stream_attach_key = Memo::new(move |_| {
        let call_id = call_media_key.with(|k| k.as_ref().map(|(id, _)| id.clone()))?;
        let ids = compositor.with(CallCompositorState::stream_element_ids);
        Some((call_id, ids))
    });

    // Expanded multi-stream attachment: binds all four independent video streams + remote audio
    // without 1-second timer/stats churn.
    Effect::new(move || {
        let current = stream_attach_key.get();
        let req_gen = attach_gen.with_value(|g| g.wrapping_add(1).max(1));
        attach_gen.set_value(req_gen);
        let Some((_call_id, ids)) = current else {
            return;
        };
        let attach = move || {
            let _ = engine().attach_call_streams(
                ids.remote_camera,
                ids.remote_screen,
                ids.local_camera,
                ids.local_screen,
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

    // Clear any active preview drag immediately when its window becomes hidden or vacated so
    // `active_drags` never permanently disables chrome auto-hide or leaves a tile stuck on hover.
    Effect::new(move || {
        let visible = compositor.with(|c| {
            [
                c.previews[0].is_visible(),
                c.previews[1].is_visible(),
                c.previews[2].is_visible(),
            ]
        });
        for (slot, is_visible) in visible.into_iter().enumerate() {
            if !is_visible {
                preview_drags[slot].cancel_active_drag();
                preview_resizes[slot].cancel_active_resize();
            }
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
        let (target_tag, target_editable, target_is_mute_button) =
            event_target_shortcut_info(&event);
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
            target_is_mute_button,
            audio_muted_or_ptt,
        ) {
            return;
        }
        // Keep single-letter call shortcuts from firing while navigating an expanded device list.
        if open_picker.get_untracked().is_some() && key != "Escape" {
            return;
        }
        reset_chrome_timer(true);
        let Some(action) = map_call_shortcut_key(&key, event.repeat()) else {
            return;
        };
        match action {
            CallShortcutAction::CloseDrawer => {
                let cur_stats = stats_open.get_untracked();
                let cur_devices = devices_open.get_untracked();
                let cur_picker = open_picker.get_untracked();
                let (next_stats, next_devices, next_picker) =
                    next_escape_panel_state(cur_stats, cur_devices, cur_picker);
                if (next_stats, next_devices, next_picker) != (cur_stats, cur_devices, cur_picker) {
                    event.prevent_default();
                    stats_open.set(next_stats);
                    devices_open.set(next_devices);
                    open_picker.set(next_picker);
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
                    if cur_video {
                        act(async move { engine().toggle_call_video().await.map(|_| ()) });
                    } else {
                        act_while(video_busy, async move {
                            engine().toggle_call_video().await.map(|_| ())
                        });
                    }
                }
            }
            CallShortcutAction::ToggleScreenShare => {
                let (cur_phase, cur_sharing_or_starting, cur_media_ready, cur_supported) =
                    ui.call.with_untracked(|c| {
                        c.as_ref()
                            .map_or((CallPhase::Ended, false, false, false), |c| {
                                (
                                    c.phase,
                                    c.screen_sharing || c.screen_share_starting,
                                    c.media_ready,
                                    c.screen_share_supported,
                                )
                            })
                    });
                if cur_supported
                    && !is_screen_share_disabled(
                        cur_phase,
                        cur_sharing_or_starting,
                        cur_media_ready,
                        share_busy.get_untracked(),
                    )
                {
                    event.prevent_default();
                    if cur_sharing_or_starting {
                        act(async move { engine().toggle_screen_share().await.map(|_| ()) });
                    } else {
                        act_while(share_busy, async move {
                            engine().toggle_screen_share().await.map(|_| ())
                        });
                    }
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
        for drag in preview_drags {
            drag.cancel_active_drag();
        }
        for resize in preview_resizes {
            resize.cancel_active_resize();
        }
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

    // Memoized so 1-second timer/stats updates never remount open device pickers.
    let devices_memo = Memo::new(move |_| {
        ui.call
            .with(|c| c.as_ref().map(|c| c.devices.clone()).unwrap_or_default())
    });
    Effect::new(move |_| {
        let all_devices = devices_memo.get();
        let can_pick_speaker = can_set_audio_output.get();
        if let Some(kind) = open_picker.get_untracked() {
            let count = devices_of_kind(&all_devices, kind).len();
            let valid = match kind {
                MediaDeviceKind::AudioOutput => should_show_speaker_picker(can_pick_speaker, count),
                MediaDeviceKind::AudioInput | MediaDeviceKind::VideoInput => count > 0,
            };
            if !valid {
                open_picker.set(None);
            }
        }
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
            open_picker.set(None);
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
        open_picker.set(None);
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
                            open_picker.set(None);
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
                                    compositor.with_untracked(|c| c.main),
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
                            class:active=pip_active
                            data-testid="call-browser-pip-btn"
                            aria-pressed=move || pip_active().to_string()
                            aria-label=move || browser_pip_label(pip_active())
                            title=move || browser_pip_label(pip_active())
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
                        should_mirror_source(compositor.with(|c| c.main), local_video_mirrored())
                    }
                    data-video-source=move || {
                        compositor.with(|c| c.main.map(CallVideoSource::as_attr).unwrap_or(""))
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

                <Show when=move || compositor.with(|c| c.is_customized(avail_memo.get()))>
                    <button
                        type="button"
                        class="call-reset-focus-btn call-reset-layout-btn"
                        data-testid="call-reset-layout-btn"
                        aria-label="Reset call layout"
                        title="Reset positions, sizes, visibility, and focus"
                        on:click=move |ev: ev::MouseEvent| {
                            ev.stop_propagation();
                            blur_clicked_button(&ev);
                            for drag in preview_drags {
                                drag.cancel_active_drag();
                            }
                            for resize in preview_resizes {
                                resize.cancel_active_resize();
                            }
                            let avail = avail_memo.get_untracked();
                            compositor.update(|c| c.reset_all(avail));
                            reset_chrome_timer(true);
                        }
                    >
                        {icon(Icon::Swap)}
                        <span>"Reset layout"</span>
                    </button>
                </Show>

                {(0..PREVIEW_WINDOW_COUNT)
                    .map(|window_slot| {
                        view! {
                            <PreviewWindowTile
                                window_slot=window_slot
                                compositor=compositor
                                avail=avail_memo
                                drag=preview_drags[window_slot]
                                resize=preview_resizes[window_slot]
                                stage_ref=stage_ref
                                on_activity=move || reset_chrome_timer(true)
                            />
                        }
                    })
                    .collect_view()}

                <Show when=has_hidden_previews>
                    <div class="call-hidden-pips-bar" data-testid="call-hidden-pips-bar">
                        {(0..PREVIEW_WINDOW_COUNT)
                            .map(|slot| {
                                let is_hidden_occupied = move || {
                                    compositor.with(|c| {
                                        let p = c.previews[slot];
                                        p.source.is_some() && p.hidden
                                    })
                                };
                                let restore_label = move || {
                                    compositor.with(|c| {
                                        c.previews[slot]
                                            .source
                                            .map(|src| {
                                                format!(
                                                    "Show {}",
                                                    src.display_label(
                                                        &peer_label(),
                                                        screen_audio_sharing(),
                                                    )
                                                )
                                            })
                                            .unwrap_or_default()
                                    })
                                };
                                view! {
                                    <Show when=is_hidden_occupied>
                                        <button
                                            type="button"
                                            class="call-pip-show-btn"
                                            data-testid=format!("call-preview-show-btn-{slot}")
                                            aria-label=restore_label
                                            title=restore_label
                                            on:click=move |ev: ev::MouseEvent| {
                                                ev.stop_propagation();
                                                blur_clicked_button(&ev);
                                                compositor.update(|c| {
                                                    c.set_preview_hidden(slot, false);
                                                });
                                                reset_chrome_timer(true);
                                            }
                                        >
                                            {icon(Icon::Eye)}
                                            <span>{restore_label}</span>
                                        </button>
                                    </Show>
                                }
                            })
                            .collect_view()}
                    </div>
                </Show>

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
                        on:click=move |ev: ev::MouseEvent| {
                            ev.stop_propagation();
                            open_picker.set(None);
                        }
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
                                on:click=move |_| {
                                    devices_open.set(false);
                                    open_picker.set(None);
                                }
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
                                        render_device_picker(
                                            MediaDeviceKind::AudioInput,
                                            "Microphone",
                                            Icon::Mic,
                                            "call-select-mic",
                                            "call-select-mic-menu",
                                            "call-device-listbox-mic",
                                            "call-device-label-mic",
                                            mics,
                                            sel_mic,
                                            move || {
                                                is_device_picker_disabled(
                                                    media_ready(),
                                                    device_busy.get(),
                                                )
                                            },
                                            open_picker,
                                            move |id| {
                                                act_while(device_busy, async move {
                                                    engine().switch_call_audio_input(id).await
                                                });
                                            },
                                        )
                                    })}
                                    {(!cams.is_empty()).then(|| {
                                        render_device_picker(
                                            MediaDeviceKind::VideoInput,
                                            "Camera",
                                            Icon::Video,
                                            "call-select-cam",
                                            "call-select-cam-menu",
                                            "call-device-listbox-cam",
                                            "call-device-label-cam",
                                            cams,
                                            sel_cam,
                                            move || {
                                                is_device_picker_disabled(
                                                    media_ready(),
                                                    camera_busy(),
                                                )
                                            },
                                            open_picker,
                                            move |id| {
                                                act_while(device_busy, async move {
                                                    engine().switch_call_video_input(id).await
                                                });
                                            },
                                        )
                                    })}
                                    {should_show_speaker_picker(can_pick_speaker, speakers.len())
                                        .then(|| {
                                            render_device_picker(
                                                MediaDeviceKind::AudioOutput,
                                                "Speaker",
                                                Icon::Speaker,
                                                "call-select-speaker",
                                                "call-select-speaker-menu",
                                                "call-device-listbox-speaker",
                                                "call-device-label-speaker",
                                                speakers,
                                                sel_spk,
                                                move || {
                                                    is_device_picker_disabled(
                                                        media_ready(),
                                                        device_busy.get(),
                                                    )
                                                },
                                                open_picker,
                                                move |id| {
                                                    act_while(device_busy, async move {
                                                        engine().switch_call_audio_output(id).await
                                                    });
                                                },
                                            )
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
                            if video_enabled() {
                                act(async move { engine().toggle_call_video().await.map(|_| ()) });
                            } else {
                                act_while(video_busy, async move {
                                    engine().toggle_call_video().await.map(|_| ())
                                });
                            }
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
                                is_screen_share_disabled(
                                    phase(),
                                    screen_sharing() || screen_share_starting(),
                                    media_ready(),
                                    share_busy.get(),
                                )
                            }
                            on:click=move |_| {
                                if screen_sharing() || screen_share_starting() {
                                    act(async move {
                                        engine().toggle_screen_share().await.map(|_| ())
                                    });
                                } else {
                                    act_while(share_busy, async move {
                                        engine().toggle_screen_share().await.map(|_| ())
                                    });
                                }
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

fn focus_button_ref(btn_ref: NodeRef<html::Button>) {
    if let Some(btn) = btn_ref.try_get_untracked().flatten() {
        let _ = btn.focus();
    }
}

fn focus_device_option(menu_ref: NodeRef<html::Div>, index: usize) {
    let Some(menu) = menu_ref.try_get_untracked().flatten() else {
        return;
    };
    let Ok(nodes) = menu.query_selector_all("button[role='option']") else {
        return;
    };
    let Some(node) = nodes.item(index as u32) else {
        return;
    };
    if let Ok(btn) = node.dyn_into::<web_sys::HtmlElement>() {
        let _ = btn.focus();
    }
}

#[allow(clippy::too_many_arguments)]
fn render_device_picker(
    kind: MediaDeviceKind,
    label: &'static str,
    field_icon: Icon,
    testid: &'static str,
    menu_testid: &'static str,
    listbox_id: &'static str,
    label_id: &'static str,
    devices: Vec<MediaDeviceInfo>,
    selected: Memo<Option<String>>,
    disabled: impl Fn() -> bool + Copy + Send + Sync + 'static,
    open_picker: RwSignal<Option<MediaDeviceKind>>,
    on_select: impl Fn(String) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let trigger_ref = NodeRef::<html::Button>::new();
    let menu_ref = NodeRef::<html::Div>::new();
    let is_open = move || open_picker.get() == Some(kind) && !disabled();
    let option_count = devices.len();
    let devices_stored = StoredValue::new(devices);
    let selected_id = Memo::new(move |_| {
        devices_stored.with_value(|list| resolved_device_selection(list, selected.get().as_deref()))
    });
    let selected_label = Memo::new(move |_| {
        devices_stored
            .with_value(|list| resolved_device_display_label(list, selected.get().as_deref()))
    });

    view! {
        <div
            class="call-device-field"
            class:open=is_open
            on:click=move |ev: ev::MouseEvent| ev.stop_propagation()
        >
            <span
                id=label_id
                class="call-device-label"
                on:click=move |_| {
                    if !disabled() {
                        let next = (open_picker.get_untracked() != Some(kind)).then_some(kind);
                        open_picker.set(next);
                        focus_button_ref(trigger_ref);
                    }
                }
            >
                {icon(field_icon)}
                <span>{label}</span>
            </span>
            <div class="call-device-picker">
                <button
                    node_ref=trigger_ref
                    type="button"
                    class="call-device-trigger"
                    class:open=is_open
                    data-testid=testid
                    role="combobox"
                    aria-haspopup="listbox"
                    aria-expanded=move || is_open().to_string()
                    aria-controls=listbox_id
                    aria-labelledby=label_id
                    title=move || selected_label.get()
                    disabled=disabled
                    on:click=move |_| {
                        if disabled() {
                            return;
                        }
                        let next = (open_picker.get_untracked() != Some(kind)).then_some(kind);
                        open_picker.set(next);
                    }
                    on:keydown=move |ev: ev::KeyboardEvent| {
                        let key = ev.key();
                        match key.as_str() {
                            "ArrowDown" | "ArrowUp" => {
                                if disabled() || option_count == 0 {
                                    return;
                                }
                                ev.prevent_default();
                                ev.stop_propagation();
                                let cur_id = selected_id.get_untracked();
                                let cur_idx = devices_stored
                                    .with_value(|list| {
                                        list.iter().position(|d| d.device_id == cur_id)
                                    })
                                    .unwrap_or_else(|| {
                                        if key == "ArrowUp" {
                                            option_count.saturating_sub(1)
                                        } else {
                                            0
                                        }
                                    });
                                open_picker.set(Some(kind));
                                request_animation_frame(move || {
                                    focus_device_option(menu_ref, cur_idx);
                                });
                            }
                            "Escape" if open_picker.get_untracked() == Some(kind) => {
                                ev.prevent_default();
                                ev.stop_propagation();
                                open_picker.set(None);
                            }
                            _ => {}
                        }
                    }
                >
                    <span class="call-device-trigger-label">
                        {move || selected_label.get()}
                    </span>
                    <span class="call-device-chevron" aria-hidden="true">
                        {icon(Icon::Down)}
                    </span>
                </button>
                <Show when=is_open>
                    <div
                        node_ref=menu_ref
                        id=listbox_id
                        class="call-device-menu"
                        role="listbox"
                        aria-labelledby=label_id
                        data-testid=menu_testid
                    >
                        {devices_stored.with_value(|list| {
                            list.iter()
                                .enumerate()
                                .map(|(idx, dev)| {
                                    let text = device_display_label(dev.kind, &dev.label, idx);
                                    let dev_id_attr = dev.device_id.clone();
                                    let dev_id = StoredValue::new(dev.device_id.clone());
                                    let is_selected = move || {
                                        selected_id.with(|cur| dev_id.with_value(|id| cur == id))
                                    };
                                    view! {
                                        <button
                                            type="button"
                                            class="call-device-option"
                                            class:selected=is_selected
                                            role="option"
                                            aria-selected=move || is_selected().to_string()
                                            data-device-id=dev_id_attr
                                            disabled=disabled
                                            on:click=move |_| {
                                                open_picker.set(None);
                                                focus_button_ref(trigger_ref);
                                                let next_id = dev_id.get_value();
                                                if selected_id.get_untracked() != next_id {
                                                    on_select(next_id);
                                                }
                                            }
                                            on:keydown=move |ev: ev::KeyboardEvent| {
                                                match ev.key().as_str() {
                                                    "ArrowDown" => {
                                                        ev.prevent_default();
                                                        ev.stop_propagation();
                                                        if let Some(next) = next_device_option_index(
                                                            idx,
                                                            option_count,
                                                            1,
                                                        ) {
                                                            focus_device_option(menu_ref, next);
                                                        }
                                                    }
                                                    "ArrowUp" => {
                                                        ev.prevent_default();
                                                        ev.stop_propagation();
                                                        if let Some(next) = next_device_option_index(
                                                            idx,
                                                            option_count,
                                                            -1,
                                                        ) {
                                                            focus_device_option(menu_ref, next);
                                                        }
                                                    }
                                                    "Home" => {
                                                        ev.prevent_default();
                                                        ev.stop_propagation();
                                                        focus_device_option(menu_ref, 0);
                                                    }
                                                    "End" => {
                                                        ev.prevent_default();
                                                        ev.stop_propagation();
                                                        focus_device_option(
                                                            menu_ref,
                                                            option_count.saturating_sub(1),
                                                        );
                                                    }
                                                    "Escape" => {
                                                        ev.prevent_default();
                                                        ev.stop_propagation();
                                                        open_picker.set(None);
                                                        focus_button_ref(trigger_ref);
                                                    }
                                                    "Tab" => {
                                                        open_picker.set(None);
                                                    }
                                                    _ => {}
                                                }
                                            }
                                        >
                                            <span class="call-device-option-label">{text}</span>
                                            <span class="call-device-check" aria-hidden="true">
                                                {icon(Icon::Tick)}
                                            </span>
                                        </button>
                                    }
                                })
                                .collect_view()
                        })}
                    </div>
                </Show>
            </div>
        </div>
    }
}
