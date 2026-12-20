//! Pure multi-stream video compositor state machine (`1 Main Stage + 3 Preview Window slots`).

use super::geometry::{DEFAULT_PIP_W_STEP, PIP_GRID_STEPS, PIP_W_STEPS};

/// Independent video media sources that can occupy the main stage or any of the 3 preview windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(in crate::app) enum CallVideoSource {
    RemoteScreen,
    RemoteCamera,
    LocalCamera,
    LocalScreen,
}

impl CallVideoSource {
    pub(in crate::app) const fn is_screen(self) -> bool {
        matches!(self, Self::RemoteScreen | Self::LocalScreen)
    }

    pub(in crate::app) const fn is_local(self) -> bool {
        matches!(self, Self::LocalCamera | Self::LocalScreen)
    }

    #[cfg(test)]
    pub(in crate::app) const fn is_remote(self) -> bool {
        matches!(self, Self::RemoteCamera | Self::RemoteScreen)
    }

    pub(in crate::app) const fn as_attr(self) -> &'static str {
        match self {
            Self::RemoteScreen => "remote-screen",
            Self::RemoteCamera => "remote-camera",
            Self::LocalCamera => "local-camera",
            Self::LocalScreen => "local-screen",
        }
    }

    pub(in crate::app) fn display_label(
        self,
        peer_label: &str,
        screen_audio_sharing: bool,
    ) -> String {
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
pub(in crate::app) struct AvailableVideoSources {
    pub remote_screen: bool,
    pub remote_camera: bool,
    pub local_camera: bool,
    pub local_screen: bool,
}

impl AvailableVideoSources {
    pub(in crate::app) const fn contains(self, source: CallVideoSource) -> bool {
        match source {
            CallVideoSource::RemoteScreen => self.remote_screen,
            CallVideoSource::RemoteCamera => self.remote_camera,
            CallVideoSource::LocalCamera => self.local_camera,
            CallVideoSource::LocalScreen => self.local_screen,
        }
    }

    pub(in crate::app) const fn from_call_flags(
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
pub(in crate::app) const fn default_main_source(
    avail: AvailableVideoSources,
) -> Option<CallVideoSource> {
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
pub(in crate::app) const PREVIEW_WINDOW_COUNT: usize = 3;

/// Fixed DOM `<video>` element ID for the expanded main stage.
pub(in crate::app) const MAIN_VIDEO_ELEMENT_ID: &str = "call-remote-video";

/// Fixed DOM `<video>` element IDs for preview window slots `0`, `1`, and `2`.
pub(in crate::app) const PREVIEW_VIDEO_ELEMENT_IDS: [&str; PREVIEW_WINDOW_COUNT] = [
    "call-preview-video-0",
    "call-preview-video-1",
    "call-preview-video-2",
];

/// Default corner `(x, y)` grid coordinates for each of the 3 persistent preview window slots.
pub(in crate::app) const fn default_preview_corner(slot: usize) -> (u8, u8) {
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
pub(in crate::app) struct PreviewWindow {
    pub source: Option<CallVideoSource>,
    pub x: u8,
    pub y: u8,
    pub w_step: u8,
    pub hidden: bool,
    pub z_rank: u8,
}

impl PreviewWindow {
    pub(in crate::app) const fn is_visible(self) -> bool {
        self.source.is_some() && !self.hidden
    }
}

/// Disjoint DOM `<video>` element ID assignment for `Engine::attach_call_streams`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(in crate::app) struct StreamElementIds {
    pub remote_camera: Option<&'static str>,
    pub remote_screen: Option<&'static str>,
    pub local_camera: Option<&'static str>,
    pub local_screen: Option<&'static str>,
}

/// Unified pure state machine for the expanded call window compositor (`1 Main Stage + 3 identical
/// Preview Window slots`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::app) struct CallCompositorState {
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
    pub(in crate::app) const fn new() -> Self {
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

    /// Compute the canonical default layout for `avail` (cached by callers to avoid rebuilding on
    /// every reactive check).
    pub(in crate::app) fn default_for(avail: AvailableVideoSources) -> Self {
        let mut def = Self::new();
        def.reconcile(avail);
        def
    }

    /// Swap ONLY the media content between `previews[slot]` and `main`, leaving the preview
    /// window's `x`, `y`, `w_step`, and `hidden` state completely untouched.
    pub(in crate::app) fn swap_with_main(&mut self, slot: usize) {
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
    pub(in crate::app) fn move_preview(&mut self, slot: usize, x: u8, y: u8) {
        if slot >= PREVIEW_WINDOW_COUNT {
            return;
        }
        self.previews[slot].x = x.min(PIP_GRID_STEPS);
        self.previews[slot].y = y.min(PIP_GRID_STEPS);
        self.raise_preview(slot);
    }

    /// Keyboard-accessible relative move of preview window `slot` by signed grid steps (`P2.11`).
    pub(in crate::app) fn nudge_preview(&mut self, slot: usize, dx: i16, dy: i16) {
        if slot >= PREVIEW_WINDOW_COUNT {
            return;
        }
        let next_x =
            (i16::from(self.previews[slot].x) + dx).clamp(0, i16::from(PIP_GRID_STEPS)) as u8;
        let next_y =
            (i16::from(self.previews[slot].y) + dy).clamp(0, i16::from(PIP_GRID_STEPS)) as u8;
        self.move_preview(slot, next_x, next_y);
    }

    /// Keyboard-accessible relative width step change for preview window `slot` (`P2.11`).
    pub(in crate::app) fn step_preview_width(&mut self, slot: usize, dw: i16) {
        if slot >= PREVIEW_WINDOW_COUNT {
            return;
        }
        let next_w =
            (i16::from(self.previews[slot].w_step) + dw).clamp(0, i16::from(PIP_W_STEPS)) as u8;
        let x = self.previews[slot].x;
        let y = self.previews[slot].y;
        self.resize_preview(slot, next_w, x, y);
    }

    /// Resize preview window `slot` atomically to quantized width step `w_step` (`0..=24`) and
    /// anchored grid coordinates `(x, y)` (`0..=50`), bringing it to the front.
    pub(in crate::app) fn resize_preview(&mut self, slot: usize, w_step: u8, x: u8, y: u8) {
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
    pub(in crate::app) fn raise_preview(&mut self, slot: usize) {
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
    pub(in crate::app) fn set_preview_hidden(&mut self, slot: usize, hidden: bool) {
        if slot >= PREVIEW_WINDOW_COUNT {
            return;
        }
        self.previews[slot].hidden = hidden;
        if !hidden {
            self.raise_preview(slot);
        }
    }

    /// Compare against a precomputed canonical default layout (ignoring `z_rank`).
    pub(in crate::app) fn is_customized_against(&self, def: &Self) -> bool {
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

    /// Whether the user has customized the call layout away from defaults (swapped main focus,
    /// permuted preview slot sources, moved or resized any preview slot including vacated slots,
    /// or hidden a preview window). Ignores z-order (`z_rank`).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(in crate::app) fn is_customized(&self, avail: AvailableVideoSources) -> bool {
        let def = Self::default_for(avail);
        self.is_customized_against(&def)
    }

    /// Reset main focus, all preview window positions/sizes/visibility/z-order, and reconcile
    /// against `avail` in one click.
    pub(in crate::app) fn reset_all(&mut self, avail: AvailableVideoSources) {
        *self = Self::new();
        self.reconcile(avail);
    }

    /// Reconcile compositor slots against the currently live video streams without disturbing
    /// preview window coordinates, sizes, or explicit user focus.
    pub(in crate::app) fn reconcile(&mut self, avail: AvailableVideoSources) {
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
    pub(in crate::app) fn stream_element_ids(&self) -> StreamElementIds {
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
pub(in crate::app) fn sync_call_compositor_state(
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
pub(in crate::app) fn resolve_minimized_video_source(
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
pub(in crate::app) fn should_mirror_source(
    source: Option<CallVideoSource>,
    local_video_mirrored: bool,
) -> bool {
    source == Some(CallVideoSource::LocalCamera) && local_video_mirrored
}

/// Top-bar pill text for local screen sharing (distinguishing screen+audio vs screen-only).
#[cfg(test)]
pub(in crate::app) fn local_share_pill_label(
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
/// frame) rather than `object-fit: cover`.
///
/// Defaults to `contain` for screen shares and whenever a camera stream's decoded orientation
/// opposes the stage's orientation (for example, a portrait phone camera displayed on a landscape
/// laptop stage, or a landscape laptop webcam on a portrait phone stage) so `object-fit: cover`
/// does not crop away most of the frame. Same-orientation camera feeds default to `cover`, while
/// any explicit user toggle via `fit_override` always wins.
#[cfg(test)]
pub(in crate::app) fn resolve_video_fit_contain(
    main_source: Option<CallVideoSource>,
    fit_override: Option<bool>,
    main_video_portrait: Option<bool>,
    stage_portrait: bool,
) -> bool {
    if let Some(contain) = fit_override {
        return contain;
    }
    if main_source.is_some_and(CallVideoSource::is_screen) {
        return true;
    }
    main_source.is_some()
        && main_video_portrait.is_some_and(|video_portrait| video_portrait != stage_portrait)
}

/// Aspect-ratio-aware extension of [`resolve_video_fit_contain`]: in addition to opposing
/// orientations (portrait vs. landscape), defaults to `contain` when same-orientation camera and
/// stage aspect ratios diverge heavily (`> 1.38×`, e.g., a `3:4` mobile camera on a tall `9:20`
/// phone screen or a `16:9` webcam on a near-square window) so faces are never heavily cropped.
pub(in crate::app) fn resolve_video_fit_contain_dims(
    main_source: Option<CallVideoSource>,
    fit_override: Option<bool>,
    video_dims: Option<(u32, u32)>,
    stage_dims: Option<(f64, f64)>,
    stage_portrait_fallback: bool,
) -> bool {
    if let Some(contain) = fit_override {
        return contain;
    }
    if main_source.is_some_and(CallVideoSource::is_screen) {
        return true;
    }
    if main_source.is_none() {
        return false;
    }
    let Some((vw, vh)) = video_dims.filter(|(w, h)| *w > 0 && *h > 0) else {
        return false;
    };
    let video_portrait = vh > vw;
    let Some((sw, sh)) =
        stage_dims.filter(|(w, h)| w.is_finite() && h.is_finite() && *w > 0.0 && *h > 0.0)
    else {
        return video_portrait != stage_portrait_fallback;
    };
    let stage_portrait = sh > sw;
    if video_portrait != stage_portrait {
        return true;
    }
    let video_ar = f64::from(vw) / f64::from(vh);
    let stage_ar = sw / sh;
    let divergence = (video_ar / stage_ar).max(stage_ar / video_ar);
    divergence > 1.38
}
