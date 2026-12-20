//! Pure quantized geometry, bounds, drag, and corner-resize state machines for floating call PiPs.

/// Quantization resolution (`0..=50`, 2% steps) for strict-CSP `data-pip-x`/`data-pip-y` positioning.
pub(in crate::app) const PIP_GRID_STEPS: u8 = 50;

/// Pointer movement threshold in CSS pixels before a floating PiP press becomes a drag rather
/// than a tap/click.
pub(in crate::app) const PIP_DRAG_THRESHOLD_PX: f64 = 8.0;

/// Quantization resolution (`0..=24`) for strict-CSP continuous `data-pip-w` width sizing.
pub(in crate::app) const PIP_W_STEPS: u8 = 24;

/// Default quantized width step (`7 / 24`, ~220 px on desktop / ~113 px on mobile).
pub(in crate::app) const DEFAULT_PIP_W_STEP: u8 = 7;

/// Keyboard nudge increment on the `0..=50` position grid (4% per Arrow press).
pub(in crate::app) const PIP_KEY_NUDGE_STEPS: i16 = 2;

/// Keyboard resize increment on the `0..=24` width scale per Shift+Arrow press.
pub(in crate::app) const PIP_KEY_RESIZE_STEPS: i16 = 2;

/// Sub-pixel tolerance absorbing 6-decimal CSS fraction rounding (`~0.001 px`) when computing
/// the maximum permitted width step without overshooting hard stage boundaries (`P2.4`).
pub(in crate::app) const RESIZE_STEP_TOLERANCE_PX: f64 = 0.05;

/// Strict-CSP 16 px quantized inset step grid for `.call-mini-pip` (`data-pip-pad-t` /
/// `data-pip-pad-b`, `1..=24` -> `16px..=384px`, `Round 8g M2`).
pub(in crate::app) const MINI_PIP_PAD_STEP_PX: f64 = 16.0;
pub(in crate::app) const MINI_PIP_PAD_MAX_STEP: u8 = 24;
const MINI_PIP_MIN_FREE_H_PX: f64 = 56.0;

/// Quantize measured upper/lower chrome clearances into strict-CSP `data-pip-pad-t` /
/// `data-pip-pad-b` step indices (`1..=MINI_PIP_PAD_MAX_STEP`), rounding UP so the minimized
/// floating PiP never covers `.topbar`, `.call-mini-bar`, `.update-banner`, `.pane-head`, or an
/// expanded `.composer` while preserving at least [`MINI_PIP_MIN_FREE_H_PX`] on short viewports.
///
/// When vertical space is tight, optional margin steps above chrome clearance are trimmed BEFORE
/// reducing either inset below its measured chrome clearance (`Round 8g diff P2-7`).
pub(in crate::app) fn compute_mini_pip_inset_steps(
    viewport_h: f64,
    upper_bottom: f64,
    lower_top: Option<f64>,
    margin: f64,
) -> (u8, u8) {
    let safe_margin = if margin.is_finite() && margin > 0.0 {
        margin
    } else {
        8.0
    };
    let min_top_chrome = if upper_bottom.is_finite() && upper_bottom > 0.0 {
        upper_bottom
    } else {
        0.0
    };
    let min_bottom_chrome = match lower_top {
        Some(ct) if viewport_h.is_finite() && ct.is_finite() && ct > 0.0 && ct < viewport_h => {
            (viewport_h - ct).max(0.0)
        }
        _ => 0.0,
    };

    let quantize_floor_one = |px: f64| -> u8 {
        ((px.max(0.0) / MINI_PIP_PAD_STEP_PX)
            .ceil()
            .clamp(1.0, f64::from(MINI_PIP_PAD_MAX_STEP))) as u8
    };
    let min_top_step = quantize_floor_one(min_top_chrome);
    let min_bottom_step = quantize_floor_one(min_bottom_chrome);
    let mut top_step = quantize_floor_one(min_top_chrome + safe_margin);
    let mut bottom_step = quantize_floor_one(min_bottom_chrome + safe_margin);

    if viewport_h.is_finite() && viewport_h > MINI_PIP_MIN_FREE_H_PX {
        let max_steps = ((viewport_h - MINI_PIP_MIN_FREE_H_PX) / MINI_PIP_PAD_STEP_PX)
            .floor()
            .max(2.0) as u8;
        // Phase 1: Shed optional margin steps above measured chrome clearance first so neither
        // upper controls nor an expanded composer are overlapped unnecessarily (`P2-7`).
        while top_step.saturating_add(bottom_step) > max_steps && bottom_step > min_bottom_step {
            bottom_step -= 1;
        }
        while top_step.saturating_add(bottom_step) > max_steps && top_step > min_top_step {
            top_step -= 1;
        }
        // Phase 2: Only if chrome itself leaves < 56px free, trim bottom inset first (preserving
        // upper call controls `Expand`/`Mute`/`Stop`/`Hang up`), then top inset if still needed.
        while top_step.saturating_add(bottom_step) > max_steps && bottom_step > 1 {
            bottom_step -= 1;
        }
        while top_step.saturating_add(bottom_step) > max_steps && top_step > 1 {
            top_step -= 1;
        }
    }
    (top_step, bottom_step)
}

/// Atomic quantized geometry for the standalone minimized PiP window (`P3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::app) struct MiniPipGeometry {
    pub x: u8,
    pub y: u8,
    pub w_step: u8,
}

impl Default for MiniPipGeometry {
    fn default() -> Self {
        Self {
            x: PIP_GRID_STEPS,
            y: PIP_GRID_STEPS,
            w_step: DEFAULT_PIP_W_STEP,
        }
    }
}

impl MiniPipGeometry {
    pub(in crate::app) fn nudge(self, dx: i16, dy: i16) -> Self {
        Self {
            x: (i16::from(self.x) + dx).clamp(0, i16::from(PIP_GRID_STEPS)) as u8,
            y: (i16::from(self.y) + dy).clamp(0, i16::from(PIP_GRID_STEPS)) as u8,
            w_step: self.w_step,
        }
    }

    pub(in crate::app) fn step_width(self, dw: i16) -> Self {
        Self {
            x: self.x,
            y: self.y,
            w_step: (i16::from(self.w_step) + dw).clamp(0, i16::from(PIP_W_STEPS)) as u8,
        }
    }
}

/// Parse a resolved CSS pixel length (e.g. `"16px"`, `"63.5px"`) from `getComputedStyle`.
pub(in crate::app) fn parse_css_px(raw: &str) -> Option<f64> {
    let num = raw.trim().strip_suffix("px")?.trim();
    let value = num.parse::<f64>().ok()?;
    (value.is_finite() && value >= 0.0).then_some(value)
}

/// Quantize `value` within `[min, max]` into an integer strict-CSP CSS grid step in `0..=50`.
pub(in crate::app) fn quantize_pip_step(value: f64, min: f64, max: f64) -> u8 {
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

/// Corner handle of a floating preview window dragged to perform aspect-ratio-preserving resize.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::app) enum PipResizeCorner {
    Nw,
    Ne,
    Sw,
    Se,
}

impl PipResizeCorner {
    pub(super) const ALL: [Self; 4] = [Self::Nw, Self::Ne, Self::Sw, Self::Se];

    pub(super) const fn index(self) -> usize {
        match self {
            Self::Nw => 0,
            Self::Ne => 1,
            Self::Sw => 2,
            Self::Se => 3,
        }
    }

    pub(super) const fn suffix(self) -> &'static str {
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
pub(in crate::app) struct StageRect {
    pub left: f64,
    pub top: f64,
    pub right: f64,
    pub bottom: f64,
}

/// 2D point in CSS client coordinates.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(in crate::app) struct ClientPoint {
    pub x: f64,
    pub y: f64,
}

/// Quantized strict-CSP aspect-ratio preset for floating PiP windows and video elements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::app) enum VideoAspectPreset {
    Portrait9x16,
    Portrait3x4,
    Square1x1,
    Landscape4x3,
    Landscape16x9,
}

impl VideoAspectPreset {
    pub(in crate::app) const fn as_attr(self) -> &'static str {
        match self {
            Self::Portrait9x16 => "9-16",
            Self::Portrait3x4 => "3-4",
            Self::Square1x1 => "1-1",
            Self::Landscape4x3 => "4-3",
            Self::Landscape16x9 => "16-9",
        }
    }

    pub(in crate::app) const fn is_portrait(self) -> bool {
        matches!(self, Self::Portrait9x16 | Self::Portrait3x4)
    }

    pub(in crate::app) const fn ratio(self) -> f64 {
        match self {
            Self::Portrait9x16 => 9.0 / 16.0,
            Self::Portrait3x4 => 3.0 / 4.0,
            Self::Square1x1 => 1.0,
            Self::Landscape4x3 => 4.0 / 3.0,
            Self::Landscape16x9 => 16.0 / 9.0,
        }
    }

    pub(in crate::app) fn from_attr(attr: &str) -> Option<Self> {
        match attr {
            "9-16" => Some(Self::Portrait9x16),
            "3-4" => Some(Self::Portrait3x4),
            "1-1" => Some(Self::Square1x1),
            "4-3" => Some(Self::Landscape4x3),
            "16-9" => Some(Self::Landscape16x9),
            _ => None,
        }
    }
}

/// Classify decoded `<video>` intrinsic pixel dimensions into a strict-CSP aspect preset.
pub(in crate::app) fn classify_video_aspect_preset(
    width: u32,
    height: u32,
) -> Option<VideoAspectPreset> {
    if width == 0 || height == 0 {
        return None;
    }
    let ratio = f64::from(width) / f64::from(height);
    Some(if ratio < 0.68 {
        VideoAspectPreset::Portrait9x16
    } else if ratio < 0.92 {
        VideoAspectPreset::Portrait3x4
    } else if ratio <= 1.09 {
        VideoAspectPreset::Square1x1
    } else if ratio <= 1.50 {
        VideoAspectPreset::Landscape4x3
    } else {
        VideoAspectPreset::Landscape16x9
    })
}

/// Classify decoded `<video>` intrinsic pixel dimensions into portrait (`Some(true)`),
/// landscape/square (`Some(false)`), or unknown (`None`) before metadata loads.
pub(in crate::app) const fn classify_video_portrait(width: u32, height: u32) -> Option<bool> {
    if width == 0 || height == 0 {
        None
    } else {
        Some(height > width)
    }
}

/// Whether decoded `<video>` intrinsic pixel dimensions represent portrait orientation.
#[cfg(test)]
pub(in crate::app) const fn is_portrait_video_dimensions(width: u32, height: u32) -> bool {
    matches!(classify_video_portrait(width, height), Some(true))
}

/// Whether a measured call stage or viewport box is portrait (`height > width`).
pub(in crate::app) fn is_portrait_stage_dimensions(width: f64, height: f64) -> Option<bool> {
    if width.is_finite() && height.is_finite() && width > 0.0 && height > 0.0 {
        Some(height > width)
    } else {
        None
    }
}

/// Target floating PiP container aspect ratio (`width / height`) for a `data-pip-orient` value.
pub(in crate::app) fn pip_aspect_for_orient(orient: Option<&str>) -> f64 {
    if orient == Some("portrait") {
        9.0 / 16.0
    } else {
        16.0 / 9.0
    }
}

/// Target floating PiP container aspect ratio (`width / height`) honoring `data-pip-aspect`
/// when present and falling back to `data-pip-orient`.
pub(in crate::app) fn pip_aspect_for_attrs(orient: Option<&str>, aspect: Option<&str>) -> f64 {
    if let Some(preset) = aspect.and_then(VideoAspectPreset::from_attr) {
        preset.ratio()
    } else {
        pip_aspect_for_orient(orient)
    }
}

/// Compute effective `(min_w, max_w)` bounded by both stage width and `stage_height * aspect` so
/// previews in constrained landscape viewports (`600 × 256`) never exceed vertical bounds (`P2.1`).
pub(in crate::app) fn effective_pip_width_bounds(
    stage_box: StageRect,
    aspect: f64,
    nominal_min_w: f64,
    nominal_max_w: f64,
) -> (f64, f64) {
    let safe_aspect = if aspect.is_finite() && aspect > 0.0 {
        aspect
    } else {
        16.0 / 9.0
    };
    let safe_min = if nominal_min_w.is_finite() && nominal_min_w > 0.0 {
        nominal_min_w
    } else {
        120.0
    };
    let safe_max = if nominal_max_w.is_finite() && nominal_max_w >= safe_min {
        nominal_max_w
    } else {
        safe_min
    };
    let avail_w = (stage_box.right - stage_box.left).max(0.0);
    let avail_h = (stage_box.bottom - stage_box.top).max(0.0);
    let stage_cap = avail_w.min(avail_h * safe_aspect);
    if stage_cap <= 0.0 {
        return (safe_min, safe_min);
    }
    let eff_min = safe_min.min(stage_cap);
    let eff_max = safe_max.min(stage_cap).max(eff_min);
    (eff_min, eff_max)
}

/// Compute quantized `(w_step, x, y)` for continuous aspect-ratio-preserving corner resize while
/// keeping `anchor` (the opposite corner) pinned inside `stage_box`.
#[allow(clippy::too_many_arguments)]
pub(in crate::app) fn compute_corner_resize(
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
    // Allow an effective floor below nominal `safe_min_w` when constrained landscape geometry
    // cannot physically fit `safe_min_w` (`P2.1`).
    let eff_min_w = if stage_cap_w > 0.0 {
        safe_min_w.min(stage_cap_w)
    } else {
        safe_min_w
    };
    let upper_w = safe_max_w.min(stage_cap_w).max(eff_min_w);
    let clamped_w = desired_w.clamp(eff_min_w, upper_w);

    let span = safe_max_w - safe_min_w;
    let (w_step, snapped_w) = if span <= 0.0 {
        (0, eff_min_w)
    } else {
        // Apply `RESIZE_STEP_TOLERANCE_PX` so 6-decimal CSS fraction rounding (`0.333333`) or
        // subpixel DPR layout never spuriously drops a fitting edge step by 1 (`P2.4`).
        let max_allowed_step = ((((upper_w + RESIZE_STEP_TOLERANCE_PX) - safe_min_w) / span)
            .clamp(0.0, 1.0)
            * f64::from(PIP_W_STEPS))
        .floor() as u8;
        let raw_step = (((clamped_w - safe_min_w) / span).clamp(0.0, 1.0) * f64::from(PIP_W_STEPS))
            .round() as u8;
        let step = raw_step.min(max_allowed_step).min(PIP_W_STEPS);
        let width = (safe_min_w + (f64::from(step) / f64::from(PIP_W_STEPS)) * span).min(upper_w);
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
pub(in crate::app) enum PipResizeState {
    Idle,
    Active {
        corner: PipResizeCorner,
        pointer_id: i32,
        start_client_x: f64,
        start_client_y: f64,
        moved: bool,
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
pub(in crate::app) enum PipResizeAction {
    None,
    Resize {
        w_step: u8,
        x: u8,
        y: u8,
    },
    /// Normal pointer release settling the active resize at the release coordinates (`Round 8a #14`).
    EndResizeAt {
        w_step: u8,
        x: u8,
        y: u8,
    },
    /// Interrupted or cancelled resize ending without applying final coordinates.
    EndResize,
}

impl PipResizeState {
    #[cfg(test)]
    pub(in crate::app) fn is_resizing(self) -> bool {
        matches!(self, Self::Active { .. })
    }

    pub(in crate::app) fn active_corner_and_pointer(self) -> Option<(PipResizeCorner, i32)> {
        match self {
            Self::Idle => None,
            Self::Active {
                corner, pointer_id, ..
            } => Some((corner, pointer_id)),
        }
    }

    pub(in crate::app) fn reset(&mut self) -> bool {
        let was_active = matches!(*self, Self::Active { .. });
        *self = Self::Idle;
        was_active
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::app) fn on_pointerdown(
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
            start_client_x: client_x,
            start_client_y: client_y,
            moved: false,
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

    pub(in crate::app) fn on_pointermove(
        &mut self,
        pointer_id: i32,
        buttons: u16,
        client_x: f64,
        client_y: f64,
    ) -> PipResizeAction {
        // Require the primary button bit (bit 0) to remain held; an unrelated secondary button
        // staying pressed after releasing the primary button must still end the resize (`P2.2`).
        if (buttons & 1) == 0 {
            return self.on_pointercancel(pointer_id);
        }
        let Self::Active {
            corner,
            pointer_id: active,
            start_client_x,
            start_client_y,
            ref mut moved,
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
        if (client_x - start_client_x).abs() > 0.5 || (client_y - start_client_y).abs() > 0.5 {
            *moved = true;
        }
        // If the width range collapsed (`max_w <= min_w`, e.g. ultra-short viewport), do not
        // clobber the user's saved `w_step` with `0` (`Round 8a diff #9`).
        if max_w <= min_w {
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

    pub(in crate::app) fn on_pointerup(
        &mut self,
        pointer_id: i32,
        client_x: f64,
        client_y: f64,
    ) -> PipResizeAction {
        let Self::Active {
            corner,
            pointer_id: active,
            start_client_x,
            start_client_y,
            moved,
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
        *self = Self::Idle;
        let stationary = !moved
            && (client_x - start_client_x).abs() <= 0.5
            && (client_y - start_client_y).abs() <= 0.5;
        // Preserve saved geometry on a stationary press-and-release or collapsed width range
        // (`Round 8a diff #9`).
        if stationary || max_w <= min_w || !client_x.is_finite() || !client_y.is_finite() {
            return PipResizeAction::EndResize;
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
        PipResizeAction::EndResizeAt { w_step, x, y }
    }

    pub(in crate::app) fn on_pointercancel(&mut self, pointer_id: i32) -> PipResizeAction {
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
    pub(in crate::app) fn on_lostpointercapture(&mut self, pointer_id: i32) -> PipResizeAction {
        self.on_pointercancel(pointer_id)
    }
}

/// Valid travel range in client coordinates for a draggable floating PiP's top-left corner.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(in crate::app) struct PipBounds {
    pub min_x: f64,
    pub max_x: f64,
    pub min_y: f64,
    pub max_y: f64,
}

/// Pure pointer gesture state machine distinguishing clean clicks (`<= 8 px`) from smooth
/// quantized PiP drags (`> 8 px`) with zero inline styles.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(in crate::app) enum PipDragState {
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
pub(in crate::app) enum PipDragAction {
    None,
    StartDrag {
        x: u8,
        y: u8,
    },
    Move {
        x: u8,
        y: u8,
    },
    /// Normal pointer release settling an already-active drag at the release coordinates (`Round 8a #14`).
    EndDragAt {
        x: u8,
        y: u8,
    },
    /// Interrupted or cancelled drag ending without applying release coordinates.
    EndDrag,
    Click,
}

impl PipDragState {
    #[cfg(test)]
    pub(in crate::app) fn is_dragging(self) -> bool {
        matches!(self, Self::Dragging { .. })
    }

    pub(in crate::app) fn active_pointer_id(self) -> Option<i32> {
        match self {
            Self::Idle => None,
            Self::Pending { pointer_id, .. } | Self::Dragging { pointer_id, .. } => {
                Some(pointer_id)
            }
        }
    }

    /// Force-reset any pending or active drag back to [`Self::Idle`] (e.g. when a PiP tile
    /// becomes hidden mid-drag). Returns `true` if a drag was actively in progress.
    pub(in crate::app) fn reset(&mut self) -> bool {
        let was_dragging = matches!(*self, Self::Dragging { .. });
        *self = Self::Idle;
        was_dragging
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::app) fn on_pointerdown(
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

    pub(in crate::app) fn on_pointermove(
        &mut self,
        pointer_id: i32,
        buttons: u16,
        client_x: f64,
        client_y: f64,
    ) -> PipDragAction {
        // Require the primary button bit (bit 0) to remain held (`P2.2`).
        if (buttons & 1) == 0 {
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

    pub(in crate::app) fn on_pointerup(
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
                *self = Self::Idle;
                if client_x.is_finite() && client_y.is_finite() {
                    let dx = client_x - start_client_x;
                    let dy = client_y - start_client_y;
                    let x = quantize_pip_step(start_el_left + dx, bounds.min_x, bounds.max_x);
                    let y = quantize_pip_step(start_el_top + dy, bounds.min_y, bounds.max_y);
                    PipDragAction::EndDragAt { x, y }
                } else {
                    PipDragAction::EndDrag
                }
            }
        }
    }

    pub(in crate::app) fn on_pointercancel(&mut self, pointer_id: i32) -> PipDragAction {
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
    pub(in crate::app) fn on_lostpointercapture(&mut self, pointer_id: i32) -> PipDragAction {
        self.on_pointercancel(pointer_id)
    }
}
