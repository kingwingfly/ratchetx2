//! Waveform pointer gesture state machine, accessible slider bounds, and shared scrubbable
//! waveform slider component (`P3-01`, `P3-02`, `P3-10`).

use leptos::{ev, html, prelude::*};

use super::{coordinator::voice_time_label, waveform::WaveformBar};

/// Keyboard action resolved for `.voice-waveform` slider events (`Round 7d #20`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub(in crate::app) enum VoiceWaveformKeyAction {
    None,
    /// Suppress default browser behavior (e.g. holding Space must not scroll the page) without
    /// firing a repeated play/pause toggle.
    ConsumeOnly {
        stop_propagation: bool,
    },
    SeekDelta(f64),
    SeekStart,
    SeekEnd,
    TogglePlay {
        stop_propagation: bool,
    },
}

/// Resolve keyboard interaction on `.voice-waveform`: ignores composition, already-handled, and
/// modifier-chorded events (including Shift); consumes repeated Space/Enter without toggling
/// playback while preserving intentional repeated seeking on Arrow keys (`Round 7d #20`).
#[allow(clippy::too_many_arguments)]
pub(in crate::app) fn voice_waveform_key_action(
    key: &str,
    default_prevented: bool,
    is_composing: bool,
    modified: bool,
    repeat: bool,
    disabled: bool,
    can_seek: bool,
    enter_toggles_play: bool,
) -> VoiceWaveformKeyAction {
    if default_prevented || is_composing || modified {
        return VoiceWaveformKeyAction::None;
    }
    match key {
        "ArrowLeft" | "ArrowDown" if can_seek => VoiceWaveformKeyAction::SeekDelta(-5.0),
        "ArrowRight" | "ArrowUp" if can_seek => VoiceWaveformKeyAction::SeekDelta(5.0),
        "Home" if can_seek => VoiceWaveformKeyAction::SeekStart,
        "End" if can_seek => VoiceWaveformKeyAction::SeekEnd,
        " " if !disabled => {
            if repeat {
                VoiceWaveformKeyAction::ConsumeOnly {
                    stop_propagation: !enter_toggles_play,
                }
            } else {
                VoiceWaveformKeyAction::TogglePlay {
                    stop_propagation: !enter_toggles_play,
                }
            }
        }
        "Enter" if enter_toggles_play && !disabled => {
            if repeat {
                VoiceWaveformKeyAction::ConsumeOnly {
                    stop_propagation: false,
                }
            } else {
                VoiceWaveformKeyAction::TogglePlay {
                    stop_propagation: false,
                }
            }
        }
        _ => VoiceWaveformKeyAction::None,
    }
}

/// Horizontal movement threshold (in CSS pixels) before a touch gesture on `.voice-waveform`
/// commits to horizontal scrubbing instead of yielding to vertical chat scrolling (`pan-y`).
pub(in crate::app) const TOUCH_SCRUB_THRESHOLD_PX: f64 = 8.0;

/// Active pointer gesture state for `.voice-waveform` seeking.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(in crate::app) enum WaveformPointerState {
    Idle,
    /// Touch `pointerdown` recorded without seeking or capturing yet; waiting to see whether
    /// the gesture becomes a horizontal scrub, a vertical scroll, or a clean tap.
    TouchPending {
        pointer_id: i32,
        start_x: f64,
        start_y: f64,
    },
    /// Actively scrubbing (immediately on mouse/pen `pointerdown`, or once a touch gesture
    /// exceeds [`TOUCH_SCRUB_THRESHOLD_PX`] horizontally).
    Scrubbing {
        pointer_id: i32,
    },
}

/// Side effect requested by a [`WaveformPointerState`] transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::app) enum WaveformPointerAction {
    /// No DOM capture/seek action needed.
    None,
    /// Capture the pointer, prevent default scrolling/selection, and seek to the current `x`.
    BeginScrubAndSeek,
    /// Continue seeking to the current `x` during an active scrub.
    Seek,
    /// Release pointer capture if held (gesture ended or cancelled).
    ReleaseCapture,
    /// Clean touch tap completed on `pointerup`: seek once to the tapped `x`.
    TapSeek,
}

impl WaveformPointerState {
    pub(in crate::app) fn is_scrubbing(&self) -> bool {
        matches!(self, Self::Scrubbing { .. })
    }

    pub(in crate::app) fn on_pointerdown(
        &mut self,
        pointer_id: i32,
        is_touch: bool,
        is_primary: bool,
        x: f64,
        y: f64,
    ) -> WaveformPointerAction {
        if !matches!(*self, Self::Idle) && is_touch && !is_primary {
            return WaveformPointerAction::None;
        }
        if is_touch {
            *self = Self::TouchPending {
                pointer_id,
                start_x: x,
                start_y: y,
            };
            WaveformPointerAction::None
        } else {
            *self = Self::Scrubbing { pointer_id };
            WaveformPointerAction::BeginScrubAndSeek
        }
    }

    pub(in crate::app) fn on_pointermove(
        &mut self,
        pointer_id: i32,
        x: f64,
        y: f64,
    ) -> WaveformPointerAction {
        match *self {
            Self::Idle => WaveformPointerAction::None,
            Self::Scrubbing { pointer_id: active } => {
                if active == pointer_id {
                    WaveformPointerAction::Seek
                } else {
                    WaveformPointerAction::None
                }
            }
            Self::TouchPending {
                pointer_id: active,
                start_x,
                start_y,
            } => {
                if active != pointer_id {
                    return WaveformPointerAction::None;
                }
                let dx = (x - start_x).abs();
                let dy = (y - start_y).abs();
                if dx > TOUCH_SCRUB_THRESHOLD_PX && dx >= dy {
                    *self = Self::Scrubbing { pointer_id: active };
                    WaveformPointerAction::BeginScrubAndSeek
                } else if dy > TOUCH_SCRUB_THRESHOLD_PX && dy > dx {
                    // Predominantly vertical movement: abort pending tap so vertical scroll
                    // (even at a scroll boundary where `pointercancel` may not fire) never seeks.
                    *self = Self::Idle;
                    WaveformPointerAction::None
                } else {
                    WaveformPointerAction::None
                }
            }
        }
    }

    pub(in crate::app) fn on_pointerup(
        &mut self,
        pointer_id: i32,
        x: f64,
        y: f64,
    ) -> WaveformPointerAction {
        match *self {
            Self::Idle => WaveformPointerAction::None,
            Self::Scrubbing { pointer_id: active } => {
                if active != pointer_id {
                    return WaveformPointerAction::None;
                }
                *self = Self::Idle;
                WaveformPointerAction::ReleaseCapture
            }
            Self::TouchPending {
                pointer_id: active,
                start_x,
                start_y,
            } => {
                if active != pointer_id {
                    return WaveformPointerAction::None;
                }
                *self = Self::Idle;
                let dx = (x - start_x).abs();
                let dy = (y - start_y).abs();
                if dx < TOUCH_SCRUB_THRESHOLD_PX && dy < TOUCH_SCRUB_THRESHOLD_PX {
                    WaveformPointerAction::TapSeek
                } else {
                    WaveformPointerAction::None
                }
            }
        }
    }

    pub(in crate::app) fn on_pointercancel(&mut self, pointer_id: i32) -> WaveformPointerAction {
        match *self {
            Self::Idle => WaveformPointerAction::None,
            Self::TouchPending {
                pointer_id: active, ..
            } => {
                if active != pointer_id {
                    return WaveformPointerAction::None;
                }
                *self = Self::Idle;
                WaveformPointerAction::None
            }
            Self::Scrubbing { pointer_id: active } => {
                if active != pointer_id {
                    return WaveformPointerAction::None;
                }
                *self = Self::Idle;
                WaveformPointerAction::ReleaseCapture
            }
        }
    }

    pub(in crate::app) fn on_pointerleave(&mut self, pointer_id: i32, captured: bool) {
        if captured {
            return;
        }
        match *self {
            Self::TouchPending {
                pointer_id: active, ..
            }
            | Self::Scrubbing { pointer_id: active }
                if active == pointer_id =>
            {
                *self = Self::Idle;
            }
            _ => {}
        }
    }

    /// Reset active scrubbing if the browser unexpectedly revokes pointer capture without
    /// delivering `pointerup` or `pointercancel` (`P3-01`).
    pub(in crate::app) fn on_lostpointercapture(&mut self, pointer_id: i32) {
        match *self {
            Self::TouchPending {
                pointer_id: active, ..
            }
            | Self::Scrubbing { pointer_id: active }
                if active == pointer_id =>
            {
                *self = Self::Idle;
            }
            _ => {}
        }
    }
}

/// Whether `pointer_type` (`PointerEvent.pointerType`) should use the touch-like 8 px drag
/// threshold + tap-to-seek state machine instead of immediate pointerdown scrubbing.
///
/// Treats both `"touch"` and `"pen"` (Apple Pencil / Android stylus) — any pointer other than
/// `"mouse"` — as touch-like so vertical `touch-action: pan-y` scroll swipes never jump the
/// playhead.
pub(in crate::app) fn is_touch_like_pointer_type(pointer_type: &str) -> bool {
    !pointer_type.eq_ignore_ascii_case("mouse")
}

/// Compute consistent, clamped `(valuenow, valuemax)` slider bounds in seconds at `0.1 s`
/// precision (`P3-02`), preserving sub-second recordings (`0.2 s` -> `max = 0.2`) and guaranteeing
/// `0.0 <= valuenow <= valuemax` even if late metadata updates shrink duration.
pub(in crate::app) fn voice_slider_bounds(current_secs: f64, total_secs: f64) -> (f64, f64) {
    let raw_max = if total_secs.is_finite() && total_secs > 0.0 {
        total_secs
    } else {
        0.0
    };
    let raw_cur = if current_secs.is_finite() && current_secs > 0.0 {
        current_secs.min(raw_max)
    } else {
        0.0
    };
    let max_tenths = (raw_max * 10.0).round() / 10.0;
    let cur_tenths = ((raw_cur * 10.0).round() / 10.0).min(max_tenths);
    (cur_tenths, max_tenths)
}

/// Format a slider second value for `aria-valuenow` / `aria-valuemax` (`"0"`, `"0.2"`, `"4"`).
pub(in crate::app) fn format_slider_secs(secs: f64) -> String {
    let clamped = if secs.is_finite() && secs > 0.0 {
        (secs * 10.0).round() / 10.0
    } else {
        0.0
    };
    let formatted = format!("{clamped:.1}");
    formatted
        .strip_suffix(".0")
        .unwrap_or(&formatted)
        .to_string()
}

/// Human-readable `aria-valuetext` for the waveform slider (`P3-08`).
///
/// Uses fractional seconds (`"0.1 s / 0.2 s"`) for sub-second recordings so screen readers never
/// announce `"0:00 / 0:00"`, and standard `m:ss / m:ss` formatting for recordings `>= 1 s`.
pub(in crate::app) fn voice_slider_valuetext(current_secs: f64, total_secs: f64) -> String {
    let (cur, max) = voice_slider_bounds(current_secs, total_secs);
    if max > 0.0 && max < 1.0 {
        format!(
            "{} s / {} s",
            format_slider_secs(cur),
            format_slider_secs(max)
        )
    } else {
        voice_time_label(cur, max, true)
    }
}

/// Shared scrubbable SVG waveform slider used by both `VoiceMessageBubble` and
/// `VoicePreviewPlayer` (`P3-01`, `P3-02`, `P3-10`).
#[component]
pub(super) fn VoiceWaveformSlider(
    bars: StoredValue<Vec<WaveformBar>>,
    view_box: &'static str,
    test_id: &'static str,
    aria_label: &'static str,
    disabled: Signal<bool>,
    current_secs: RwSignal<f64>,
    total_secs: Signal<f64>,
    pointer_state: StoredValue<WaveformPointerState>,
    on_seek: Callback<f64>,
    on_toggle_play: Callback<()>,
    enter_toggles_play: bool,
) -> impl IntoView {
    let wave_ref = NodeRef::<html::Div>::new();

    // Single seek-availability predicate shared across pointer, keyboard, and ARIA (`P3-02`).
    let can_seek = Signal::derive(move || !disabled.get() && total_secs.get() > 0.0);
    let can_seek_untracked = move || {
        disabled.try_get_untracked() == Some(false)
            && total_secs
                .try_get_untracked()
                .is_some_and(|dur| dur.is_finite() && dur > 0.0)
    };

    let progress = move || {
        let dur = total_secs.get();
        if dur > 0.0 {
            (current_secs.get() / dur).clamp(0.0, 1.0)
        } else {
            0.0
        }
    };

    let seek_by_client_x = move |client_x: f64| {
        if !can_seek_untracked() {
            return;
        }
        let Some(wave) = wave_ref.try_get_untracked().flatten() else {
            return;
        };
        let rect = wave.get_bounding_client_rect();
        if rect.width() <= 0.0 {
            return;
        }
        let ratio = ((client_x - rect.left()) / rect.width()).clamp(0.0, 1.0);
        let dur = total_secs.try_get_untracked().unwrap_or(0.0);
        if dur > 0.0 {
            on_seek.run(ratio * dur);
        }
    };

    let on_pointerdown = move |event: ev::PointerEvent| {
        if !can_seek_untracked() || event.button() != 0 {
            return;
        }
        let pointer_id = event.pointer_id();
        let is_touch = is_touch_like_pointer_type(&event.pointer_type());
        let is_primary = event.is_primary();
        let x = f64::from(event.client_x());
        let y = f64::from(event.client_y());
        let action = pointer_state
            .try_update_value(|state| state.on_pointerdown(pointer_id, is_touch, is_primary, x, y))
            .unwrap_or(WaveformPointerAction::None);
        if action == WaveformPointerAction::BeginScrubAndSeek {
            event.prevent_default();
            if let Some(wave) = wave_ref.try_get_untracked().flatten() {
                let _ = wave.set_pointer_capture(pointer_id);
            }
            seek_by_client_x(x);
        }
    };

    let on_pointermove = move |event: ev::PointerEvent| {
        if !can_seek_untracked() {
            let _ = pointer_state.try_set_value(WaveformPointerState::Idle);
            return;
        }
        let pointer_id = event.pointer_id();
        let x = f64::from(event.client_x());
        let y = f64::from(event.client_y());
        let action = pointer_state
            .try_update_value(|state| state.on_pointermove(pointer_id, x, y))
            .unwrap_or(WaveformPointerAction::None);
        match action {
            WaveformPointerAction::BeginScrubAndSeek => {
                event.prevent_default();
                if let Some(wave) = wave_ref.try_get_untracked().flatten() {
                    let _ = wave.set_pointer_capture(pointer_id);
                }
                seek_by_client_x(x);
            }
            WaveformPointerAction::Seek => {
                event.prevent_default();
                seek_by_client_x(x);
            }
            _ => {}
        }
    };

    let on_pointerup = move |event: ev::PointerEvent| {
        let pointer_id = event.pointer_id();
        let x = f64::from(event.client_x());
        let y = f64::from(event.client_y());
        let action = pointer_state
            .try_update_value(|state| state.on_pointerup(pointer_id, x, y))
            .unwrap_or(WaveformPointerAction::None);
        match action {
            WaveformPointerAction::TapSeek => seek_by_client_x(x),
            WaveformPointerAction::ReleaseCapture => {
                // Apply the final pointer coordinate on a completed scrub release (`P3-01`).
                seek_by_client_x(x);
                if let Some(wave) = wave_ref.try_get_untracked().flatten()
                    && wave.has_pointer_capture(pointer_id)
                {
                    let _ = wave.release_pointer_capture(pointer_id);
                }
            }
            _ => {}
        }
    };

    let on_pointercancel = move |event: ev::PointerEvent| {
        let pointer_id = event.pointer_id();
        let action = pointer_state
            .try_update_value(|state| state.on_pointercancel(pointer_id))
            .unwrap_or(WaveformPointerAction::None);
        if action == WaveformPointerAction::ReleaseCapture
            && let Some(wave) = wave_ref.try_get_untracked().flatten()
            && wave.has_pointer_capture(pointer_id)
        {
            let _ = wave.release_pointer_capture(pointer_id);
        }
    };

    let on_pointerleave = move |event: ev::PointerEvent| {
        let pointer_id = event.pointer_id();
        let captured = wave_ref
            .try_get_untracked()
            .flatten()
            .is_some_and(|wave| wave.has_pointer_capture(pointer_id));
        let _ = pointer_state.try_update_value(|state| state.on_pointerleave(pointer_id, captured));
    };

    let on_lostpointercapture = move |event: ev::PointerEvent| {
        // Ignore bubbled `lostpointercapture` from descendant elements (e.g. when touch input
        // transfers implicit capture from a child node onto `.voice-waveform`) (`P2-03`).
        let is_self_target = wave_ref.try_get_untracked().flatten().is_some_and(|wave| {
            event
                .target()
                .and_then(|t| wasm_bindgen::JsCast::dyn_into::<web_sys::Node>(t).ok())
                .is_some_and(|target| wave.is_same_node(Some(&target)))
        });
        if !is_self_target {
            return;
        }
        let pointer_id = event.pointer_id();
        let _ = pointer_state.try_update_value(|state| state.on_lostpointercapture(pointer_id));
    };

    let on_keydown = move |event: ev::KeyboardEvent| {
        let modified = event.ctrl_key() || event.meta_key() || event.alt_key() || event.shift_key();
        match voice_waveform_key_action(
            &event.key(),
            event.default_prevented(),
            event.is_composing(),
            modified,
            event.repeat(),
            disabled.try_get_untracked() == Some(true),
            can_seek_untracked(),
            enter_toggles_play,
        ) {
            VoiceWaveformKeyAction::None => {}
            VoiceWaveformKeyAction::ConsumeOnly { stop_propagation } => {
                event.prevent_default();
                if stop_propagation {
                    event.stop_propagation();
                }
            }
            VoiceWaveformKeyAction::SeekDelta(delta) => {
                event.prevent_default();
                let cur = current_secs.try_get_untracked().unwrap_or(0.0);
                on_seek.run(cur + delta);
            }
            VoiceWaveformKeyAction::SeekStart => {
                event.prevent_default();
                on_seek.run(0.0);
            }
            VoiceWaveformKeyAction::SeekEnd => {
                event.prevent_default();
                let dur = total_secs.try_get_untracked().unwrap_or(0.0);
                on_seek.run(dur);
            }
            VoiceWaveformKeyAction::TogglePlay { stop_propagation } => {
                event.prevent_default();
                if stop_propagation {
                    event.stop_propagation();
                }
                on_toggle_play.run(());
            }
        }
    };

    view! {
        <div
            class="voice-waveform"
            node_ref=wave_ref
            role="slider"
            tabindex="0"
            data-testid=test_id
            aria-label=aria_label
            aria-disabled=move || (!can_seek.get()).then_some("true")
            aria-valuemin="0"
            aria-valuemax=move || {
                let (_, max) = voice_slider_bounds(current_secs.get(), total_secs.get());
                format_slider_secs(max)
            }
            aria-valuenow=move || {
                let (cur, _) = voice_slider_bounds(current_secs.get(), total_secs.get());
                format_slider_secs(cur)
            }
            aria-valuetext=move || {
                voice_slider_valuetext(current_secs.get(), total_secs.get())
            }
            on:pointerdown=on_pointerdown
            on:pointermove=on_pointermove
            on:pointerup=on_pointerup
            on:pointercancel=on_pointercancel
            on:pointerleave=on_pointerleave
            on:lostpointercapture=on_lostpointercapture
            on:keydown=on_keydown
        >
            <svg
                class="voice-wave-svg"
                viewBox=view_box
                preserveAspectRatio="none"
                aria-hidden="true"
            >
                {bars.with_value(|rects| {
                    rects
                        .iter()
                        .map(|bar| {
                            let center = bar.center_ratio;
                            view! {
                                <rect
                                    class="voice-bar"
                                    class:played=move || {
                                        let pct = progress();
                                        pct > 0.0 && center <= pct
                                    }
                                    x=format!("{:.2}", bar.x)
                                    y=format!("{:.2}", bar.y)
                                    width=format!("{:.2}", bar.width)
                                    height=format!("{:.2}", bar.height)
                                    rx="1.5"
                                />
                            }
                        })
                        .collect_view()
                })}
                {
                    let vb_parts: Vec<&str> = view_box.split_whitespace().collect();
                    let vb_w: f64 = vb_parts
                        .get(2)
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(200.0);
                    let vb_h: f64 = vb_parts
                        .get(3)
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(32.0);
                    let y2_attr = format!("{:.2}", (vb_h - 1.0).max(2.0));
                    move || {
                        let pct = progress();
                        (pct > 0.0).then(|| {
                            let x_attr = format!("{:.2}", (pct * vb_w).clamp(1.0, vb_w - 1.0));
                            view! {
                                <line
                                    class="voice-playhead"
                                    x1=x_attr.clone()
                                    x2=x_attr
                                    y1="1.00"
                                    y2=y2_attr.clone()
                                />
                            }
                        })
                    }
                }
            </svg>
        </div>
    }
}
