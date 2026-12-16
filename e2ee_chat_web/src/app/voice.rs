//! Voice-message UI components: live scrolling SVG waveform meter for recording and inline
//! scrubbable encrypted voice-message player (`VoiceMessageBubble`) with single-active-player
//! coordination and playback speed control.

use leptos::{ev, html, prelude::*, task::spawn_local};
use wasm_bindgen::JsValue;
use wasm_bindgen_futures::JsFuture;

use crate::{
    icon::{Icon, icon},
    preview,
    state::{RemoteFile, Ui, format_duration_secs},
    util::hex,
};

use super::{
    engine,
    media::{blob_url, release, stop_media, stop_media_on_cleanup},
    ui,
};

/// Number of scrolling live bars displayed while recording a voice message.
pub(super) const LIVE_WAVEFORM_BARS: usize = 32;

/// Minimum recorded duration in milliseconds before sending (guards against accidental taps).
pub(super) const MIN_VOICE_DURATION_MS: u32 = 200;

/// Horizontal movement threshold (in CSS pixels) before a touch gesture on `.voice-waveform`
/// commits to horizontal scrubbing instead of yielding to vertical chat scrolling (`pan-y`).
pub(super) const TOUCH_SCRUB_THRESHOLD_PX: f64 = 8.0;

/// Active pointer gesture state for `.voice-waveform` seeking.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum WaveformPointerState {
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
pub(super) enum WaveformPointerAction {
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
    pub(super) fn is_scrubbing(&self) -> bool {
        matches!(self, Self::Scrubbing { .. })
    }

    pub(super) fn on_pointerdown(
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

    pub(super) fn on_pointermove(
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

    pub(super) fn on_pointerup(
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

    pub(super) fn on_pointercancel(&mut self, pointer_id: i32) -> WaveformPointerAction {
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

    pub(super) fn on_pointerleave(&mut self, pointer_id: i32, captured: bool) {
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
}

/// Whether `pointer_type` (`PointerEvent.pointerType`) should use the touch-like 8 px drag
/// threshold + tap-to-seek state machine instead of immediate pointerdown scrubbing.
///
/// Treats both `"touch"` and `"pen"` (Apple Pencil / Android stylus) — any pointer other than
/// `"mouse"` — as touch-like so vertical `touch-action: pan-y` scroll swipes never jump the
/// playhead.
pub(super) fn is_touch_like_pointer_type(pointer_type: &str) -> bool {
    !pointer_type.eq_ignore_ascii_case("mouse")
}

/// Precomputed SVG rectangle geometry for a single waveform bar (strict CSP: zero inline CSS).
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct WaveformBar {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
    pub center_ratio: f64,
}

/// Cycle playback speed cleanly across `1× -> 1.5× -> 2× -> 1×`.
pub(super) fn next_playback_speed(current: f64) -> f64 {
    if current < 1.25 {
        1.5
    } else if current < 1.75 {
        2.0
    } else {
        1.0
    }
}

/// Display label for a playback speed multiplier.
pub(super) fn format_playback_speed(rate: f64) -> &'static str {
    if rate < 1.25 {
        "1×"
    } else if rate < 1.75 {
        "1.5×"
    } else {
        "2×"
    }
}

/// Resolve the effective duration of a voice message in seconds, falling back to protobuf
/// `duration_ms` when Chromium WebM blobs report `NaN` or `Infinity` for `audio.duration`.
pub(super) fn effective_voice_duration_secs(audio_duration: f64, meta_duration_ms: u32) -> f64 {
    if audio_duration.is_finite() && audio_duration > 0.0 {
        audio_duration
    } else if meta_duration_ms > 0 {
        f64::from(meta_duration_ms) / 1_000.0
    } else {
        0.0
    }
}

/// Format the bubble time readout (`"0:04 / 0:14"` while playing/scrubbed, `"0:14"` while idle).
pub(super) fn voice_time_label(current_secs: f64, total_secs: f64, active: bool) -> String {
    let total = format_duration_secs(total_secs.max(0.0).round() as u64);
    if active || current_secs >= 0.05 {
        let cur = format_duration_secs(current_secs.max(0.0).floor() as u64);
        format!("{cur} / {total}")
    } else {
        total
    }
}

/// Append a live recording level (`0..=255`) into a fixed-length rolling waveform bar buffer.
pub(super) fn push_live_level(bars: &mut Vec<u8>, level: u8, cap: usize) {
    if cap == 0 {
        bars.clear();
        return;
    }
    if bars.len() < cap {
        bars.resize(cap, 0);
    } else if bars.len() > cap {
        let excess = bars.len() - cap;
        bars.drain(0..excess);
    }
    bars.remove(0);
    bars.push(level);
}

/// Compute SVG `<rect>` bar coordinates for `peaks` inside a `(view_width, view_height)` viewBox.
/// Falls back to a clean low-amplitude track when `peaks` is empty.
pub(super) fn waveform_bar_rects(
    peaks: &[u8],
    view_width: f64,
    view_height: f64,
) -> Vec<WaveformBar> {
    const FALLBACK: [u8; 32] = [44; 32];
    let source = if peaks.is_empty() {
        &FALLBACK[..]
    } else {
        peaks
    };
    let count = source.len();
    let slot = view_width / count as f64;
    let bar_w = (slot * 0.62).clamp(1.6, 4.2);
    let min_h = (view_height * 0.14).clamp(3.0, 5.0);
    let max_h = (view_height - 4.0).max(min_h);

    source
        .iter()
        .enumerate()
        .map(|(i, &peak)| {
            let norm = f64::from(peak) / 255.0;
            let height = (min_h + norm * (max_h - min_h)).clamp(min_h, max_h);
            let x = i as f64 * slot + (slot - bar_w) * 0.5;
            let y = (view_height - height) * 0.5;
            WaveformBar {
                x,
                y,
                width: bar_w,
                height,
                center_ratio: (i as f64 + 0.5) / count as f64,
            }
        })
        .collect()
}

/// Live scrolling SVG waveform meter rendered inside the composer recording bar.
#[component]
pub(super) fn LiveWaveformMeter(bars: RwSignal<Vec<u8>>) -> impl IntoView {
    view! {
        <svg
            class="voice-live-wave"
            viewBox="0 0 192 28"
            preserveAspectRatio="none"
            aria-hidden="true"
            data-testid="voice-live-waveform"
        >
            {move || {
                bars.with(|samples| {
                    waveform_bar_rects(samples, 192.0, 28.0)
                        .into_iter()
                        .map(|bar| {
                            view! {
                                <rect
                                    class="voice-live-bar"
                                    x=format!("{:.2}", bar.x)
                                    y=format!("{:.2}", bar.y)
                                    width=format!("{:.2}", bar.width)
                                    height=format!("{:.2}", bar.height)
                                    rx="1.5"
                                />
                            }
                        })
                        .collect_view()
                })
            }}
        </svg>
    }
}

/// Normalize a declared voice attachment MIME (stripping optional `; codecs=...` parameters)
/// to a canonical audio MIME type for `Blob` playback.
pub(super) fn normalize_declared_voice_mime(declared: &str) -> &'static str {
    let essence = declared.split(';').next().unwrap_or("").trim();
    if essence.eq_ignore_ascii_case("audio/mp4")
        || essence.eq_ignore_ascii_case("audio/x-m4a")
        || essence.eq_ignore_ascii_case("audio/aac")
        || essence.eq_ignore_ascii_case("video/mp4")
    {
        "audio/mp4"
    } else if essence.eq_ignore_ascii_case("audio/ogg")
        || essence.eq_ignore_ascii_case("application/ogg")
    {
        "audio/ogg"
    } else if essence.eq_ignore_ascii_case("audio/mpeg")
        || essence.eq_ignore_ascii_case("audio/mp3")
    {
        "audio/mpeg"
    } else if essence.eq_ignore_ascii_case("audio/wav")
        || essence.eq_ignore_ascii_case("audio/wave")
        || essence.eq_ignore_ascii_case("audio/x-wav")
    {
        "audio/wav"
    } else if essence.eq_ignore_ascii_case("audio/flac") {
        "audio/flac"
    } else {
        "audio/webm"
    }
}

/// Whether `HTMLMediaElement.readyState` is at least `HAVE_METADATA` (1), so assigning
/// `currentTime` will not throw `InvalidStateError` in WebKit.
pub(super) fn can_seek_audio_ready_state(ready_state: u16) -> bool {
    ready_state >= 1
}

/// User-facing status text when `audio.play()` rejects (`None` for benign `AbortError` when
/// switching or pausing playback).
pub(super) fn voice_play_rejection_message(err_name: &str) -> Option<&'static str> {
    if err_name.eq_ignore_ascii_case("AbortError") {
        None
    } else if err_name.eq_ignore_ascii_case("NotAllowedError") {
        Some("Tap again to play")
    } else {
        Some("Could not play voice message.")
    }
}

fn js_error_name(err: &JsValue) -> String {
    js_sys::Reflect::get(err, &JsValue::from_str("name"))
        .ok()
        .and_then(|v| v.as_string())
        .unwrap_or_default()
}

fn play_audio_element(
    audio: &web_sys::HtmlAudioElement,
    playing: RwSignal<bool>,
    loading: RwSignal<bool>,
    error_msg: RwSignal<Option<String>>,
    ui: Ui,
    msg_id: String,
) {
    match audio.play() {
        Ok(promise) => {
            spawn_local(async move {
                if let Err(err) = JsFuture::from(promise).await {
                    let _ = playing.try_set(false);
                    let _ = loading.try_set(false);
                    let err_name = js_error_name(&err);
                    if let Some(message) = voice_play_rejection_message(&err_name) {
                        if ui
                            .active_voice_id
                            .try_with_untracked(|cur| cur.as_deref() == Some(msg_id.as_str()))
                            == Some(true)
                        {
                            let _ = ui.active_voice_id.try_set(None);
                        }
                        let _ = error_msg.try_set(Some(message.to_string()));
                    }
                }
            });
        }
        Err(err) => {
            let _ = playing.try_set(false);
            let _ = loading.try_set(false);
            let err_name = js_error_name(&err);
            if let Some(message) = voice_play_rejection_message(&err_name) {
                let _ = error_msg.try_set(Some(message.to_string()));
            }
        }
    }
}

async fn decrypt_voice_blob_url(
    remote: &RemoteFile,
    here: StoredValue<()>,
) -> Result<Option<String>, String> {
    let shows = move || here.try_get_value().is_some();
    let Some(attachment) = engine()
        .media(
            remote.peer,
            remote.index,
            remote.pointer.clone(),
            remote.clock,
            &shows,
        )
        .await?
    else {
        return Ok(None);
    };
    if here.try_get_value().is_none() {
        return Ok(None);
    }
    let mime = preview::media_mime(&attachment.name, &attachment.mime, &attachment.data)
        .filter(|m| m.starts_with("audio/"))
        .unwrap_or_else(|| normalize_declared_voice_mime(&remote.pointer.mime));
    blob_url(&attachment.data, mime)
        .map(Some)
        .ok_or_else(|| "Could not prepare voice audio for playback.".to_string())
}

/// Inline encrypted voice-message player rendered inside chat bubbles for `voice_note == true`
/// attachments.
#[component]
pub(super) fn VoiceMessageBubble(remote: RemoteFile) -> impl IntoView {
    let ui = ui();
    let msg_id = format!("{}:{}", hex(remote.peer.as_bytes()), remote.index);
    let waiting_upload = remote.pointer.id.is_empty();
    let duration_ms = remote.duration_ms();
    let bars = StoredValue::new(waveform_bar_rects(remote.waveform(), 200.0, 32.0));
    let remote_stored = StoredValue::new(remote);

    let audio_ref = NodeRef::<html::Audio>::new();
    let wave_ref = NodeRef::<html::Div>::new();
    let src_url = RwSignal::new(None::<String>);
    let stream_fallback_tried = StoredValue::new(false);
    let loading = RwSignal::new(false);
    let playing = RwSignal::new(false);
    let error_msg = RwSignal::new(None::<String>);
    let measured_duration = RwSignal::new(f64::NAN);
    let current_secs = RwSignal::new(0.0f64);
    let speed = RwSignal::new(1.0f64);
    let pending_seek = RwSignal::new(None::<f64>);
    let pointer_state = StoredValue::new(WaveformPointerState::Idle);
    let here = StoredValue::new(());

    let total_secs = move || effective_voice_duration_secs(measured_duration.get(), duration_ms);
    let progress = move || {
        let dur = total_secs();
        if dur > 0.0 {
            (current_secs.get() / dur).clamp(0.0, 1.0)
        } else {
            0.0
        }
    };
    let call_active =
        move || ui.call.with(Option::is_some) || ui.incoming_call.with(Option::is_some);

    // Single-active-player & call-start coordination: pause whenever another voice message starts
    // or an outgoing/incoming call begins.
    {
        let msg_id = msg_id.clone();
        Effect::new(move || {
            let active_id = ui.active_voice_id.get();
            let in_call = call_active();
            if in_call || active_id.as_deref() != Some(msg_id.as_str()) {
                if let Some(audio) = audio_ref.try_get_untracked().flatten()
                    && !audio.paused()
                {
                    let _ = audio.pause();
                }
                let _ = playing.try_set(false);
            }
        });
    }

    stop_media_on_cleanup(audio_ref);
    {
        let msg_id = msg_id.clone();
        on_cleanup(move || {
            if let Some(Some(url)) = src_url.try_update(Option::take) {
                release(&url);
            }
            if ui
                .active_voice_id
                .try_with_untracked(|cur| cur.as_deref() == Some(msg_id.as_str()))
                == Some(true)
            {
                let _ = ui.active_voice_id.try_set(None);
            }
        });
    }

    let apply_src = {
        let msg_id = msg_id.clone();
        move |url: String, auto_play: bool| {
            if here.try_get_value().is_none() {
                release(&url);
                return;
            }
            match src_url.try_update(|slot| slot.replace(url.clone())) {
                Some(Some(old)) => release(&old),
                Some(None) => {}
                None => {
                    release(&url);
                    return;
                }
            }
            let _ = loading.try_set(false);
            if let Some(audio) = audio_ref.try_get_untracked().flatten() {
                audio.set_src(&url);
                audio.set_playback_rate(speed.try_get_untracked().unwrap_or(1.0));
                let should_play = auto_play
                    && ui
                        .active_voice_id
                        .try_with_untracked(|cur| cur.as_deref() == Some(msg_id.as_str()))
                        == Some(true)
                    && ui.call.try_with_untracked(Option::is_none) == Some(true)
                    && ui.incoming_call.try_with_untracked(Option::is_none) == Some(true);
                if should_play {
                    play_audio_element(&audio, playing, loading, error_msg, ui, msg_id.clone());
                }
            }
        }
    };

    let toggle_play = {
        let msg_id = msg_id.clone();
        let apply_src = apply_src.clone();
        move || {
            if waiting_upload {
                return;
            }
            if ui.call.with_untracked(Option::is_some)
                || ui.incoming_call.with_untracked(Option::is_some)
            {
                ui.notify("Voice message playback is paused during a call.");
                return;
            }
            if playing.get_untracked() {
                if let Some(audio) = audio_ref.try_get_untracked().flatten() {
                    let _ = audio.pause();
                }
                if ui
                    .active_voice_id
                    .with_untracked(|cur| cur.as_deref() == Some(msg_id.as_str()))
                {
                    ui.active_voice_id.set(None);
                }
                playing.set(false);
                return;
            }
            ui.active_voice_id.set(Some(msg_id.clone()));
            error_msg.set(None);

            if src_url.with_untracked(Option::is_some) {
                if let Some(audio) = audio_ref.try_get_untracked().flatten() {
                    audio.set_playback_rate(speed.get_untracked());
                    if can_seek_audio_ready_state(audio.ready_state())
                        && let Some(seek_t) = pending_seek.try_update(Option::take).flatten()
                    {
                        audio.set_current_time(seek_t);
                    }
                    play_audio_element(&audio, playing, loading, error_msg, ui, msg_id.clone());
                }
                return;
            }

            if loading.get_untracked() {
                return;
            }
            // Synchronously prime `<audio>` inside the tap gesture before `spawn_local` awaits
            // stream/blob preparation so iOS Safari preserves playback activation on first tap.
            if let Some(audio) = audio_ref.try_get_untracked().flatten() {
                audio.load();
            }
            loading.set(true);
            let remote = remote_stored.get_value();
            let apply_src = apply_src.clone();
            spawn_local(async move {
                // Prefer Service Worker streaming (/media/<token>); fall back to full encrypted
                // download + tracked blob: URL when SW streaming is unavailable.
                if let Some(url) = engine()
                    .stream(remote.peer, remote.index, &remote.pointer, remote.clock)
                    .await
                {
                    apply_src(url, true);
                    return;
                }
                if here.try_get_value().is_none() {
                    return;
                }
                match decrypt_voice_blob_url(&remote, here).await {
                    Ok(Some(url)) => apply_src(url, true),
                    Ok(None) => {
                        let _ = loading.try_set(false);
                    }
                    Err(err) => {
                        let _ = loading.try_set(false);
                        let _ = error_msg.try_set(Some(err));
                    }
                }
            });
        }
    };

    let seek_to_secs = move |target_secs: f64| {
        let dur = effective_voice_duration_secs(
            measured_duration.try_get_untracked().unwrap_or(f64::NAN),
            duration_ms,
        );
        let clamped = if dur > 0.0 {
            target_secs.clamp(0.0, dur)
        } else {
            0.0
        };
        let _ = current_secs.try_set(clamped);
        let applied = src_url.try_with_untracked(Option::is_some) == Some(true)
            && audio_ref
                .try_get_untracked()
                .flatten()
                .is_some_and(|audio| {
                    if can_seek_audio_ready_state(audio.ready_state()) {
                        audio.set_current_time(clamped);
                        true
                    } else {
                        false
                    }
                });
        if applied {
            let _ = pending_seek.try_set(None);
        } else {
            let _ = pending_seek.try_set(Some(clamped));
        }
    };

    let seek_by_client_x = move |client_x: f64| {
        let Some(wave) = wave_ref.try_get_untracked().flatten() else {
            return;
        };
        let rect = wave.get_bounding_client_rect();
        if rect.width() <= 0.0 {
            return;
        }
        let ratio = ((client_x - rect.left()) / rect.width()).clamp(0.0, 1.0);
        let dur = effective_voice_duration_secs(
            measured_duration.try_get_untracked().unwrap_or(f64::NAN),
            duration_ms,
        );
        if dur > 0.0 {
            seek_to_secs(ratio * dur);
        }
    };

    let on_pointerdown = move |event: ev::PointerEvent| {
        if waiting_upload || event.button() != 0 {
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

    let on_keydown = {
        let toggle_play = toggle_play.clone();
        move |event: ev::KeyboardEvent| {
            let dur = effective_voice_duration_secs(
                measured_duration.try_get_untracked().unwrap_or(f64::NAN),
                duration_ms,
            );
            let cur = current_secs.try_get_untracked().unwrap_or(0.0);
            match event.key().as_str() {
                "ArrowLeft" | "ArrowDown" => {
                    event.prevent_default();
                    seek_to_secs(cur - 5.0);
                }
                "ArrowRight" | "ArrowUp" => {
                    event.prevent_default();
                    seek_to_secs(cur + 5.0);
                }
                "Home" => {
                    event.prevent_default();
                    seek_to_secs(0.0);
                }
                "End" => {
                    event.prevent_default();
                    seek_to_secs(dur);
                }
                " " | "Enter" => {
                    event.prevent_default();
                    toggle_play();
                }
                _ => {}
            }
        }
    };

    let on_audio_error = {
        let apply_src = apply_src.clone();
        move |_| {
            if here.try_get_value().is_none() {
                return;
            }
            let Some(current) = src_url.try_get_untracked().flatten() else {
                return;
            };
            if let Some(audio) = audio_ref.try_get_untracked().flatten() {
                stop_media(&audio);
            }
            let _ = playing.try_set(false);
            let is_sw_stream = current.starts_with("/media/");
            if let Some(Some(url)) = src_url.try_update(Option::take) {
                release(&url);
            }
            if is_sw_stream && stream_fallback_tried.try_get_value() == Some(false) {
                let _ = stream_fallback_tried.try_set_value(true);
                let _ = loading.try_set(true);
                let Some(remote) = remote_stored.try_get_value() else {
                    let _ = loading.try_set(false);
                    return;
                };
                let apply_src = apply_src.clone();
                spawn_local(async move {
                    match decrypt_voice_blob_url(&remote, here).await {
                        Ok(Some(url)) => apply_src(url, true),
                        Ok(None) => {
                            let _ = loading.try_set(false);
                        }
                        Err(err) => {
                            let _ = loading.try_set(false);
                            let _ = error_msg.try_set(Some(err));
                        }
                    }
                });
            } else {
                let _ = loading.try_set(false);
                let _ = error_msg.try_set(Some("Could not play voice message.".to_string()));
            }
        }
    };

    let on_loadedmetadata = move |_| {
        if here.try_get_value().is_none() {
            return;
        }
        if let Some(audio) = audio_ref.try_get_untracked().flatten() {
            let dur = audio.duration();
            if dur.is_finite() && dur > 0.0 {
                let _ = measured_duration.try_set(dur);
            }
            audio.set_playback_rate(speed.try_get_untracked().unwrap_or(1.0));
            if can_seek_audio_ready_state(audio.ready_state())
                && let Some(seek_t) = pending_seek.try_update(Option::take).flatten()
            {
                audio.set_current_time(seek_t);
            }
        }
    };

    let on_durationchange = move |_| {
        if here.try_get_value().is_none() {
            return;
        }
        if let Some(audio) = audio_ref.try_get_untracked().flatten() {
            let dur = audio.duration();
            if dur.is_finite() && dur > 0.0 {
                let _ = measured_duration.try_set(dur);
            }
        }
    };

    let on_timeupdate = move |_| {
        if here.try_get_value().is_none()
            || pointer_state.try_with_value(WaveformPointerState::is_scrubbing) == Some(true)
        {
            return;
        }
        if let Some(audio) = audio_ref.try_get_untracked().flatten() {
            let t = audio.current_time();
            if t.is_finite() && t >= 0.0 {
                let _ = current_secs.try_set(t);
            }
        }
    };

    let on_play = {
        let msg_id = msg_id.clone();
        move |_| {
            if here.try_get_value().is_none() {
                return;
            }
            let _ = playing.try_set(true);
            let _ = loading.try_set(false);
            let _ = error_msg.try_set(None);
            if ui
                .active_voice_id
                .try_with_untracked(|cur| cur.as_deref() != Some(msg_id.as_str()))
                == Some(true)
            {
                let _ = ui.active_voice_id.try_set(Some(msg_id.clone()));
            }
        }
    };

    let on_pause = move |_| {
        let _ = playing.try_set(false);
    };

    let on_ended = {
        let msg_id = msg_id.clone();
        move |_| {
            let _ = playing.try_set(false);
            let _ = current_secs.try_set(0.0);
            if let Some(audio) = audio_ref.try_get_untracked().flatten()
                && can_seek_audio_ready_state(audio.ready_state())
            {
                audio.set_current_time(0.0);
            }
            if ui
                .active_voice_id
                .try_with_untracked(|cur| cur.as_deref() == Some(msg_id.as_str()))
                == Some(true)
            {
                let _ = ui.active_voice_id.try_set(None);
            }
        }
    };

    let cycle_speed = move |_| {
        let next = next_playback_speed(speed.try_get_untracked().unwrap_or(1.0));
        let _ = speed.try_set(next);
        if let Some(audio) = audio_ref.try_get_untracked().flatten() {
            audio.set_playback_rate(next);
        }
    };
    let speed_boosted = move || speed.get() > 1.05;

    view! {
        <div
            class="voice-bubble"
            class:playing=move || playing.get()
            class:loading=move || loading.get()
            data-testid="voice-bubble"
        >
            <audio
                node_ref=audio_ref
                class="voice-audio-el"
                preload="none"
                on:loadedmetadata=on_loadedmetadata
                on:durationchange=on_durationchange
                on:timeupdate=on_timeupdate
                on:play=on_play
                on:pause=on_pause
                on:ended=on_ended
                on:error=on_audio_error
            ></audio>

            <button
                type="button"
                class="btn icon primary voice-play-btn"
                data-testid="voice-play-btn"
                disabled=move || waiting_upload || call_active()
                aria-label=move || {
                    if waiting_upload {
                        "Voice message waiting to upload"
                    } else if loading.get() {
                        "Loading voice message"
                    } else if playing.get() {
                        "Pause voice message"
                    } else {
                        "Play voice message"
                    }
                }
                title=move || {
                    if waiting_upload {
                        "Waiting for upload to start…"
                    } else if call_active() {
                        "Unavailable during an active call"
                    } else if playing.get() {
                        "Pause"
                    } else {
                        "Play voice message"
                    }
                }
                on:click=move |_| toggle_play()
            >
                {move || {
                    if loading.get() {
                        view! { <span class="kdf-spinner voice-spinner" aria-hidden="true"></span> }
                            .into_any()
                    } else if playing.get() {
                        icon(Icon::Pause).into_any()
                    } else {
                        icon(Icon::Resume).into_any()
                    }
                }}
            </button>

            <div class="voice-body">
                <div
                    class="voice-waveform"
                    node_ref=wave_ref
                    role="slider"
                    tabindex="0"
                    data-testid="voice-waveform"
                    aria-label="Voice message playback position"
                    aria-valuemin="0"
                    aria-valuemax=move || format!("{}", total_secs().round() as u64)
                    aria-valuenow=move || format!("{}", current_secs.get().floor() as u64)
                    aria-valuetext=move || {
                        voice_time_label(current_secs.get(), total_secs(), true)
                    }
                    on:pointerdown=on_pointerdown
                    on:pointermove=on_pointermove
                    on:pointerup=on_pointerup
                    on:pointercancel=on_pointercancel
                    on:pointerleave=on_pointerleave
                    on:keydown=on_keydown
                >
                    <svg
                        class="voice-wave-svg"
                        viewBox="0 0 200 32"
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
                    </svg>
                </div>
                <div class="voice-foot">
                    <span
                        class="voice-time"
                        class:error=move || error_msg.with(Option::is_some)
                        data-testid="voice-duration"
                    >
                        {move || {
                            if let Some(err) = error_msg.get() {
                                err
                            } else if waiting_upload {
                                format!(
                                    "{} · waiting",
                                    voice_time_label(0.0, total_secs(), false)
                                )
                            } else {
                                voice_time_label(
                                    current_secs.get(),
                                    total_secs(),
                                    playing.get(),
                                )
                            }
                        }}
                    </span>
                    <button
                        type="button"
                        class="btn small toggle voice-speed"
                        class:on=speed_boosted
                        data-testid="voice-speed-btn"
                        aria-label=move || {
                            format!("Playback speed {}", format_playback_speed(speed.get()))
                        }
                        title="Change playback speed"
                        on:click=cycle_speed
                    >
                        {move || format_playback_speed(speed.get())}
                    </button>
                </div>
            </div>
        </div>
    }
}
