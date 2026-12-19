//! Browser voice-message recording wrapper over the shared JS `MediaRecorder` / `AnalyserNode`
//! helpers in [`crate::call::bridge`].
//!
//! Only one voice recording may be active at a time so [`cancel_active`] can synchronously stop
//! `MediaRecorder`, stop all microphone tracks, disconnect the `AnalyserNode`, and discard unsent
//! buffers on `pagehide`, vault lock, or incoming call acceptance.
//!
//! **AudioContext ownership:** the underlying browser `AudioContext` (`sharedAudioCtx` in
//! `crate::call::bridge`) is intentionally shared and kept alive across recordings and calls once
//! unlocked inside a user gesture (required by iOS/macOS Safari autoplay rules). Recording teardown
//! disconnects only this recording's `MediaStreamAudioSourceNode`/`AnalyserNode` without closing
//! the shared context; full context shutdown occurs when the page unloads.
//!
//! **MIME single source of truth:** [`VOICE_MIME_CANDIDATES`] and [`normalize_voice_mime`] are the
//! sole candidate-priority and MIME/extension rules executed at runtime and covered by unit tests.

use std::cell::Cell;
#[cfg(target_arch = "wasm32")]
use std::cell::RefCell;

#[cfg(target_arch = "wasm32")]
use js_sys::{Array, Date, Reflect, Uint8Array};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::{JsCast, JsValue, closure::Closure};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen_futures::{JsFuture, spawn_local};

#[cfg(target_arch = "wasm32")]
use crate::{
    call::bridge::{
        js_voice_cancel_active, js_voice_is_finalizing, js_voice_is_paused, js_voice_is_recording,
        js_voice_is_supported, js_voice_make_file, js_voice_pause, js_voice_resume, js_voice_start,
        js_voice_stop,
    },
    content::MAX_VOICE_WAVEFORM_BYTES,
    util::js_error,
};

/// Maximum voice-message recording duration in milliseconds (600 seconds / 10 minutes).
#[allow(dead_code)]
pub const MAX_VOICE_DURATION_MS: u32 = 600_000;
/// Target number of quantized waveform peak bars (`0..=255`) per recorded voice note.
#[allow(dead_code)]
pub const VOICE_WAVEFORM_BARS: usize = 40;
/// Preferred `MediaRecorder` MIME candidates in cross-browser compatibility priority order
/// (AAC-in-MP4 first so recordings from Safari, Chrome 126+, and Android play universally on all
/// iOS/macOS Safari, Chrome, and Firefox versions, falling back to WebM Opus then Ogg Opus).
#[allow(dead_code)]
pub const VOICE_MIME_CANDIDATES: &[(&str, &str, &str)] = &[
    ("audio/mp4;codecs=mp4a.40.2", "m4a", "audio/mp4"),
    ("audio/mp4", "m4a", "audio/mp4"),
    ("audio/webm;codecs=opus", "weba", "audio/webm"),
    ("audio/webm", "weba", "audio/webm"),
    ("audio/ogg;codecs=opus", "ogg", "audio/ogg"),
];

#[cfg(target_arch = "wasm32")]
fn voice_mime_probe_array() -> Array {
    VOICE_MIME_CANDIDATES
        .iter()
        .map(|(mime, _, _)| JsValue::from_str(mime))
        .collect()
}

/// Canonical `(clean_mime, file_extension)` mapping for supported voice audio MIME types,
/// shared by recording capture ([`normalize_voice_mime`]) and playback
/// ([`crate::app::voice::normalize_declared_voice_mime`]).
#[allow(dead_code)]
pub fn canonical_voice_mime_and_ext(raw: &str) -> Option<(&'static str, &'static str)> {
    let essence = raw.split(';').next().unwrap_or("").trim();
    if essence.eq_ignore_ascii_case("audio/mp4")
        || essence.eq_ignore_ascii_case("audio/x-m4a")
        || essence.eq_ignore_ascii_case("audio/aac")
        || essence.eq_ignore_ascii_case("video/mp4")
    {
        Some(("audio/mp4", "m4a"))
    } else if essence.eq_ignore_ascii_case("audio/webm")
        || essence.eq_ignore_ascii_case("video/webm")
    {
        Some(("audio/webm", "weba"))
    } else if essence.eq_ignore_ascii_case("audio/ogg")
        || essence.eq_ignore_ascii_case("application/ogg")
    {
        Some(("audio/ogg", "ogg"))
    } else if essence.eq_ignore_ascii_case("audio/mpeg")
        || essence.eq_ignore_ascii_case("audio/mp3")
    {
        Some(("audio/mpeg", "mp3"))
    } else if essence.eq_ignore_ascii_case("audio/wav")
        || essence.eq_ignore_ascii_case("audio/wave")
        || essence.eq_ignore_ascii_case("audio/x-wav")
    {
        Some(("audio/wav", "wav"))
    } else if essence.eq_ignore_ascii_case("audio/flac") {
        Some(("audio/flac", "flac"))
    } else {
        None
    }
}

/// Normalize an observed `MediaRecorder.mimeType` (which may carry codec parameters or be empty)
/// into a canonical `(clean_mime, file_extension)` pair, falling back to `fallback_mime`.
#[allow(dead_code)]
pub fn normalize_voice_mime(actual_mime: Option<&str>, fallback_mime: &str) -> (String, String) {
    if let Some(raw) = actual_mime.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some((clean, ext)) = canonical_voice_mime_and_ext(raw) {
            return (clean.to_string(), ext.to_string());
        }
        let essence = raw
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if essence.starts_with("audio/") {
            let fallback_ext =
                canonical_voice_mime_and_ext(fallback_mime).map_or("m4a", |(_, ext)| ext);
            return (essence, fallback_ext.to_string());
        }
    }
    if let Some((clean, ext)) = canonical_voice_mime_and_ext(fallback_mime) {
        return (clean.to_string(), ext.to_string());
    }
    ("audio/mp4".to_string(), "m4a".to_string())
}

#[cfg(target_arch = "wasm32")]
fn build_voice_filename(ext: &str) -> String {
    let d = Date::new_0();
    format!(
        "voice-{:04}{:02}{:02}-{:02}{:02}{:02}.{ext}",
        d.get_full_year(),
        d.get_month() + 1,
        d.get_date(),
        d.get_hours(),
        d.get_minutes(),
        d.get_seconds()
    )
}

/// How the underlying `MediaRecorder` finalized the audio capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum VoiceStopStatus {
    /// `MediaRecorder` fired its normal `onstop` completion sequence.
    Complete,
    /// The finalization watchdog fired before `onstop`, recovering only buffered partial chunks.
    TimedOut,
    /// `MediaRecorder.stop()` threw an exception, recovering only previously flushed chunks.
    StopFailed,
}

#[allow(dead_code)]
impl VoiceStopStatus {
    /// Parse the JS bridge's `stopStatus` string conservatively (unknown values default to
    /// [`Self::StopFailed`] so callers never silently auto-send unverified partial audio).
    pub fn parse(raw: Option<&str>) -> Self {
        match raw.map(str::trim) {
            Some("complete") => Self::Complete,
            Some("timeout") => Self::TimedOut,
            _ => Self::StopFailed,
        }
    }

    /// Whether the recording did not complete its normal stop sequence and may be truncated.
    pub const fn is_incomplete(self) -> bool {
        !matches!(self, Self::Complete)
    }
}

/// Finished voice-message recording ready for preview or
/// [`Engine::send_voice_note`](crate::engine::Engine::send_voice_note).
#[derive(Clone)]
#[allow(dead_code)]
pub struct RecordedVoice {
    pub file: web_sys::File,
    pub duration_ms: u32,
    pub waveform: Vec<u8>,
    pub mime: String,
    pub stop_status: VoiceStopStatus,
}

#[allow(dead_code)]
impl RecordedVoice {
    /// Whether this recording was recovered after a stop timeout or error and must be reviewed in
    /// preview rather than sent automatically.
    pub const fn is_incomplete(&self) -> bool {
        self.stop_status.is_incomplete()
    }
}

#[cfg(target_arch = "wasm32")]
struct RecorderClosures {
    _on_tick: Closure<dyn FnMut(u32, u8)>,
    _on_max_reached: Closure<dyn FnMut(bool)>,
    _on_error: Closure<dyn FnMut(String)>,
}

#[cfg(target_arch = "wasm32")]
thread_local! {
    static ACTIVE_CLOSURES: RefCell<Option<RecorderClosures>> = const { RefCell::new(None) };
    static NEXT_RECORDING_GEN: Cell<u64> = const { Cell::new(0) };
}

thread_local! {
    /// Tracks whether `stop_and_collect()` is currently awaiting `MediaRecorder` finalization so
    /// call setup (`cancel_active_unless_finalizing`) does not wipe recorded chunks mid-stop
    /// (`Round 8d H1`).
    static VOICE_FINALIZING_DEPTH: Cell<usize> = const { Cell::new(0) };
}

struct FinalizingGuard;

impl FinalizingGuard {
    fn enter() -> Self {
        VOICE_FINALIZING_DEPTH.with(|depth| depth.set(depth.get().saturating_add(1)));
        Self
    }
}

impl Drop for FinalizingGuard {
    fn drop(&mut self) {
        VOICE_FINALIZING_DEPTH.with(|depth| depth.set(depth.get().saturating_sub(1)));
    }
}

/// Whether either Rust's `stop_and_collect()` or JS's interrupted-finalization pipeline is
/// currently flushing a stopped recording into a `Blob`/`File` (`Round 8d H1`, `diff P2`).
pub fn is_finalizing() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        VOICE_FINALIZING_DEPTH.with(|depth| depth.get() > 0) || js_voice_is_finalizing()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        VOICE_FINALIZING_DEPTH.with(|depth| depth.get() > 0)
    }
}

#[cfg(any(target_arch = "wasm32", test))]
const fn should_clear_closures_for_gen(current_gen: u64, captured_gen: u64) -> bool {
    current_gen == captured_gen
}

#[cfg(target_arch = "wasm32")]
fn clear_closures_deferred() {
    let old = ACTIVE_CLOSURES.with(|slot| slot.borrow_mut().take());
    if let Some(closures) = old {
        // Defer dropping JS-bound closures until the next microtask so calling `cancel_active()`
        // from inside an `on_tick`, `on_max_reached`, or `on_error` callback never panics.
        spawn_local(async move {
            drop(closures);
        });
    }
}

/// Whether this browser exposes `MediaRecorder`, `getUserMedia`, and at least one supported
/// voice-recording audio format from [`VOICE_MIME_CANDIDATES`].
#[allow(dead_code)]
pub fn is_supported() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        let candidates = voice_mime_probe_array();
        js_voice_is_supported(&candidates)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        false
    }
}

/// Whether a voice recording is currently active.
#[allow(dead_code)]
pub fn is_recording() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        js_voice_is_recording()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        false
    }
}

/// Pause the active voice recording (`MediaRecorder.pause()`), freezing elapsed duration and
/// waveform sampling until [`resume_recording`] or [`stop_and_collect`]. Returns `true` if paused.
#[allow(dead_code)]
pub fn pause_recording() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        js_voice_pause()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        false
    }
}

/// Resume a paused voice recording (`MediaRecorder.resume()`). Returns `true` if resumed.
#[allow(dead_code)]
pub fn resume_recording() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        js_voice_resume()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        false
    }
}

/// Whether the currently active voice recording is paused.
#[allow(dead_code)]
pub fn is_paused() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        js_voice_is_paused()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        false
    }
}

/// Start capturing a voice message from the user's microphone.
///
/// - `on_tick(elapsed_ms, level)` fires ~10 times per second with elapsed milliseconds
///   (`0..=MAX_VOICE_DURATION_MS`) and quantized live level (`0..=255`).
/// - `on_max_reached(unexpected)` fires once when the 600-second / size cap is reached
///   (`unexpected == false`) or when the browser stops `MediaRecorder` unexpectedly after
///   capturing partial audio (`unexpected == true`); recording stops automatically and remains
///   collectable via [`stop_and_collect`].
/// - `on_error(message)` fires if `MediaRecorder` encounters a fatal error mid-recording.
#[allow(dead_code)]
pub async fn start_recording(
    on_tick: impl Fn(u32, u8) + 'static,
    on_max_reached: impl Fn(bool) + 'static,
    on_error: impl Fn(String) + 'static,
) -> Result<(), String> {
    #[cfg(target_arch = "wasm32")]
    {
        // `js_voice_start` synchronously unlocks the shared `AudioContext` inside the user tap
        // and cancels any previous JS recorder before awaiting `getUserMedia`; release only our
        // previous Rust closure bindings here to avoid duplicate unlock/cancel calls.
        clear_closures_deferred();
        let rec_gen = NEXT_RECORDING_GEN.with(|slot| {
            let next = slot.get().wrapping_add(1).max(1);
            slot.set(next);
            next
        });

        let on_tick_cb = Closure::<dyn FnMut(u32, u8)>::new(move |elapsed_ms: u32, level: u8| {
            on_tick(elapsed_ms, level);
        });
        let on_max_cb = Closure::<dyn FnMut(bool)>::new(move |unexpected: bool| {
            on_max_reached(unexpected);
        });
        let on_err_cb = Closure::<dyn FnMut(String)>::new(move |msg: String| {
            if NEXT_RECORDING_GEN.with(|slot| should_clear_closures_for_gen(slot.get(), rec_gen)) {
                clear_closures_deferred();
            }
            on_error(msg);
        });

        let candidates = voice_mime_probe_array();
        let promise = js_voice_start(
            &candidates,
            on_tick_cb.as_ref().unchecked_ref(),
            on_max_cb.as_ref().unchecked_ref(),
            on_err_cb.as_ref().unchecked_ref(),
        );
        ACTIVE_CLOSURES.with(|slot| {
            *slot.borrow_mut() = Some(RecorderClosures {
                _on_tick: on_tick_cb,
                _on_max_reached: on_max_cb,
                _on_error: on_err_cb,
            });
        });

        match JsFuture::from(promise).await {
            Ok(_) => Ok(()),
            Err(err) => {
                if NEXT_RECORDING_GEN
                    .with(|slot| should_clear_closures_for_gen(slot.get(), rec_gen))
                {
                    cancel_active();
                }
                Err(js_error(err))
            }
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (on_tick, on_max_reached, on_error);
        Err("Voice recording is only available in a browser environment.".to_string())
    }
}

/// Stop the active voice recording, release the microphone, normalize its MIME/extension via
/// [`normalize_voice_mime`], and collect the recorded [`web_sys::File`], duration in milliseconds,
/// quantized 40-bar waveform peaks, and explicit [`VoiceStopStatus`].
#[allow(dead_code)]
pub async fn stop_and_collect() -> Result<RecordedVoice, String> {
    let _finalizing = FinalizingGuard::enter();
    #[cfg(target_arch = "wasm32")]
    {
        let rec_gen = NEXT_RECORDING_GEN.with(Cell::get);
        let res = JsFuture::from(js_voice_stop()).await;
        if NEXT_RECORDING_GEN.with(|slot| should_clear_closures_for_gen(slot.get(), rec_gen)) {
            clear_closures_deferred();
        }
        let value = res.map_err(js_error)?;

        let blob_val = Reflect::get(&value, &JsValue::from_str("blob")).map_err(js_error)?;
        let blob: web_sys::Blob = blob_val
            .dyn_into()
            .map_err(|_| "Voice recorder returned an invalid Blob object.".to_string())?;
        let observed_mime = Reflect::get(&value, &JsValue::from_str("observedMime"))
            .map_err(js_error)?
            .as_string();
        let fallback_mime = Reflect::get(&value, &JsValue::from_str("fallbackMime"))
            .map_err(js_error)?
            .as_string()
            .unwrap_or_default();
        if observed_mime
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
            && fallback_mime.trim().is_empty()
        {
            return Err(
                "Browser did not report the recorded voice audio format; cannot safely package it."
                    .to_string(),
            );
        }
        let (mime, ext) = normalize_voice_mime(observed_mime.as_deref(), &fallback_mime);
        let filename = build_voice_filename(&ext);
        let file = js_voice_make_file(&blob, &filename, &mime).map_err(js_error)?;

        let duration_ms = Reflect::get(&value, &JsValue::from_str("durationMs"))
            .map_err(js_error)?
            .as_f64()
            .filter(|v| v.is_finite() && *v >= 0.0)
            .map_or(0, |v| {
                (v.round() as u64).min(u64::from(MAX_VOICE_DURATION_MS)) as u32
            });
        let stop_status = VoiceStopStatus::parse(
            Reflect::get(&value, &JsValue::from_str("stopStatus"))
                .map_err(js_error)?
                .as_string()
                .as_deref(),
        );
        let waveform_val =
            Reflect::get(&value, &JsValue::from_str("waveform")).map_err(js_error)?;
        let mut waveform = if let Ok(arr) = waveform_val.dyn_into::<Uint8Array>() {
            arr.to_vec()
        } else {
            Vec::new()
        };
        if waveform.len() > MAX_VOICE_WAVEFORM_BYTES {
            waveform.truncate(MAX_VOICE_WAVEFORM_BYTES);
        }

        Ok(RecordedVoice {
            file,
            duration_ms,
            waveform,
            mime,
            stop_status,
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        Err("Voice recording is only available in a browser environment.".to_string())
    }
}

/// Synchronously abort any active voice recording: stops `MediaRecorder`, stops all microphone
/// tracks, disconnects the analyser node (keeping the shared `AudioContext` gesture-unlocked for
/// subsequent recordings and calls), and discards unsent audio buffers. Safe to call on `pagehide`,
/// vault lock, or incoming call acceptance.
pub fn cancel_active() {
    #[cfg(target_arch = "wasm32")]
    {
        js_voice_cancel_active();
        clear_closures_deferred();
    }
}

/// Abort active microphone capture for an incoming/outgoing call unless the recorder is already
/// finalizing (`stop_and_collect` in flight), letting the stopped clip settle safely into preview
/// instead of discarding collected chunks (`Round 8d H1`).
pub fn cancel_active_unless_finalizing() {
    if is_finalizing() {
        return;
    }
    cancel_active();
}

/// Downsample arbitrary raw level samples (`0..=255`) into `bars` quantized peak bars (`0..=255`).
#[allow(dead_code)]
pub fn downsample_waveform(samples: &[u8], bars: usize) -> Vec<u8> {
    if samples.is_empty() || bars == 0 {
        return Vec::new();
    }
    let n = samples.len();
    let mut out = Vec::with_capacity(bars);
    for i in 0..bars {
        let start = (i * n) / bars;
        let end = (((i + 1) * n) / bars).max(start + 1).min(n);
        let peak = samples[start..end].iter().copied().max().unwrap_or(0);
        out.push(peak);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn downsample_waveform_handles_empty_short_and_long_inputs() {
        assert!(downsample_waveform(&[], 40).is_empty());
        assert!(downsample_waveform(&[10, 20], 0).is_empty());

        let short = downsample_waveform(&[10, 200, 50], 6);
        assert_eq!(short, vec![10, 10, 200, 200, 50, 50]);

        let long: Vec<u8> = (0u8..200).collect();
        let bars = downsample_waveform(&long, VOICE_WAVEFORM_BARS);
        assert_eq!(bars.len(), VOICE_WAVEFORM_BARS);
        assert_eq!(bars[0], 4);
        assert_eq!(*bars.last().unwrap(), 199);
        assert!(bars.windows(2).all(|w| w[0] <= w[1]));
    }

    #[test]
    fn voice_mime_candidates_prioritize_universal_safari_compatible_mp4() {
        let mimes: Vec<&str> = VOICE_MIME_CANDIDATES.iter().map(|(m, _, _)| *m).collect();
        assert_eq!(
            mimes,
            vec![
                "audio/mp4;codecs=mp4a.40.2",
                "audio/mp4",
                "audio/webm;codecs=opus",
                "audio/webm",
                "audio/ogg;codecs=opus",
            ]
        );
    }

    #[test]
    fn normalize_voice_mime_derives_clean_mime_and_ext_from_actual_recorder_type() {
        assert_eq!(
            normalize_voice_mime(Some("audio/mp4; codecs=\"mp4a.40.2\""), "audio/webm"),
            ("audio/mp4".to_string(), "m4a".to_string())
        );
        assert_eq!(
            normalize_voice_mime(Some("audio/webm;codecs=opus"), "audio/mp4"),
            ("audio/webm".to_string(), "weba".to_string())
        );
        assert_eq!(
            normalize_voice_mime(Some("audio/ogg;codecs=opus"), "audio/mp4"),
            ("audio/ogg".to_string(), "ogg".to_string())
        );
        // Safari/fallback `new MediaRecorder(stream)` reporting `video/mp4` for audio-only stream
        // still normalizes to `audio/mp4` + `.m4a`.
        assert_eq!(
            normalize_voice_mime(Some("video/mp4"), "audio/webm"),
            ("audio/mp4".to_string(), "m4a".to_string())
        );
        // Empty or missing `recorder.mimeType` falls back to the selected candidate format.
        assert_eq!(
            normalize_voice_mime(Some(""), "audio/webm;codecs=opus"),
            ("audio/webm".to_string(), "weba".to_string())
        );
        assert_eq!(
            normalize_voice_mime(None, "audio/mp4"),
            ("audio/mp4".to_string(), "m4a".to_string())
        );
        // MP3 and FLAC normalize consistently between capture and playback.
        assert_eq!(
            normalize_voice_mime(Some("audio/mp3"), "audio/mp4"),
            ("audio/mpeg".to_string(), "mp3".to_string())
        );
        assert_eq!(
            normalize_voice_mime(Some("audio/mpeg"), "audio/mp4"),
            ("audio/mpeg".to_string(), "mp3".to_string())
        );
        assert_eq!(
            normalize_voice_mime(Some("audio/flac"), "audio/mp4"),
            ("audio/flac".to_string(), "flac".to_string())
        );
    }

    #[test]
    fn voice_stop_status_flags_timeout_and_stop_error_as_incomplete() {
        assert_eq!(
            VoiceStopStatus::parse(Some("complete")),
            VoiceStopStatus::Complete
        );
        assert!(!VoiceStopStatus::Complete.is_incomplete());

        assert_eq!(
            VoiceStopStatus::parse(Some("timeout")),
            VoiceStopStatus::TimedOut
        );
        assert!(VoiceStopStatus::TimedOut.is_incomplete());

        assert_eq!(
            VoiceStopStatus::parse(Some("stop_error")),
            VoiceStopStatus::StopFailed
        );
        assert!(VoiceStopStatus::StopFailed.is_incomplete());

        // Missing or unexpected status defaults conservatively to incomplete.
        assert_eq!(VoiceStopStatus::parse(None), VoiceStopStatus::StopFailed);
        assert_eq!(
            VoiceStopStatus::parse(Some("unexpected")),
            VoiceStopStatus::StopFailed
        );
    }

    #[test]
    fn stop_and_collect_generation_guard_only_clears_matching_recording() {
        assert!(should_clear_closures_for_gen(1, 1));
        assert!(!should_clear_closures_for_gen(2, 1));
        assert!(!should_clear_closures_for_gen(0, 1));
    }
}
