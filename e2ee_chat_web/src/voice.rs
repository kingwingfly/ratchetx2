//! Browser voice-message recording wrapper over the shared JS `MediaRecorder` / `AnalyserNode`
//! helpers in [`crate::call::bridge`].
//!
//! Only one voice recording may be active at a time so [`cancel_active`] can synchronously stop
//! microphone tracks, close `AudioContext`, and discard unsent buffers on `pagehide`, vault lock,
//! or incoming call acceptance.

#[cfg(target_arch = "wasm32")]
use std::cell::{Cell, RefCell};

#[cfg(target_arch = "wasm32")]
use js_sys::{Reflect, Uint8Array};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::{JsCast, JsValue, closure::Closure};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen_futures::{JsFuture, spawn_local};

#[cfg(target_arch = "wasm32")]
use crate::{
    call::bridge::{
        js_voice_cancel_active, js_voice_is_recording, js_voice_is_supported, js_voice_start,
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

/// Finished voice-message recording ready to pass to
/// [`Engine::send_voice_note`](crate::engine::Engine::send_voice_note).
#[derive(Clone)]
#[allow(dead_code)]
pub struct RecordedVoice {
    pub file: web_sys::File,
    pub duration_ms: u32,
    pub waveform: Vec<u8>,
    pub mime: String,
}

#[cfg(target_arch = "wasm32")]
struct RecorderClosures {
    _on_tick: Closure<dyn FnMut(u32, u8)>,
    _on_max_reached: Closure<dyn FnMut()>,
    _on_error: Closure<dyn FnMut(String)>,
}

#[cfg(target_arch = "wasm32")]
thread_local! {
    static ACTIVE_CLOSURES: RefCell<Option<RecorderClosures>> = const { RefCell::new(None) };
    static NEXT_RECORDING_GEN: Cell<u64> = const { Cell::new(0) };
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
/// voice-recording audio format (`audio/ogg;codecs=opus`, `audio/webm;codecs=opus`, or `audio/mp4`).
#[allow(dead_code)]
pub fn is_supported() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        js_voice_is_supported()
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

/// Start capturing a voice message from the user's microphone.
///
/// - `on_tick(elapsed_ms, level)` fires ~10 times per second with elapsed milliseconds
///   (`0..=MAX_VOICE_DURATION_MS`) and quantized live level (`0..=255`).
/// - `on_max_reached()` fires once when the 600-second recording cap is reached (recording stops
///   automatically and remains collectable via [`stop_and_collect`]).
/// - `on_error(message)` fires if `MediaRecorder` encounters a fatal error mid-recording.
#[allow(dead_code)]
pub async fn start_recording(
    on_tick: impl Fn(u32, u8) + 'static,
    on_max_reached: impl Fn() + 'static,
    on_error: impl Fn(String) + 'static,
) -> Result<(), String> {
    #[cfg(target_arch = "wasm32")]
    {
        cancel_active();
        let rec_gen = NEXT_RECORDING_GEN.with(|slot| {
            let next = slot.get().wrapping_add(1).max(1);
            slot.set(next);
            next
        });

        let on_tick_cb = Closure::<dyn FnMut(u32, u8)>::new(move |elapsed_ms: u32, level: u8| {
            on_tick(elapsed_ms, level);
        });
        let on_max_cb = Closure::<dyn FnMut()>::new(move || {
            on_max_reached();
        });
        let on_err_cb = Closure::<dyn FnMut(String)>::new(move |msg: String| {
            if NEXT_RECORDING_GEN.with(|slot| slot.get() == rec_gen) {
                clear_closures_deferred();
            }
            on_error(msg);
        });

        let promise = js_voice_start(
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
                if NEXT_RECORDING_GEN.with(|slot| slot.get() == rec_gen) {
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

/// Stop the active voice recording, release the microphone, and collect the recorded
/// [`web_sys::File`], duration in milliseconds, and quantized 40-bar waveform peaks.
#[allow(dead_code)]
pub async fn stop_and_collect() -> Result<RecordedVoice, String> {
    #[cfg(target_arch = "wasm32")]
    {
        let res = JsFuture::from(js_voice_stop()).await;
        clear_closures_deferred();
        let value = res.map_err(js_error)?;

        let file_val = Reflect::get(&value, &JsValue::from_str("file")).map_err(js_error)?;
        let file: web_sys::File = file_val
            .dyn_into()
            .map_err(|_| "Voice recorder returned an invalid File object.".to_string())?;
        let duration_ms = Reflect::get(&value, &JsValue::from_str("durationMs"))
            .map_err(js_error)?
            .as_f64()
            .filter(|v| v.is_finite() && *v >= 0.0)
            .map_or(0, |v| {
                (v.round() as u64).min(u64::from(MAX_VOICE_DURATION_MS)) as u32
            });
        let mime = Reflect::get(&value, &JsValue::from_str("mime"))
            .map_err(js_error)?
            .as_string()
            .unwrap_or_else(|| file.type_());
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
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        Err("Voice recording is only available in a browser environment.".to_string())
    }
}

/// Synchronously abort any active voice recording: stops `MediaRecorder`, stops all microphone
/// tracks, closes `AudioContext`, and discards unsent audio buffers. Safe to call on `pagehide`,
/// vault lock, or incoming call acceptance.
pub fn cancel_active() {
    #[cfg(target_arch = "wasm32")]
    {
        js_voice_cancel_active();
        clear_closures_deferred();
    }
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
}
