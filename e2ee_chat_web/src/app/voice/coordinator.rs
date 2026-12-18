//! Pure voice playback helpers, shortcut resolution, consecutive autoplay discovery, and
//! blob-URL creation.

use leptos::prelude::*;
use wasm_bindgen::JsValue;

use crate::{
    state::{Body, MessageRow, RemoteFile, format_duration_secs},
    util::hex,
};

use super::super::media::register_blob_url;

/// Cycle playback speed cleanly across `1× -> 1.5× -> 2× -> 1×`.
pub(in crate::app) fn next_playback_speed(current: f64) -> f64 {
    if current < 1.25 {
        1.5
    } else if current < 1.75 {
        2.0
    } else {
        1.0
    }
}

/// Display label for a playback speed multiplier.
pub(in crate::app) fn format_playback_speed(rate: f64) -> &'static str {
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
pub(in crate::app) fn effective_voice_duration_secs(
    audio_duration: f64,
    meta_duration_ms: u32,
) -> f64 {
    if audio_duration.is_finite() && audio_duration > 0.0 {
        audio_duration
    } else if meta_duration_ms > 0 {
        f64::from(meta_duration_ms) / 1_000.0
    } else {
        0.0
    }
}

/// Format the bubble time readout (`"0:04 / 0:14"` while playing/scrubbed, `"0:14"` while idle).
pub(in crate::app) fn voice_time_label(current_secs: f64, total_secs: f64, active: bool) -> String {
    let total = format_duration_secs(total_secs.max(0.0).round() as u64);
    if active || current_secs >= 0.05 {
        let cur = format_duration_secs(current_secs.max(0.0).floor() as u64);
        format!("{cur} / {total}")
    } else {
        total
    }
}

/// Normalize a declared voice attachment MIME (stripping optional `; codecs=...` parameters)
/// to a canonical audio MIME type for `Blob` playback, sharing the canonical table in
/// [`crate::voice::canonical_voice_mime_and_ext`].
pub(in crate::app) fn normalize_declared_voice_mime(declared: &str) -> &'static str {
    crate::voice::canonical_voice_mime_and_ext(declared).map_or("audio/webm", |(mime, _)| mime)
}

/// Whether `HTMLMediaElement.readyState` is at least `HAVE_METADATA` (1), so assigning
/// `currentTime` will not throw `InvalidStateError` in WebKit.
pub(in crate::app) fn can_seek_audio_ready_state(ready_state: u16) -> bool {
    ready_state >= 1
}

/// Action triggered by a global keyboard shortcut while recording or previewing a voice message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::app) enum VoiceShortcutAction {
    None,
    Cancel,
    Send,
}

/// Resolve a global `keydown` event while the composer voice recorder or preview bar is active.
///
/// Active only when no modal/viewer dialog is open, no call overlay is expanded, the event was not
/// already handled (`default_prevented`), and no `Ctrl`/`Meta`/`Alt` modifiers are held:
/// - `Escape` (when `can_cancel`, including `Starting`/`Stopping`/`Finishing`) ->
///   [`VoiceShortcutAction::Cancel`]
/// - `Enter` (when `can_send`, without `Shift`, non-`repeat`, and not targeting an interactive
///   control such as a focused button, link, input, or slider) -> [`VoiceShortcutAction::Send`]
#[allow(clippy::too_many_arguments)]
pub(in crate::app) fn voice_recording_shortcut_action(
    can_cancel: bool,
    can_send: bool,
    dialog_open: bool,
    call_expanded: bool,
    default_prevented: bool,
    interactive_target: bool,
    key: &str,
    repeat: bool,
    shift: bool,
    ctrl: bool,
    meta: bool,
    alt: bool,
) -> VoiceShortcutAction {
    if default_prevented || dialog_open || call_expanded || ctrl || meta || alt {
        return VoiceShortcutAction::None;
    }
    match key {
        "Escape" if can_cancel => VoiceShortcutAction::Cancel,
        "Enter" if can_send && !shift && !repeat && !interactive_target => {
            VoiceShortcutAction::Send
        }
        _ => VoiceShortcutAction::None,
    }
}

/// Whether playing a chat voice message bubble must be blocked (during an active/incoming call or
/// while actively recording an unpaused voice note), returning a user-facing notice when blocked.
pub(in crate::app) fn should_block_voice_playback(
    call_active: bool,
    voice_recording: bool,
    voice_paused: bool,
) -> Option<&'static str> {
    if call_active {
        Some("Voice message playback is paused during a call.")
    } else if voice_recording && !voice_paused {
        Some("Pause or finish recording before playing voice messages.")
    } else {
        None
    }
}

/// Stable single-active-player and autoplay coordination key for a chat voice message bubble.
pub(in crate::app) fn voice_player_key(remote: &RemoteFile) -> String {
    format!("{}:{}", hex(remote.peer.as_bytes()), remote.index)
}

fn row_voice_info(row: &MessageRow) -> Option<(String, bool)> {
    let inspect = |body: &Body| match body {
        Body::Remote(remote) if remote.is_voice_note() => {
            let playable = !remote.gone && !remote.pointer.id.is_empty();
            Some((voice_player_key(remote), playable))
        }
        _ => None,
    };
    if let Some(signal) = row.remote_body_signal
        && let Some(info) = signal.try_with_untracked(|body| inspect(body))
    {
        return info;
    }
    inspect(&row.body)
}

/// Find the player key of the immediately following playable voice message in `messages`, or
/// `None` if `current_key` is unknown, is the last message, or the immediately next row is not
/// an uploaded, non-gone voice note.
pub(in crate::app) fn next_consecutive_voice_key(
    messages: &[MessageRow],
    current_key: &str,
) -> Option<String> {
    let pos = messages
        .iter()
        .position(|row| row_voice_info(row).is_some_and(|(key, _)| key == current_key))?;
    let next = messages.get(pos + 1)?;
    let (next_key, playable) = row_voice_info(next)?;
    playable.then_some(next_key)
}

/// Create a tracked `blob:` object URL directly from a recorded `web_sys::File` so preview
/// playback avoids copying audio bytes and `release()` / `pagehide` always revokes it.
pub(in crate::app) fn file_blob_url(file: &web_sys::File) -> Option<String> {
    if crate::glue::lock_released() || super::super::is_shutting_down() {
        return None;
    }
    let url = web_sys::Url::create_object_url_with_blob(file).ok()?;
    register_blob_url(&url);
    Some(url)
}

/// User-facing status text when `audio.play()` rejects (`None` for benign `AbortError` when
/// switching or pausing playback).
pub(in crate::app) fn voice_play_rejection_message(err_name: &str) -> Option<&'static str> {
    if err_name.eq_ignore_ascii_case("AbortError") {
        None
    } else if err_name.eq_ignore_ascii_case("NotAllowedError") {
        Some("Tap again to play")
    } else {
        Some("Could not play voice message.")
    }
}

pub(super) fn js_error_name(err: &JsValue) -> String {
    js_sys::Reflect::get(err, &JsValue::from_str("name"))
        .ok()
        .and_then(|v| v.as_string())
        .unwrap_or_default()
}
