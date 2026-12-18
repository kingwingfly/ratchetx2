use std::cell::Cell;

use leptos::{ev, html, prelude::*, task::spawn_local};
use pq_identity::AccountId;
use wasm_bindgen::JsCast;

use crate::{
    engine::AttachmentTarget,
    icon::{Icon, icon},
    state::{FailedDraft, Phase, format_duration_ms},
    util::hex,
};

use super::{
    common::{
        RafSlot, capture_writable_attachment_target, send_files_to_target, send_tracked_text,
    },
    engine,
    media::release,
    ui,
    voice::{
        LIVE_WAVEFORM_BARS, LiveWaveformMeter, MIN_VOICE_DURATION_MS, VoicePreviewPlayer,
        VoiceShortcutAction, file_blob_url, push_live_level, voice_recording_shortcut_action,
    },
};

/// Allocate a session-monotonic correlation ID for draft failure recovery (`P2 #3`).
fn next_draft_id() -> u64 {
    thread_local! {
        static NEXT_DRAFT_ID: Cell<u64> = const { Cell::new(0) };
    }
    NEXT_DRAFT_ID.with(|cell| {
        let next = cell.get().wrapping_add(1).max(1);
        cell.set(next);
        next
    })
}

/// Merge a restored failed draft into `current` without overwriting text typed afterward (`P2 #3`).
pub(super) fn merge_restored_draft(failed_text: &str, current: &str) -> String {
    if current.trim().is_empty() {
        failed_text.to_string()
    } else if failed_text.trim().is_empty() {
        current.to_string()
    } else {
        format!("{failed_text}\n\n{current}")
    }
}

/// Whether a composer `<textarea>` keydown event should submit the message as a bare `Enter`
/// (`P2 #9`).
#[allow(clippy::too_many_arguments)]
pub(super) fn should_submit_composer_keydown(
    autofocus_enabled: bool,
    key: &str,
    default_prevented: bool,
    repeat: bool,
    is_composing: bool,
    shift: bool,
    ctrl: bool,
    alt: bool,
    meta: bool,
) -> bool {
    autofocus_enabled
        && key == "Enter"
        && !default_prevented
        && !repeat
        && !is_composing
        && !shift
        && !ctrl
        && !alt
        && !meta
}

/// Lifecycle state of the in-composer voice message recorder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RecorderPhase {
    Idle,
    Starting,
    Recording,
    Paused,
    Stopping,
    Preview,
    Finishing,
}

/// Polite screen-reader status announcement emitted on meaningful recorder transitions (never on
/// 100 ms recording timer ticks) (`P2-13`).
pub(super) fn voice_recorder_status_announcement(
    prev: RecorderPhase,
    next: RecorderPhase,
    sent: bool,
) -> Option<&'static str> {
    if prev == next {
        return None;
    }
    match (prev, next) {
        (RecorderPhase::Paused, RecorderPhase::Recording) => Some("Voice recording resumed."),
        (_, RecorderPhase::Recording) => Some("Recording voice message."),
        (_, RecorderPhase::Paused) => Some("Voice recording paused."),
        (_, RecorderPhase::Preview) => Some("Voice message preview ready."),
        (RecorderPhase::Starting, RecorderPhase::Idle) => None,
        (_, RecorderPhase::Idle) => Some(if sent {
            "Voice message sent."
        } else {
            "Voice recording discarded."
        }),
        _ => None,
    }
}

/// Coarse UI layout mode derived from [`RecorderPhase`] so transitions within recording
/// (`Starting -> Recording <-> Paused -> Stopping / Finishing`) never remount the recorder bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ComposerMode {
    Text,
    Recording,
    Preview,
}

/// Recorded voice clip held locally during [`RecorderPhase::Preview`] alongside its tracked
/// `blob:` URL (revoked via [`release`] on discard, send, chat switch, lock, call, or cleanup).
#[derive(Clone)]
struct PreviewVoice {
    recorded: crate::voice::RecordedVoice,
    blob_url: String,
    player_id: String,
}

/// Whether entering a chat should auto-focus the composer textarea and submit on bare `Enter`.
///
/// Desktop devices with a fine hovering pointer (mouse/trackpad) keep auto-focus and Enter-to-send
/// so typing starts right away; touch-first portable devices (phones, tablets, 2-in-1s in tablet
/// mode) skip auto-focus so the virtual keyboard does not pop up automatically and let Return
/// insert newlines (sending via the Send button).
pub(super) fn should_autofocus_composer(hover_none: bool, pointer_coarse: bool) -> bool {
    !(hover_none || pointer_coarse)
}

/// Virtual keyboard `enterkeyhint` attribute for the composer `<textarea>`.
pub(super) fn composer_enterkeyhint(hover_none: bool, pointer_coarse: bool) -> &'static str {
    if should_autofocus_composer(hover_none, pointer_coarse) {
        "send"
    } else {
        "enter"
    }
}

fn matches_media(query: &str) -> bool {
    window()
        .match_media(query)
        .ok()
        .flatten()
        .is_some_and(|list| list.matches())
}

fn autofocus_allowed() -> bool {
    should_autofocus_composer(
        matches_media("(hover: none)"),
        matches_media("(pointer: coarse)"),
    )
}

/// Whether this device uses a touch / coarse non-hovering primary pointer.
pub(super) fn is_touch_device() -> bool {
    !autofocus_allowed()
}

#[component]
pub(super) fn Composer(
    peer: AccountId,
    label: Signal<String>,
    disabled: Signal<bool>,
    placeholder: Signal<&'static str>,
) -> impl IntoView {
    let ui = ui();
    let current_conv_gen = move || ui.contact(&peer).map_or(0, |c| c.conversation_gen);
    let initial_conv_gen = current_conv_gen();
    let text = RwSignal::new(ui.draft(peer, initial_conv_gen));
    let draft_conv_gen = StoredValue::new(initial_conv_gen);
    let picker_target = StoredValue::new(None::<AttachmentTarget>);
    let textarea = NodeRef::<html::Textarea>::new();
    let voice_record_btn = NodeRef::<html::Button>::new();
    let rec_bar_ref = NodeRef::<html::Div>::new();
    let preview_bar_ref = NodeRef::<html::Div>::new();
    let file_input = NodeRef::<html::Input>::new();
    let mode_focus_raf = RafSlot::new();

    // Re-sync composer draft if the conversation generation changes for this peer (e.g. recreate).
    Effect::new(move || {
        let next_gen = current_conv_gen();
        if draft_conv_gen.get_value() != next_gen {
            draft_conv_gen.set_value(next_gen);
            text.set(ui.draft(peer, next_gen));
        }
    });
    let set_draft_text = move |next: String| {
        text.set(next.clone());
        let conv_gen = current_conv_gen();
        if conv_gen != 0 {
            ui.set_draft(peer, conv_gen, next);
        }
    };

    let rec_phase = RwSignal::new(RecorderPhase::Idle);
    let rec_elapsed_ms = RwSignal::new(0u32);
    let rec_bars = RwSignal::new(vec![0u8; LIVE_WAVEFORM_BARS]);
    let rec_gen = StoredValue::new(0u64);
    let preview_voice = StoredValue::new_local(None::<PreviewVoice>);
    let voice_supported = StoredValue::new(crate::voice::is_supported());
    let last_voice_sent = StoredValue::new(false);
    let voice_status_announcement = RwSignal::new("");

    let in_call = move || ui.call.with(Option::is_some) || ui.incoming_call.with(Option::is_some);
    let in_call_untracked = move || {
        ui.call.try_with_untracked(Option::is_some) == Some(true)
            || ui.incoming_call.try_with_untracked(Option::is_some) == Some(true)
    };
    let voice_disabled = move || disabled.get() || !voice_supported.get_value() || in_call();
    let voice_title = move || {
        if !voice_supported.get_value() {
            "Voice recording is not supported in this browser"
        } else if in_call() {
            "Voice recording is unavailable during a call"
        } else if disabled.get() {
            "Accept the request to record a voice message"
        } else {
            "Record voice message"
        }
    };

    let clear_preview = move || {
        if let Some(prev) = preview_voice.try_update_value(Option::take).flatten() {
            ui.clear_active_voice_if_key(&prev.player_id, false);
            release(&prev.blob_url);
        }
    };

    let cancel_recording = move || {
        let _ = rec_gen.try_update_value(|g| *g = g.wrapping_add(1));
        let _ = last_voice_sent.try_set_value(false);
        crate::voice::cancel_active();
        clear_preview();
        let _ = rec_phase.try_set(RecorderPhase::Idle);
        let _ = rec_elapsed_ms.try_set(0);
        let _ = rec_bars.try_set(vec![0u8; LIVE_WAVEFORM_BARS]);
    };

    let toggle_pause_resume = move || match rec_phase.try_get_untracked() {
        Some(RecorderPhase::Recording) => {
            if crate::voice::pause_recording() || crate::voice::is_paused() {
                let _ = rec_phase.try_set(RecorderPhase::Paused);
            } else {
                ui.notify("Pausing voice recording is not supported in this browser.");
            }
        }
        Some(RecorderPhase::Paused) => {
            ui.clear_active_voice(true);
            if crate::voice::resume_recording()
                || (!crate::voice::is_paused() && crate::voice::is_recording())
            {
                let _ = rec_phase.try_set(RecorderPhase::Recording);
            } else {
                ui.notify("Could not resume voice recording.");
            }
        }
        _ => {}
    };

    let enter_preview = move |recorded: crate::voice::RecordedVoice,
                              my_gen: u64,
                              incomplete_notice: Option<&'static str>| {
        if recorded.duration_ms < MIN_VOICE_DURATION_MS || recorded.file.size() == 0.0 {
            let _ = rec_phase.try_set(RecorderPhase::Idle);
            let _ = rec_elapsed_ms.try_set(0);
            let _ = rec_bars.try_set(vec![0u8; LIVE_WAVEFORM_BARS]);
            ui.notify("Voice message was too short to preview.");
            return;
        }
        let still_valid = ui.open.get_untracked() == Some(peer)
            && ui.phase.get_untracked() == Phase::Unlocked
            && !disabled.try_get_untracked().unwrap_or(true)
            && !in_call_untracked();
        if !still_valid {
            let _ = rec_phase.try_set(RecorderPhase::Idle);
            let _ = rec_elapsed_ms.try_set(0);
            let _ = rec_bars.try_set(vec![0u8; LIVE_WAVEFORM_BARS]);
            return;
        }
        let Some(blob_url) = file_blob_url(&recorded.file) else {
            let _ = rec_phase.try_set(RecorderPhase::Idle);
            let _ = rec_elapsed_ms.try_set(0);
            let _ = rec_bars.try_set(vec![0u8; LIVE_WAVEFORM_BARS]);
            ui.notify("Could not prepare voice preview.");
            return;
        };
        clear_preview();
        let player_id = format!("voice-preview:{}:{my_gen}", hex(peer.as_bytes()));
        let _ = preview_voice.try_set_value(Some(PreviewVoice {
            recorded,
            blob_url,
            player_id,
        }));
        let _ = rec_elapsed_ms.try_set(0);
        let _ = rec_bars.try_set(vec![0u8; LIVE_WAVEFORM_BARS]);
        let _ = rec_phase.try_set(RecorderPhase::Preview);
        if let Some(notice) = incomplete_notice {
            ui.notify(notice);
        }
    };

    let stop_for_preview = move || {
        if !matches!(
            rec_phase.try_get_untracked(),
            Some(RecorderPhase::Recording | RecorderPhase::Paused)
        ) {
            return;
        }
        let my_gen = rec_gen.try_get_value().unwrap_or(0);
        let _ = rec_phase.try_set(RecorderPhase::Stopping);
        spawn_local(async move {
            let result = crate::voice::stop_and_collect().await;
            if rec_gen.try_get_value() != Some(my_gen) {
                return;
            }
            match result {
                Ok(recorded) => {
                    let notice = recorded.is_incomplete().then_some(
                        "Voice recording stopped unexpectedly — review the partial audio before sending.",
                    );
                    enter_preview(recorded, my_gen, notice);
                }
                Err(err) => {
                    let _ = rec_phase.try_set(RecorderPhase::Idle);
                    let _ = rec_elapsed_ms.try_set(0);
                    let _ = rec_bars.try_set(vec![0u8; LIVE_WAVEFORM_BARS]);
                    ui.notify(err);
                }
            }
        });
    };

    let finish_and_send = move || {
        if !matches!(
            rec_phase.try_get_untracked(),
            Some(RecorderPhase::Recording | RecorderPhase::Paused)
        ) {
            return;
        }
        let my_gen = rec_gen.try_get_value().unwrap_or(0);
        let _ = rec_phase.try_set(RecorderPhase::Finishing);
        spawn_local(async move {
            let result = crate::voice::stop_and_collect().await;
            if rec_gen.try_get_value() != Some(my_gen) {
                return;
            }
            match result {
                Ok(recorded) if recorded.is_incomplete() => {
                    // Never silently send partial/timed-out audio with a misleading full duration;
                    // route to Preview so the user can review and explicitly confirm or discard it.
                    enter_preview(
                        recorded,
                        my_gen,
                        Some(
                            "Voice recording stopped unexpectedly — review the partial audio before sending.",
                        ),
                    );
                }
                Ok(mut recorded) => {
                    if recorded.duration_ms < MIN_VOICE_DURATION_MS || recorded.file.size() == 0.0 {
                        let _ = rec_phase.try_set(RecorderPhase::Idle);
                        let _ = rec_elapsed_ms.try_set(0);
                        let _ = rec_bars.try_set(vec![0u8; LIVE_WAVEFORM_BARS]);
                        ui.notify("Voice message was too short to send.");
                        return;
                    }
                    let waveform = std::mem::take(&mut recorded.waveform);
                    match engine().send_voice_note(
                        peer,
                        recorded.file,
                        recorded.duration_ms,
                        waveform,
                    ) {
                        Ok(()) => {
                            let _ = last_voice_sent.try_set_value(true);
                            let _ = rec_phase.try_set(RecorderPhase::Idle);
                            let _ = rec_elapsed_ms.try_set(0);
                            let _ = rec_bars.try_set(vec![0u8; LIVE_WAVEFORM_BARS]);
                        }
                        Err(err) => {
                            // Keep the recording intact in Preview so saturation never discards
                            // the user's audio (`DR-14`).
                            let restored = crate::voice::RecordedVoice {
                                file: err.file,
                                duration_ms: recorded.duration_ms,
                                waveform: err.waveform,
                                mime: recorded.mime,
                                stop_status: recorded.stop_status,
                            };
                            enter_preview(restored, my_gen, None);
                            ui.notify(err.message);
                        }
                    }
                }
                Err(err) => {
                    let _ = rec_phase.try_set(RecorderPhase::Idle);
                    let _ = rec_elapsed_ms.try_set(0);
                    let _ = rec_bars.try_set(vec![0u8; LIVE_WAVEFORM_BARS]);
                    ui.notify(err);
                }
            }
        });
    };

    let send_preview = move || {
        if rec_phase.try_get_untracked() != Some(RecorderPhase::Preview) {
            return;
        }
        let still_valid = ui.open.get_untracked() == Some(peer)
            && ui.phase.get_untracked() == Phase::Unlocked
            && !disabled.try_get_untracked().unwrap_or(true)
            && !in_call_untracked();
        if !still_valid {
            cancel_recording();
            return;
        }
        let Some(mut prev) = preview_voice.try_update_value(Option::take).flatten() else {
            let _ = rec_phase.try_set(RecorderPhase::Idle);
            return;
        };
        if prev.recorded.duration_ms < MIN_VOICE_DURATION_MS || prev.recorded.file.size() == 0.0 {
            ui.clear_active_voice_if_key(&prev.player_id, false);
            release(&prev.blob_url);
            let _ = last_voice_sent.try_set_value(false);
            let _ = rec_phase.try_set(RecorderPhase::Idle);
            let _ = rec_elapsed_ms.try_set(0);
            let _ = rec_bars.try_set(vec![0u8; LIVE_WAVEFORM_BARS]);
            ui.notify("Voice message was too short to send.");
            return;
        }
        let duration_ms = prev.recorded.duration_ms;
        let mime = prev.recorded.mime;
        let stop_status = prev.recorded.stop_status;
        let waveform = std::mem::take(&mut prev.recorded.waveform);
        match engine().send_voice_note(peer, prev.recorded.file, duration_ms, waveform) {
            Ok(()) => {
                let _ = rec_gen.try_update_value(|g| *g = g.wrapping_add(1));
                ui.clear_active_voice_if_key(&prev.player_id, false);
                release(&prev.blob_url);
                let _ = last_voice_sent.try_set_value(true);
                let _ = rec_phase.try_set(RecorderPhase::Idle);
                let _ = rec_elapsed_ms.try_set(0);
                let _ = rec_bars.try_set(vec![0u8; LIVE_WAVEFORM_BARS]);
            }
            Err(err) => {
                // Restore the preview intact when queue admission fails (`DR-14`).
                let _ = preview_voice.try_set_value(Some(PreviewVoice {
                    recorded: crate::voice::RecordedVoice {
                        file: err.file,
                        duration_ms,
                        waveform: err.waveform,
                        mime,
                        stop_status,
                    },
                    blob_url: prev.blob_url,
                    player_id: prev.player_id,
                }));
                ui.notify(err.message);
            }
        }
    };

    let start_recording = move |_| {
        if rec_phase.get_untracked() != RecorderPhase::Idle
            || disabled.get_untracked()
            || !voice_supported.get_value()
            || in_call_untracked()
        {
            return;
        }
        // Pause any active voice message bubble and clear autoplay before capturing the mic.
        ui.clear_active_voice(true);
        let _ = last_voice_sent.try_set_value(false);
        clear_preview();
        let my_gen = rec_gen.with_value(|g| g.wrapping_add(1).max(1));
        rec_gen.set_value(my_gen);
        rec_elapsed_ms.set(0);
        rec_bars.set(vec![0u8; LIVE_WAVEFORM_BARS]);
        rec_phase.set(RecorderPhase::Starting);

        spawn_local(async move {
            let on_tick = move |elapsed_ms: u32, level: u8| {
                if rec_gen.try_get_value() != Some(my_gen)
                    || !matches!(
                        rec_phase.try_get_untracked(),
                        Some(RecorderPhase::Starting | RecorderPhase::Recording)
                    )
                {
                    return;
                }
                let _ = rec_elapsed_ms.try_set(elapsed_ms);
                let _ =
                    rec_bars.try_update(|bars| push_live_level(bars, level, LIVE_WAVEFORM_BARS));
            };
            let on_max_reached = move |unexpected: bool| {
                if rec_gen.try_get_value() == Some(my_gen) {
                    if !unexpected {
                        ui.notify(
                            "Maximum voice recording length reached. Preview or send when ready.",
                        );
                    }
                    stop_for_preview();
                }
            };
            let on_error = move |msg: String| {
                if rec_gen.try_get_value() != Some(my_gen) {
                    return;
                }
                let _ = rec_gen.try_update_value(|g| *g = g.wrapping_add(1));
                clear_preview();
                let _ = rec_phase.try_set(RecorderPhase::Idle);
                let _ = rec_elapsed_ms.try_set(0);
                let _ = rec_bars.try_set(vec![0u8; LIVE_WAVEFORM_BARS]);
                ui.notify(msg);
            };

            match crate::voice::start_recording(on_tick, on_max_reached, on_error).await {
                Ok(()) => {
                    let still_valid = rec_gen.try_get_value() == Some(my_gen)
                        && ui.open.get_untracked() == Some(peer)
                        && ui.phase.get_untracked() == Phase::Unlocked
                        && !disabled.try_get_untracked().unwrap_or(true)
                        && !in_call_untracked();
                    if still_valid {
                        let _ = rec_phase.try_set(RecorderPhase::Recording);
                    } else {
                        cancel_recording();
                    }
                }
                Err(err) => {
                    if rec_gen.try_get_value() == Some(my_gen) {
                        let _ = rec_phase.try_set(RecorderPhase::Idle);
                        let _ = rec_elapsed_ms.try_set(0);
                        let _ = rec_bars.try_set(vec![0u8; LIVE_WAVEFORM_BARS]);
                        ui.notify(format!("Could not record voice message: {err}"));
                    }
                }
            }
        });
    };

    // Cancel any active voice recording or preview if a call starts/rings, the vault locks,
    // the composer is disabled, or the open chat changes.
    Effect::new(move || {
        let call_now = in_call();
        let open_now = ui.open.get();
        let unlocked_now = ui.phase.get() == Phase::Unlocked;
        let disabled_now = disabled.get();
        if (call_now || disabled_now || !unlocked_now || open_now != Some(peer))
            && (rec_phase.get_untracked() != RecorderPhase::Idle
                || preview_voice.try_with_value(Option::is_some) == Some(true))
        {
            cancel_recording();
        }
    });

    // Global Escape (cancel/discard) and bare Enter (send) shortcuts while recording, paused,
    // stopping/finishing, or previewing a voice message.
    let rec_key_listener = window_event_listener(ev::keydown, move |event: ev::KeyboardEvent| {
        if event.is_composing() || event.default_prevented() {
            return;
        }
        let interactive_target = event
            .target()
            .and_then(|target| target.dyn_into::<web_sys::Element>().ok())
            .is_some_and(|el| {
                el.dyn_ref::<web_sys::HtmlElement>()
                    .is_some_and(|html| html.is_content_editable())
                    || el
                        .closest(
                            "button, a, input, textarea, select, [contenteditable=\"\"], [contenteditable=\"true\"], [contenteditable=\"plaintext-only\"], [role=\"button\"], [role=\"slider\"], [role=\"menuitem\"]",
                        )
                        .ok()
                        .flatten()
                        .is_some()
            });
        let phase = rec_phase.try_get_untracked().unwrap_or(RecorderPhase::Idle);
        let can_cancel = phase != RecorderPhase::Idle;
        let can_send = matches!(
            phase,
            RecorderPhase::Recording | RecorderPhase::Paused | RecorderPhase::Preview
        );
        let dialog_open = ui
            .dialog
            .try_with_untracked(Option::is_some)
            .unwrap_or(false)
            || ui
                .viewer
                .try_with_untracked(Option::is_some)
                .unwrap_or(false)
            || ui
                .opening
                .try_with_untracked(Option::is_some)
                .unwrap_or(false)
            || ui
                .streaming
                .try_with_untracked(Option::is_some)
                .unwrap_or(false);
        let call_expanded = ui
            .call
            .try_with_untracked(|c| c.as_ref().is_some_and(|c| !c.minimized))
            .unwrap_or(false);
        match voice_recording_shortcut_action(
            can_cancel,
            can_send,
            dialog_open,
            call_expanded,
            event.default_prevented(),
            interactive_target,
            &event.key(),
            event.repeat(),
            event.shift_key(),
            event.ctrl_key(),
            event.meta_key(),
            event.alt_key(),
        ) {
            VoiceShortcutAction::None => {}
            VoiceShortcutAction::Cancel => {
                event.prevent_default();
                cancel_recording();
            }
            VoiceShortcutAction::Send => {
                event.prevent_default();
                match phase {
                    RecorderPhase::Recording | RecorderPhase::Paused => finish_and_send(),
                    RecorderPhase::Preview => send_preview(),
                    _ => {}
                }
            }
        }
    });

    on_cleanup(move || {
        rec_key_listener.remove();
        if rec_phase.try_get_untracked().unwrap_or(RecorderPhase::Idle) != RecorderPhase::Idle
            || preview_voice.try_with_value(Option::is_some) == Some(true)
        {
            cancel_recording();
        }
    });

    // Typing goes to the composer when a chat opens (or becomes writable after request acceptance)
    // on devices with a physical keyboard, provided the user has not intentionally moved focus to
    // another interactive control or modal (`P2 #9`).
    let focused_once = StoredValue::new(false);
    Effect::new(move |prev_disabled: Option<bool>| {
        let is_disabled = disabled.get();
        let idle = rec_phase.get() == RecorderPhase::Idle;
        let dialog_open = ui.dialog.with(Option::is_some);
        let becoming_writable = prev_disabled == Some(true) && !is_disabled;
        let initial_focus = !focused_once.get_value() && !is_disabled;
        if autofocus_allowed()
            && !is_disabled
            && idle
            && !dialog_open
            && (initial_focus || becoming_writable)
            && let Some(ta) = textarea.get()
        {
            let active_elsewhere = document().active_element().is_some_and(|active| {
                !active.is_same_node(Some(ta.as_ref()))
                    && document()
                        .body()
                        .is_none_or(|body| !active.is_same_node(Some(body.as_ref())))
                    && active.tag_name() != "HTML"
                    && !active.class_list().contains("chat-item")
            });
            if !active_elsewhere {
                let _ = ta.focus();
                focused_once.set_value(true);
            }
        }
        is_disabled
    });

    let submit_text = move |raw: String, clear_composer: bool| -> bool {
        if disabled.get_untracked() {
            return false;
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return false;
        }
        if trimmed.len() > crate::engine::MAX_TEXT_BYTES {
            ui.notify(format!(
                "Message is too long (maximum {} KiB).",
                crate::engine::MAX_TEXT_BYTES / 1024
            ));
            return false;
        }
        let Some(conv_gen) = ui
            .contact(&peer)
            .filter(|c| !c.request)
            .map(|c| c.conversation_gen)
        else {
            ui.notify("That chat is no longer available.");
            return false;
        };
        let draft_id = next_draft_id();
        if send_tracked_text(peer, conv_gen, draft_id, trimmed.to_string()) {
            if clear_composer {
                set_draft_text(String::new());
            }
            true
        } else {
            false
        }
    };

    let submit = move || {
        let _ = submit_text(text.get_untracked(), true);
    };

    let on_keydown = move |event: ev::KeyboardEvent| {
        if should_submit_composer_keydown(
            autofocus_allowed(),
            &event.key(),
            event.default_prevented(),
            event.repeat(),
            event.is_composing(),
            event.shift_key(),
            event.ctrl_key(),
            event.alt_key(),
            event.meta_key(),
        ) {
            event.prevent_default();
            submit();
        }
    };

    let on_files_change = move |event: ev::Event| {
        let input: web_sys::HtmlInputElement = event_target(&event);
        let captured = picker_target.try_update_value(Option::take).flatten();
        if let Some(target) = captured {
            let matches_live =
                capture_writable_attachment_target(ui, engine().current_vault_gen(), Some(peer))
                    .is_some_and(|(live, _)| live == target);
            if matches_live && disabled.try_get_untracked() == Some(false) {
                if let Some(files) = input.files() {
                    send_files_to_target(target, files);
                }
            } else {
                ui.notify("That chat changed before the selected files could be attached.");
            }
        }
        // So that picking the same file again sends it again.
        input.set_value("");
    };

    let failed_for_chat = Memo::new(move |_| {
        let conv_gen = current_conv_gen();
        ui.failed_drafts.with(|list| {
            list.iter()
                .filter(|d| d.peer == peer && d.conversation_gen == conv_gen)
                .cloned()
                .collect::<Vec<_>>()
        })
    });

    let rows = move || text.with(|text| text.split('\n').count().clamp(1, 6));
    let composer_mode = Memo::new(move |_| match rec_phase.get() {
        RecorderPhase::Idle => ComposerMode::Text,
        RecorderPhase::Preview => ComposerMode::Preview,
        RecorderPhase::Starting
        | RecorderPhase::Recording
        | RecorderPhase::Paused
        | RecorderPhase::Stopping
        | RecorderPhase::Finishing => ComposerMode::Recording,
    });

    // Polite screen-reader announcements on meaningful recorder state changes (never on 100 ms
    // elapsed ticks) (`P2-13`).
    Effect::new(move |prev_phase: Option<RecorderPhase>| {
        let next = rec_phase.get();
        if let Some(prev) = prev_phase {
            let sent = last_voice_sent
                .try_update_value(|flag| std::mem::replace(flag, false))
                .unwrap_or(false);
            if let Some(msg) = voice_recorder_status_announcement(prev, next, sent) {
                let _ = voice_status_announcement.try_set(msg);
            }
        }
        next
    });

    // Keep keyboard focus anchored inside the composer across Text <-> Recording <-> Preview
    // subtree swaps whenever focus was dropped to `<body>` or lived inside the composer (`P2-13`).
    Effect::new(move |prev_mode: Option<ComposerMode>| {
        let next = composer_mode.get();
        if let Some(prev) = prev_mode
            && prev != next
        {
            mode_focus_raf.schedule(move || {
                let overlay_open = ui
                    .dialog
                    .try_with_untracked(Option::is_some)
                    .unwrap_or(false)
                    || ui
                        .viewer
                        .try_with_untracked(Option::is_some)
                        .unwrap_or(false)
                    || ui
                        .opening
                        .try_with_untracked(Option::is_some)
                        .unwrap_or(false)
                    || ui
                        .streaming
                        .try_with_untracked(Option::is_some)
                        .unwrap_or(false)
                    || ui
                        .call
                        .try_with_untracked(|c| c.as_ref().is_some_and(|c| !c.minimized))
                        .unwrap_or(false);
                if overlay_open || disabled.try_get_untracked().unwrap_or(true) {
                    return;
                }
                let focus_safe_to_restore = document().active_element().is_none_or(|active| {
                    document()
                        .body()
                        .is_some_and(|body| active.is_same_node(Some(body.as_ref())))
                        || active.tag_name() == "HTML"
                        || active.closest(".composer").ok().flatten().is_some()
                });
                if !focus_safe_to_restore {
                    return;
                }
                match next {
                    ComposerMode::Recording => {
                        if let Some(bar) = rec_bar_ref.try_get_untracked().flatten() {
                            let _ = bar.focus();
                        }
                    }
                    ComposerMode::Preview => {
                        if let Some(bar) = preview_bar_ref.try_get_untracked().flatten() {
                            let _ = bar.focus();
                        }
                    }
                    ComposerMode::Text => {
                        if autofocus_allowed() {
                            if let Some(ta) = textarea.try_get_untracked().flatten() {
                                let _ = ta.focus();
                            }
                        } else if let Some(mic) = voice_record_btn.try_get_untracked().flatten() {
                            let _ = mic.focus();
                        }
                    }
                }
            });
        }
        next
    });
    let composer_aria_label = move || {
        let who = label.get();
        if who.is_empty() {
            "Message".to_string()
        } else {
            format!("Message to {who}")
        }
    };
    let shortcut_hint = move || {
        if autofocus_allowed() {
            "Press Enter to send, Shift+Enter for a new line."
        } else {
            "Press Send to send your message."
        }
    };

    view! {
        <Show when=move || !failed_for_chat.with(Vec::is_empty)>
            <div class="draft-recovery-list" role="region" aria-label="Unsent messages">
                <For
                    each=move || failed_for_chat.get()
                    key=|item: &FailedDraft| item.id
                    children=move |item: FailedDraft| {
                        let id = item.id;
                        let saved_text = item.text.clone();
                        let saved_for_restore = saved_text.clone();
                        let saved_for_retry = saved_text.clone();
                        let err = item.error.clone();
                        let preview = crate::util::sanitize_preview_text(&saved_text, 80);
                        view! {
                            <div class="draft-recovery" role="alert">
                                <div class="draft-recovery-copy">
                                    <strong>"Message not saved"</strong>
                                    <span class="draft-recovery-error">{err}</span>
                                    <span class="draft-recovery-preview">{preview}</span>
                                </div>
                                <div class="draft-recovery-actions">
                                    <button
                                        type="button"
                                        class="btn small"
                                        on:click=move |_| {
                                            ui.remove_failed_draft(id);
                                            let merged = merge_restored_draft(
                                                &saved_for_restore,
                                                &text.get_untracked(),
                                            );
                                            set_draft_text(merged);
                                            if let Some(ta) = textarea.try_get_untracked().flatten() {
                                                let _ = ta.focus();
                                            }
                                        }
                                    >
                                        "Restore"
                                    </button>
                                    <button
                                        type="button"
                                        class="btn primary small"
                                        disabled=disabled
                                        on:click=move |_| {
                                            // Release this card's recovery slot before reserving a
                                            // fresh one so retrying when at capacity still succeeds.
                                            let removed = ui.remove_failed_draft(id);
                                            if !submit_text(saved_for_retry.clone(), false)
                                                && let Some(prev) = removed
                                            {
                                                ui.push_failed_draft(prev);
                                            }
                                        }
                                    >
                                        "Retry"
                                    </button>
                                    <button
                                        type="button"
                                        class="btn icon small quiet"
                                        title="Dismiss unsent message"
                                        aria-label="Dismiss unsent message"
                                        on:click=move |_| {
                                            ui.remove_failed_draft(id);
                                        }
                                    >
                                        {icon(Icon::Close)}
                                    </button>
                                </div>
                            </div>
                        }
                    }
                />
            </div>
        </Show>
        <span class="sr-only" role="status" aria-live="polite" aria-atomic="true">
            {move || voice_status_announcement.get()}
        </span>
        {move || match composer_mode.get() {
            ComposerMode::Text => view! {
                <div class="composer">
                    <span id="composer-hint" class="sr-only">{shortcut_hint}</span>
                    <button
                        type="button"
                        class="btn icon"
                        title="Attach files, or drop them on the page"
                        aria-label="Attach files"
                        disabled=disabled
                        on:click=move |_| {
                            if let Some((target, _)) = capture_writable_attachment_target(
                                ui,
                                engine().current_vault_gen(),
                                Some(peer),
                            ) {
                                picker_target.set_value(Some(target));
                                if let Some(input) = file_input.get_untracked() {
                                    input.click();
                                }
                            }
                        }
                    >
                        {icon(Icon::Attach)}
                    </button>
                    <textarea
                        node_ref=textarea
                        rows=rows
                        enterkeyhint=move || {
                            composer_enterkeyhint(
                                matches_media("(hover: none)"),
                                matches_media("(pointer: coarse)"),
                            )
                        }
                        aria-label=composer_aria_label
                        aria-describedby="composer-hint"
                        placeholder=move || placeholder.get()
                        disabled=disabled
                        prop:value=move || text.get()
                        on:input=move |event| set_draft_text(event_target_value(&event))
                        on:keydown=on_keydown
                    ></textarea>
                    <button
                        type="button"
                        class="btn icon"
                        node_ref=voice_record_btn
                        data-testid="voice-record-btn"
                        title=voice_title
                        aria-label="Record voice message"
                        disabled=voice_disabled
                        on:click=start_recording
                    >
                        {icon(Icon::Mic)}
                    </button>
                    <button
                        type="button"
                        class="btn icon primary"
                        title=move || if autofocus_allowed() { "Send (Enter)" } else { "Send" }
                        aria-label="Send"
                        disabled=disabled
                        on:click=move |_| submit()
                    >
                        {icon(Icon::Send)}
                    </button>
                    <input
                        type="file"
                        multiple
                        hidden
                        node_ref=file_input
                        on:change=on_files_change
                    />
                </div>
            }
                .into_any(),
            ComposerMode::Recording => view! {
                <div
                    class="composer voice-recorder-bar"
                    class:paused=move || rec_phase.get() == RecorderPhase::Paused
                    node_ref=rec_bar_ref
                    tabindex="-1"
                    role="region"
                    aria-label="Voice message recording"
                    data-testid="voice-recorder-bar"
                >
                    <button
                        type="button"
                        class="btn icon danger"
                        data-testid="voice-cancel-btn"
                        title="Cancel recording (Esc)"
                        aria-label="Cancel voice recording"
                        on:click=move |_| cancel_recording()
                    >
                        {icon(Icon::Delete)}
                    </button>
                    <button
                        type="button"
                        class="btn icon voice-pause-btn"
                        class:paused=move || rec_phase.get() == RecorderPhase::Paused
                        data-testid="voice-pause-btn"
                        title=move || {
                            if rec_phase.get() == RecorderPhase::Paused {
                                "Resume recording"
                            } else {
                                "Pause recording"
                            }
                        }
                        aria-label=move || {
                            if rec_phase.get() == RecorderPhase::Paused {
                                "Resume voice recording"
                            } else {
                                "Pause voice recording"
                            }
                        }
                        disabled=move || {
                            !matches!(
                                rec_phase.get(),
                                RecorderPhase::Recording | RecorderPhase::Paused
                            )
                        }
                        on:click=move |_| toggle_pause_resume()
                    >
                        {move || {
                            if rec_phase.get() == RecorderPhase::Paused {
                                icon(Icon::Mic).into_any()
                            } else {
                                icon(Icon::Pause).into_any()
                            }
                        }}
                    </button>
                    <div class="voice-rec-status">
                        <span class="voice-rec-dot" aria-hidden="true"></span>
                        <span class="voice-rec-timer" data-testid="voice-rec-timer">
                            {move || match rec_phase.get() {
                                RecorderPhase::Starting => "Starting…".to_string(),
                                RecorderPhase::Stopping => "Preparing…".to_string(),
                                RecorderPhase::Finishing => "Sending…".to_string(),
                                _ => format_duration_ms(rec_elapsed_ms.get()),
                            }}
                        </span>
                        <Show when=move || rec_phase.get() == RecorderPhase::Paused>
                            <span class="voice-rec-paused-label">"Paused"</span>
                        </Show>
                        <LiveWaveformMeter bars=rec_bars />
                    </div>
                    <button
                        type="button"
                        class="btn icon"
                        data-testid="voice-preview-btn"
                        title="Stop & preview"
                        aria-label="Stop and preview voice message"
                        disabled=move || {
                            !matches!(
                                rec_phase.get(),
                                RecorderPhase::Recording | RecorderPhase::Paused
                            )
                        }
                        on:click=move |_| stop_for_preview()
                    >
                        {icon(Icon::Resume)}
                    </button>
                    <button
                        type="button"
                        class="btn icon primary"
                        data-testid="voice-send-btn"
                        title="Send voice message (Enter)"
                        aria-label="Send voice message"
                        disabled=move || {
                            !matches!(
                                rec_phase.get(),
                                RecorderPhase::Recording | RecorderPhase::Paused
                            )
                        }
                        on:click=move |_| finish_and_send()
                    >
                        {icon(Icon::Send)}
                    </button>
                </div>
            }
                .into_any(),
            ComposerMode::Preview => {
                let preview_snapshot = preview_voice.try_get_value().flatten();
                view! {
                    <div
                        class="composer voice-preview-bar"
                        node_ref=preview_bar_ref
                        tabindex="-1"
                        role="region"
                        aria-label="Voice message preview"
                        data-testid="voice-preview-bar"
                    >
                        <button
                            type="button"
                            class="btn icon danger"
                            data-testid="voice-cancel-btn"
                            title="Discard voice message (Esc)"
                            aria-label="Discard voice message"
                            on:click=move |_| cancel_recording()
                        >
                            {icon(Icon::Delete)}
                        </button>
                        {preview_snapshot.map(|prev| {
                            view! {
                                <VoicePreviewPlayer
                                    blob_url=prev.blob_url
                                    duration_ms=prev.recorded.duration_ms
                                    waveform=prev.recorded.waveform
                                    player_id=prev.player_id
                                />
                            }
                        })}
                        <button
                            type="button"
                            class="btn icon primary"
                            data-testid="voice-send-btn"
                            title="Send voice message (Enter)"
                            aria-label="Send voice message"
                            on:click=move |_| send_preview()
                        >
                            {icon(Icon::Send)}
                        </button>
                    </div>
                }
                    .into_any()
            }
        }}
    }
}
