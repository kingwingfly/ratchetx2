use leptos::{ev, html, prelude::*, task::spawn_local};
use pq_identity::AccountId;

use crate::{
    content,
    icon::{Icon, icon},
    state::format_duration_ms,
};

use super::{
    common::{send, send_files_to},
    engine, ui,
    voice::{LIVE_WAVEFORM_BARS, LiveWaveformMeter, MIN_VOICE_DURATION_MS, push_live_level},
};

/// Lifecycle state of the in-composer voice message recorder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecorderPhase {
    Idle,
    Starting,
    Recording,
    Finishing,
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
    disabled: Signal<bool>,
    placeholder: Signal<&'static str>,
) -> impl IntoView {
    let ui = ui();
    let text = RwSignal::new(String::new());
    let textarea = NodeRef::<html::Textarea>::new();
    let file_input = NodeRef::<html::Input>::new();

    let rec_phase = RwSignal::new(RecorderPhase::Idle);
    let rec_elapsed_ms = RwSignal::new(0u32);
    let rec_bars = RwSignal::new(vec![0u8; LIVE_WAVEFORM_BARS]);
    let rec_gen = StoredValue::new(0u64);
    let voice_supported = StoredValue::new(crate::voice::is_supported());

    let in_call = move || ui.call.with(Option::is_some) || ui.incoming_call.with(Option::is_some);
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

    let cancel_recording = move || {
        let _ = rec_gen.try_update_value(|g| *g = g.wrapping_add(1));
        crate::voice::cancel_active();
        let _ = rec_phase.try_set(RecorderPhase::Idle);
        let _ = rec_elapsed_ms.try_set(0);
        let _ = rec_bars.try_set(vec![0u8; LIVE_WAVEFORM_BARS]);
    };

    let finish_and_send = move || {
        if rec_phase.try_get_untracked() != Some(RecorderPhase::Recording) {
            return;
        }
        let my_gen = rec_gen.try_get_value().unwrap_or(0);
        let _ = rec_phase.try_set(RecorderPhase::Finishing);
        spawn_local(async move {
            let result = crate::voice::stop_and_collect().await;
            if rec_gen.try_get_value() != Some(my_gen) {
                return;
            }
            let _ = rec_phase.try_set(RecorderPhase::Idle);
            let _ = rec_elapsed_ms.try_set(0);
            let _ = rec_bars.try_set(vec![0u8; LIVE_WAVEFORM_BARS]);

            match result {
                Ok(recorded) => {
                    if recorded.duration_ms < MIN_VOICE_DURATION_MS || recorded.file.size() == 0.0 {
                        ui.notify("Voice message was too short to send.");
                        return;
                    }
                    if let Err(err) = engine().send_voice_note(
                        peer,
                        recorded.file,
                        recorded.duration_ms,
                        recorded.waveform,
                    ) {
                        ui.notify(err);
                    }
                }
                Err(err) => {
                    ui.notify(err);
                }
            }
        });
    };

    let start_recording = move |_| {
        if rec_phase.get_untracked() != RecorderPhase::Idle
            || disabled.get_untracked()
            || !voice_supported.get_value()
            || ui.call.with_untracked(Option::is_some)
            || ui.incoming_call.with_untracked(Option::is_some)
        {
            return;
        }
        // Pause any active voice message bubble before capturing the microphone.
        ui.active_voice_id.set(None);
        let my_gen = rec_gen.with_value(|g| g.wrapping_add(1).max(1));
        rec_gen.set_value(my_gen);
        rec_elapsed_ms.set(0);
        rec_bars.set(vec![0u8; LIVE_WAVEFORM_BARS]);
        rec_phase.set(RecorderPhase::Starting);

        spawn_local(async move {
            let on_tick = move |elapsed_ms: u32, level: u8| {
                if rec_gen.try_get_value() != Some(my_gen) {
                    return;
                }
                let _ = rec_elapsed_ms.try_set(elapsed_ms);
                let _ =
                    rec_bars.try_update(|bars| push_live_level(bars, level, LIVE_WAVEFORM_BARS));
            };
            let on_max_reached = move || {
                if rec_gen.try_get_value() == Some(my_gen) {
                    finish_and_send();
                }
            };
            let on_error = move |msg: String| {
                if rec_gen.try_get_value() != Some(my_gen) {
                    return;
                }
                let _ = rec_gen.try_update_value(|g| *g = g.wrapping_add(1));
                let _ = rec_phase.try_set(RecorderPhase::Idle);
                let _ = rec_elapsed_ms.try_set(0);
                let _ = rec_bars.try_set(vec![0u8; LIVE_WAVEFORM_BARS]);
                ui.notify(msg);
            };

            match crate::voice::start_recording(on_tick, on_max_reached, on_error).await {
                Ok(()) => {
                    let still_valid = rec_gen.try_get_value() == Some(my_gen)
                        && ui.open.get_untracked() == Some(peer)
                        && !disabled.try_get_untracked().unwrap_or(true)
                        && ui.call.with_untracked(Option::is_none)
                        && ui.incoming_call.with_untracked(Option::is_none);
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

    // Cancel any active voice recording if a call starts/rings or the open chat changes.
    Effect::new(move || {
        let call_now = in_call();
        let open_now = ui.open.get();
        let disabled_now = disabled.get();
        if (call_now || disabled_now || open_now != Some(peer))
            && rec_phase.get_untracked() != RecorderPhase::Idle
        {
            cancel_recording();
        }
    });

    on_cleanup(move || {
        if rec_phase.try_get_untracked().unwrap_or(RecorderPhase::Idle) != RecorderPhase::Idle {
            cancel_recording();
        }
    });

    // Typing goes to the composer when a chat opens on devices with a physical keyboard;
    // skip on portable/touch devices so the virtual keyboard does not pop up automatically.
    Effect::new(move || {
        if autofocus_allowed()
            && !disabled.get_untracked()
            && rec_phase.get() == RecorderPhase::Idle
            && let Some(textarea) = textarea.get()
        {
            let _ = textarea.focus();
        }
    });

    let submit = move || {
        if disabled.get_untracked() {
            return;
        }
        let message = text.get_untracked();
        let trimmed = message.trim();
        if trimmed.is_empty() {
            return;
        }
        if trimmed.len() > crate::engine::MAX_TEXT_BYTES {
            ui.notify(format!(
                "Message is too long (maximum {} KiB).",
                crate::engine::MAX_TEXT_BYTES / 1024
            ));
            return;
        }
        text.set(String::new());
        send(peer, content::Kind::Text(trimmed.to_string()));
    };

    let on_keydown = move |event: ev::KeyboardEvent| {
        if autofocus_allowed()
            && event.key() == "Enter"
            && !event.shift_key()
            && !event.is_composing()
        {
            event.prevent_default();
            submit();
        }
    };

    let on_files_change = move |event: ev::Event| {
        let input: web_sys::HtmlInputElement = event_target(&event);
        if ui.open.get_untracked() == Some(peer)
            && disabled.try_get_untracked() == Some(false)
            && let Some(files) = input.files()
        {
            send_files_to(peer, files);
        }
        // So that picking the same file again sends it again.
        input.set_value("");
    };

    let rows = move || text.with(|text| text.split('\n').count().clamp(1, 6));

    view! {
        <Show
            when=move || rec_phase.get() == RecorderPhase::Idle
            fallback=move || {
                view! {
                    <div
                        class="composer voice-recorder-bar"
                        role="region"
                        aria-label="Voice message recording"
                        data-testid="voice-recorder-bar"
                    >
                        <button
                            type="button"
                            class="btn icon danger"
                            data-testid="voice-cancel-btn"
                            title="Cancel recording"
                            aria-label="Cancel voice recording"
                            disabled=move || rec_phase.get() == RecorderPhase::Finishing
                            on:click=move |_| cancel_recording()
                        >
                            {icon(Icon::Delete)}
                        </button>
                        <div class="voice-rec-status">
                            <span class="voice-rec-dot" aria-hidden="true"></span>
                            <span class="voice-rec-timer" data-testid="voice-rec-timer">
                                {move || match rec_phase.get() {
                                    RecorderPhase::Starting => "Starting…".to_string(),
                                    RecorderPhase::Finishing => "Sending…".to_string(),
                                    _ => format_duration_ms(rec_elapsed_ms.get()),
                                }}
                            </span>
                            <LiveWaveformMeter bars=rec_bars />
                        </div>
                        <button
                            type="button"
                            class="btn icon primary"
                            data-testid="voice-send-btn"
                            title="Send voice message"
                            aria-label="Send voice message"
                            disabled=move || rec_phase.get() != RecorderPhase::Recording
                            on:click=move |_| finish_and_send()
                        >
                            {icon(Icon::Send)}
                        </button>
                    </div>
                }
            }
        >
            <div class="composer">
                <button
                    type="button"
                    class="btn icon"
                    title="Attach files, or drop them on the page"
                    aria-label="Attach files"
                    disabled=disabled
                    on:click=move |_| {
                        if let Some(input) = file_input.get_untracked() {
                            input.click();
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
                    placeholder=move || placeholder.get()
                    disabled=disabled
                    prop:value=move || text.get()
                    on:input=move |event| text.set(event_target_value(&event))
                    on:keydown=on_keydown
                ></textarea>
                <button
                    type="button"
                    class="btn icon"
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
        </Show>
    }
}
