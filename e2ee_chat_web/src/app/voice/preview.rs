//! Inline scrubbable voice preview player rendered inside the composer before sending
//! (`VoicePreviewPlayer`).

use leptos::prelude::*;

use crate::icon::{Icon, icon};

use super::{
    super::ui,
    coordinator::voice_time_label,
    player::{VoicePlaybackPhase, VoicePlayerCore, VoiceSourceOwnership},
    pointer::VoiceWaveformSlider,
    waveform::{preview_waveform_peaks, waveform_bar_rects},
};

/// Inline scrubbable preview player shown inside the composer before sending a recorded voice
/// message. Coordinates with `ui.active_voice_id` / `ui.active_voice_gen` so playing the preview
/// pauses any chat voice note, retains the borrowed `blob_url` for clean retry after decode
/// failure (`P2-03`), and relies on its parent (`Composer`) to own and revoke `blob_url`.
#[component]
pub(in crate::app) fn VoicePreviewPlayer(
    blob_url: String,
    duration_ms: u32,
    waveform: Vec<u8>,
    player_id: String,
) -> impl IntoView {
    let ui = ui();
    let peaks = preview_waveform_peaks(&waveform);
    let bars = StoredValue::new(waveform_bar_rects(&peaks, 200.0, 28.0));

    let core = VoicePlayerCore::new(
        ui,
        player_id,
        duration_ms,
        VoiceSourceOwnership::Borrowed(blob_url.clone()),
        true,
    );

    let total_secs = Signal::derive(move || core.total_secs());
    let slider_disabled = Signal::derive(move || false);

    let toggle_play = move || {
        if !core.is_alive() {
            return;
        }
        let _ = ui.voice_autoplay_next.try_set(None);
        if core.call_active_untracked() {
            ui.notify("Voice message playback is paused during a call.");
            return;
        }
        if core
            .phase
            .try_get_untracked()
            .is_some_and(|p| p.is_playing() || p.is_loading())
        {
            core.pause_user();
            return;
        }
        let attempt = core.claim_attempt();
        let Some(src_gen) = core.ensure_borrowed_src_installed() else {
            let _ = core.phase.try_set(VoicePlaybackPhase::Failed);
            let _ = core.release_attempt(false);
            let _ = core
                .error_msg
                .try_set(Some("Could not preview voice message.".to_string()));
            return;
        };
        let _ = core.phase.try_set(VoicePlaybackPhase::Buffering);
        core.play_current_element(attempt, src_gen, false);
    };

    let on_audio_error = move |_| {
        if !core.is_alive() {
            return;
        }
        if !core.detach_failed_borrowed_src() {
            return;
        }
        let _ = core.phase.try_set(VoicePlaybackPhase::Failed);
        let _ = core.release_attempt(false);
        let _ = core
            .error_msg
            .try_set(Some("Could not preview voice message.".to_string()));
    };

    view! {
        <div
            class="voice-preview-player"
            class:playing=move || core.is_playing()
            class:loading=move || core.is_loading()
        >
            <audio
                node_ref=core.audio_ref
                class="voice-audio-el"
                src=blob_url
                preload="metadata"
                on:loadedmetadata=move |_| core.on_loadedmetadata()
                on:durationchange=move |_| core.on_durationchange()
                on:timeupdate=move |_| core.on_timeupdate()
                on:play=move |_| core.on_play()
                on:playing=move |_| core.on_playing()
                on:waiting=move |_| core.on_waiting()
                on:stalled=move |_| core.on_stalled()
                on:pause=move |_| core.on_pause()
                on:ended=move |_| {
                    let _ = core.on_ended_reset();
                }
                on:error=on_audio_error
            ></audio>

            <span class="sr-only" role="status" aria-live="polite" aria-atomic="true">
                {move || core.error_msg.get().unwrap_or_default()}
            </span>

            <button
                type="button"
                class="btn icon primary voice-preview-play-btn"
                data-testid="voice-preview-play-btn"
                disabled=move || core.call_active()
                aria-busy=move || core.is_loading().then_some("true")
                aria-label=move || {
                    if core.is_loading() {
                        "Cancel loading voice preview"
                    } else if core.is_playing() {
                        "Pause voice preview"
                    } else {
                        "Play voice preview"
                    }
                }
                title=move || {
                    if core.call_active() {
                        "Unavailable during an active call"
                    } else if core.is_loading() {
                        "Cancel loading preview"
                    } else if core.is_playing() {
                        "Pause preview"
                    } else {
                        "Play preview"
                    }
                }
                on:click=move |_| toggle_play()
            >
                {move || {
                    if core.is_loading() {
                        view! { <span class="kdf-spinner voice-spinner" aria-hidden="true"></span> }
                            .into_any()
                    } else if core.is_playing() {
                        icon(Icon::Pause).into_any()
                    } else {
                        icon(Icon::Resume).into_any()
                    }
                }}
            </button>

            <VoiceWaveformSlider
                bars=bars
                view_box="0 0 200 28"
                test_id="voice-preview-waveform"
                aria_label="Voice message preview playback position"
                disabled=slider_disabled
                current_secs=core.current_secs
                total_secs=total_secs
                pointer_state=core.pointer_state
                on_seek=Callback::new(move |t| core.seek_to_secs(t))
                on_toggle_play=Callback::new(move |()| toggle_play())
                enter_toggles_play=false
            />

            <span
                class="voice-preview-time"
                class:error=move || core.error_msg.with(Option::is_some)
                data-testid="voice-preview-duration"
            >
                {move || {
                    if let Some(err) = core.error_msg.get() {
                        err
                    } else {
                        voice_time_label(core.current_secs.get(), total_secs.get(), true)
                    }
                }}
            </span>
        </div>
    }
}
