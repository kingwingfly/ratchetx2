//! Inline encrypted voice-message chat bubble (`VoiceMessageBubble`).

use leptos::{prelude::*, task::spawn_local};

use crate::{
    icon::{Icon, icon},
    preview,
    state::RemoteFile,
    util::CancelSignal,
};

use super::{
    super::{engine, media::blob_url, ui},
    coordinator::{
        format_playback_speed, next_consecutive_voice_key, normalize_declared_voice_mime,
        should_block_voice_playback, voice_player_key, voice_time_label,
    },
    player::{VoicePlaybackPhase, VoicePlayerCore, VoiceSourceOwnership},
    pointer::VoiceWaveformSlider,
    waveform::waveform_bar_rects,
};

async fn decrypt_voice_blob_url(
    remote: &RemoteFile,
    here: StoredValue<()>,
    cancel: CancelSignal,
) -> Result<Option<String>, String> {
    let shows = move || here.try_get_value().is_some();
    let Some(attachment) = engine()
        .media_for_gen(
            remote.peer,
            remote.conversation_gen,
            remote.index,
            remote.pointer.clone(),
            remote.clock,
            &shows,
            Some(&cancel),
        )
        .await?
    else {
        return Ok(None);
    };
    if here.try_get_value().is_none() || cancel.is_cancelled() {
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
pub(in crate::app) fn VoiceMessageBubble(remote: RemoteFile) -> impl IntoView {
    let ui = ui();
    let msg_id = voice_player_key(&remote);
    let waiting_upload = remote.pointer.id.is_empty();
    let duration_ms = remote.duration_ms();
    let bars = StoredValue::new(waveform_bar_rects(remote.waveform(), 200.0, 32.0));
    let remote_stored = StoredValue::new(remote);
    let stream_fallback_tried = StoredValue::new(false);

    let core = VoicePlayerCore::new(
        ui,
        msg_id.clone(),
        duration_ms,
        VoiceSourceOwnership::Owned,
        false,
    );

    let total_secs = Signal::derive(move || core.total_secs());
    let slider_disabled = Signal::derive(move || waiting_upload);

    let start_play = move |from_autoplay: bool| {
        if waiting_upload || !core.is_alive() {
            return;
        }
        if let Some(reason) = should_block_voice_playback(
            core.call_active_untracked(),
            crate::voice::is_recording(),
            crate::voice::is_paused(),
        ) {
            if !from_autoplay {
                ui.notify(reason);
            }
            return;
        }
        let cur_phase = core
            .phase
            .try_get_untracked()
            .unwrap_or(VoicePlaybackPhase::Idle);
        if cur_phase.is_playing() {
            return;
        }
        if cur_phase.is_loading() {
            let my_attempt = core.attempt_gen.try_get_value().unwrap_or(0);
            if core.is_current_attempt(my_attempt) {
                return;
            }
        }

        let attempt = core.claim_attempt();

        if core.source_installed.try_get_value() == Some(true)
            && core.owned_src.try_with_value(Option::is_some) == Some(true)
        {
            let src_gen = core.current_source_gen();
            core.play_current_element(attempt, src_gen, from_autoplay);
            return;
        }

        // Genuinely new load or user retry after failure: allow one stream-to-blob fallback
        // attempt for this load (`P2-02`).
        let _ = stream_fallback_tried.try_set_value(false);

        // Synchronously prime `<audio>` inside the tap gesture before `spawn_local` awaits
        // stream/blob preparation so iOS Safari preserves playback activation on first tap.
        if let Some(audio) = core.audio_ref.try_get_untracked().flatten() {
            audio.load();
        }
        let _ = core.phase.try_set(VoicePlaybackPhase::Preparing);
        let prep_src_gen = core.bump_source_gen();
        let cancel = core.begin_preparation_cancel();
        let Some(remote) = remote_stored.try_get_value() else {
            let _ = core.phase.try_set(VoicePlaybackPhase::Idle);
            let _ = core.release_attempt(false);
            return;
        };

        spawn_local(async move {
            // Prefer Service Worker streaming (/media/<token>); fall back to full encrypted
            // download + tracked blob: URL when SW streaming is unavailable.
            if let Some(url) = engine()
                .stream_for_gen(
                    remote.peer,
                    remote.conversation_gen,
                    remote.index,
                    &remote.pointer,
                    remote.clock,
                )
                .await
            {
                if cancel.is_cancelled() || !core.is_current_callback(attempt, prep_src_gen) {
                    super::super::media::release(&url);
                    return;
                }
                core.install_owned_src(url, true, attempt, prep_src_gen, true);
                return;
            }
            if cancel.is_cancelled() || !core.is_current_callback(attempt, prep_src_gen) {
                return;
            }
            match decrypt_voice_blob_url(&remote, core.here, cancel.clone()).await {
                Ok(Some(url)) => {
                    core.install_owned_src(url, false, attempt, prep_src_gen, true);
                }
                Ok(None) => {
                    if core.is_current_callback(attempt, prep_src_gen) {
                        let _ = core.phase.try_set(VoicePlaybackPhase::Idle);
                        let _ = core.release_attempt(false);
                    }
                }
                Err(err) => {
                    if core.is_current_callback(attempt, prep_src_gen) {
                        let _ = core.phase.try_set(VoicePlaybackPhase::Failed);
                        let _ = core.release_attempt(true);
                        let _ = core.error_msg.try_set(Some(err));
                    }
                }
            }
        });
    };

    // Sequential autoplay: when the immediately preceding voice note ends and sets
    // `ui.voice_autoplay_next` to this bubble's key, clear the queue and start playback.
    {
        let msg_id = msg_id.clone();
        Effect::new(move || {
            let matches = ui
                .voice_autoplay_next
                .with(|queued| queued.as_deref() == Some(msg_id.as_str()));
            if matches {
                let _ = ui.voice_autoplay_next.try_set(None);
                start_play(true);
            }
        });
    }

    let toggle_play = move || {
        if waiting_upload {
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
        start_play(false);
    };

    let handle_audio_error = move || {
        if !core.is_alive() {
            return;
        }
        let Some((_, is_sw_stream, fallback_src_gen)) = core.detach_failed_owned_src() else {
            return;
        };
        let my_attempt = core.attempt_gen.try_get_value().unwrap_or(0);
        let owns_active = core.is_current_attempt(my_attempt);
        if is_sw_stream && owns_active && stream_fallback_tried.try_get_value() == Some(false) {
            let _ = stream_fallback_tried.try_set_value(true);
            let _ = core.phase.try_set(VoicePlaybackPhase::PreparingFallback);
            let cancel = core.begin_preparation_cancel();
            let Some(remote) = remote_stored.try_get_value() else {
                let _ = core.phase.try_set(VoicePlaybackPhase::Failed);
                let _ = core.release_attempt(true);
                let _ = core
                    .error_msg
                    .try_set(Some("Could not play voice message.".to_string()));
                return;
            };
            spawn_local(async move {
                match decrypt_voice_blob_url(&remote, core.here, cancel.clone()).await {
                    Ok(Some(url)) => {
                        core.install_owned_src(url, false, my_attempt, fallback_src_gen, true);
                    }
                    Ok(None) => {
                        if core.is_current_callback(my_attempt, fallback_src_gen) {
                            let _ = core.phase.try_set(VoicePlaybackPhase::Idle);
                            let _ = core.release_attempt(false);
                        }
                    }
                    Err(err) => {
                        if core.is_current_callback(my_attempt, fallback_src_gen) {
                            let _ = core.phase.try_set(VoicePlaybackPhase::Failed);
                            let _ = core.release_attempt(true);
                            let _ = core.error_msg.try_set(Some(err));
                        }
                    }
                }
            });
        } else {
            let _ = core.phase.try_set(VoicePlaybackPhase::Failed);
            let _ = core.release_attempt(true);
            let _ = core
                .error_msg
                .try_set(Some("Could not play voice message.".to_string()));
        }
    };
    let _ = core
        .on_stream_play_error
        .try_set_value(Some(Callback::new(move |()| handle_audio_error())));
    let on_audio_error = move |_| handle_audio_error();

    let on_ended = {
        let msg_id = msg_id.clone();
        move |_| {
            let was_active = core.on_ended_reset();
            if was_active
                && should_block_voice_playback(
                    core.call_active_untracked(),
                    crate::voice::is_recording(),
                    crate::voice::is_paused(),
                )
                .is_none()
            {
                let next_key = ui
                    .messages
                    .try_with_untracked(|rows| next_consecutive_voice_key(rows, &msg_id))
                    .flatten();
                if let Some(next_key) = next_key {
                    let _ = ui.voice_autoplay_next.try_set(Some(next_key));
                }
            }
        }
    };

    let speed_boosted = move || core.speed.get() > 1.05;

    view! {
        <div
            class="voice-bubble"
            class:playing=move || core.is_playing()
            class:loading=move || core.is_loading()
            data-testid="voice-bubble"
        >
            <audio
                node_ref=core.audio_ref
                class="voice-audio-el"
                preload="none"
                on:loadedmetadata=move |_| core.on_loadedmetadata()
                on:durationchange=move |_| core.on_durationchange()
                on:timeupdate=move |_| core.on_timeupdate()
                on:play=move |_| core.on_play()
                on:playing=move |_| core.on_playing()
                on:waiting=move |_| core.on_waiting()
                on:stalled=move |_| core.on_stalled()
                on:pause=move |_| core.on_pause()
                on:ended=on_ended
                on:error=on_audio_error
            ></audio>

            <span class="sr-only" role="status" aria-live="polite" aria-atomic="true">
                {move || core.error_msg.get().unwrap_or_default()}
            </span>

            <button
                type="button"
                class="btn icon primary voice-play-btn"
                data-testid="voice-play-btn"
                disabled=move || waiting_upload || core.call_active()
                aria-busy=move || core.is_loading().then_some("true")
                aria-label=move || {
                    if waiting_upload {
                        "Voice message waiting to upload"
                    } else if core.is_loading() {
                        "Cancel loading voice message"
                    } else if core.is_playing() {
                        "Pause voice message"
                    } else {
                        "Play voice message"
                    }
                }
                title=move || {
                    if waiting_upload {
                        "Waiting for upload to start…"
                    } else if core.call_active() {
                        "Unavailable during an active call"
                    } else if core.is_loading() {
                        "Cancel loading"
                    } else if core.is_playing() {
                        "Pause"
                    } else {
                        "Play voice message"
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

            <div class="voice-body">
                <VoiceWaveformSlider
                    bars=bars
                    view_box="0 0 200 32"
                    test_id="voice-waveform"
                    aria_label="Voice message playback position"
                    disabled=slider_disabled
                    current_secs=core.current_secs
                    total_secs=total_secs
                    pointer_state=core.pointer_state
                    on_seek=Callback::new(move |t| core.seek_to_secs(t))
                    on_toggle_play=Callback::new(move |()| toggle_play())
                    enter_toggles_play=true
                />
                <div class="voice-foot">
                    <span
                        class="voice-time"
                        class:error=move || core.error_msg.with(Option::is_some)
                        data-testid="voice-duration"
                    >
                        {move || {
                            if let Some(err) = core.error_msg.get() {
                                err
                            } else if waiting_upload {
                                format!(
                                    "{} · waiting",
                                    voice_time_label(0.0, total_secs.get(), false)
                                )
                            } else {
                                voice_time_label(
                                    core.current_secs.get(),
                                    total_secs.get(),
                                    core.is_playing(),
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
                            format!(
                                "Playback speed {}",
                                format_playback_speed(core.speed.get())
                            )
                        }
                        title="Change playback speed"
                        on:click=move |_| core.cycle_speed()
                    >
                        {move || format_playback_speed(core.speed.get())}
                    </button>
                </div>
            </div>
        </div>
    }
}
