//! Voice-message UI components: live scrolling SVG waveform meter for recording, inline preview
//! player before sending (`VoicePreviewPlayer`), and inline scrubbable encrypted voice-message
//! player (`VoiceMessageBubble`) with generation-owned single-active-player coordination,
//! consecutive autoplay, stream-to-blob fallback, and playback speed control.

mod bubble;
mod coordinator;
mod player;
mod pointer;
mod preview;
mod waveform;

/// Number of scrolling live bars displayed while recording a voice message.
pub(super) const LIVE_WAVEFORM_BARS: usize = 32;

/// Minimum recorded duration in milliseconds before sending (guards against accidental taps).
pub(super) const MIN_VOICE_DURATION_MS: u32 = 200;

pub(super) use bubble::VoiceMessageBubble;
pub(super) use coordinator::{VoiceShortcutAction, file_blob_url, voice_recording_shortcut_action};
#[cfg(test)]
pub(super) use coordinator::{
    can_seek_audio_ready_state, effective_voice_duration_secs, format_playback_speed,
    next_consecutive_voice_key, next_playback_speed, normalize_declared_voice_mime,
    should_block_voice_playback, voice_play_rejection_message, voice_time_label,
};
#[cfg(test)]
pub(super) use player::{
    VoicePlaybackPhase, is_voice_callback_current, resolve_resume_position,
    should_clear_buffering_on_timeupdate, should_enter_buffering,
};
#[cfg(test)]
pub(super) use pointer::{
    TOUCH_SCRUB_THRESHOLD_PX, VoiceWaveformKeyAction, WaveformPointerAction, WaveformPointerState,
    format_slider_secs, is_touch_like_pointer_type, voice_slider_bounds, voice_slider_valuetext,
    voice_waveform_key_action,
};
pub(super) use preview::VoicePreviewPlayer;
pub(super) use waveform::{LiveWaveformMeter, push_live_level};
#[cfg(test)]
pub(super) use waveform::{preview_waveform_peaks, waveform_bar_rects};

#[cfg(test)]
mod tests {
    use leptos::prelude::*;
    use pq_identity::AccountId;

    use super::*;
    use crate::{
        content::AttachmentPointer,
        state::{Body, Delivery, MessageRow, MessageView, RemoteFile, Ui},
        util::hex,
        voice::VOICE_WAVEFORM_BARS,
    };

    fn make_remote_row(
        peer: AccountId,
        index: u64,
        voice_note: bool,
        gone: bool,
        uploaded: bool,
    ) -> MessageRow {
        let pointer = AttachmentPointer {
            id: if uploaded { vec![0xAA; 16] } else { Vec::new() },
            key: vec![0xBB; 32],
            name: if voice_note {
                "voice.m4a".into()
            } else {
                "clip.ogg".into()
            },
            size: 1024,
            mime: "audio/mp4".into(),
            expires: 0,
            voice_note,
            duration_ms: if voice_note { 5_000 } else { 0 },
            waveform: if voice_note {
                vec![120; 40]
            } else {
                Vec::new()
            },
        };
        MessageRow {
            index,
            place: index + 1,
            outgoing: false,
            at: 1_000 + index,
            body: std::sync::Arc::new(Body::Remote(RemoteFile {
                peer,
                conversation_gen: 1,
                index,
                pointer,
                clock: index + 1,
                gone,
            })),
            delivery: Delivery::Received,
            delivery_signal: None,
            remote_body_signal: None,
        }
    }

    fn make_text_row(index: u64, text: &str) -> MessageRow {
        MessageRow {
            index,
            place: index + 1,
            outgoing: false,
            at: 1_000 + index,
            body: std::sync::Arc::new(Body::Text(text.to_string())),
            delivery: Delivery::Received,
            delivery_signal: None,
            remote_body_signal: None,
        }
    }

    #[test]
    fn next_consecutive_voice_key_advances_chain_and_stops_at_breaks() {
        let peer = AccountId::from_bytes([0x42; 32]);
        let key_for = |idx: u64| format!("{}:{idx}", hex(peer.as_bytes()));

        // Consecutive playable voice notes advance cleanly; last message returns None.
        let chain = vec![
            make_remote_row(peer, 1, true, false, true),
            make_remote_row(peer, 2, true, false, true),
            make_remote_row(peer, 3, true, false, true),
        ];
        assert_eq!(
            next_consecutive_voice_key(&chain, &key_for(1)),
            Some(key_for(2))
        );
        assert_eq!(
            next_consecutive_voice_key(&chain, &key_for(2)),
            Some(key_for(3))
        );
        assert_eq!(next_consecutive_voice_key(&chain, &key_for(3)), None);
        assert_eq!(next_consecutive_voice_key(&chain, "unknown:99"), None);
        assert_eq!(next_consecutive_voice_key(&[], &key_for(1)), None);

        // A non-voice text message between voice notes breaks the chain.
        let text_break = vec![
            make_remote_row(peer, 1, true, false, true),
            make_text_row(2, "interruption"),
            make_remote_row(peer, 3, true, false, true),
        ];
        assert_eq!(next_consecutive_voice_key(&text_break, &key_for(1)), None);

        // A non-voice remote attachment (`voice_note == false`) breaks the chain.
        let file_break = vec![
            make_remote_row(peer, 1, true, false, true),
            make_remote_row(peer, 2, false, false, true),
            make_remote_row(peer, 3, true, false, true),
        ];
        assert_eq!(next_consecutive_voice_key(&file_break, &key_for(1)), None);

        // A deleted/gone voice note breaks the chain.
        let gone_break = vec![
            make_remote_row(peer, 1, true, false, true),
            make_remote_row(peer, 2, true, true, true),
            make_remote_row(peer, 3, true, false, true),
        ];
        assert_eq!(next_consecutive_voice_key(&gone_break, &key_for(1)), None);

        // A voice note still waiting to upload (`pointer.id` empty) breaks the chain.
        let waiting_break = vec![
            make_remote_row(peer, 1, true, false, true),
            make_remote_row(peer, 2, true, false, false),
            make_remote_row(peer, 3, true, false, true),
        ];
        assert_eq!(
            next_consecutive_voice_key(&waiting_break, &key_for(1)),
            None
        );
    }

    #[test]
    fn next_consecutive_voice_key_respects_live_remote_body_signal_updates() {
        let owner = Owner::new();
        owner.with(|| {
            let peer = AccountId::from_bytes([0x19; 32]);
            let key_for = |idx: u64| format!("{}:{idx}", hex(peer.as_bytes()));
            let row1 = MessageRow::from_view(MessageView {
                index: 1,
                place: 2,
                outgoing: false,
                at: 100,
                body: (*make_remote_row(peer, 1, true, false, true).body).clone(),
                delivery: Delivery::Received,
            });
            // Row 2 starts waiting for upload (`pointer.id` empty).
            let row2 = MessageRow::from_view(MessageView {
                index: 2,
                place: 3,
                outgoing: true,
                at: 200,
                body: (*make_remote_row(peer, 2, true, false, false).body).clone(),
                delivery: Delivery::Pending,
            });
            let rows = vec![row1, row2.clone()];
            assert_eq!(next_consecutive_voice_key(&rows, &key_for(1)), None);

            // Live signal promotes row 2 once upload allocates an attachment ID.
            row2.remote_body_signal
                .expect("remote signal")
                .set(make_remote_row(peer, 2, true, false, true).body);
            assert_eq!(
                next_consecutive_voice_key(&rows, &key_for(1)),
                Some(key_for(2))
            );

            // Live signal marks row 2 gone -> breaks autoplay immediately.
            row2.remote_body_signal
                .expect("remote signal")
                .set(make_remote_row(peer, 2, true, true, true).body);
            assert_eq!(next_consecutive_voice_key(&rows, &key_for(1)), None);
        });
    }

    #[test]
    fn voice_recording_shortcut_action_guards_phase_overlays_targets_and_modifiers() {
        // Active recording / paused / preview: Escape cancels, bare Enter sends on non-interactive target.
        assert_eq!(
            voice_recording_shortcut_action(
                true, true, false, false, false, false, "Escape", false, false, false, false, false
            ),
            VoiceShortcutAction::Cancel
        );
        assert_eq!(
            voice_recording_shortcut_action(
                true, true, false, false, false, false, "Enter", false, false, false, false, false
            ),
            VoiceShortcutAction::Send
        );
        // Stopping / Finishing phases (`can_cancel = true`, `can_send = false`): Escape cancels, Enter ignored.
        assert_eq!(
            voice_recording_shortcut_action(
                true, false, false, false, false, false, "Escape", false, false, false, false,
                false
            ),
            VoiceShortcutAction::Cancel
        );
        assert_eq!(
            voice_recording_shortcut_action(
                true, false, false, false, false, false, "Enter", false, false, false, false, false
            ),
            VoiceShortcutAction::None
        );
        // Focused interactive controls (buttons, links, sliders, inputs) block Enter-to-send so
        // pressing Enter activates the focused Discard/Pause/Preview/Play control instead, while
        // Escape still cancels cleanly.
        assert_eq!(
            voice_recording_shortcut_action(
                true, true, false, false, false, true, "Enter", false, false, false, false, false
            ),
            VoiceShortcutAction::None
        );
        assert_eq!(
            voice_recording_shortcut_action(
                true, true, false, false, false, true, "Escape", false, false, false, false, false
            ),
            VoiceShortcutAction::Cancel
        );
        // Repeated Enter keydown (e.g. holding Enter on the mic button) is ignored for Send.
        assert_eq!(
            voice_recording_shortcut_action(
                true, true, false, false, false, false, "Enter", true, false, false, false, false
            ),
            VoiceShortcutAction::None
        );
        // Already-handled (`default_prevented`) events are ignored for both Enter and Escape.
        assert_eq!(
            voice_recording_shortcut_action(
                true, true, false, false, true, false, "Enter", false, false, false, false, false
            ),
            VoiceShortcutAction::None
        );
        assert_eq!(
            voice_recording_shortcut_action(
                true, true, false, false, true, false, "Escape", false, false, false, false, false
            ),
            VoiceShortcutAction::None
        );
        // Shift+Enter is ignored.
        assert_eq!(
            voice_recording_shortcut_action(
                true, true, false, false, false, false, "Enter", false, true, false, false, false
            ),
            VoiceShortcutAction::None
        );
        // Ctrl / Meta / Alt modifiers are always ignored.
        for (ctrl, meta, alt) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            assert_eq!(
                voice_recording_shortcut_action(
                    true, true, false, false, false, false, "Escape", false, false, ctrl, meta, alt
                ),
                VoiceShortcutAction::None
            );
            assert_eq!(
                voice_recording_shortcut_action(
                    true, true, false, false, false, false, "Enter", false, false, ctrl, meta, alt
                ),
                VoiceShortcutAction::None
            );
        }
        // Modal/viewer open or expanded call overlay suppresses shortcuts.
        assert_eq!(
            voice_recording_shortcut_action(
                true, true, true, false, false, false, "Escape", false, false, false, false, false
            ),
            VoiceShortcutAction::None
        );
        assert_eq!(
            voice_recording_shortcut_action(
                true, true, true, false, false, false, "Enter", false, false, false, false, false
            ),
            VoiceShortcutAction::None
        );
        assert_eq!(
            voice_recording_shortcut_action(
                true, true, false, true, false, false, "Escape", false, false, false, false, false
            ),
            VoiceShortcutAction::None
        );
        assert_eq!(
            voice_recording_shortcut_action(
                true, true, false, true, false, false, "Enter", false, false, false, false, false
            ),
            VoiceShortcutAction::None
        );
        // Idle / inactive phase ignores all keys.
        assert_eq!(
            voice_recording_shortcut_action(
                false, false, false, false, false, false, "Escape", false, false, false, false,
                false
            ),
            VoiceShortcutAction::None
        );
        assert_eq!(
            voice_recording_shortcut_action(
                false, false, false, false, false, false, "Enter", false, false, false, false,
                false
            ),
            VoiceShortcutAction::None
        );
        // Unrelated keys return None.
        for key in [" ", "a", "Tab", "ArrowLeft"] {
            assert_eq!(
                voice_recording_shortcut_action(
                    true, true, false, false, false, false, key, false, false, false, false, false
                ),
                VoiceShortcutAction::None
            );
        }
    }

    #[test]
    fn voice_playback_blocked_during_calls_and_live_recording_but_allowed_when_paused() {
        assert_eq!(should_block_voice_playback(false, false, false), None);
        assert_eq!(should_block_voice_playback(false, true, true), None);
        assert_eq!(
            should_block_voice_playback(false, true, false),
            Some("Pause or finish recording before playing voice messages.")
        );
        assert_eq!(
            should_block_voice_playback(true, false, false),
            Some("Voice message playback is paused during a call.")
        );
        assert_eq!(
            should_block_voice_playback(true, true, false),
            Some("Voice message playback is paused during a call.")
        );
    }

    #[test]
    fn preview_waveform_peaks_normalizes_to_forty_bars() {
        let empty = preview_waveform_peaks(&[]);
        assert_eq!(empty.len(), VOICE_WAVEFORM_BARS);
        assert!(empty.iter().all(|&v| v == 44));

        let exact: Vec<u8> = (0..VOICE_WAVEFORM_BARS as u8).collect();
        assert_eq!(preview_waveform_peaks(&exact), exact);

        let short = preview_waveform_peaks(&[10, 200, 50]);
        assert_eq!(short.len(), VOICE_WAVEFORM_BARS);
    }

    #[test]
    fn voice_attempt_generation_prevents_stale_ownership_reclaim_across_rapid_a_b_a() {
        let owner = Owner::new();
        owner.with(|| {
            let ui = Ui::new();
            // Player A starts attempt 1.
            let gen_a1 = ui.claim_active_voice("voice:a".into());
            assert!(ui.is_active_voice_attempt("voice:a", gen_a1));
            assert!(!ui.is_active_voice_attempt("voice:b", gen_a1));

            // Player B supersedes A, and queues autoplay for C.
            let gen_b = ui.claim_active_voice("voice:b".into());
            ui.voice_autoplay_next.set(Some("voice:c".into()));
            assert!(gen_b > gen_a1);
            assert!(!ui.is_active_voice_attempt("voice:a", gen_a1));
            assert!(ui.is_active_voice_attempt("voice:b", gen_b));

            // Delayed rejection from A's first attempt must NOT clear B's ownership or autoplay.
            assert!(!ui.clear_active_voice_if_attempt("voice:a", gen_a1, true));
            assert!(ui.is_active_voice_attempt("voice:b", gen_b));
            assert_eq!(
                ui.voice_autoplay_next.get_untracked().as_deref(),
                Some("voice:c")
            );

            // Rapid A -> B -> A: A's second attempt gets a strictly newer generation so A1's
            // late promise rejection still cannot disturb A2!
            let gen_a2 = ui.claim_active_voice("voice:a".into());
            assert!(gen_a2 > gen_b);
            assert!(!ui.is_active_voice_attempt("voice:a", gen_a1));
            assert!(ui.is_active_voice_attempt("voice:a", gen_a2));
            assert!(!ui.clear_active_voice_if_attempt("voice:a", gen_a1, true));
            assert!(ui.is_active_voice_attempt("voice:a", gen_a2));

            // Call start / global clear bumps active_voice_gen and clears autoplay.
            ui.clear_active_voice(true);
            assert!(!ui.is_active_voice_attempt("voice:a", gen_a2));
            assert!(ui.active_voice_id.get_untracked().is_none());
            assert!(ui.voice_autoplay_next.get_untracked().is_none());
            assert!(ui.active_voice_gen.get_untracked() > gen_a2);
        });
    }

    #[test]
    fn voice_source_generation_isolates_stream_fallback_from_stale_play_rejections() {
        // Active callback matching live attempt and source generation is accepted.
        assert!(is_voice_callback_current(true, true, 2, 2));
        // Once stream error advances source_gen to 3 for fallback, a pending play() rejection
        // carrying source_gen = 2 is ignored even though the same attempt still owns playback.
        assert!(!is_voice_callback_current(true, true, 3, 2));
        // Disposed or superseded attempts are always ignored.
        assert!(!is_voice_callback_current(false, true, 3, 3));
        assert!(!is_voice_callback_current(true, false, 3, 3));

        // Explicit phase helpers reflect loading/buffering vs active playing accurately (`Round 8d M5`).
        assert!(VoicePlaybackPhase::Preparing.is_loading());
        assert!(VoicePlaybackPhase::PreparingFallback.is_loading());
        assert!(VoicePlaybackPhase::Streaming.is_loading());
        assert!(VoicePlaybackPhase::Buffering.is_loading());
        assert!(!VoicePlaybackPhase::Playing.is_loading());
        assert!(VoicePlaybackPhase::Playing.is_playing());
        assert!(!VoicePlaybackPhase::Buffering.is_playing());
        assert!(!VoicePlaybackPhase::Paused.is_playing());
        assert!(!VoicePlaybackPhase::Failed.is_playing());
    }

    #[test]
    fn waveform_pointer_lostcapture_resets_only_matching_pointer() {
        let mut state = WaveformPointerState::Idle;
        assert_eq!(
            state.on_pointerdown(7, false, true, 50.0, 20.0),
            WaveformPointerAction::BeginScrubAndSeek
        );
        assert!(state.is_scrubbing());

        // Unrelated pointer losing capture leaves active scrub untouched.
        state.on_lostpointercapture(99);
        assert!(state.is_scrubbing());

        // Active pointer losing capture resets cleanly to Idle without emitting a seek.
        state.on_lostpointercapture(7);
        assert_eq!(state, WaveformPointerState::Idle);
    }

    #[test]
    fn voice_slider_bounds_preserve_subsecond_ranges_and_clamp_overshoot() {
        // Short 0.2 s recording retains a non-zero slider range in seconds.
        let (cur, max) = voice_slider_bounds(0.12, 0.24);
        assert_eq!(cur, 0.1);
        assert_eq!(max, 0.2);
        assert_eq!(format_slider_secs(cur), "0.1");
        assert_eq!(format_slider_secs(max), "0.2");

        // Whole seconds format without trailing `.0`.
        let (cur, max) = voice_slider_bounds(2.0, 4.0);
        assert_eq!(format_slider_secs(cur), "2");
        assert_eq!(format_slider_secs(max), "4");

        // Late duration shrink or overshoot never allows valuenow > valuemax.
        let (cur, max) = voice_slider_bounds(4.38, 4.02);
        assert!(cur <= max);
        assert_eq!(format_slider_secs(cur), "4");
        assert_eq!(format_slider_secs(max), "4");

        // Non-finite or negative inputs normalize cleanly to 0.
        assert_eq!(voice_slider_bounds(f64::NAN, f64::INFINITY), (0.0, 0.0));
        assert_eq!(voice_slider_bounds(-2.0, 5.0), (0.0, 5.0));
        assert_eq!(format_slider_secs(f64::NAN), "0");

        // Sub-second recordings announce fractional seconds instead of "0:00 / 0:00" (`P3-08`).
        assert_eq!(voice_slider_valuetext(0.12, 0.24), "0.1 s / 0.2 s");
        assert_eq!(voice_slider_valuetext(0.0, 0.5), "0 s / 0.5 s");
        assert_eq!(voice_slider_valuetext(2.0, 4.0), "0:02 / 0:04");

        // Stream fallback & preview retry preserve playback position before detaching (`P2-04`).
        assert_eq!(resolve_resume_position(Some(12.5), 10.0), Some(12.5));
        assert_eq!(resolve_resume_position(Some(0.0), 10.0), Some(10.0));
        assert_eq!(resolve_resume_position(None, 4.2), Some(4.2));
        assert_eq!(resolve_resume_position(Some(0.0), 0.0), None);
        assert_eq!(resolve_resume_position(Some(f64::NAN), f64::NAN), None);
    }
}
