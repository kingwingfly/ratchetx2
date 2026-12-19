//! Shared voice-player controller (`VoicePlayerCore`) with explicit playback phases, monotonic
//! attempt & source generations, cooperative cancellation, and explicit owned vs borrowed source
//! lifetimes (`P2-01`, `P2-02`, `P2-03`, `P2-04`, `P3-10`).

use leptos::{html, prelude::*, task::spawn_local};
use wasm_bindgen_futures::JsFuture;

use crate::{state::Ui, util::CancelSignal};

use super::{
    super::media::{release, stop_media, stop_media_on_cleanup},
    coordinator::{
        can_seek_audio_ready_state, effective_voice_duration_secs, js_error_name,
        next_playback_speed, should_block_voice_playback, voice_play_rejection_message,
    },
    pointer::WaveformPointerState,
};

/// Explicit playback lifecycle state for both chat voice bubbles and composer voice previews
/// (`P2-02`, `Round 8d M5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::app) enum VoicePlaybackPhase {
    Idle,
    Preparing,
    Streaming,
    PreparingFallback,
    Buffering,
    Playing,
    Paused,
    Failed,
}

impl VoicePlaybackPhase {
    pub(in crate::app) fn is_loading(self) -> bool {
        matches!(
            self,
            Self::Preparing | Self::PreparingFallback | Self::Streaming | Self::Buffering
        )
    }

    pub(in crate::app) fn is_playing(self) -> bool {
        matches!(self, Self::Playing)
    }
}

/// Source ownership mode for [`VoicePlayerCore`].
#[derive(Debug, Clone)]
pub(super) enum VoiceSourceOwnership {
    /// Bubble owns every stream or decrypted `blob:` URL it installs and revokes it via
    /// [`release`] on replacement, error, or cleanup.
    Owned,
    /// Preview borrows a `blob:` URL owned by `Composer`, retaining it across `<audio>` error
    /// recovery so Retry can reinstall `src` without revoking the composer's URL (`P2-03`).
    Borrowed(String),
}

/// Pure predicate deciding whether a late `play()` rejection or async preparation callback for
/// `(callback_attempt, callback_source_gen)` is still authoritative (`P2-01`, `P2-02`).
pub(in crate::app) fn is_voice_callback_current(
    alive: bool,
    active_attempt_matches: bool,
    current_source_gen: u64,
    callback_source_gen: u64,
) -> bool {
    alive && active_attempt_matches && current_source_gen == callback_source_gen
}

/// Resolve the playback position to preserve into `pending_seek` before detaching a failed media
/// element for stream-to-blob fallback or preview retry (`P2-04`).
pub(in crate::app) fn resolve_resume_position(
    audio_current_time: Option<f64>,
    tracked_secs: f64,
) -> Option<f64> {
    let pos = audio_current_time
        .filter(|t| t.is_finite() && *t > 0.0)
        .unwrap_or(tracked_secs);
    (pos.is_finite() && pos > 0.0).then_some(pos)
}

/// Whether a DOM `waiting` or `stalled` event represents genuine playback starvation rather than
/// a network idle event while sufficient audio is already buffered (`Round 8d diff P3`).
pub(in crate::app) const fn should_enter_buffering(ready_state: u16, paused: bool) -> bool {
    !paused && ready_state < 3
}

/// Whether a `timeupdate` advancing `currentTime` confirms playback has resumed out of
/// [`VoicePlaybackPhase::Buffering`] even if no subsequent `playing` event fired (`Round 8d diff P3`).
pub(in crate::app) fn should_clear_buffering_on_timeupdate(
    phase: VoicePlaybackPhase,
    paused: bool,
    prev_secs: f64,
    next_secs: f64,
) -> bool {
    phase == VoicePlaybackPhase::Buffering
        && !paused
        && prev_secs.is_finite()
        && next_secs.is_finite()
        && next_secs > prev_secs + 0.01
}

/// Shared reactive controller for `VoiceMessageBubble` and `VoicePreviewPlayer`.
#[derive(Clone, Copy)]
pub(super) struct VoicePlayerCore {
    pub(super) ui: Ui,
    pub(super) player_key: StoredValue<String>,
    pub(super) audio_ref: NodeRef<html::Audio>,
    pub(super) phase: RwSignal<VoicePlaybackPhase>,
    pub(super) error_msg: RwSignal<Option<String>>,
    pub(super) measured_duration: RwSignal<f64>,
    pub(super) current_secs: RwSignal<f64>,
    pub(super) speed: RwSignal<f64>,
    pub(super) pending_seek: RwSignal<Option<f64>>,
    pub(super) pointer_state: StoredValue<WaveformPointerState>,
    pub(super) here: StoredValue<()>,
    pub(super) attempt_gen: StoredValue<u64>,
    pub(super) source_gen: StoredValue<u64>,
    pub(super) owned_src: StoredValue<Option<(String, bool)>>,
    pub(super) borrowed_src: StoredValue<Option<String>>,
    pub(super) source_installed: StoredValue<bool>,
    pub(super) prep_cancel: StoredValue<Option<CancelSignal>, LocalStorage>,
    pub(super) on_stream_play_error: StoredValue<Option<Callback<()>>>,
    pub(super) duration_ms: u32,
    clear_autoplay_on_play: bool,
}

impl VoicePlayerCore {
    pub(super) fn new(
        ui: Ui,
        player_key: String,
        duration_ms: u32,
        ownership: VoiceSourceOwnership,
        clear_autoplay_on_play: bool,
    ) -> Self {
        let (borrowed_src, initial_installed, initial_source_gen) = match ownership {
            VoiceSourceOwnership::Owned => (None, false, 0),
            VoiceSourceOwnership::Borrowed(url) => (Some(url), true, 1),
        };
        let core = Self {
            ui,
            player_key: StoredValue::new(player_key),
            audio_ref: NodeRef::<html::Audio>::new(),
            phase: RwSignal::new(VoicePlaybackPhase::Idle),
            error_msg: RwSignal::new(None),
            measured_duration: RwSignal::new(f64::NAN),
            current_secs: RwSignal::new(0.0),
            speed: RwSignal::new(1.0),
            pending_seek: RwSignal::new(None),
            pointer_state: StoredValue::new(WaveformPointerState::Idle),
            here: StoredValue::new(()),
            attempt_gen: StoredValue::new(0),
            source_gen: StoredValue::new(initial_source_gen),
            owned_src: StoredValue::new(None),
            borrowed_src: StoredValue::new(borrowed_src),
            source_installed: StoredValue::new(initial_installed),
            prep_cancel: StoredValue::new_local(None),
            on_stream_play_error: StoredValue::new(None),
            duration_ms,
            clear_autoplay_on_play,
        };
        core.install_lifecycle_hooks();
        core
    }

    pub(super) fn is_alive(self) -> bool {
        self.here.try_get_value().is_some()
    }

    pub(super) fn call_active(self) -> bool {
        self.ui.call.with(Option::is_some) || self.ui.incoming_call.with(Option::is_some)
    }

    pub(super) fn call_active_untracked(self) -> bool {
        self.ui.call.try_with_untracked(Option::is_some) == Some(true)
            || self.ui.incoming_call.try_with_untracked(Option::is_some) == Some(true)
    }

    pub(super) fn total_secs(self) -> f64 {
        effective_voice_duration_secs(self.measured_duration.get(), self.duration_ms)
    }

    pub(super) fn total_secs_untracked(self) -> f64 {
        effective_voice_duration_secs(
            self.measured_duration
                .try_get_untracked()
                .unwrap_or(f64::NAN),
            self.duration_ms,
        )
    }

    pub(super) fn is_playing(self) -> bool {
        self.phase.get().is_playing()
    }

    pub(super) fn is_loading(self) -> bool {
        self.phase.get().is_loading()
    }

    pub(super) fn current_source_gen(self) -> u64 {
        self.source_gen.try_get_value().unwrap_or(0)
    }

    pub(super) fn bump_source_gen(self) -> u64 {
        let mut next = 1u64;
        let _ = self.source_gen.try_update_value(|g| {
            next = g.wrapping_add(1).max(1);
            *g = next;
        });
        next
    }

    pub(super) fn cancel_preparation(self) {
        if let Some(Some(sig)) = self.prep_cancel.try_update_value(Option::take) {
            sig.cancel();
        }
    }

    pub(super) fn begin_preparation_cancel(self) -> CancelSignal {
        self.cancel_preparation();
        let sig = CancelSignal::default();
        let _ = self.prep_cancel.try_set_value(Some(sig.clone()));
        sig
    }

    pub(super) fn is_current_attempt(self, attempt: u64) -> bool {
        attempt != 0
            && self.attempt_gen.try_get_value() == Some(attempt)
            && self
                .player_key
                .try_with_value(|key| self.ui.is_active_voice_attempt(key, attempt))
                == Some(true)
    }

    pub(super) fn is_current_callback(self, attempt: u64, expected_source_gen: u64) -> bool {
        is_voice_callback_current(
            self.is_alive(),
            self.is_current_attempt(attempt),
            self.current_source_gen(),
            expected_source_gen,
        )
    }

    pub(super) fn claim_attempt(self) -> u64 {
        self.cancel_preparation();
        let _ = self.error_msg.try_set(None);
        let attempt = self
            .player_key
            .try_with_value(|key| self.ui.claim_active_voice(key.clone()))
            .unwrap_or(0);
        let _ = self.attempt_gen.try_set_value(attempt);
        attempt
    }

    pub(super) fn release_attempt(self, clear_autoplay: bool) -> bool {
        self.cancel_preparation();
        let prev = self
            .attempt_gen
            .try_update_value(|g| std::mem::replace(g, 0))
            .unwrap_or(0);
        if prev == 0 {
            return false;
        }
        self.player_key
            .try_with_value(|key| {
                self.ui
                    .clear_active_voice_if_attempt(key, prev, clear_autoplay)
            })
            .unwrap_or(false)
    }

    fn install_lifecycle_hooks(self) {
        // Single-active-player & call-start coordination: pause and cancel any in-flight
        // preparation whenever another voice player claims a newer attempt generation or a call
        // begins (`P2-01`, `P2-04`).
        Effect::new(move || {
            let active_gen = self.ui.active_voice_gen.get();
            let in_call = self.call_active();
            let my_attempt = self.attempt_gen.try_get_value().unwrap_or(0);
            let owns_active = my_attempt != 0
                && active_gen == my_attempt
                && self.ui.active_voice_id.with(|active_id| {
                    self.player_key
                        .try_with_value(|k| active_id.as_deref() == Some(k.as_str()))
                        == Some(true)
                });
            if in_call || !owns_active {
                let current_phase = self.phase.try_get_untracked();
                if my_attempt == 0
                    && matches!(
                        current_phase,
                        None | Some(
                            VoicePlaybackPhase::Idle
                                | VoicePlaybackPhase::Paused
                                | VoicePlaybackPhase::Failed
                        )
                    )
                {
                    return;
                }
                let was_installed_loading = matches!(
                    current_phase,
                    Some(VoicePlaybackPhase::Streaming | VoicePlaybackPhase::Buffering)
                );
                if my_attempt != 0 {
                    let _ = self.attempt_gen.try_set_value(0);
                    self.cancel_preparation();
                    if matches!(
                        current_phase,
                        Some(
                            VoicePlaybackPhase::Preparing
                                | VoicePlaybackPhase::PreparingFallback
                                | VoicePlaybackPhase::Streaming
                                | VoicePlaybackPhase::Buffering
                                | VoicePlaybackPhase::Playing
                        )
                    ) {
                        self.bump_source_gen();
                    }
                }
                if was_installed_loading {
                    self.detach_loading_source();
                } else if let Some(audio) = self.audio_ref.try_get_untracked().flatten()
                    && !audio.paused()
                {
                    let _ = audio.pause();
                }
                match current_phase {
                    Some(VoicePlaybackPhase::Playing) => {
                        let _ = self.phase.try_set(VoicePlaybackPhase::Paused);
                    }
                    Some(
                        VoicePlaybackPhase::Preparing
                        | VoicePlaybackPhase::PreparingFallback
                        | VoicePlaybackPhase::Streaming
                        | VoicePlaybackPhase::Buffering,
                    ) => {
                        let _ = self.phase.try_set(VoicePlaybackPhase::Idle);
                    }
                    _ => {}
                }
            }
        });

        stop_media_on_cleanup(self.audio_ref);
        on_cleanup(move || {
            self.cancel_preparation();
            let _ = self.source_installed.try_set_value(false);
            self.bump_source_gen();
            if let Some(Some((url, _))) = self.owned_src.try_update_value(Option::take) {
                release(&url);
            }
            let _ = self.release_attempt(true);
            let _ = self.player_key.try_with_value(|key| {
                if self.ui.clear_active_voice_if_key(key, true) {
                    return;
                }
                if self
                    .ui
                    .voice_autoplay_next
                    .try_with_untracked(|cur| cur.as_deref() == Some(key.as_str()))
                    == Some(true)
                {
                    let _ = self.ui.voice_autoplay_next.try_set(None);
                }
            });
        });
    }

    pub(super) fn install_owned_src(
        self,
        url: String,
        is_sw_stream: bool,
        attempt: u64,
        expected_source_gen: u64,
        auto_play: bool,
    ) {
        if !self.is_alive() || self.current_source_gen() != expected_source_gen {
            release(&url);
            return;
        }
        match self
            .owned_src
            .try_update_value(|slot| slot.replace((url.clone(), is_sw_stream)))
        {
            Some(Some((old, _))) => release(&old),
            Some(None) => {}
            None => {
                release(&url);
                return;
            }
        }
        let installed_gen = self.bump_source_gen();
        let _ = self.source_installed.try_set_value(true);

        if let Some(audio) = self.audio_ref.try_get_untracked().flatten() {
            audio.set_src(&url);
            audio.set_playback_rate(self.speed.try_get_untracked().unwrap_or(1.0));
            let should_play = auto_play
                && self.is_current_attempt(attempt)
                && should_block_voice_playback(
                    self.call_active_untracked(),
                    crate::voice::is_recording(),
                    crate::voice::is_paused(),
                )
                .is_none();
            if should_play {
                let _ = self.phase.try_set(if is_sw_stream {
                    VoicePlaybackPhase::Streaming
                } else {
                    VoicePlaybackPhase::Buffering
                });
                self.play_current_element(attempt, installed_gen, false);
            } else {
                let _ = self.phase.try_set(VoicePlaybackPhase::Idle);
            }
        } else {
            let _ = self.phase.try_set(VoicePlaybackPhase::Idle);
        }
    }

    /// Reinstall a borrowed preview URL onto `<audio>` when retrying after a decode error
    /// (`P2-03`). Returns the active source generation to bind to `play()`.
    pub(super) fn ensure_borrowed_src_installed(self) -> Option<u64> {
        if self.source_installed.try_get_value() == Some(true) {
            return Some(self.current_source_gen());
        }
        let url = self.borrowed_src.try_get_value().flatten()?;
        let audio = self.audio_ref.try_get_untracked().flatten()?;
        let cur = self.current_secs.try_get_untracked().unwrap_or(0.0);
        if cur > 0.0 {
            let _ = self.pending_seek.try_set(Some(cur));
        }
        let next_gen = self.bump_source_gen();
        let _ = self.source_installed.try_set_value(true);
        audio.set_src(&url);
        Some(next_gen)
    }

    /// Preserve the active playback position into `pending_seek` before detaching `<audio>` so
    /// stream-to-blob fallback and preview retry resume where playback left off (`P2-04`).
    fn preserve_resume_position(self) {
        let audio_t = self
            .audio_ref
            .try_get_untracked()
            .flatten()
            .map(|a| a.current_time());
        let tracked = self.current_secs.try_get_untracked().unwrap_or(0.0);
        if let Some(pos) = resolve_resume_position(audio_t, tracked) {
            let _ = self.pending_seek.try_set(Some(pos));
            let _ = self.current_secs.try_set(pos);
        }
    }

    /// Take the currently installed owned `(url, is_sw_stream)`, detach `<audio>`, bump
    /// `source_gen` so in-flight `play()` rejections from the failed source are ignored, preserve
    /// playback position for fallback, and release the old URL (`P2-02`, `P2-04`).
    pub(super) fn detach_failed_owned_src(self) -> Option<(String, bool, u64)> {
        if self.source_installed.try_get_value() != Some(true) {
            return None;
        }
        let (url, is_sw_stream) = self.owned_src.try_update_value(Option::take).flatten()?;
        self.preserve_resume_position();
        let _ = self.source_installed.try_set_value(false);
        let next_gen = self.bump_source_gen();
        if let Some(audio) = self.audio_ref.try_get_untracked().flatten() {
            stop_media(&audio);
        }
        release(&url);
        Some((url, is_sw_stream, next_gen))
    }

    /// Detach `<audio>` after a borrowed preview error without revoking the composer's URL,
    /// preserving playback position and marking `source_installed = false` so clicking Play
    /// reinstalls `src` cleanly (`P2-03`, `P2-04`).
    pub(super) fn detach_failed_borrowed_src(self) -> bool {
        if self.source_installed.try_get_value() != Some(true) {
            return false;
        }
        self.preserve_resume_position();
        let _ = self.source_installed.try_set_value(false);
        self.bump_source_gen();
        if let Some(audio) = self.audio_ref.try_get_untracked().flatten() {
            stop_media(&audio);
        }
        true
    }

    pub(super) fn play_current_element(self, attempt: u64, src_gen: u64, from_autoplay: bool) {
        if !self.is_current_callback(attempt, src_gen) {
            return;
        }
        let Some(audio) = self.audio_ref.try_get_untracked().flatten() else {
            return;
        };
        audio.set_playback_rate(self.speed.try_get_untracked().unwrap_or(1.0));
        if can_seek_audio_ready_state(audio.ready_state()) {
            if let Some(seek_t) = self.pending_seek.try_update(Option::take).flatten() {
                audio.set_current_time(seek_t);
            } else if from_autoplay && audio.ended() {
                audio.set_current_time(0.0);
                let _ = self.current_secs.try_set(0.0);
            }
        }

        // Keep busy/buffering state visible until `playing` confirms media progress (`Round 8d M5`).
        if !matches!(
            self.phase.try_get_untracked(),
            Some(VoicePlaybackPhase::Streaming | VoicePlaybackPhase::Playing)
        ) {
            let _ = self.phase.try_set(VoicePlaybackPhase::Buffering);
        }

        match audio.play() {
            Ok(promise) => {
                spawn_local(async move {
                    if let Err(err) = JsFuture::from(promise).await {
                        self.handle_play_rejection(attempt, src_gen, &err);
                    }
                });
            }
            Err(err) => {
                self.handle_play_rejection(attempt, src_gen, &err);
            }
        }
    }

    fn handle_play_rejection(self, attempt: u64, src_gen: u64, err: &wasm_bindgen::JsValue) {
        // Ignore stale rejections from superseded playback attempts or replaced sources
        // (e.g. stream-to-blob fallback already underway — `P2-01`, `P2-02`).
        if !self.is_current_callback(attempt, src_gen) {
            return;
        }
        let err_name = js_error_name(err);
        if err_name.eq_ignore_ascii_case("AbortError") {
            let _ = self.phase.try_set(VoicePlaybackPhase::Paused);
            return;
        }
        // If `audio.play()` rejects with a media error (e.g. `NotSupportedError`) on a Service
        // Worker stream before `<audio on:error>` fires, delegate to the idempotent stream-error
        // fallback path so both event orderings trigger single-retry blob fallback (`P2-02`).
        if !err_name.eq_ignore_ascii_case("NotAllowedError")
            && self
                .owned_src
                .try_with_value(|slot| slot.as_ref().is_some_and(|(_, is_sw)| *is_sw))
                == Some(true)
            && let Some(cb) = self.on_stream_play_error.try_get_value().flatten()
        {
            cb.run(());
            return;
        }
        if let Some(message) = voice_play_rejection_message(&err_name) {
            let _ = self.phase.try_set(VoicePlaybackPhase::Failed);
            let _ = self.release_attempt(true);
            let _ = self.error_msg.try_set(Some(message.to_string()));
        }
    }

    /// Detach an in-flight loading/buffering `<audio>` source cleanly so canceling loading aborts
    /// any hung Service Worker stream or fetch, ignores late `<audio on:error>` events, preserves
    /// playback position for retry, and releases only player-owned URLs (preserving composer
    /// ownership of borrowed preview URLs) (`Round 8d diff P2`).
    fn detach_loading_source(self) {
        self.preserve_resume_position();
        let _ = self.source_installed.try_set_value(false);
        self.bump_source_gen();
        if let Some(audio) = self.audio_ref.try_get_untracked().flatten() {
            stop_media(&audio);
        }
        if let Some(Some((url, _))) = self.owned_src.try_update_value(Option::take) {
            release(&url);
        }
    }

    pub(super) fn pause_user(self) {
        let current_phase = self.phase.try_get_untracked();
        let was_preparing = matches!(
            current_phase,
            Some(VoicePlaybackPhase::Preparing | VoicePlaybackPhase::PreparingFallback)
        );
        let was_installed_loading = matches!(
            current_phase,
            Some(VoicePlaybackPhase::Streaming | VoicePlaybackPhase::Buffering)
        );
        self.cancel_preparation();
        if was_installed_loading {
            self.detach_loading_source();
        } else {
            if was_preparing {
                self.bump_source_gen();
            }
            if let Some(audio) = self.audio_ref.try_get_untracked().flatten() {
                let _ = audio.pause();
            }
        }
        let _ = self.release_attempt(false);
        let _ = self
            .phase
            .try_set(if was_preparing || was_installed_loading {
                VoicePlaybackPhase::Idle
            } else {
                VoicePlaybackPhase::Paused
            });
    }

    pub(super) fn seek_to_secs(self, target_secs: f64) {
        let dur = self.total_secs_untracked();
        let clamped = if dur > 0.0 {
            target_secs.clamp(0.0, dur)
        } else {
            0.0
        };
        let _ = self.current_secs.try_set(clamped);
        let applied = self.source_installed.try_get_value() == Some(true)
            && self
                .audio_ref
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
            let _ = self.pending_seek.try_set(None);
        } else {
            let _ = self.pending_seek.try_set(Some(clamped));
        }
    }

    pub(super) fn cycle_speed(self) {
        let next = next_playback_speed(self.speed.try_get_untracked().unwrap_or(1.0));
        let _ = self.speed.try_set(next);
        if let Some(audio) = self.audio_ref.try_get_untracked().flatten() {
            audio.set_playback_rate(next);
        }
    }

    pub(super) fn on_loadedmetadata(self) {
        if !self.is_alive() {
            return;
        }
        if let Some(audio) = self.audio_ref.try_get_untracked().flatten() {
            let dur = audio.duration();
            if dur.is_finite() && dur > 0.0 {
                let _ = self.measured_duration.try_set(dur);
            }
            audio.set_playback_rate(self.speed.try_get_untracked().unwrap_or(1.0));
            if can_seek_audio_ready_state(audio.ready_state())
                && let Some(seek_t) = self.pending_seek.try_update(Option::take).flatten()
            {
                let clamped = if dur.is_finite() && dur > 0.0 {
                    seek_t.clamp(0.0, dur)
                } else {
                    seek_t.max(0.0)
                };
                audio.set_current_time(clamped);
                let _ = self.current_secs.try_set(clamped);
            }
        }
    }

    pub(super) fn on_durationchange(self) {
        if !self.is_alive() {
            return;
        }
        if let Some(audio) = self.audio_ref.try_get_untracked().flatten() {
            let dur = audio.duration();
            if dur.is_finite() && dur > 0.0 {
                let _ = self.measured_duration.try_set(dur);
            }
        }
    }

    pub(super) fn on_timeupdate(self) {
        if !self.is_alive()
            || self.source_installed.try_get_value() != Some(true)
            || matches!(
                self.phase.try_get_untracked(),
                Some(
                    VoicePlaybackPhase::Preparing
                        | VoicePlaybackPhase::PreparingFallback
                        | VoicePlaybackPhase::Failed
                )
            )
            || self.pending_seek.try_with_untracked(Option::is_some) == Some(true)
            || self
                .pointer_state
                .try_with_value(WaveformPointerState::is_scrubbing)
                == Some(true)
        {
            return;
        }
        if let Some(audio) = self.audio_ref.try_get_untracked().flatten() {
            let t = audio.current_time();
            if t.is_finite() && t >= 0.0 {
                let prev = self.current_secs.try_get_untracked().unwrap_or(0.0);
                let _ = self.current_secs.try_set(t);
                let my_attempt = self.attempt_gen.try_get_value().unwrap_or(0);
                if let Some(phase) = self.phase.try_get_untracked()
                    && self.is_current_attempt(my_attempt)
                    && should_clear_buffering_on_timeupdate(phase, audio.paused(), prev, t)
                {
                    let _ = self.phase.try_set(VoicePlaybackPhase::Playing);
                    let _ = self.error_msg.try_set(None);
                }
            }
        }
    }

    /// Guarded DOM `play` handler: validates attempt ownership and call/recording exclusion; a
    /// delayed `play` event from a superseded player pauses itself instead of reclaiming
    /// `active_voice_id` (`P2-01`).
    pub(super) fn on_play(self) {
        if !self.is_alive() {
            return;
        }
        let my_attempt = self.attempt_gen.try_get_value().unwrap_or(0);
        let blocked = should_block_voice_playback(
            self.call_active_untracked(),
            crate::voice::is_recording(),
            crate::voice::is_paused(),
        )
        .is_some();
        if blocked || !self.is_current_attempt(my_attempt) {
            if let Some(audio) = self.audio_ref.try_get_untracked().flatten()
                && !audio.paused()
            {
                let _ = audio.pause();
            }
            if self.phase.try_get_untracked() == Some(VoicePlaybackPhase::Playing) {
                let _ = self.phase.try_set(VoicePlaybackPhase::Paused);
            }
            return;
        }
        let ready = self
            .audio_ref
            .try_get_untracked()
            .flatten()
            .is_some_and(|audio| audio.ready_state() >= 3);
        let _ = self.phase.try_set(if ready {
            VoicePlaybackPhase::Playing
        } else {
            VoicePlaybackPhase::Buffering
        });
        let _ = self.error_msg.try_set(None);
        if self.clear_autoplay_on_play {
            let _ = self.ui.voice_autoplay_next.try_set(None);
        }
    }

    /// DOM `playing` handler: media playback is actively advancing (`Round 8d M5`).
    pub(super) fn on_playing(self) {
        if !self.is_alive() {
            return;
        }
        let my_attempt = self.attempt_gen.try_get_value().unwrap_or(0);
        let blocked = should_block_voice_playback(
            self.call_active_untracked(),
            crate::voice::is_recording(),
            crate::voice::is_paused(),
        )
        .is_some();
        if blocked || !self.is_current_attempt(my_attempt) {
            if let Some(audio) = self.audio_ref.try_get_untracked().flatten()
                && !audio.paused()
            {
                let _ = audio.pause();
            }
            return;
        }
        let _ = self.phase.try_set(VoicePlaybackPhase::Playing);
        let _ = self.error_msg.try_set(None);
    }

    /// DOM `waiting` handler: keep busy state visible when an active playback attempt genuinely
    /// lacks future buffered audio (`readyState < HAVE_FUTURE_DATA`) (`Round 8d M5`, `diff P3`).
    pub(super) fn on_waiting(self) {
        if !self.is_alive() {
            return;
        }
        let my_attempt = self.attempt_gen.try_get_value().unwrap_or(0);
        let should_buffer = self
            .audio_ref
            .try_get_untracked()
            .flatten()
            .is_some_and(|audio| should_enter_buffering(audio.ready_state(), audio.paused()));
        if should_buffer
            && self.is_current_attempt(my_attempt)
            && matches!(
                self.phase.try_get_untracked(),
                Some(VoicePlaybackPhase::Playing | VoicePlaybackPhase::Streaming)
            )
        {
            let _ = self.phase.try_set(VoicePlaybackPhase::Buffering);
        }
    }

    /// DOM `stalled` handler: only show buffering when `<audio>` actually lacks future data to
    /// advance (`readyState < 3`), avoiding a stuck spinner while buffered audio keeps playing.
    pub(super) fn on_stalled(self) {
        self.on_waiting();
    }

    pub(super) fn on_pause(self) {
        if matches!(
            self.phase.try_get_untracked(),
            Some(
                VoicePlaybackPhase::Playing
                    | VoicePlaybackPhase::Streaming
                    | VoicePlaybackPhase::Buffering
            )
        ) {
            let _ = self.phase.try_set(VoicePlaybackPhase::Paused);
        }
    }

    /// Reset playback position on natural end and return whether this player owned the active
    /// attempt when it finished.
    pub(super) fn on_ended_reset(self) -> bool {
        if !self.is_alive() {
            return false;
        }
        let _ = self.phase.try_set(VoicePlaybackPhase::Idle);
        let _ = self.current_secs.try_set(0.0);
        if let Some(audio) = self.audio_ref.try_get_untracked().flatten()
            && can_seek_audio_ready_state(audio.ready_state())
        {
            audio.set_current_time(0.0);
        }
        self.release_attempt(false)
    }
}
