use std::cell::{Cell, RefCell};

use leptos::{ev, html, prelude::*, task::spawn_local};
use pq_identity::AccountId;
use wasm_bindgen::JsCast;

use crate::{
    engine::AttachmentTarget,
    icon::{Icon, icon},
    state::{FailedDraft, FailedVoiceCommitSummary, Phase, Ui, format_duration_ms},
    util::hex,
};

use super::{
    common::{
        RafSlot, capture_writable_attachment_target, send_file_vec_to_target, send_files_to_target,
        send_tracked_text,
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

/// Whether a repeated bare desktop `Enter` keydown should be consumed without submitting or
/// inserting stray blank lines into the cleared textarea (`Round 8d L3`).
#[allow(clippy::too_many_arguments)]
pub(super) fn should_consume_repeated_composer_enter(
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
        && repeat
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

/// Reason for transitioning the voice recorder back to [`RecorderPhase::Idle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum VoiceIdleReason {
    #[default]
    Discarded,
    Queued,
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

/// Screen-reader status announcement distinguishing queued local persistence from confirmed send
/// and explicit discard (`Round 7d #2`).
pub(super) fn voice_recorder_transition_announcement(
    prev: RecorderPhase,
    next: RecorderPhase,
    reason: VoiceIdleReason,
) -> Option<&'static str> {
    if prev == next {
        return None;
    }
    match (prev, next, reason) {
        (RecorderPhase::Starting, RecorderPhase::Idle, _) => None,
        (_, RecorderPhase::Idle, VoiceIdleReason::Queued) => Some("Saving voice message…"),
        (_, RecorderPhase::Idle, VoiceIdleReason::Discarded) => {
            voice_recorder_status_announcement(prev, next, false)
        }
        _ => voice_recorder_status_announcement(prev, next, false),
    }
}

/// Action taken by the composer's context-reconciliation effect when vault lock, open chat,
/// composer writability, or call state changes (`Round 7d #4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ComposerContextAction {
    /// Leave recorder and preview state unchanged (also preserves already-requested `Stopping` /
    /// `Finishing` finalization so an arriving call lets the recorded audio settle safely into
    /// preview rather than discarding collected chunks).
    Keep,
    /// Preserve any completed voice preview in memory, pausing its local playback only.
    PausePreviewOnly,
    /// Adopt an already-finalizing JS recording (`js_voice_is_finalizing()`) into `Stopping` ->
    /// `Preview` instead of aborting its chunks when a call arrives mid-interruption
    /// (`Round 8d diff P2`).
    AdoptFinalizing,
    /// Abort active microphone capture (`Starting | Recording | Paused`) so calls never compete
    /// with `MediaRecorder`, without discarding any unrelated preview state.
    CancelActiveCapture,
    /// Hard-reset local recording/preview state (preserving vault-scoped failed-save backups for
    /// navigation; vault lock / peer delete / conv-gen change scrub those centrally).
    CancelAll,
}

/// Decide how the voice recorder / completed preview should react to vault, chat, and call state
/// changes (`Round 7d #4`, `Round 8d diff P2`).
pub(super) fn composer_context_action(
    unlocked: bool,
    open_matches_peer: bool,
    disabled: bool,
    in_call: bool,
    voice_finalizing: bool,
    phase: RecorderPhase,
    has_preview: bool,
) -> ComposerContextAction {
    if !unlocked || !open_matches_peer || disabled {
        return if phase != RecorderPhase::Idle || has_preview {
            ComposerContextAction::CancelAll
        } else {
            ComposerContextAction::Keep
        };
    }
    if in_call {
        return match phase {
            RecorderPhase::Starting | RecorderPhase::Recording | RecorderPhase::Paused => {
                if voice_finalizing {
                    ComposerContextAction::AdoptFinalizing
                } else {
                    ComposerContextAction::CancelActiveCapture
                }
            }
            RecorderPhase::Stopping | RecorderPhase::Finishing => ComposerContextAction::Keep,
            RecorderPhase::Preview => ComposerContextAction::PausePreviewOnly,
            RecorderPhase::Idle if has_preview => ComposerContextAction::PausePreviewOnly,
            RecorderPhase::Idle => ComposerContextAction::Keep,
        };
    }
    ComposerContextAction::Keep
}

/// Bounded maximum number of pre-commit / unrecovered voice message backups retained per chat
/// while awaiting local IndexedDB upload commit or explicit user recovery (`Round 7d #2`).
pub(super) const MAX_PENDING_VOICE_COMMITS: usize = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
enum VoiceCommitState {
    Pending,
    Failed { error: String },
}

/// Capacity status for admitting a new voice commit into [`VaultVoiceCommitPool`]
/// (`Round 8d diff P2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum VoiceCapacityStatus {
    Available,
    ChatFull,
    GlobalFull,
}

/// Global bounded cap on vault-scoped memory-only voice commit backups across all open/visited
/// chats so navigating away during slow saves never grows unbounded (`Round 8d H2`).
pub(super) const MAX_TOTAL_VOICE_COMMITS: usize = 8;

struct ScopedVoiceCommitEntry<T> {
    token: u64,
    vault_gen: u64,
    peer: AccountId,
    conversation_gen: u64,
    duration_ms: u32,
    recorded: T,
    state: VoiceCommitState,
}

/// Vault-scoped bounded recovery pool for pending and failed voice commits surviving A -> B -> A
/// chat navigation while staying strictly memory-only and cleared on lock, teardown, peer
/// deletion, or conversation-generation change (`Round 8d H2`, `diff P2`).
pub(super) struct VaultVoiceCommitPool<T> {
    entries: Vec<ScopedVoiceCommitEntry<T>>,
}

impl<T> Default for VaultVoiceCommitPool<T> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
        }
    }
}

impl<T> VaultVoiceCommitPool<T> {
    pub(super) fn capacity_status(
        &self,
        vault_gen: u64,
        peer: AccountId,
        conversation_gen: u64,
    ) -> VoiceCapacityStatus {
        let per_chat = self
            .entries
            .iter()
            .filter(|e| {
                e.vault_gen == vault_gen && e.peer == peer && e.conversation_gen == conversation_gen
            })
            .count();
        if per_chat >= MAX_PENDING_VOICE_COMMITS {
            VoiceCapacityStatus::ChatFull
        } else if self.entries.len() >= MAX_TOTAL_VOICE_COMMITS {
            VoiceCapacityStatus::GlobalFull
        } else {
            VoiceCapacityStatus::Available
        }
    }

    pub(super) fn reserve(
        &mut self,
        vault_gen: u64,
        peer: AccountId,
        conversation_gen: u64,
        token: u64,
        duration_ms: u32,
        recorded: T,
    ) -> Result<(), T> {
        if self.capacity_status(vault_gen, peer, conversation_gen) != VoiceCapacityStatus::Available
        {
            return Err(recorded);
        }
        self.entries.push(ScopedVoiceCommitEntry {
            token,
            vault_gen,
            peer,
            conversation_gen,
            duration_ms,
            recorded,
            state: VoiceCommitState::Pending,
        });
        Ok(())
    }

    pub(super) fn take(&mut self, token: u64) -> Option<(u64, AccountId, u64, T)> {
        self.entries
            .iter()
            .position(|entry| entry.token == token)
            .map(|idx| {
                let entry = self.entries.remove(idx);
                (
                    entry.vault_gen,
                    entry.peer,
                    entry.conversation_gen,
                    entry.recorded,
                )
            })
    }

    /// Prepare preview restoration (e.g. creating a preview `blob:` URL) while RETAINING the
    /// failed recovery entry in the vault-scoped pool so navigating away before resending or
    /// explicitly discarding never loses the clip (`Round 8d H2`, `diff P2`).
    pub(super) fn try_prepare_preview<R>(
        &self,
        token: u64,
        expected_vault_gen: u64,
        expected_peer: AccountId,
        expected_conv_gen: u64,
        prepare: impl FnOnce(&T) -> Option<R>,
    ) -> Option<(T, R)>
    where
        T: Clone,
    {
        let entry = self.entries.iter().find(|e| {
            e.token == token
                && e.vault_gen == expected_vault_gen
                && e.peer == expected_peer
                && e.conversation_gen == expected_conv_gen
                && matches!(e.state, VoiceCommitState::Failed { .. })
        })?;
        let prepared = prepare(&entry.recorded)?;
        Some((entry.recorded.clone(), prepared))
    }

    /// Re-arm an existing `Failed` recovery entry in place back to `Pending` when the user
    /// retries sending from Preview, reusing its own slot even at full capacity (`Round 8d diff P2`).
    pub(super) fn rearm_failed_as_pending(
        &mut self,
        token: u64,
        expected_vault_gen: u64,
        expected_peer: AccountId,
        expected_conv_gen: u64,
    ) -> bool {
        let Some(entry) = self.entries.iter_mut().find(|e| {
            e.token == token
                && e.vault_gen == expected_vault_gen
                && e.peer == expected_peer
                && e.conversation_gen == expected_conv_gen
                && matches!(e.state, VoiceCommitState::Failed { .. })
        }) else {
            return false;
        };
        entry.state = VoiceCommitState::Pending;
        true
    }

    /// Mark an in-flight commit as `Failed` (if the conversation is still live) or drop it if
    /// the conversation was deleted/rotated (`Round 8d H2`, `diff P2`).
    pub(super) fn mark_failed(
        &mut self,
        token: u64,
        same_live_conversation: bool,
        error: String,
    ) -> bool {
        let Some(idx) = self.entries.iter().position(|entry| entry.token == token) else {
            return false;
        };
        if !same_live_conversation {
            self.entries.remove(idx);
            return false;
        }
        self.entries[idx].state = VoiceCommitState::Failed { error };
        true
    }

    /// Dismiss all `Failed` recovery entries belonging to OTHER chats so a user can clear global
    /// capacity without navigating away and losing an active Preview (`Round 8d diff P2`).
    pub(super) fn dismiss_failed_other_chats(
        &mut self,
        vault_gen: u64,
        peer: AccountId,
        conversation_gen: u64,
    ) -> usize {
        let before = self.entries.len();
        self.entries.retain(|entry| {
            let is_this_chat = entry.vault_gen == vault_gen
                && entry.peer == peer
                && entry.conversation_gen == conversation_gen;
            is_this_chat || !matches!(entry.state, VoiceCommitState::Failed { .. })
        });
        before.saturating_sub(self.entries.len())
    }

    pub(super) fn failed_summaries(&self) -> Vec<FailedVoiceCommitSummary> {
        self.entries
            .iter()
            .filter_map(|entry| match &entry.state {
                VoiceCommitState::Failed { error } => Some(FailedVoiceCommitSummary {
                    token: entry.token,
                    peer: entry.peer,
                    conversation_gen: entry.conversation_gen,
                    duration_ms: entry.duration_ms,
                    error: error.clone(),
                }),
                VoiceCommitState::Pending => None,
            })
            .collect()
    }

    pub(super) fn clear_peer(&mut self, peer: AccountId) -> bool {
        let before = self.entries.len();
        self.entries.retain(|entry| entry.peer != peer);
        self.entries.len() != before
    }

    pub(super) fn prune_peer_except_gen(
        &mut self,
        vault_gen: u64,
        peer: AccountId,
        live_conv_gen: u64,
    ) -> bool {
        let before = self.entries.len();
        self.entries.retain(|entry| {
            entry.vault_gen == vault_gen
                && (entry.peer != peer || entry.conversation_gen == live_conv_gen)
        });
        self.entries.len() != before
    }

    pub(super) fn clear_all(&mut self) {
        self.entries.clear();
    }
}

thread_local! {
    static VAULT_VOICE_COMMITS: RefCell<VaultVoiceCommitPool<crate::voice::RecordedVoice>> =
        RefCell::new(VaultVoiceCommitPool::default());
}

fn sync_vault_voice_summaries(ui: Ui) {
    let summaries = VAULT_VOICE_COMMITS.with(|pool| pool.borrow().failed_summaries());
    let _ = ui.failed_voice_commits.try_set(summaries);
    ui.bump_voice_commit_pool_version();
}

pub(crate) fn clear_all_voice_commits() {
    VAULT_VOICE_COMMITS.with(|pool| pool.borrow_mut().clear_all());
}

pub(crate) fn clear_voice_commits_for_peer(peer: AccountId) {
    VAULT_VOICE_COMMITS.with(|pool| {
        let _ = pool.borrow_mut().clear_peer(peer);
    });
}

fn prune_voice_commits_for_peer_gen(ui: Ui, vault_gen: u64, peer: AccountId, live_conv_gen: u64) {
    let changed = VAULT_VOICE_COMMITS.with(|pool| {
        pool.borrow_mut()
            .prune_peer_except_gen(vault_gen, peer, live_conv_gen)
    });
    if changed {
        sync_vault_voice_summaries(ui);
    }
}

const VOICE_CAPACITY_BACKPRESSURE_MSG: &str = "Wait for pending voice messages to finish saving, or restore/dismiss unsent voice messages first.";

/// Coarse UI layout mode derived from [`RecorderPhase`] so transitions within recording
/// (`Starting -> Recording <-> Paused -> Stopping / Finishing`) never remount the recorder bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ComposerMode {
    Text,
    Recording,
    Preview,
}

/// Recorded voice clip held locally during [`RecorderPhase::Preview`] alongside its tracked
/// `blob:` URL (revoked via [`release`] on discard, send, chat switch, lock, call, or cleanup)
/// and optional vault-scoped recovery token (`Round 8d diff P2`).
#[derive(Clone)]
struct PreviewVoice {
    recorded: crate::voice::RecordedVoice,
    blob_url: String,
    player_id: String,
    recovery_token: Option<u64>,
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
    let native_picker_open = StoredValue::new(false);
    let textarea = NodeRef::<html::Textarea>::new();
    let voice_record_btn = NodeRef::<html::Button>::new();
    let rec_bar_ref = NodeRef::<html::Div>::new();
    let preview_bar_ref = NodeRef::<html::Div>::new();
    let file_input = NodeRef::<html::Input>::new();
    let mode_focus_raf = RafSlot::new();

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
    let preview_recovery_token = RwSignal::new(None::<u64>);
    let failed_voice_commits = Memo::new(move |_| {
        let conv_gen = current_conv_gen();
        let active_preview_token = preview_recovery_token.get();
        ui.failed_voice_commits.with(|list| {
            list.iter()
                .filter(|item| {
                    item.peer == peer
                        && item.conversation_gen == conv_gen
                        && active_preview_token != Some(item.token)
                })
                .cloned()
                .collect::<Vec<_>>()
        })
    });
    let other_chats_failed_voice = Memo::new(move |_| {
        let conv_gen = current_conv_gen();
        ui.failed_voice_commits.with(|list| {
            list.iter()
                .filter(|item| item.peer != peer || item.conversation_gen != conv_gen)
                .count()
        })
    });
    let voice_capacity = Memo::new(move |_| {
        let _ = ui.voice_commit_pool_version.get();
        let conv_gen = current_conv_gen();
        let vgen = engine().current_vault_gen();
        VAULT_VOICE_COMMITS.with(|pool| pool.borrow().capacity_status(vgen, peer, conv_gen))
    });
    let voice_supported = StoredValue::new(crate::voice::is_supported());
    let last_voice_idle_reason = StoredValue::new(VoiceIdleReason::Discarded);
    let next_preview_announcement = StoredValue::new(None::<&'static str>);
    let voice_status_announcement = RwSignal::new("");

    let in_call = move || ui.call.with(Option::is_some) || ui.incoming_call.with(Option::is_some);
    let in_call_untracked = move || {
        ui.call.try_with_untracked(Option::is_some) == Some(true)
            || ui.incoming_call.try_with_untracked(Option::is_some) == Some(true)
    };
    let voice_disabled = move || {
        disabled.get()
            || !voice_supported.get_value()
            || in_call()
            || voice_capacity.get() != VoiceCapacityStatus::Available
    };
    let voice_title = move || {
        if !voice_supported.get_value() {
            "Voice recording is not supported in this browser"
        } else if in_call() {
            "Voice recording is unavailable during a call"
        } else if disabled.get() {
            "Accept the request to record a voice message"
        } else {
            match voice_capacity.get() {
                VoiceCapacityStatus::Available => "Record voice message",
                VoiceCapacityStatus::ChatFull => {
                    "Wait for pending voice messages to save, or restore/dismiss unsent clips in this chat first"
                }
                VoiceCapacityStatus::GlobalFull => {
                    "Voice recovery limit reached — dismiss unsent voice messages in other chats first"
                }
            }
        }
    };

    let clear_preview = move || {
        let _ = preview_recovery_token.try_set(None);
        if let Some(prev) = preview_voice.try_update_value(Option::take).flatten() {
            ui.clear_active_voice_if_key(&prev.player_id, false);
            release(&prev.blob_url);
        }
    };

    let take_pending_commit = move |token: u64| -> Option<(u64, crate::voice::RecordedVoice)> {
        let taken = VAULT_VOICE_COMMITS.with(|pool| pool.borrow_mut().take(token));
        if taken.is_some() {
            sync_vault_voice_summaries(ui);
        }
        taken.map(|(_, _, conv_gen, recorded)| (conv_gen, recorded))
    };

    let cancel_active_capture_only = move || {
        if crate::voice::is_finalizing() {
            return;
        }
        let _ = rec_gen.try_update_value(|g| *g = g.wrapping_add(1));
        let _ = last_voice_idle_reason.try_set_value(VoiceIdleReason::Discarded);
        let _ = next_preview_announcement.try_set_value(None);
        crate::voice::cancel_active();
        let _ = rec_phase.try_set(RecorderPhase::Idle);
        let _ = rec_elapsed_ms.try_set(0);
        let _ = rec_bars.try_set(vec![0u8; LIVE_WAVEFORM_BARS]);
    };

    // Local cleanup for navigation / context loss: revokes temporary preview URL without removing
    // any vault-scoped recovery backup so failed saves survive chat switches uniformly (`Round 8d diff P2`).
    let cancel_recording = move || {
        let _ = rec_gen.try_update_value(|g| *g = g.wrapping_add(1));
        let _ = last_voice_idle_reason.try_set_value(VoiceIdleReason::Discarded);
        let _ = next_preview_announcement.try_set_value(None);
        crate::voice::cancel_active();
        clear_preview();
        let _ = rec_phase.try_set(RecorderPhase::Idle);
        let _ = rec_elapsed_ms.try_set(0);
        let _ = rec_bars.try_set(vec![0u8; LIVE_WAVEFORM_BARS]);
    };

    // Explicit user discard (Trash button / Escape): also removes any vault-scoped recovery entry
    // currently being previewed so discarding truly frees its slot.
    let discard_recording = move || {
        let recovery_tok = preview_voice
            .try_with_value(|slot| slot.as_ref().and_then(|p| p.recovery_token))
            .flatten();
        cancel_recording();
        if let Some(tok) = recovery_tok {
            let _ = take_pending_commit(tok);
        }
    };

    // Re-sync composer draft and drop voice drafts/backups if the conversation generation changes
    // for this peer (e.g. contact deleted & recreated).
    Effect::new(move || {
        let next_gen = current_conv_gen();
        if draft_conv_gen.get_value() != next_gen {
            draft_conv_gen.set_value(next_gen);
            text.set(ui.draft(peer, next_gen));
            prune_voice_commits_for_peer_gen(ui, engine().current_vault_gen(), peer, next_gen);
            if rec_phase.get_untracked() != RecorderPhase::Idle
                || preview_voice.try_with_value(Option::is_some) == Some(true)
            {
                cancel_recording();
            }
        }
    });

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

    let enter_preview_with_blob =
        move |recorded: crate::voice::RecordedVoice,
              blob_url: String,
              recovery_token: Option<u64>,
              my_gen: u64,
              incomplete_notice: Option<&'static str>,
              status_announcement: Option<&'static str>| {
            clear_preview();
            if in_call_untracked() {
                ui.clear_active_voice(true);
            }
            let player_id = format!("voice-preview:{}:{my_gen}", hex(peer.as_bytes()));
            let _ = preview_recovery_token.try_set(recovery_token);
            let _ = preview_voice.try_set_value(Some(PreviewVoice {
                recorded,
                blob_url,
                player_id,
                recovery_token,
            }));
            let _ = next_preview_announcement.try_set_value(status_announcement);
            let _ = rec_elapsed_ms.try_set(0);
            let _ = rec_bars.try_set(vec![0u8; LIVE_WAVEFORM_BARS]);
            let _ = rec_phase.try_set(RecorderPhase::Preview);
            if let Some(notice) = incomplete_notice {
                ui.notify(notice);
            }
        };

    let enter_preview = move |recorded: crate::voice::RecordedVoice,
                              my_gen: u64,
                              incomplete_notice: Option<&'static str>,
                              status_announcement: Option<&'static str>| {
        if recorded.duration_ms < MIN_VOICE_DURATION_MS || recorded.file.size() == 0.0 {
            let _ = next_preview_announcement.try_set_value(None);
            let _ = rec_phase.try_set(RecorderPhase::Idle);
            let _ = rec_elapsed_ms.try_set(0);
            let _ = rec_bars.try_set(vec![0u8; LIVE_WAVEFORM_BARS]);
            ui.notify("Voice message was too short to preview.");
            return;
        }
        // Allow completed recordings to enter preview even if a call just started ringing so the
        // completed draft is preserved instead of silently lost (`Round 7d #4`).
        let still_valid = ui.open.get_untracked() == Some(peer)
            && ui.phase.get_untracked() == Phase::Unlocked
            && !disabled.try_get_untracked().unwrap_or(true);
        if !still_valid {
            let _ = next_preview_announcement.try_set_value(None);
            let _ = rec_phase.try_set(RecorderPhase::Idle);
            let _ = rec_elapsed_ms.try_set(0);
            let _ = rec_bars.try_set(vec![0u8; LIVE_WAVEFORM_BARS]);
            return;
        }
        let Some(blob_url) = file_blob_url(&recorded.file) else {
            let _ = next_preview_announcement.try_set_value(None);
            let _ = rec_phase.try_set(RecorderPhase::Idle);
            let _ = rec_elapsed_ms.try_set(0);
            let _ = rec_bars.try_set(vec![0u8; LIVE_WAVEFORM_BARS]);
            ui.notify("Could not prepare voice preview.");
            return;
        };
        enter_preview_with_blob(
            recorded,
            blob_url,
            None,
            my_gen,
            incomplete_notice,
            status_announcement,
        );
    };

    let await_voice_commit =
        move |token: u64,
              expected_vault_gen: u64,
              expected_conv_gen: u64,
              commit_rx: futures_channel::oneshot::Receiver<Result<(), String>>| {
            spawn_local(async move {
                match commit_rx.await {
                    Ok(Ok(())) => {
                        if let Some((conv_gen, _)) = take_pending_commit(token)
                            && ui.phase.try_get_untracked() == Some(Phase::Unlocked)
                            && engine().current_vault_gen() == expected_vault_gen
                            && ui.open.try_get_untracked().flatten() == Some(peer)
                            && ui
                                .contact(&peer)
                                .is_some_and(|c| c.conversation_gen == conv_gen)
                        {
                            let _ = voice_status_announcement
                                .try_set("Voice message queued for upload.");
                        }
                    }
                    Ok(Err(err_msg)) => {
                        let same_live_conversation = ui.phase.try_get_untracked()
                            == Some(Phase::Unlocked)
                            && engine().current_vault_gen() == expected_vault_gen
                            && ui.contact(&peer).is_some_and(|c| {
                                c.conversation_gen == expected_conv_gen && !c.request
                            });
                        // Always retain the failed clip in the vault-scoped pool first so
                        // navigating away after auto-previewing still preserves recovery
                        // identically to failing while away (`Round 8d H2`, `diff P2`).
                        let retained = VAULT_VOICE_COMMITS.with(|pool| {
                            pool.borrow_mut().mark_failed(
                                token,
                                same_live_conversation,
                                err_msg.clone(),
                            )
                        });
                        sync_vault_voice_summaries(ui);
                        let composer_is_live_idle = retained
                            && ui.open.try_get_untracked().flatten() == Some(peer)
                            && disabled.try_get_untracked() == Some(false)
                            && rec_phase.try_get_untracked() == Some(RecorderPhase::Idle)
                            && preview_voice.try_with_value(Option::is_none) == Some(true);
                        let restored_with_url = if composer_is_live_idle {
                            VAULT_VOICE_COMMITS.with(|pool| {
                                pool.borrow().try_prepare_preview(
                                    token,
                                    expected_vault_gen,
                                    peer,
                                    expected_conv_gen,
                                    |rec| file_blob_url(&rec.file),
                                )
                            })
                        } else {
                            None
                        };
                        if let Some((recorded, blob_url)) = restored_with_url {
                            let next_gen = rec_gen
                                .try_update_value(|g| {
                                    *g = g.wrapping_add(1).max(1);
                                    *g
                                })
                                .unwrap_or(1);
                            enter_preview_with_blob(
                                recorded,
                                blob_url,
                                Some(token),
                                next_gen,
                                None,
                                Some("Voice message could not be saved. Preview restored."),
                            );
                        } else if retained && ui.open.try_get_untracked().flatten() == Some(peer) {
                            let _ = voice_status_announcement.try_set(
                                "Voice message could not be saved. Use Restore to recover it.",
                            );
                        }
                        if ui.phase.try_get_untracked() == Some(Phase::Unlocked)
                            && engine().current_vault_gen() == expected_vault_gen
                        {
                            ui.notify(err_msg);
                        }
                    }
                    Err(_) => {
                        let _ = take_pending_commit(token);
                    }
                }
            });
        };

    let stop_for_preview = move || {
        let phase = rec_phase.try_get_untracked();
        let can_adopt_starting =
            phase == Some(RecorderPhase::Starting) && crate::voice::is_finalizing();
        if !matches!(
            phase,
            Some(RecorderPhase::Recording | RecorderPhase::Paused)
        ) && !can_adopt_starting
        {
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
                    enter_preview(recorded, my_gen, notice, None);
                }
                Err(err) => {
                    let _ = rec_gen.try_update_value(|g| *g = g.wrapping_add(1));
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
        let expected_conv_gen = current_conv_gen();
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
                        None,
                    );
                }
                Ok(recorded) => {
                    if recorded.duration_ms < MIN_VOICE_DURATION_MS || recorded.file.size() == 0.0 {
                        let _ = rec_phase.try_set(RecorderPhase::Idle);
                        let _ = rec_elapsed_ms.try_set(0);
                        let _ = rec_bars.try_set(vec![0u8; LIVE_WAVEFORM_BARS]);
                        ui.notify("Voice message was too short to send.");
                        return;
                    }
                    let same_chat = ui.open.get_untracked() == Some(peer)
                        && ui.phase.get_untracked() == Phase::Unlocked
                        && !disabled.try_get_untracked().unwrap_or(true)
                        && expected_conv_gen != 0
                        && current_conv_gen() == expected_conv_gen;
                    if !same_chat {
                        cancel_recording();
                        return;
                    }
                    if in_call_untracked() {
                        enter_preview(
                            recorded,
                            my_gen,
                            Some("Call active — voice message kept in preview."),
                            None,
                        );
                        return;
                    }
                    let token = next_draft_id();
                    let expected_vault_gen = engine().current_vault_gen();
                    let file_clone = recorded.file.clone();
                    let duration_ms = recorded.duration_ms;
                    let waveform_clone = recorded.waveform.clone();
                    let reserved = VAULT_VOICE_COMMITS.with(|pool| {
                        pool.borrow_mut().reserve(
                            expected_vault_gen,
                            peer,
                            expected_conv_gen,
                            token,
                            duration_ms,
                            recorded,
                        )
                    });
                    match reserved {
                        Ok(()) => {
                            ui.bump_voice_commit_pool_version();
                        }
                        Err(recorded) => {
                            enter_preview(recorded, my_gen, None, None);
                            ui.notify(VOICE_CAPACITY_BACKPRESSURE_MSG);
                            return;
                        }
                    }
                    match engine().send_voice_note_tracked(
                        peer,
                        Some(expected_conv_gen),
                        file_clone,
                        duration_ms,
                        waveform_clone,
                    ) {
                        Ok(commit_rx) => {
                            await_voice_commit(
                                token,
                                expected_vault_gen,
                                expected_conv_gen,
                                commit_rx,
                            );
                            let _ = last_voice_idle_reason.try_set_value(VoiceIdleReason::Queued);
                            let _ = rec_phase.try_set(RecorderPhase::Idle);
                            let _ = rec_elapsed_ms.try_set(0);
                            let _ = rec_bars.try_set(vec![0u8; LIVE_WAVEFORM_BARS]);
                        }
                        Err(err) => {
                            // Release reserved slot and keep the recording intact in Preview so
                            // saturation never discards the user's audio (`DR-14`).
                            if let Some((_, recorded)) = take_pending_commit(token) {
                                enter_preview(recorded, my_gen, None, None);
                            }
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
        let expected_conv_gen = current_conv_gen();
        let chat_valid = ui.open.get_untracked() == Some(peer)
            && ui.phase.get_untracked() == Phase::Unlocked
            && !disabled.try_get_untracked().unwrap_or(true)
            && expected_conv_gen != 0
            && draft_conv_gen.try_get_value() == Some(expected_conv_gen);
        if !chat_valid {
            cancel_recording();
            return;
        }
        if in_call_untracked() {
            ui.notify("Finish or decline the call before sending this voice message.");
            return;
        }
        let Some(prev) = preview_voice.try_update_value(Option::take).flatten() else {
            let _ = preview_recovery_token.try_set(None);
            let _ = rec_phase.try_set(RecorderPhase::Idle);
            return;
        };
        let _ = preview_recovery_token.try_set(None);
        if prev.recorded.duration_ms < MIN_VOICE_DURATION_MS || prev.recorded.file.size() == 0.0 {
            ui.clear_active_voice_if_key(&prev.player_id, false);
            release(&prev.blob_url);
            if let Some(tok) = prev.recovery_token {
                let _ = take_pending_commit(tok);
            }
            let _ = last_voice_idle_reason.try_set_value(VoiceIdleReason::Discarded);
            let _ = rec_phase.try_set(RecorderPhase::Idle);
            let _ = rec_elapsed_ms.try_set(0);
            let _ = rec_bars.try_set(vec![0u8; LIVE_WAVEFORM_BARS]);
            ui.notify("Voice message was too short to send.");
            return;
        }
        let expected_vault_gen = engine().current_vault_gen();
        let file_clone = prev.recorded.file.clone();
        let duration_ms = prev.recorded.duration_ms;
        let waveform_clone = prev.recorded.waveform.clone();
        // If this preview came from an existing failed recovery entry, reuse its own slot in
        // place so retrying succeeds even when per-chat or global capacity is full (`Round 8d diff P2`).
        let rearmed_existing = prev.recovery_token.filter(|&tok| {
            VAULT_VOICE_COMMITS.with(|pool| {
                pool.borrow_mut().rearm_failed_as_pending(
                    tok,
                    expected_vault_gen,
                    peer,
                    expected_conv_gen,
                )
            })
        });
        let (token, reused_existing) = if let Some(tok) = rearmed_existing {
            sync_vault_voice_summaries(ui);
            (tok, true)
        } else {
            let new_token = next_draft_id();
            let reserved = VAULT_VOICE_COMMITS.with(|pool| {
                pool.borrow_mut().reserve(
                    expected_vault_gen,
                    peer,
                    expected_conv_gen,
                    new_token,
                    duration_ms,
                    prev.recorded.clone(),
                )
            });
            match reserved {
                Ok(()) => {
                    ui.bump_voice_commit_pool_version();
                    (new_token, false)
                }
                Err(_) => {
                    let _ = preview_recovery_token.try_set(prev.recovery_token);
                    let _ = preview_voice.try_set_value(Some(prev));
                    ui.notify(VOICE_CAPACITY_BACKPRESSURE_MSG);
                    return;
                }
            }
        };
        match engine().send_voice_note_tracked(
            peer,
            Some(expected_conv_gen),
            file_clone,
            duration_ms,
            waveform_clone,
        ) {
            Ok(commit_rx) => {
                let _ = rec_gen.try_update_value(|g| *g = g.wrapping_add(1));
                ui.clear_active_voice_if_key(&prev.player_id, false);
                release(&prev.blob_url);
                await_voice_commit(token, expected_vault_gen, expected_conv_gen, commit_rx);
                let _ = last_voice_idle_reason.try_set_value(VoiceIdleReason::Queued);
                let _ = rec_phase.try_set(RecorderPhase::Idle);
                let _ = rec_elapsed_ms.try_set(0);
                let _ = rec_bars.try_set(vec![0u8; LIVE_WAVEFORM_BARS]);
            }
            Err(err) => {
                // Keep the preview intact when queue admission fails (`DR-14`): if we reused a
                // vault-scoped recovery entry, mark it Failed again; otherwise release the fresh slot.
                if reused_existing {
                    let _ = VAULT_VOICE_COMMITS.with(|pool| {
                        pool.borrow_mut()
                            .mark_failed(token, true, err.message.clone())
                    });
                    sync_vault_voice_summaries(ui);
                    let _ = preview_recovery_token.try_set(Some(token));
                    let _ = preview_voice.try_set_value(Some(PreviewVoice {
                        recorded: prev.recorded,
                        blob_url: prev.blob_url,
                        player_id: prev.player_id,
                        recovery_token: Some(token),
                    }));
                } else if let Some((_, recorded)) = take_pending_commit(token) {
                    let _ = preview_recovery_token.try_set(None);
                    let _ = preview_voice.try_set_value(Some(PreviewVoice {
                        recorded,
                        blob_url: prev.blob_url,
                        player_id: prev.player_id,
                        recovery_token: None,
                    }));
                } else {
                    ui.clear_active_voice_if_key(&prev.player_id, false);
                    release(&prev.blob_url);
                }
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
        if voice_capacity.get_untracked() != VoiceCapacityStatus::Available {
            ui.notify(VOICE_CAPACITY_BACKPRESSURE_MSG);
            return;
        }
        // Pause any active voice message bubble and clear autoplay before capturing the mic.
        ui.clear_active_voice(true);
        let _ = last_voice_idle_reason.try_set_value(VoiceIdleReason::Discarded);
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

    // Reconcile active voice recording / preview against lock, chat change, writability, and calls:
    // lock/chat-switch/disabled hard-resets everything, whereas ringing/active calls cancel only
    // live microphone capture while preserving completed previews with playback paused (`Round 7d #4`).
    Effect::new(move || {
        let call_now = in_call();
        let open_now = ui.open.get();
        let unlocked_now = ui.phase.get() == Phase::Unlocked;
        let disabled_now = disabled.get();
        let phase_now = rec_phase.get_untracked();
        let has_preview = preview_voice.try_with_value(Option::is_some) == Some(true);
        let voice_finalizing = crate::voice::is_finalizing();
        match composer_context_action(
            unlocked_now,
            open_now == Some(peer),
            disabled_now,
            call_now,
            voice_finalizing,
            phase_now,
            has_preview,
        ) {
            ComposerContextAction::Keep => {}
            ComposerContextAction::CancelAll => {
                cancel_recording();
            }
            ComposerContextAction::PausePreviewOnly => {
                let _ = preview_voice.try_with_value(|slot| {
                    if let Some(prev) = slot.as_ref() {
                        ui.clear_active_voice_if_key(&prev.player_id, true);
                    }
                });
            }
            ComposerContextAction::AdoptFinalizing => {
                stop_for_preview();
            }
            ComposerContextAction::CancelActiveCapture => {
                cancel_active_capture_only();
            }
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
        let call_blocking = ui
            .call
            .try_with_untracked(|c| c.as_ref().is_some_and(|c| !c.minimized))
            .unwrap_or(false)
            || ui
                .incoming_call
                .try_with_untracked(Option::is_some)
                .unwrap_or(false);
        match voice_recording_shortcut_action(
            can_cancel,
            can_send,
            dialog_open,
            call_blocking,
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
                discard_recording();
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
        // Keep vault-scoped pending/failed voice commits across chat switches (`Round 8d H2`);
        // vault lock, pagehide, and peer deletion scrub them centrally via `Ui`.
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
        let auto = autofocus_allowed();
        let key = event.key();
        let prevented = event.default_prevented();
        let repeat = event.repeat();
        let composing = event.is_composing();
        let shift = event.shift_key();
        let ctrl = event.ctrl_key();
        let alt = event.alt_key();
        let meta = event.meta_key();
        if should_submit_composer_keydown(
            auto, &key, prevented, repeat, composing, shift, ctrl, alt, meta,
        ) {
            event.prevent_default();
            submit();
        } else if should_consume_repeated_composer_enter(
            auto, &key, prevented, repeat, composing, shift, ctrl, alt, meta,
        ) {
            event.prevent_default();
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
    // elapsed ticks) (`P2-13`, `Round 7d #2`).
    Effect::new(move |prev_phase: Option<RecorderPhase>| {
        let next = rec_phase.get();
        if let Some(prev) = prev_phase {
            let reason = last_voice_idle_reason
                .try_update_value(|flag| std::mem::replace(flag, VoiceIdleReason::Discarded))
                .unwrap_or(VoiceIdleReason::Discarded);
            let custom_preview = if next == RecorderPhase::Preview {
                next_preview_announcement
                    .try_update_value(Option::take)
                    .flatten()
            } else {
                None
            };
            if let Some(msg) = custom_preview
                .or_else(|| voice_recorder_transition_announcement(prev, next, reason))
            {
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
        <Show when=move || {
            !failed_for_chat.with(Vec::is_empty)
                || !failed_voice_commits.with(Vec::is_empty)
                || (voice_capacity.get() == VoiceCapacityStatus::GlobalFull
                    && other_chats_failed_voice.get() > 0)
        }>
            <div class="draft-recovery-list" role="region" aria-label="Unsent messages">
                <Show when=move || {
                    voice_capacity.get() == VoiceCapacityStatus::GlobalFull
                        && other_chats_failed_voice.get() > 0
                }>
                    <div class="draft-recovery" role="alert">
                        <div class="draft-recovery-copy">
                            <strong>"Voice recovery limit reached"</strong>
                            <span class="draft-recovery-error">
                                {move || {
                                    let n = other_chats_failed_voice.get();
                                    if n == 1 {
                                        "1 unsent voice message in another chat is using recovery capacity.".to_string()
                                    } else {
                                        format!("{n} unsent voice messages in other chats are using recovery capacity.")
                                    }
                                }}
                            </span>
                        </div>
                        <div class="draft-recovery-actions">
                            <button
                                type="button"
                                class="btn small"
                                on:click=move |_| {
                                    let vgen = engine().current_vault_gen();
                                    let conv_gen = current_conv_gen();
                                    let dismissed = VAULT_VOICE_COMMITS.with(|pool| {
                                        pool.borrow_mut()
                                            .dismiss_failed_other_chats(vgen, peer, conv_gen)
                                    });
                                    if dismissed > 0 {
                                        sync_vault_voice_summaries(ui);
                                    }
                                }
                            >
                                "Dismiss other chats"
                            </button>
                        </div>
                    </div>
                </Show>
                <For
                    each=move || failed_voice_commits.get()
                    key=|item: &FailedVoiceCommitSummary| item.token
                    children=move |item: FailedVoiceCommitSummary| {
                        let token = item.token;
                        let err = item.error;
                        let summary = format!("Voice message ({})", format_duration_ms(item.duration_ms));
                        view! {
                            <div class="draft-recovery" role="alert">
                                <div class="draft-recovery-copy">
                                    <strong>"Voice message not saved"</strong>
                                    <span class="draft-recovery-error">{err}</span>
                                    <span class="draft-recovery-preview">{summary}</span>
                                </div>
                                <div class="draft-recovery-actions">
                                    <button
                                        type="button"
                                        class="btn small"
                                        disabled=disabled
                                        on:click=move |_| {
                                            if rec_phase.try_get_untracked() != Some(RecorderPhase::Idle)
                                                || preview_voice.try_with_value(Option::is_some) == Some(true)
                                            {
                                                ui.notify(
                                                    "Finish or discard your current voice recording before restoring.",
                                                );
                                                return;
                                            }
                                            let conv_gen = current_conv_gen();
                                            let vgen = engine().current_vault_gen();
                                            // Prepare preview blob URL while RETAINING the vault-scoped
                                            // backup until explicit discard or successful send (`Round 8d diff P2`).
                                            let prepared = VAULT_VOICE_COMMITS.with(|pool| {
                                                pool.borrow().try_prepare_preview(
                                                    token,
                                                    vgen,
                                                    peer,
                                                    conv_gen,
                                                    |rec| {
                                                        if rec.duration_ms < MIN_VOICE_DURATION_MS
                                                            || rec.file.size() == 0.0
                                                        {
                                                            return None;
                                                        }
                                                        file_blob_url(&rec.file)
                                                    },
                                                )
                                            });
                                            if let Some((recorded, blob_url)) = prepared {
                                                let next_gen = rec_gen
                                                    .try_update_value(|g| {
                                                        *g = g.wrapping_add(1).max(1);
                                                        *g
                                                    })
                                                    .unwrap_or(1);
                                                enter_preview_with_blob(
                                                    recorded,
                                                    blob_url,
                                                    Some(token),
                                                    next_gen,
                                                    None,
                                                    Some("Unsent voice message restored to preview."),
                                                );
                                            } else {
                                                ui.notify("Could not prepare voice preview.");
                                            }
                                        }
                                    >
                                        "Restore"
                                    </button>
                                    <button
                                        type="button"
                                        class="btn icon small quiet"
                                        title="Dismiss unsent voice message"
                                        aria-label="Dismiss unsent voice message"
                                        on:click=move |_| {
                                            let _ = take_pending_commit(token);
                                        }
                                    >
                                        {icon(Icon::Close)}
                                    </button>
                                </div>
                            </div>
                        }
                    }
                />
                <For
                    each=move || failed_for_chat.get()
                    key=|item: &FailedDraft| item.id
                    children=move |item: FailedDraft| {
                        let id = item.id;
                        let err = item.error;
                        let preview = crate::util::sanitize_preview_text(&item.text, 80);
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
                                            if let Some(removed) = ui.remove_failed_draft(id) {
                                                let merged = merge_restored_draft(
                                                    &removed.text,
                                                    &text.get_untracked(),
                                                );
                                                set_draft_text(merged);
                                                if let Some(ta) =
                                                    textarea.try_get_untracked().flatten()
                                                {
                                                    let _ = ta.focus();
                                                }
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
                                            if let Some(removed) = ui.remove_failed_draft(id)
                                                && !submit_text(removed.text.clone(), false)
                                            {
                                                ui.push_failed_draft(removed);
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
                            if native_picker_open.try_get_value() == Some(true) {
                                return;
                            }
                            if let Some((target, _)) = capture_writable_attachment_target(
                                ui,
                                engine().current_vault_gen(),
                                Some(peer),
                            ) {
                                if let Some(promise) =
                                    crate::glue::start_open_file_picker(is_touch_device(), true)
                                {
                                    let _ = native_picker_open.try_set_value(true);
                                    spawn_local(async move {
                                        let picked =
                                            crate::glue::collect_open_file_picker(promise).await;
                                        let _ = native_picker_open.try_set_value(false);
                                        match picked {
                                            Ok(files) if files.is_empty() => {}
                                            Ok(files) => {
                                                let matches_live =
                                                    capture_writable_attachment_target(
                                                        ui,
                                                        engine().current_vault_gen(),
                                                        Some(peer),
                                                    )
                                                    .is_some_and(|(live, _)| live == target);
                                                if matches_live
                                                    && disabled.try_get_untracked() == Some(false)
                                                {
                                                    send_file_vec_to_target(target, files);
                                                } else {
                                                    ui.notify(
                                                        "That chat changed before the selected files could be attached.",
                                                    );
                                                }
                                            }
                                            Err(crate::glue::OpenFilePickerError::Cancelled) => {}
                                            Err(crate::glue::OpenFilePickerError::Unavailable) => {
                                                ui.notify(
                                                    "Could not open the file picker; tap Attach again to use the browser fallback.",
                                                );
                                            }
                                        }
                                    });
                                    return;
                                }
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
                            on:click=move |_| discard_recording()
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
                            title=move || {
                                if in_call() {
                                    "Finish or decline the call before sending"
                                } else {
                                    "Send voice message (Enter)"
                                }
                            }
                            aria-label="Send voice message"
                            disabled=move || disabled.get() || in_call()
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
