//! Single-source-of-truth attachment upload lifecycle keyed by immutable client `attempt_id`.
//!
//! Every durable state transition delegates to [`super::machine::transition_attempt`] and commits
//! atomically inside a single `Vault::commit_upload_tx` transaction, holding zero `Engine::inner`
//! locks across any network RPC (Invariant A) and running `drain_pending_deletes` strictly outside
//! `peer_flush_lock` and `Engine::inner` (Invariant B).

mod allocation;
mod chunks;
mod enqueue;
mod held;
mod promotion;
mod restore;
mod resume;
mod termination;
mod waiting;
#[cfg(all(test, target_arch = "wasm32"))]
mod wasm_tests;

use super::machine::OutboxLink;
use crate::content::{AttachmentPointer, Kind};
use crate::engine::{Engine, Inner, RETRY_MIN, VaultStore, WAITS_SIGN_IN};
use crate::state::{UploadPauseReason, UploadState, UploadView};
use crate::util::jittered_delay_ms;
use crate::vault::{HistoryEntry, Outgoing, PendingUpload, ZeroizingKind, content_kind_digest_of};
use leptos::prelude::Update;
use pq_identity::AccountId;
use session::attachment::{self, CHUNK_SIZE};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Optional voice-message metadata carried alongside an outgoing audio upload so it persists
/// across `PendingUpload` sign-in holds and retries into the final [`AttachmentPointer`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(in crate::engine) struct VoiceNoteMeta {
    pub(in crate::engine) duration_ms: u32,
    pub(in crate::engine) waveform: Vec<u8>,
}

/// Compute the bounded jittered sleep before the next automatic chunk PUT retry against an
/// absolute remaining stall budget. Returns `None` (caller pauses the upload) when the budget is
/// exhausted or the minimum delay (including a server-mandated `Retry-After`) would reach or
/// exceed the remaining automatic retry budget.
pub(in crate::engine) fn chunk_retry_sleep_ms(
    wait_ms: u64,
    server_delay_ms: u64,
    remaining_budget_ms: u64,
) -> Option<u64> {
    let min_delay = server_delay_ms.max(RETRY_MIN as u64);
    if remaining_budget_ms == 0 || min_delay >= remaining_budget_ms {
        return None;
    }
    let base_ms = wait_ms.max(server_delay_ms);
    Some(jittered_delay_ms(base_ms, min_delay, remaining_budget_ms))
}

pub(super) const RESUME_PICK_FILE: &str = "choose the file again to go on";
pub(super) const WAITS_RETRY: &str = "waiting to retry upload";
/// Maximum immediate inline retries when a stale `SignInRequired` arrives after an auth epoch bump
/// (`P3-1`); further stale responses reschedule cleanly without reinstating a sign-in prompt.
pub(super) const MAX_STALE_AUTH_RETRIES: u8 = 2;

pub(super) fn new_attempt_id() -> Result<[u8; 16], String> {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).map_err(|e| format!("random attempt ID failed: {e}"))?;
    Ok(id)
}

fn infer_pause_reason(state: &UploadState) -> Option<UploadPauseReason> {
    match state {
        UploadState::Paused(msg) if msg == WAITS_SIGN_IN => Some(UploadPauseReason::SignIn),
        UploadState::Paused(msg) if msg == RESUME_PICK_FILE => Some(UploadPauseReason::PickFile),
        UploadState::Paused(_) => Some(UploadPauseReason::Error),
        UploadState::Running | UploadState::Checking | UploadState::Retrying => None,
    }
}

pub(super) fn upload_view_of(
    peer: AccountId,
    pending: &PendingUpload,
    state: UploadState,
    pause_reason: Option<UploadPauseReason>,
) -> Option<UploadView> {
    let attempt_id = pending.attempt_id_array()?;
    let resolved_reason = match &state {
        UploadState::Paused(_) => pause_reason.or_else(|| infer_pause_reason(&state)),
        _ => None,
    };
    Some(UploadView {
        attempt_id,
        peer,
        conversation_gen: pending.conversation_gen,
        history_index: pending.history_index,
        awaiting_allocation: pending.is_waiting(),
        pause_reason: resolved_reason,
        name: pending.name.clone(),
        done: (u64::from(pending.uploaded) * CHUNK_SIZE as u64).min(pending.size),
        size: pending.size,
        state,
    })
}

/// Guarded temporary relay cleanup credentials (`P2-10`, `P2-20`, `#9`), zeroized on drop.
/// Tracks credential provenance so a digest-verified `HistoryEntry` or unsealed `OutgoingRecord`
/// overrides an untrusted 32-byte key from a structurally invalid `PendingUpload`.
#[derive(Default, Zeroize, ZeroizeOnDrop)]
pub(super) struct UploadDeleteCredentials {
    pub(super) key: Vec<u8>,
    pub(super) token: Vec<u8>,
    #[zeroize(skip)]
    pub(super) expires: u64,
    #[zeroize(skip)]
    pub(super) key_from_invalid_record: bool,
}

impl UploadDeleteCredentials {
    pub(super) fn from_pending(pending: Option<&PendingUpload>) -> Self {
        match pending {
            Some(p) => Self {
                key: p.key.clone(),
                token: p.token.clone(),
                expires: p.expires,
                key_from_invalid_record: p.validate().is_err(),
            },
            None => Self::default(),
        }
    }

    pub(super) fn from_invalid_pending(pending: &PendingUpload) -> Self {
        Self {
            key: pending.key.clone(),
            token: pending.token.clone(),
            expires: pending.expires,
            key_from_invalid_record: true,
        }
    }

    pub(super) fn has_valid_credential(&self) -> bool {
        self.key.len() == attachment::KEY_LENGTH || self.token.len() == 16
    }

    pub(super) fn needs_verified_key(&self) -> bool {
        self.key.len() != attachment::KEY_LENGTH || self.key_from_invalid_record
    }

    pub(super) fn absorb_pointer(&mut self, ptr: &AttachmentPointer, expected_relay_id: &[u8]) {
        if !expected_relay_id.is_empty() && ptr.id.as_slice() != expected_relay_id {
            return;
        }
        if self.needs_verified_key() && ptr.key.len() == attachment::KEY_LENGTH {
            self.key.zeroize();
            self.key = ptr.key.clone();
            self.key_from_invalid_record = false;
        }
        if (self.expires == 0 || self.key_from_invalid_record) && ptr.expires != 0 {
            self.expires = ptr.expires;
        }
    }
}

/// Compute the deterministic `content_digest` of an unallocated waiting placeholder (`P1-2`).
pub(super) fn waiting_placeholder_digest(pending: &PendingUpload) -> Vec<u8> {
    let kind = Kind::Attachment(AttachmentPointer {
        id: Vec::new(),
        key: Vec::new(),
        size: pending.size,
        name: pending.name.clone(),
        mime: pending.mime.clone(),
        expires: 0,
        voice_note: pending.voice_note,
        duration_ms: pending.duration_ms,
        waveform: pending.waveform.clone(),
    });
    content_kind_digest_of(&kind)
}

/// Whether `o` is an undispatched, unsealed waiting outbox row strictly owned by `(idx, attempt_id)`
/// with agreeing metadata (`P1-2`, `#3`).
pub(super) fn outbox_row_matches_waiting_attempt(
    o: &Outgoing,
    idx: u64,
    attempt_id: &[u8; 16],
    placeholder_digest: &[u8],
) -> bool {
    o.history_index == idx
        && o.awaits_upload
        && !o.non_attachment
        && !o.dispatched
        && !o.sealed
        && !o.protects_completed_blob()
        && o.attachment_id.is_empty()
        && (o.upload_attempt_id.as_slice() == attempt_id.as_slice()
            || o.upload_attempt_id.is_empty())
        && (o.content_digest.is_empty() || o.content_digest.as_slice() == placeholder_digest)
}

/// Whether `o` is an attachment outbox row owned by `(attempt_id, relay_id, is_waiting)` at ANY
/// history index (supporting relocated concrete resends `#18`), requiring full agreement across
/// phase, attempt ID, and relay ID (`P1-2`, `P2-7`, `#3`).
pub(super) fn outbox_row_matches_attempt_any_index(
    o: &Outgoing,
    attempt_id: &[u8; 16],
    relay_id: &[u8],
    is_waiting: bool,
) -> bool {
    if o.non_attachment || o.awaits_upload != is_waiting {
        return false;
    }
    if is_waiting {
        if !o.attachment_id.is_empty() {
            return false;
        }
        return o.upload_attempt_id.as_slice() == attempt_id.as_slice()
            || o.upload_attempt_id.is_empty();
    }
    // Uploading phase: if `o.attachment_id` is populated, it MUST agree with `relay_id`!
    if relay_id.len() != 16 {
        return false;
    }
    if !o.attachment_id.is_empty() && o.attachment_id.as_slice() != relay_id {
        return false;
    }
    if o.upload_attempt_id.as_slice() == attempt_id.as_slice() {
        return true;
    }
    o.upload_attempt_id.is_empty() && o.attachment_id.as_slice() == relay_id
}

/// Whether `o` is an attachment outbox row owned by `(attempt_id, relay_id, is_waiting)` at `idx`.
pub(super) fn outbox_row_matches_attempt(
    o: &Outgoing,
    idx: u64,
    attempt_id: &[u8; 16],
    relay_id: &[u8],
    is_waiting: bool,
) -> bool {
    o.history_index == idx
        && outbox_row_matches_attempt_any_index(o, attempt_id, relay_id, is_waiting)
}

/// Centralized competing-owner check for a 128-bit `relay_id` (`#1`, `#2`): returns `true` if ANY
/// other tracked upload checkpoint for `(peer, conv_gen)` OR ANY surviving outbox row (including
/// legacy rows with `upload_attempt_id.is_empty()`) references `relay_id`.
pub(super) fn relay_id_has_competing_owner(
    inner: &Inner<impl VaultStore>,
    peer: &AccountId,
    conv_gen: u64,
    exclude_attempt_id: Option<&[u8; 16]>,
    exclude_outbox_pos: Option<usize>,
    relay_id: &[u8; 16],
) -> bool {
    let competing_checkpoint = inner
        .vault
        .tracked_upload_checkpoints(Some(peer))
        .iter()
        .any(|other| {
            other.conversation_gen == conv_gen
                && exclude_attempt_id
                    .is_none_or(|aid| other.attempt_id.as_slice() != aid.as_slice())
                && other.relay_id.as_slice() == relay_id.as_slice()
        });
    if competing_checkpoint {
        return true;
    }
    inner
        .contacts
        .iter()
        .find(|c| c.peer == *peer && c.state.conversation_gen == conv_gen)
        .is_some_and(|c| {
            c.state.outbox.iter().enumerate().any(|(i, o)| {
                exclude_outbox_pos != Some(i)
                    && !o.non_attachment
                    && o.attachment_id.as_slice() == relay_id.as_slice()
            })
        })
}

/// Verify that a readable `HistoryEntry` at `pending.history_index` is the exact waiting
/// placeholder owned by `pending` before promotion overwrites it (`P1-2`).
pub(super) fn history_entry_matches_waiting_upload(
    entry: &HistoryEntry,
    pending: &PendingUpload,
    expected_digest: &[u8],
) -> bool {
    if !entry.outgoing {
        return false;
    }
    let Some(kind @ Kind::Attachment(ptr)) = entry.content.as_ref().and_then(|c| c.kind.as_ref())
    else {
        return false;
    };
    if !ptr.id.is_empty()
        || !ptr.key.is_empty()
        || ptr.size != pending.size
        || ptr.name != pending.name
        || ptr.mime != pending.mime
        || ptr.voice_note != pending.voice_note
        || ptr.duration_ms != pending.duration_ms
        || ptr.waveform != pending.waveform
    {
        return false;
    }
    if expected_digest.len() == 32 && content_kind_digest_of(kind).as_slice() != expected_digest {
        return false;
    }
    true
}

/// Verify that a readable `HistoryEntry` belongs to this upload attempt before termination or
/// restore mutates `entry.gone` or `entry.delivery` (`P1-2`, `#6`, `#22`).
/// Never treats absent evidence (missing content or empty digest with missing pending waiting
/// metadata) as a positive match.
pub(super) fn history_entry_matches_upload_attempt(
    entry: &HistoryEntry,
    is_waiting: bool,
    relay_id: &[u8],
    pending: Option<&PendingUpload>,
    expected_digest: &[u8],
) -> bool {
    if !entry.outgoing {
        return false;
    }
    match entry.content.as_ref().and_then(|c| c.kind.as_ref()) {
        Some(kind @ Kind::Attachment(ptr)) => {
            if is_waiting {
                if let Some(p) = pending {
                    history_entry_matches_waiting_upload(entry, p, expected_digest)
                } else {
                    // `#6`: Missing-pending waiting recovery requires a 32-byte digest corroborating
                    // that this specific placeholder belongs to the waiting checkpoint.
                    ptr.id.is_empty()
                        && ptr.key.is_empty()
                        && expected_digest.len() == 32
                        && content_kind_digest_of(kind).as_slice() == expected_digest
                }
            } else {
                if relay_id.len() != 16 || ptr.id.as_slice() != relay_id {
                    return false;
                }
                if expected_digest.len() == 32 {
                    if content_kind_digest_of(kind).as_slice() == expected_digest {
                        return true;
                    }
                    // `#22`: Construct candidate `AttachmentPointer` directly with `p.key` without
                    // ever cloning `ptr.key` into an unzeroized temporary.
                    if let Some(p) = pending
                        && p.key.len() == attachment::KEY_LENGTH
                    {
                        let candidate = AttachmentPointer {
                            id: ptr.id.clone(),
                            key: p.key.clone(),
                            size: ptr.size,
                            name: ptr.name.clone(),
                            mime: ptr.mime.clone(),
                            expires: ptr.expires,
                            voice_note: ptr.voice_note,
                            duration_ms: ptr.duration_ms,
                            waveform: ptr.waveform.clone(),
                        };
                        let guard = ZeroizingKind::new(Kind::Attachment(candidate));
                        return guard.as_ref().is_some_and(|k| {
                            content_kind_digest_of(k).as_slice() == expected_digest
                        });
                    }
                    return false;
                }
                true
            }
        }
        // `#6`: A contentless or non-attachment history entry never establishes attachment ownership.
        None | Some(_) => false,
    }
}

/// Ownership-verified outbox link classifier (`P2-7`, `#3`, `#18`): returns
/// `OutboxLink::Undispatched` ONLY when an undispatched, unprotected outbox row strictly owned by
/// `(conv_gen, attempt_id, relay_id, is_waiting)` exists and no competing row for the same
/// attachment has already been dispatched or announced.
pub(super) fn outbox_link_for(
    inner: &Inner<impl VaultStore>,
    peer: &AccountId,
    conv_gen: u64,
    history_index: u64,
    attempt_id: &[u8; 16],
    relay_id: &[u8],
    is_waiting: bool,
) -> OutboxLink {
    let relayed_in_flight = inner
        .in_flight_push
        .get(peer)
        .is_some_and(|f| f.history_index == history_index && f.relayed);
    if relayed_in_flight {
        return OutboxLink::DispatchedOrSent;
    }
    let Some(contact) = inner
        .contacts
        .iter()
        .find(|c| c.peer == *peer && c.state.conversation_gen == conv_gen)
    else {
        return OutboxLink::DispatchedOrSent;
    };
    let any_dispatched_or_protected = contact.state.outbox.iter().any(|o| {
        if o.non_attachment {
            return false;
        }
        let same_attachment =
            outbox_row_matches_attempt_any_index(o, attempt_id, relay_id, is_waiting)
                || (!is_waiting && relay_id.len() == 16 && o.attachment_id.as_slice() == relay_id);
        same_attachment && (o.dispatched || o.protects_completed_blob())
    });
    if any_dispatched_or_protected {
        return OutboxLink::DispatchedOrSent;
    }
    let has_owned_undispatched = contact.state.outbox.iter().any(|o| {
        outbox_row_matches_attempt(o, history_index, attempt_id, relay_id, is_waiting)
            && !o.dispatched
            && !o.protects_completed_blob()
    });
    if has_owned_undispatched {
        OutboxLink::Undispatched
    } else {
        OutboxLink::DispatchedOrSent
    }
}

/// Recover missing or untrusted relay-delete credentials (`key` + `expires`) from an unsealed,
/// digest-verified `OutgoingRecord` before deleting the last durable copy (`P2-10`, `#8`, `#9`).
/// Strictly requires `rec.message.is_none()`, non-empty `rec.content`, a 32-byte `expected_digest`
/// matching `content_kind_digest(&rec.content)`, and exact `ptr.id == relay_id`.
pub(super) async fn recover_credentials_from_unsealed_outgoing(
    inner: &Inner<impl VaultStore>,
    peer: &AccountId,
    history_index: u64,
    relay_id: &[u8],
    expected_digest: &[u8],
    creds: &mut UploadDeleteCredentials,
) -> Result<(), String> {
    if !creds.needs_verified_key() || relay_id.len() != 16 || expected_digest.len() != 32 {
        return Ok(());
    }
    let rec = match inner.vault.outgoing(peer, history_index).await {
        Ok(v) => v,
        Err(crate::vault::Error::Corrupt(_)) => return Ok(()),
        Err(e) => return Err(crate::util::describe(&e)),
    };
    if rec.message.is_some() || rec.content.is_empty() {
        return Ok(());
    }
    if crate::vault::content_kind_digest(&rec.content).as_slice() != expected_digest {
        return Ok(());
    }
    if let Some(kind_guard) = ZeroizingKind::from_bytes(&rec.content)
        && let Some(Kind::Attachment(ptr)) = kind_guard.as_ref()
    {
        creds.absorb_pointer(ptr, relay_id);
    }
    Ok(())
}

pub(super) enum UploadPrepError {
    DeleteQueueFull,
    Storage(String),
}

impl<V: VaultStore> Engine<V> {
    /// Whether this tab still holds the local `File` handle for `attempt_id`, so Resume does not
    /// need the user to pick the file again.
    pub fn has_file_for_attempt(&self, attempt_id: &[u8; 16]) -> bool {
        self.uploads.has_upload_file(attempt_id)
    }

    pub(in crate::engine) fn show_upload_view(
        &self,
        peer: AccountId,
        pending: &PendingUpload,
        state: UploadState,
    ) {
        self.show_upload_view_with_reason(peer, pending, state, None);
    }

    pub(super) fn show_upload_view_with_reason(
        &self,
        peer: AccountId,
        pending: &PendingUpload,
        state: UploadState,
        pause_reason: Option<UploadPauseReason>,
    ) {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return;
        }
        let Some(view) = upload_view_of(peer, pending, state, pause_reason) else {
            return;
        };
        self.ui.uploads.update(|uploads| {
            match uploads.iter_mut().find(|u| u.attempt_id == view.attempt_id) {
                Some(existing) => *existing = view,
                None => uploads.push(view),
            }
        });
    }

    /// Transition an already-displayed `Running`/`Checking`/`Retrying` card to `Paused(msg)` when
    /// a worker exits on an error before loading `PendingUpload` (`P2-3`), preventing stranded cards.
    pub(super) fn pause_existing_upload_view(
        &self,
        attempt_id: &[u8; 16],
        msg: String,
        reason: UploadPauseReason,
    ) {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return;
        }
        self.ui.uploads.update(|uploads| {
            if let Some(existing) = uploads.iter_mut().find(|u| u.attempt_id == *attempt_id)
                && !matches!(existing.state, UploadState::Paused(_))
            {
                existing.state = UploadState::Paused(msg);
                existing.pause_reason = Some(reason);
            }
        });
    }

    pub(in crate::engine) fn remove_upload_view(&self, attempt_id: &[u8; 16]) {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return;
        }
        self.ui.uploads.update(|uploads| {
            uploads.retain(|u| u.attempt_id != *attempt_id);
        });
    }
}

pub(super) enum CommitNewUploadErr {
    Locked,
    Collided(String),
    Unresolved(String),
    Cancelling,
    ContactGone,
    Expired(String),
    OwnershipConflict(String),
    Storage(String),
}
