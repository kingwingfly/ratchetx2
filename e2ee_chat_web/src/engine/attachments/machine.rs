//! Pure deterministic state machines for attachment uploads and durable relay deletion,
//! exhaustively verified by a BFS state-space model checker.
//!
//! All lifecycle decisions in [`super::upload`] and [`super::delete`] delegate directly to these
//! pure reducers so illegal transitions (watermark rollback, resurrection after terminal states,
//! removing a dispatched outbox entry on cancel, stranding an allocated relay blob, losing genuine
//! delete credentials to a forged peer pointer, or dropping an unconditional delete after a
//! conditional `PreservedComplete`) are ruled out by construction.

use crate::vault::{
    PendingAttachmentDelete, PendingUpload, UPLOAD_PHASE_UPLOADING, UPLOAD_PHASE_WAITING,
};
use pq_identity::AccountId;
use session::attachment;

/// Relationship between an active upload attempt and its `Outgoing` outbox row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum OutboxLink {
    /// Still queued in the contact's outbox and NOT yet dispatched on the wire (`!dispatched`).
    Undispatched,
    /// Already dispatched on the wire (`dispatched == true`) or pushed/settled (`Step::Pushed`).
    DispatchedOrSent,
}

/// Terminal reason when an upload stops without completing all chunks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum TerminationReason {
    UserCancelled,
    OutboxRefused,
    RelayNotFound,
    PermanentError,
    ChatDeleted,
}

/// Pure, total state of one attachment upload attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum AttemptState {
    /// Parked offline / signed out before `StartUpload`. No relay blob exists yet.
    WaitingSignIn {
        history_index: u64,
        total_chunks: u32,
    },
    /// Relay blob allocated AND durably announced at `history_index` in the exact same transaction.
    /// Invariant: `total_chunks >= 1 && uploaded <= encrypted && encrypted <= total_chunks`.
    Uploading {
        history_index: u64,
        total_chunks: u32,
        uploaded: u32,
        encrypted: u32,
        outbox: OutboxLink,
    },
    /// Terminal: all chunks uploaded cleanly (`PendingUpload` deleted, message intact).
    Completed,
    /// Terminal: cancelled, permanently refused, gone on relay, or chat deleted.
    Terminated { reason: TerminationReason },
}

impl AttemptState {
    /// Construct the pure state representation from a persisted [`PendingUpload`] and its current
    /// outbox dispatch status. Returns `None` if the persisted record violates structural invariants.
    pub(super) fn from_pending(pending: &PendingUpload, outbox: OutboxLink) -> Option<Self> {
        let total_chunks = u32::try_from(attachment::chunk_count(pending.size)).ok()?;
        if total_chunks == 0 {
            return None;
        }
        match pending.phase {
            UPLOAD_PHASE_WAITING => Some(Self::WaitingSignIn {
                history_index: pending.history_index,
                total_chunks,
            }),
            UPLOAD_PHASE_UPLOADING => {
                if pending.uploaded > pending.encrypted || pending.encrypted > total_chunks {
                    return None;
                }
                if pending.uploaded == total_chunks {
                    return Some(Self::Completed);
                }
                Some(Self::Uploading {
                    history_index: pending.history_index,
                    total_chunks,
                    uploaded: pending.uploaded,
                    encrypted: pending.encrypted,
                    outbox,
                })
            }
            _ => None,
        }
    }

    #[cfg_attr(any(not(test), target_arch = "wasm32"), allow(dead_code))]
    pub(super) fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Terminated { .. })
    }
}

/// Every event that can act on an upload attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(in crate::engine) enum AttemptEvent {
    /// `StartUpload` succeeded and allocated a fresh non-colliding relay blob.
    PromotedToRelay,
    /// Outbox committed `dispatched = true` (or `Step::Pushed`).
    #[cfg_attr(any(not(test), target_arch = "wasm32"), allow(dead_code))]
    OutboxDispatched,
    /// About to encrypt chunk `index`: advance durable `encrypted` watermark BEFORE encrypting.
    PrepareEncrypt { index: u32 },
    /// `PutChunk(index)` succeeded on the relay: advance durable `uploaded` watermark.
    ChunkUploaded { index: u32 },
    /// User clicked Cancel (on the upload card or on the held message row).
    UserCancel,
    /// Undispatched outbox row hit permanent refusal (`Step::Refused`) or corrupt drop.
    #[cfg_attr(any(not(test), target_arch = "wasm32"), allow(dead_code))]
    OutboxPermanentRefusal,
    /// Relay returned `404 NotFound` (deleted/expired on relay).
    RelayNotFound,
    /// Relay returned permanent refusal (`Protocol` / `LimitExceeded` / `Unimplemented`).
    RelayPermanentError,
    /// User deleted the chat (`Engine::delete`).
    ChatDeleted,
}

/// Concrete atomic side effects produced by [`transition_attempt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum AttemptEffect {
    /// Abort any active in-flight task via its cooperative `AbortFlag`.
    SignalAbort,
    /// Persist updated `PendingUpload` (`UploadMutation::Upsert`).
    PersistPendingUpload,
    /// Delete `PendingUpload` and its `UploadCheckpoint` (`UploadMutation::Delete`).
    DeletePendingUpload,
    /// Remove undispatched `Outgoing` row and mark `HistoryEntry` `Delivery::Failed` + `gone = true`.
    FailUndispatchedOutbox,
    /// Mark announced `HistoryEntry.gone = true` and record `relay_id` in `contact.deleted_attachments`.
    MarkHistoryGone,
    /// Append a durable `PendingAttachmentDelete` inside the EXACT SAME atomic vault transaction.
    EnqueueRelayDelete {
        only_if_incomplete: bool,
        peerless: bool,
    },
    /// Remove `UploadView` card from `ui.uploads`.
    RemoveUiCard,
}

/// Output of [`transition_attempt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct AttemptTransition {
    pub(super) next: AttemptState,
    pub(super) effects: Vec<AttemptEffect>,
}

/// Pure, total state-machine reducer for a single attachment upload attempt.
pub(super) fn transition_attempt(state: AttemptState, event: AttemptEvent) -> AttemptTransition {
    match (state, event) {
        // Terminal states are strictly absorbing: late events NEVER resurrect or emit effects.
        (s @ (AttemptState::Completed | AttemptState::Terminated { .. }), _) => AttemptTransition {
            next: s,
            effects: Vec::new(),
        },

        // WaitingSignIn transitions.
        (
            AttemptState::WaitingSignIn {
                history_index,
                total_chunks,
            },
            AttemptEvent::PromotedToRelay,
        ) => AttemptTransition {
            next: AttemptState::Uploading {
                history_index,
                total_chunks,
                uploaded: 0,
                encrypted: 0,
                outbox: OutboxLink::Undispatched,
            },
            effects: vec![AttemptEffect::PersistPendingUpload],
        },
        (AttemptState::WaitingSignIn { .. }, AttemptEvent::UserCancel) => AttemptTransition {
            next: AttemptState::Terminated {
                reason: TerminationReason::UserCancelled,
            },
            effects: vec![
                AttemptEffect::SignalAbort,
                AttemptEffect::DeletePendingUpload,
                AttemptEffect::FailUndispatchedOutbox,
                AttemptEffect::RemoveUiCard,
            ],
        },
        (AttemptState::WaitingSignIn { .. }, AttemptEvent::OutboxPermanentRefusal) => {
            AttemptTransition {
                next: AttemptState::Terminated {
                    reason: TerminationReason::OutboxRefused,
                },
                effects: vec![
                    AttemptEffect::SignalAbort,
                    AttemptEffect::DeletePendingUpload,
                    AttemptEffect::FailUndispatchedOutbox,
                    AttemptEffect::RemoveUiCard,
                ],
            }
        }
        (AttemptState::WaitingSignIn { .. }, AttemptEvent::ChatDeleted) => AttemptTransition {
            next: AttemptState::Terminated {
                reason: TerminationReason::ChatDeleted,
            },
            effects: vec![
                AttemptEffect::SignalAbort,
                AttemptEffect::DeletePendingUpload,
                AttemptEffect::RemoveUiCard,
            ],
        },
        // Non-applicable relay/chunk events while still WaitingSignIn are safe no-ops.
        (
            s @ AttemptState::WaitingSignIn { .. },
            AttemptEvent::OutboxDispatched
            | AttemptEvent::PrepareEncrypt { .. }
            | AttemptEvent::ChunkUploaded { .. }
            | AttemptEvent::RelayNotFound
            | AttemptEvent::RelayPermanentError,
        ) => AttemptTransition {
            next: s,
            effects: Vec::new(),
        },

        // Uploading transitions.
        (
            AttemptState::Uploading {
                history_index,
                total_chunks,
                uploaded,
                encrypted,
                ..
            },
            AttemptEvent::OutboxDispatched,
        ) => AttemptTransition {
            next: AttemptState::Uploading {
                history_index,
                total_chunks,
                uploaded,
                encrypted,
                outbox: OutboxLink::DispatchedOrSent,
            },
            effects: Vec::new(),
        },
        (
            AttemptState::Uploading {
                history_index,
                total_chunks,
                uploaded,
                encrypted,
                outbox,
            },
            AttemptEvent::PrepareEncrypt { index },
        ) => {
            if index != uploaded || index >= total_chunks {
                return AttemptTransition {
                    next: AttemptState::Uploading {
                        history_index,
                        total_chunks,
                        uploaded,
                        encrypted,
                        outbox,
                    },
                    effects: Vec::new(),
                };
            }
            let next_encrypted = encrypted.max(index + 1);
            let effects = if next_encrypted > encrypted {
                vec![AttemptEffect::PersistPendingUpload]
            } else {
                Vec::new()
            };
            AttemptTransition {
                next: AttemptState::Uploading {
                    history_index,
                    total_chunks,
                    uploaded,
                    encrypted: next_encrypted,
                    outbox,
                },
                effects,
            }
        }
        (
            AttemptState::Uploading {
                history_index,
                total_chunks,
                uploaded,
                encrypted,
                outbox,
            },
            AttemptEvent::ChunkUploaded { index },
        ) => {
            // Cryptographic anti-nonce-reuse guard: chunk `index` MUST be the exact next chunk
            // AND `encrypted > index` MUST already be durably checkpointed.
            if index != uploaded || index >= encrypted || index >= total_chunks {
                return AttemptTransition {
                    next: AttemptState::Uploading {
                        history_index,
                        total_chunks,
                        uploaded,
                        encrypted,
                        outbox,
                    },
                    effects: Vec::new(),
                };
            }
            let next_uploaded = index + 1;
            if next_uploaded == total_chunks {
                AttemptTransition {
                    next: AttemptState::Completed,
                    effects: vec![
                        AttemptEffect::DeletePendingUpload,
                        AttemptEffect::RemoveUiCard,
                    ],
                }
            } else {
                AttemptTransition {
                    next: AttemptState::Uploading {
                        history_index,
                        total_chunks,
                        uploaded: next_uploaded,
                        encrypted,
                        outbox,
                    },
                    effects: vec![AttemptEffect::PersistPendingUpload],
                }
            }
        }
        (AttemptState::Uploading { outbox, .. }, AttemptEvent::UserCancel) => {
            let mut effects = vec![
                AttemptEffect::SignalAbort,
                AttemptEffect::DeletePendingUpload,
            ];
            if outbox == OutboxLink::Undispatched {
                effects.push(AttemptEffect::FailUndispatchedOutbox);
            }
            effects.push(AttemptEffect::MarkHistoryGone);
            effects.push(AttemptEffect::EnqueueRelayDelete {
                only_if_incomplete: false,
                peerless: false,
            });
            effects.push(AttemptEffect::RemoveUiCard);
            AttemptTransition {
                next: AttemptState::Terminated {
                    reason: TerminationReason::UserCancelled,
                },
                effects,
            }
        }
        (AttemptState::Uploading { outbox, .. }, AttemptEvent::OutboxPermanentRefusal) => {
            // Never delete a relay blob if the pointer was already dispatched on the wire;
            // outbox uses `Step::Unknown` on `!first_dispatch` so this event is a safe no-op.
            if outbox == OutboxLink::DispatchedOrSent {
                return AttemptTransition {
                    next: state,
                    effects: Vec::new(),
                };
            }
            AttemptTransition {
                next: AttemptState::Terminated {
                    reason: TerminationReason::OutboxRefused,
                },
                effects: vec![
                    AttemptEffect::SignalAbort,
                    AttemptEffect::DeletePendingUpload,
                    AttemptEffect::FailUndispatchedOutbox,
                    AttemptEffect::MarkHistoryGone,
                    AttemptEffect::EnqueueRelayDelete {
                        only_if_incomplete: false,
                        peerless: false,
                    },
                    AttemptEffect::RemoveUiCard,
                ],
            }
        }
        (AttemptState::Uploading { outbox, .. }, AttemptEvent::RelayNotFound) => {
            let mut effects = vec![
                AttemptEffect::SignalAbort,
                AttemptEffect::DeletePendingUpload,
            ];
            if outbox == OutboxLink::Undispatched {
                effects.push(AttemptEffect::FailUndispatchedOutbox);
            }
            effects.push(AttemptEffect::MarkHistoryGone);
            effects.push(AttemptEffect::RemoveUiCard);
            AttemptTransition {
                next: AttemptState::Terminated {
                    reason: TerminationReason::RelayNotFound,
                },
                effects,
            }
        }
        (
            AttemptState::Uploading {
                outbox,
                total_chunks,
                encrypted,
                ..
            },
            AttemptEvent::RelayPermanentError,
        ) => {
            // If the pointer was already announced (`DispatchedOrSent`) AND the final chunk was
            // already encrypted (`encrypted >= total_chunks`), an earlier `PutChunk(last)` may
            // have already committed on the relay before a retry hit a permanent refusal (e.g.,
            // `LimitExceeded`). Preserve any completed blob via `only_if_incomplete: true` and
            // defer `MarkHistoryGone` until the relay confirms `Deleted`.
            let maybe_complete_announced =
                outbox == OutboxLink::DispatchedOrSent && encrypted >= total_chunks;
            let mut effects = vec![
                AttemptEffect::SignalAbort,
                AttemptEffect::DeletePendingUpload,
            ];
            if outbox == OutboxLink::Undispatched {
                effects.push(AttemptEffect::FailUndispatchedOutbox);
            }
            if !maybe_complete_announced {
                effects.push(AttemptEffect::MarkHistoryGone);
            }
            effects.push(AttemptEffect::EnqueueRelayDelete {
                only_if_incomplete: maybe_complete_announced,
                peerless: false,
            });
            effects.push(AttemptEffect::RemoveUiCard);
            AttemptTransition {
                next: AttemptState::Terminated {
                    reason: TerminationReason::PermanentError,
                },
                effects,
            }
        }
        (AttemptState::Uploading { outbox, .. }, AttemptEvent::ChatDeleted) => {
            let only_if_incomplete = outbox == OutboxLink::DispatchedOrSent;
            AttemptTransition {
                next: AttemptState::Terminated {
                    reason: TerminationReason::ChatDeleted,
                },
                effects: vec![
                    AttemptEffect::SignalAbort,
                    AttemptEffect::DeletePendingUpload,
                    AttemptEffect::EnqueueRelayDelete {
                        only_if_incomplete,
                        peerless: true,
                    },
                    AttemptEffect::RemoveUiCard,
                ],
            }
        }
        // Duplicate PromotedToRelay while already Uploading is a safe no-op.
        (s @ AttemptState::Uploading { .. }, AttemptEvent::PromotedToRelay) => AttemptTransition {
            next: s,
            effects: Vec::new(),
        },
    }
}

// ---------------------------------------------------------------------------
// Durable Relay Delete Queue Pure Reducer
// ---------------------------------------------------------------------------

/// Soft cap for user-initiated `delete_attachment` staging (`AppState.pending_attachment_deletes`).
pub(in crate::engine) const MAX_PENDING_ATTACHMENT_DELETES: usize = 1024;
/// Hard ceiling allowing chat-deletion and upload-cancel safety paths to always record relay cleanup.
pub(in crate::engine) const HARD_MAX_PENDING_ATTACHMENT_DELETES: usize = 4096;

/// Outcome of executing a single [`PendingAttachmentDelete`] row against the relay outside locks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum RelayDeleteOutcome {
    /// Relay confirmed deletion (`200 { deleted: true }`) or absence (`404 NotFound`).
    Deleted,
    /// Conditional delete (`only_if_incomplete = true`) saw a completed blob (`200 { deleted: false }`).
    PreservedComplete,
    /// Every credential in this row was permanently refused by the server (`400`/`401` `Protocol`).
    PermanentRefusal,
    /// Network / `5xx` / transient error: keep row in durable queue for later retry.
    TransientError,
}

/// Pure merge/insert into `AppState.pending_attachment_deletes`.
///
/// Key invariants:
/// 1. Distinct `(key, upload_token)` credentials for the same `id` stay in SEPARATE rows so a
///    forged peer pointer can NEVER overwrite or poison genuine credentials.
/// 2. Rows matching `(id, peer, conversation_gen, history_index, key, upload_token)` deduplicate
///    in place with `only_if_incomplete &= row.only_if_incomplete` (unconditional dominates).
/// 3. Returns `true` if retained, `false` only if `limit` is reached after pruning expired entries.
#[must_use]
pub(in crate::engine) fn enqueue_pending_delete(
    queue: &mut Vec<PendingAttachmentDelete>,
    mut row: PendingAttachmentDelete,
    server_now: u64,
    limit: usize,
) -> bool {
    if row.id.len() != 16 || (row.key.len() != 32 && row.upload_token.len() != 16) {
        return false;
    }
    if let Some(existing) = queue.iter_mut().find(|d| {
        d.id == row.id
            && d.peer == row.peer
            && d.conversation_gen == row.conversation_gen
            && d.history_index == row.history_index
            && d.key == row.key
            && d.upload_token == row.upload_token
    }) {
        existing.only_if_incomplete &= row.only_if_incomplete;
        existing.expires = crate::engine::contact::combine_expiry(existing.expires, row.expires);
        return true;
    }
    // Also merge if same `(id, peer, conversation_gen, history_index)` and one credential set is a
    // subset of the other (e.g., same `key` adding `upload_token`), NEVER overwriting a distinct non-empty key/token!
    if let Some(existing) = queue.iter_mut().find(|d| {
        d.id == row.id
            && d.peer == row.peer
            && d.conversation_gen == row.conversation_gen
            && d.history_index == row.history_index
            && (d.key.is_empty() || row.key.is_empty() || d.key == row.key)
            && (d.upload_token.is_empty()
                || row.upload_token.is_empty()
                || d.upload_token == row.upload_token)
    }) {
        if existing.key.is_empty() && !row.key.is_empty() {
            existing.key = std::mem::take(&mut row.key);
        }
        if existing.upload_token.is_empty() && !row.upload_token.is_empty() {
            existing.upload_token = std::mem::take(&mut row.upload_token);
        }
        existing.only_if_incomplete &= row.only_if_incomplete;
        existing.expires = crate::engine::contact::combine_expiry(existing.expires, row.expires);
        return true;
    }
    if queue.len() >= limit && server_now > 0 {
        queue.retain(|d| d.expires == 0 || d.expires > server_now);
    }
    if queue.len() >= limit {
        return false;
    }
    queue.push(row);
    true
}

/// Strip peer identity from all pending delete rows owned by a deleted `peer` without dropping
/// relay credentials, deduplicating identical peerless rows while preserving unconditional intent.
pub(super) fn detach_peer_pending_deletes(
    queue: &mut Vec<PendingAttachmentDelete>,
    peer: &AccountId,
) {
    let mut detached = Vec::new();
    for row in std::mem::take(queue) {
        if row.peer.as_slice() == peer.as_bytes() {
            let mut peerless = row;
            peerless.peer.clear();
            peerless.conversation_gen = 0;
            peerless.history_index = None;
            let _ = enqueue_pending_delete(
                &mut detached,
                peerless,
                0,
                HARD_MAX_PENDING_ATTACHMENT_DELETES,
            );
        } else {
            detached.push(row);
        }
    }
    *queue = detached;
}

/// Peer history targets `(peer, conversation_gen, history_index, expires)` to mark `gone = true`
/// when `apply_relay_delete_outcome` settles a `Deleted` relay ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SettledPeerTarget {
    pub(super) peer: AccountId,
    pub(super) conversation_gen: u64,
    pub(super) history_index: Option<u64>,
    pub(super) expires: u64,
}

/// Purely reduce `AppState.pending_attachment_deletes` after executing `executed_row` on the relay.
///
/// Returns the list of live-peer targets to mark `gone = true` / `deleted_attachments` (non-empty
/// strictly on [`RelayDeleteOutcome::Deleted`]).
pub(super) fn apply_relay_delete_outcome(
    queue: &mut Vec<PendingAttachmentDelete>,
    executed_row: &PendingAttachmentDelete,
    outcome: RelayDeleteOutcome,
) -> Vec<SettledPeerTarget> {
    let mut targets = Vec::new();
    match outcome {
        RelayDeleteOutcome::Deleted => {
            // Blob is confirmed gone on relay: settle ALL rows for `executed_row.id`.
            queue.retain(|d| {
                if d.id == executed_row.id {
                    if let Ok(peer) = AccountId::from_slice(d.peer.as_slice()) {
                        targets.push(SettledPeerTarget {
                            peer,
                            conversation_gen: d.conversation_gen,
                            history_index: d.history_index,
                            expires: d.expires,
                        });
                    }
                    false
                } else {
                    true
                }
            });
        }
        RelayDeleteOutcome::PreservedComplete => {
            // Conditional delete (`only_if_incomplete = true`) confirmed the blob is complete on
            // the relay: remove ONLY conditional rows for `executed_row.id`, preserving any
            // concurrent unconditional delete rows intact!
            queue.retain(|d| !(d.id == executed_row.id && d.only_if_incomplete));
        }
        RelayDeleteOutcome::PermanentRefusal => {
            // Remove ONLY this exact row whose credentials were permanently refused; any other
            // row for the same `id` with distinct credentials stays intact and runs next.
            queue.retain(|d| d != executed_row);
        }
        RelayDeleteOutcome::TransientError => {
            // Keep untouched for retry on next sync.
        }
    }
    targets
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod model_check_tests {
    use super::*;
    use std::collections::{HashSet, VecDeque};

    /// Exhaustive BFS model checker over the entire reachable state space of `transition_attempt`
    /// for 1-chunk, 2-chunk, and 3-chunk uploads across ALL possible interleavings of events.
    ///
    /// Proves mathematically across 100% of reachable states:
    /// 1. Watermark monotonicity: `uploaded <= encrypted <= total_chunks` and watermarks never decrease.
    /// 2. Nonce-reuse safety: `ChunkUploaded(i)` NEVER advances unless `encrypted > i` was already persisted.
    /// 3. Zero resurrection: terminal states (`Completed`, `Terminated`) are absorbing with 0 effects.
    /// 4. Dispatched outbox safety: `FailUndispatchedOutbox` is NEVER emitted once `DispatchedOrSent`.
    /// 5. Zero orphaned relay blobs: every `Terminated` transition from `Uploading` (except
    ///    `RelayNotFound`) emits `EnqueueRelayDelete` AND `DeletePendingUpload` in the SAME step,
    ///    while `WaitingSignIn` NEVER emits `EnqueueRelayDelete`.
    /// 6. Conditional vs unconditional chat-delete safety: `ChatDeleted` emits `only_if_incomplete = false`
    ///    when `Undispatched` and `only_if_incomplete = true` when `DispatchedOrSent` (both `peerless = true`).
    #[test]
    fn exhaustive_bfs_upload_attempt_state_machine_invariants() {
        for total_chunks in 1..=3u32 {
            let mut events = vec![
                AttemptEvent::PromotedToRelay,
                AttemptEvent::OutboxDispatched,
                AttemptEvent::UserCancel,
                AttemptEvent::OutboxPermanentRefusal,
                AttemptEvent::RelayNotFound,
                AttemptEvent::RelayPermanentError,
                AttemptEvent::ChatDeleted,
            ];
            for i in 0..=total_chunks {
                events.push(AttemptEvent::PrepareEncrypt { index: i });
                events.push(AttemptEvent::ChunkUploaded { index: i });
            }

            let initial_states = [
                AttemptState::WaitingSignIn {
                    history_index: 0,
                    total_chunks,
                },
                AttemptState::Uploading {
                    history_index: 0,
                    total_chunks,
                    uploaded: 0,
                    encrypted: 0,
                    outbox: OutboxLink::Undispatched,
                },
            ];

            let mut visited: HashSet<AttemptState> = HashSet::new();
            let mut bfs: VecDeque<AttemptState> = VecDeque::new();
            for s in initial_states {
                if visited.insert(s) {
                    bfs.push_back(s);
                }
            }

            let mut transitions_checked = 0usize;
            while let Some(state) = bfs.pop_front() {
                // Structural invariant on every reachable state.
                if let AttemptState::Uploading {
                    total_chunks: tc,
                    uploaded,
                    encrypted,
                    ..
                } = state
                {
                    assert_eq!(tc, total_chunks);
                    assert!(uploaded <= encrypted, "uploaded > encrypted in {state:?}");
                    assert!(encrypted <= tc, "encrypted > total_chunks in {state:?}");
                    assert!(
                        uploaded < tc,
                        "completed upload must transition to Completed"
                    );
                }

                for &event in &events {
                    transitions_checked += 1;
                    let tr = transition_attempt(state, event);

                    // Invariant 3: Terminal states are strictly absorbing with zero effects.
                    if state.is_terminal() {
                        assert_eq!(tr.next, state, "resurrection from {state:?} on {event:?}");
                        assert!(
                            tr.effects.is_empty(),
                            "terminal {state:?} emitted effects on {event:?}: {:?}",
                            tr.effects
                        );
                    }

                    // Invariant 1 & 2: Watermark monotonicity and nonce-reuse guard.
                    if let (
                        AttemptState::Uploading {
                            uploaded: u0,
                            encrypted: e0,
                            outbox: o0,
                            ..
                        },
                        AttemptState::Uploading {
                            uploaded: u1,
                            encrypted: e1,
                            outbox: o1,
                            ..
                        },
                    ) = (state, tr.next)
                    {
                        assert!(u1 >= u0, "uploaded regressed {u0} -> {u1}");
                        assert!(e1 >= e0, "encrypted regressed {e0} -> {e1}");
                        assert!(u1 <= e1, "u1 > e1");
                        if o0 == OutboxLink::DispatchedOrSent {
                            assert_eq!(
                                o1,
                                OutboxLink::DispatchedOrSent,
                                "outbox link regressed from DispatchedOrSent"
                            );
                        }
                        if u1 > u0 {
                            assert!(
                                e0 > u0,
                                "ChunkUploaded advanced without pre-checkpointed encrypted watermark!"
                            );
                        }
                    }

                    // Invariant 4: Dispatched outbox rows are NEVER failed/removed on cancel/error.
                    if matches!(
                        state,
                        AttemptState::Uploading {
                            outbox: OutboxLink::DispatchedOrSent,
                            ..
                        }
                    ) {
                        assert!(
                            !tr.effects.contains(&AttemptEffect::FailUndispatchedOutbox),
                            "FailUndispatchedOutbox emitted on DispatchedOrSent for {event:?}"
                        );
                    }

                    // Invariant 5 & 6: Relay delete coupling and WaitingSignIn zero-relay-delete.
                    if matches!(state, AttemptState::WaitingSignIn { .. }) {
                        assert!(
                            !tr.effects
                                .iter()
                                .any(|e| matches!(e, AttemptEffect::EnqueueRelayDelete { .. })),
                            "WaitingSignIn must never enqueue a relay delete on {event:?}"
                        );
                    }
                    if let AttemptState::Uploading {
                        outbox,
                        total_chunks: state_chunks,
                        encrypted: state_encrypted,
                        ..
                    } = state
                        && let AttemptState::Terminated { reason } = tr.next
                    {
                        assert!(tr.effects.contains(&AttemptEffect::DeletePendingUpload));
                        assert!(tr.effects.contains(&AttemptEffect::SignalAbort));
                        assert!(tr.effects.contains(&AttemptEffect::RemoveUiCard));
                        match reason {
                            TerminationReason::RelayNotFound => {
                                assert!(
                                    !tr.effects.iter().any(|e| {
                                        matches!(e, AttemptEffect::EnqueueRelayDelete { .. })
                                    }),
                                    "RelayNotFound must not re-enqueue relay delete"
                                );
                            }
                            TerminationReason::ChatDeleted => {
                                let expected_cond = outbox == OutboxLink::DispatchedOrSent;
                                assert!(
                                    tr.effects.contains(&AttemptEffect::EnqueueRelayDelete {
                                        only_if_incomplete: expected_cond,
                                        peerless: true,
                                    }),
                                    "ChatDeleted must enqueue peerless delete with only_if_incomplete={expected_cond}"
                                );
                            }
                            TerminationReason::PermanentError => {
                                let expected_cond = outbox == OutboxLink::DispatchedOrSent
                                    && state_encrypted >= state_chunks;
                                assert!(
                                    tr.effects.contains(&AttemptEffect::EnqueueRelayDelete {
                                        only_if_incomplete: expected_cond,
                                        peerless: false,
                                    }),
                                    "PermanentError must enqueue relay delete with only_if_incomplete={expected_cond}"
                                );
                                assert_eq!(
                                    tr.effects.contains(&AttemptEffect::MarkHistoryGone),
                                    !expected_cond,
                                    "PermanentError must defer MarkHistoryGone iff maybe_complete_announced"
                                );
                            }
                            TerminationReason::UserCancelled | TerminationReason::OutboxRefused => {
                                assert!(
                                    tr.effects.contains(&AttemptEffect::EnqueueRelayDelete {
                                        only_if_incomplete: false,
                                        peerless: false,
                                    }),
                                    "{reason:?} must enqueue unconditional relay delete"
                                );
                            }
                        }
                    }

                    if visited.insert(tr.next) {
                        bfs.push_back(tr.next);
                    }
                }
            }

            assert!(
                visited.contains(&AttemptState::Completed),
                "Completed must be reachable for {total_chunks} chunks"
            );
            assert!(
                transitions_checked >= 100,
                "expected thorough BFS exploration, checked {transitions_checked}"
            );
        }
    }

    /// Exhaustive BFS model checker over the durable `PendingAttachmentDelete` queue reducer
    /// coupled with an abstract `AttachmentV2` Durable Object model (`Incomplete | Complete | Gone`).
    ///
    /// Proves mathematically across ALL combinations of:
    /// - genuine conditional rows (`only_if_incomplete = true`)
    /// - genuine unconditional rows (`only_if_incomplete = false`)
    /// - adversarial forged-key rows (`key = FORGED`)
    /// - chat deletion (`detach_peer_pending_deletes`)
    /// - arbitrary execution order & transient 503 retries
    ///
    /// Invariants verified on 100% of reachable states:
    /// 1. Forged-key rows NEVER overwrite or block genuine rows.
    /// 2. `PreservedComplete` on a conditional row NEVER drops a coexisting unconditional row.
    /// 3. `detach_peer_pending_deletes` leaves ZERO references to the deleted peer while preserving
    ///    all genuine credentials.
    /// 4. Every state with genuine credentials can drain cleanly to an empty queue where:
    ///    - `RelayBlob::Gone` holds whenever any unconditional row OR incomplete-blob conditional row existed;
    ///    - `RelayBlob::Complete` is preserved whenever ONLY conditional rows existed on a complete blob!
    #[test]
    fn exhaustive_bfs_durable_delete_queue_invariants() {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        enum RelayBlob {
            Incomplete,
            Complete,
            Gone,
        }

        let relay_id = vec![0xAAu8; 16];
        let genuine_key = vec![0x11u8; 32];
        let genuine_tok = vec![0x22u8; 16];
        let forged_key = vec![0xFFu8; 32];
        let peer_a = AccountId::from_bytes([0x01u8; 32]);
        let peer_b = AccountId::from_bytes([0x02u8; 32]);

        let eval_relay =
            |blob: RelayBlob, row: &PendingAttachmentDelete| -> (RelayBlob, RelayDeleteOutcome) {
                let has_valid = row.key == genuine_key || row.upload_token == genuine_tok;
                if blob == RelayBlob::Gone {
                    return (RelayBlob::Gone, RelayDeleteOutcome::Deleted);
                }
                if !has_valid {
                    return (blob, RelayDeleteOutcome::PermanentRefusal);
                }
                if row.only_if_incomplete {
                    match blob {
                        RelayBlob::Incomplete => (RelayBlob::Gone, RelayDeleteOutcome::Deleted),
                        RelayBlob::Complete => {
                            (RelayBlob::Complete, RelayDeleteOutcome::PreservedComplete)
                        }
                        RelayBlob::Gone => (RelayBlob::Gone, RelayDeleteOutcome::Deleted),
                    }
                } else {
                    (RelayBlob::Gone, RelayDeleteOutcome::Deleted)
                }
            };

        let candidate_rows = [
            // Genuine unconditional live-peer cancel
            PendingAttachmentDelete {
                id: relay_id.clone(),
                key: genuine_key.clone(),
                peer: peer_a.as_bytes().to_vec(),
                conversation_gen: 1,
                history_index: Some(0),
                upload_token: genuine_tok.clone(),
                only_if_incomplete: false,
                expires: 0,
            },
            // Genuine conditional chat-delete (peerless)
            PendingAttachmentDelete {
                id: relay_id.clone(),
                key: genuine_key.clone(),
                peer: Vec::new(),
                conversation_gen: 0,
                history_index: None,
                upload_token: genuine_tok.clone(),
                only_if_incomplete: true,
                expires: 0,
            },
            // Adversarial forged-key row from malicious peer B echoing relay_id
            PendingAttachmentDelete {
                id: relay_id.clone(),
                key: forged_key.clone(),
                peer: peer_b.as_bytes().to_vec(),
                conversation_gen: 2,
                history_index: Some(5),
                upload_token: Vec::new(),
                only_if_incomplete: false,
                expires: 0,
            },
        ];

        // Explore all non-empty subsets of candidate_rows × initial blob states × execution orders!
        let mut scenarios_checked = 0usize;
        for mask in 1u8..(1u8 << candidate_rows.len()) {
            for init_blob in [RelayBlob::Incomplete, RelayBlob::Complete] {
                let mut init_queue = Vec::new();
                for (bit, row) in candidate_rows.iter().enumerate() {
                    if (mask & (1 << bit)) != 0 {
                        assert!(enqueue_pending_delete(
                            &mut init_queue,
                            row.clone(),
                            0,
                            MAX_PENDING_ATTACHMENT_DELETES,
                        ));
                    }
                }
                let has_genuine_uncond = init_queue.iter().any(|r| {
                    !r.only_if_incomplete && (r.key == genuine_key || r.upload_token == genuine_tok)
                });
                let has_genuine_cond = init_queue.iter().any(|r| {
                    r.only_if_incomplete && (r.key == genuine_key || r.upload_token == genuine_tok)
                });

                // Test BOTH with and without detaching peer_a midway!
                for detach_peer_a in [false, true] {
                    let mut start_q = init_queue.clone();
                    if detach_peer_a {
                        detach_peer_pending_deletes(&mut start_q, &peer_a);
                        assert!(
                            start_q
                                .iter()
                                .all(|r| r.peer.as_slice() != peer_a.as_bytes()),
                            "detach_peer_pending_deletes leaked peer_a identity"
                        );
                    }

                    // BFS over ALL possible execution orders of rows in `start_q` (plus transient errors).
                    let mut bfs: VecDeque<(RelayBlob, Vec<PendingAttachmentDelete>)> =
                        VecDeque::new();
                    let mut seen: HashSet<(RelayBlob, Vec<PendingAttachmentDelete>)> =
                        HashSet::new();
                    bfs.push_back((init_blob, start_q.clone()));
                    seen.insert((init_blob, start_q));

                    while let Some((blob, q)) = bfs.pop_front() {
                        scenarios_checked += 1;
                        if q.is_empty() {
                            if has_genuine_uncond {
                                assert_eq!(
                                    blob,
                                    RelayBlob::Gone,
                                    "genuine unconditional delete MUST delete blob even with forged/conditional siblings"
                                );
                            } else if has_genuine_cond {
                                let expected = match init_blob {
                                    RelayBlob::Incomplete => RelayBlob::Gone,
                                    RelayBlob::Complete => RelayBlob::Complete,
                                    RelayBlob::Gone => RelayBlob::Gone,
                                };
                                assert_eq!(
                                    blob, expected,
                                    "genuine conditional delete must delete Incomplete and preserve Complete"
                                );
                            }
                            continue;
                        }

                        for idx in 0..q.len() {
                            let row = q[idx].clone();
                            // 1. Transient error must leave queue & blob unchanged.
                            let mut q_transient = q.clone();
                            let targets_t = apply_relay_delete_outcome(
                                &mut q_transient,
                                &row,
                                RelayDeleteOutcome::TransientError,
                            );
                            assert!(targets_t.is_empty());
                            assert_eq!(q_transient, q);

                            // 2. Real relay execution.
                            let (next_blob, outcome) = eval_relay(blob, &row);
                            let mut next_q = q.clone();
                            let targets = apply_relay_delete_outcome(&mut next_q, &row, outcome);
                            if outcome != RelayDeleteOutcome::Deleted {
                                assert!(targets.is_empty());
                            }
                            // Unconditional dominance check: PreservedComplete MUST NOT remove any
                            // unconditional row!
                            if outcome == RelayDeleteOutcome::PreservedComplete {
                                let had_uncond = q.iter().any(|r| !r.only_if_incomplete);
                                let still_uncond = next_q.iter().any(|r| !r.only_if_incomplete);
                                assert_eq!(
                                    had_uncond, still_uncond,
                                    "PreservedComplete dropped an unconditional delete row!"
                                );
                            }
                            // Strict progress: non-transient execution always shrinks queue!
                            assert!(
                                next_q.len() < q.len(),
                                "non-transient execution failed to shrink queue"
                            );
                            if seen.insert((next_blob, next_q.clone())) {
                                bfs.push_back((next_blob, next_q));
                            }
                        }
                    }
                }
            }
        }
        assert!(scenarios_checked >= 50, "expected thorough queue BFS");
    }
}
