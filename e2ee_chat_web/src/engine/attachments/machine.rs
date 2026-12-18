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
        let total_chunks = pending.validate().ok()?;
        match pending.phase {
            UPLOAD_PHASE_WAITING => Some(Self::WaitingSignIn {
                history_index: pending.history_index,
                total_chunks,
            }),
            UPLOAD_PHASE_UPLOADING => {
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
    /// Server reported the attachment-delete endpoint is unimplemented / unsupported (`P2-13`).
    /// Retires this row without marking the blob gone so incompatible relays do not retry forever.
    Unsupported,
    /// Deferred before issuing an RPC because a server-imposed `Retry-After` deadline is active
    /// (`DR-P2-8`): keep row queued without advancing local failure backoff.
    DeferredRateLimit,
    /// Network / `5xx` / rate-limit / transient error: keep row in durable queue for later retry.
    TransientError,
}

/// Prune pending delete rows whose relay expiry has already elapsed according to a trustworthy
/// server clock (`P2-13`). Returns the number of pruned rows.
pub(super) fn prune_expired_pending_deletes(
    queue: &mut Vec<PendingAttachmentDelete>,
    server_now: u64,
) -> usize {
    if server_now == 0 {
        return 0;
    }
    let before = queue.len();
    queue.retain(|d| d.expires == 0 || d.expires > server_now);
    before.saturating_sub(queue.len())
}

fn same_delete_target(a: &PendingAttachmentDelete, b: &PendingAttachmentDelete) -> bool {
    a.id == b.id
        && a.peer == b.peer
        && a.conversation_gen == b.conversation_gen
        && a.history_index == b.history_index
}

/// Whether `a` and `b` share the same target AND at least one identical nonempty credential
/// (`key` or `upload_token`) with no conflicting credentials (`P2-11`).
///
/// Crucially, disjoint credential sets (e.g. a key-only row and a token-only row) NEVER match,
/// preventing an unconditional key-only row from hijacking or upgrading a conditional token-only
/// row (or vice versa) without common authorization evidence.
fn can_merge_delete_rows(a: &PendingAttachmentDelete, b: &PendingAttachmentDelete) -> bool {
    if !same_delete_target(a, b) {
        return false;
    }
    let shares_key = !a.key.is_empty() && a.key == b.key;
    let shares_token = !a.upload_token.is_empty() && a.upload_token == b.upload_token;
    if !shares_key && !shares_token {
        return false;
    }
    let key_compatible = a.key.is_empty() || b.key.is_empty() || a.key == b.key;
    let token_compatible =
        a.upload_token.is_empty() || b.upload_token.is_empty() || a.upload_token == b.upload_token;
    key_compatible && token_compatible
}

fn absorb_delete_row(dst: &mut PendingAttachmentDelete, mut src: PendingAttachmentDelete) {
    if dst.key.is_empty() && !src.key.is_empty() {
        dst.key = std::mem::take(&mut src.key);
    }
    if dst.upload_token.is_empty() && !src.upload_token.is_empty() {
        dst.upload_token = std::mem::take(&mut src.upload_token);
    }
    dst.only_if_incomplete &= src.only_if_incomplete;
    dst.expires = crate::engine::contact::combine_expiry(dst.expires, src.expires);
}

/// Pure merge/insert into `AppState.pending_attachment_deletes`, returning the canonical merged
/// row stored in `queue` when retained (`P2-11`, `P3-4`, `DR-P3-1`, `DR-P3-2`).
///
/// Key invariants:
/// 1. Distinct or disjoint `(key, upload_token)` credentials for the same `id` stay in SEPARATE
///    rows so a forged peer pointer can NEVER overwrite, poison, or upgrade genuine credentials.
/// 2. Rows matching `(id, peer, conversation_gen, history_index)` AND sharing at least one
///    identical nonempty credential with compatible other credentials coalesce to a fixed point
///    using an accumulator (re-scanning earlier indices whenever the accumulator gains a missing
///    credential) so ANY queue state and insertion order produces the exact same canonical set.
/// 3. Merging into one or more existing rows NEVER increases queue length and therefore NEVER
///    fails a capacity limit check, even when `queue.len() >= limit`; capacity checks and expiry
///    pruning apply strictly to net-new rows.
#[must_use]
pub(super) fn enqueue_pending_delete_canonical(
    queue: &mut Vec<PendingAttachmentDelete>,
    mut acc: PendingAttachmentDelete,
    server_now: u64,
    limit: usize,
) -> Option<PendingAttachmentDelete> {
    if acc.id.len() != 16 || (acc.key.len() != 32 && acc.upload_token.len() != 16) {
        return None;
    }
    let mut first_pos: Option<usize> = None;
    // Fixed-point accumulator merge: every time `acc` absorbs a compatible sibling (possibly
    // expanding its credentials from single-credential to `(K, T)`), rescan from index 0 so
    // earlier disjoint siblings that now share a credential with `acc` are also coalesced.
    loop {
        let mut merged_in_pass = false;
        let mut i = 0;
        while i < queue.len() {
            if can_merge_delete_rows(&queue[i], &acc) {
                let had_key = !acc.key.is_empty();
                let had_tok = !acc.upload_token.is_empty();
                if first_pos.is_none() {
                    first_pos = Some(i);
                }
                let existing = queue.remove(i);
                absorb_delete_row(&mut acc, existing);
                merged_in_pass = true;
                let expanded =
                    (!had_key && !acc.key.is_empty()) || (!had_tok && !acc.upload_token.is_empty());
                if expanded {
                    break;
                }
            } else {
                i += 1;
            }
        }
        if !merged_in_pass {
            break;
        }
    }
    if let Some(pos) = first_pos {
        let canonical = acc.clone();
        queue.insert(pos.min(queue.len()), acc);
        return Some(canonical);
    }
    if queue.len() >= limit && server_now > 0 {
        let _ = prune_expired_pending_deletes(queue, server_now);
    }
    if queue.len() >= limit {
        return None;
    }
    let canonical = acc.clone();
    queue.push(acc);
    Some(canonical)
}

/// Pure merge/insert into `AppState.pending_attachment_deletes`, returning whether `row` was
/// retained.
#[must_use]
pub(in crate::engine) fn enqueue_pending_delete(
    queue: &mut Vec<PendingAttachmentDelete>,
    row: PendingAttachmentDelete,
    server_now: u64,
    limit: usize,
) -> bool {
    enqueue_pending_delete_canonical(queue, row, server_now, limit).is_some()
}

/// Strip peer identity from all pending delete rows owned by a deleted `peer` without dropping
/// relay credentials, grouping by target tuple in O(N) so peer-bound and pre-existing peerless
/// rows deduplicate identically regardless of queue order (`P3-4`, `DR-P3-6`).
pub(super) fn detach_peer_pending_deletes(
    queue: &mut Vec<PendingAttachmentDelete>,
    peer: &AccountId,
) {
    use std::collections::HashMap;
    type TargetKey = (Vec<u8>, Vec<u8>, u64, Option<u64>);

    let taken = std::mem::take(queue);
    let mut group_order: Vec<TargetKey> = Vec::new();
    let mut groups: HashMap<TargetKey, Vec<PendingAttachmentDelete>> = HashMap::new();
    for mut row in taken {
        if row.peer.as_slice() == peer.as_bytes() {
            row.peer.clear();
            row.conversation_gen = 0;
            row.history_index = None;
        }
        let key: TargetKey = (
            row.id.clone(),
            row.peer.clone(),
            row.conversation_gen,
            row.history_index,
        );
        let bucket = match groups.entry(key.clone()) {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(v) => {
                group_order.push(key);
                v.insert(Vec::new())
            }
        };
        if row.id.len() != 16 || (row.key.len() != 32 && row.upload_token.len() != 16) {
            bucket.push(row);
        } else {
            let _ = enqueue_pending_delete_canonical(bucket, row, 0, usize::MAX);
        }
    }
    let mut rebuilt = Vec::new();
    for key in group_order {
        if let Some(bucket) = groups.remove(&key) {
            rebuilt.extend(bucket);
        }
    }
    *queue = rebuilt;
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
        RelayDeleteOutcome::PermanentRefusal | RelayDeleteOutcome::Unsupported => {
            // Remove ONLY this exact row whose credentials were permanently refused or rejected as
            // unimplemented; any other row for the same `id` stays intact and blob is NOT marked gone.
            queue.retain(|d| d != executed_row);
        }
        RelayDeleteOutcome::TransientError | RelayDeleteOutcome::DeferredRateLimit => {
            // Keep untouched for retry on next sync / after Retry-After deadline.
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

    #[test]
    fn delete_queue_rejects_disjoint_merge_and_detach_is_order_independent() {
        let relay_id = vec![0xCCu8; 16];
        let key_a = vec![0x11u8; 32];
        let key_b = vec![0x22u8; 32];
        let tok_a = vec![0x33u8; 16];
        let peer_a = AccountId::from_bytes([0x0A; 32]);

        let key_only_uncond = PendingAttachmentDelete {
            id: relay_id.clone(),
            key: key_a.clone(),
            peer: Vec::new(),
            conversation_gen: 0,
            history_index: None,
            upload_token: Vec::new(),
            only_if_incomplete: false,
            expires: 1000,
        };
        let tok_only_cond = PendingAttachmentDelete {
            id: relay_id.clone(),
            key: Vec::new(),
            peer: Vec::new(),
            conversation_gen: 0,
            history_index: None,
            upload_token: tok_a.clone(),
            only_if_incomplete: true,
            expires: 2000,
        };
        let both_cond = PendingAttachmentDelete {
            id: relay_id.clone(),
            key: key_a.clone(),
            peer: Vec::new(),
            conversation_gen: 0,
            history_index: None,
            upload_token: tok_a.clone(),
            only_if_incomplete: true,
            expires: 1500,
        };
        let conflicting_key = PendingAttachmentDelete {
            id: relay_id.clone(),
            key: key_b.clone(),
            peer: Vec::new(),
            conversation_gen: 0,
            history_index: None,
            upload_token: Vec::new(),
            only_if_incomplete: false,
            expires: 500,
        };

        // P2-11: Disjoint key-only + token-only rows MUST NEVER merge in either insertion order.
        for pair in [
            [key_only_uncond.clone(), tok_only_cond.clone()],
            [tok_only_cond.clone(), key_only_uncond.clone()],
        ] {
            let mut q = Vec::new();
            for row in pair {
                assert!(enqueue_pending_delete(
                    &mut q,
                    row,
                    0,
                    MAX_PENDING_ATTACHMENT_DELETES
                ));
            }
            assert_eq!(
                q.len(),
                2,
                "disjoint key-only and token-only rows must not merge"
            );
            assert!(
                q.iter()
                    .any(|r| r.upload_token == tok_a && r.only_if_incomplete && r.key.is_empty()),
                "conditional token-only row must stay conditional and isolated"
            );
        }

        // Shared-credential bridge `(K, T)` coalesces all 3 rows identically in ALL 6 permutations,
        // while keeping `conflicting_key` separate!
        let rows = [
            key_only_uncond.clone(),
            tok_only_cond.clone(),
            both_cond.clone(),
        ];
        let perms = [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];
        for perm in perms {
            let mut q = Vec::new();
            for idx in perm {
                assert!(enqueue_pending_delete(
                    &mut q,
                    rows[idx].clone(),
                    0,
                    MAX_PENDING_ATTACHMENT_DELETES
                ));
            }
            assert!(enqueue_pending_delete(
                &mut q,
                conflicting_key.clone(),
                0,
                MAX_PENDING_ATTACHMENT_DELETES
            ));
            assert_eq!(q.len(), 2, "permutation {perm:?} must yield exactly 2 rows");
            let merged = q.iter().find(|r| r.key == key_a).expect("merged row");
            assert_eq!(merged.upload_token, tok_a);
            assert!(!merged.only_if_incomplete);
            assert_eq!(merged.expires, 2000);
        }

        // P3-4: Peer detachment deduplicates identically regardless of whether the peer-bound row
        // precedes or follows the pre-existing peerless row.
        let peer_bound = PendingAttachmentDelete {
            id: relay_id.clone(),
            key: key_a.clone(),
            peer: peer_a.as_bytes().to_vec(),
            conversation_gen: 1,
            history_index: Some(7),
            upload_token: Vec::new(),
            only_if_incomplete: false,
            expires: 3000,
        };
        let pre_peerless = PendingAttachmentDelete {
            id: relay_id.clone(),
            key: key_a.clone(),
            peer: Vec::new(),
            conversation_gen: 0,
            history_index: None,
            upload_token: tok_a.clone(),
            only_if_incomplete: true,
            expires: 2500,
        };
        let mut q1 = vec![peer_bound.clone(), pre_peerless.clone()];
        let mut q2 = vec![pre_peerless.clone(), peer_bound.clone()];
        detach_peer_pending_deletes(&mut q1, &peer_a);
        detach_peer_pending_deletes(&mut q2, &peer_a);
        assert_eq!(q1.len(), 1);
        assert_eq!(q1, q2);
        assert!(!q1[0].only_if_incomplete);
        assert_eq!(q1[0].key, key_a);
        assert_eq!(q1[0].upload_token, tok_a);
        assert_eq!(q1[0].expires, 3000);

        // P2-13: `Unsupported` retires only the exact row without emitting gone targets, and
        // `prune_expired_pending_deletes` removes elapsed rows while keeping `expires == 0` / future.
        let mut q_unsup = vec![q1[0].clone(), conflicting_key.clone()];
        let targets =
            apply_relay_delete_outcome(&mut q_unsup, &q1[0], RelayDeleteOutcome::Unsupported);
        assert!(targets.is_empty());
        assert_eq!(q_unsup, vec![conflicting_key.clone()]);

        let mut row_expired = conflicting_key.clone();
        row_expired.expires = 500;
        let mut row_unbounded = key_only_uncond.clone();
        row_unbounded.expires = 0;
        let mut row_future = tok_only_cond.clone();
        row_future.expires = 1500;
        let mut q_exp = vec![row_expired, row_unbounded, row_future];
        assert_eq!(prune_expired_pending_deletes(&mut q_exp, 1000), 1);
        assert_eq!(q_exp.len(), 2);
        assert!(q_exp.iter().all(|r| r.expires == 0 || r.expires > 1000));

        // DR-P3-1: Prepopulated noncanonical queue `[(-,T), (K,-), (K,T)]` coalesces ALL 3 rows
        // cleanly when inserting `(K,-)`, even when `queue.len() > limit` (soft-limit+2 boundary)!
        let mut noncanonical = vec![
            tok_only_cond.clone(),
            key_only_uncond.clone(),
            both_cond.clone(),
            conflicting_key.clone(),
        ];
        let canonical = enqueue_pending_delete_canonical(
            &mut noncanonical,
            key_only_uncond.clone(),
            0,
            2, // already above limit (4 > 2), yet merge shrinks to 2 and MUST succeed!
        )
        .expect("DR-P3-1: merging into existing rows above soft limit must succeed");
        assert_eq!(noncanonical.len(), 2);
        assert_eq!(canonical.key, key_a);
        assert_eq!(canonical.upload_token, tok_a);
        assert!(!canonical.only_if_incomplete);
        assert_eq!(canonical.expires, 2000);
        assert!(
            noncanonical.iter().any(|r| r == &canonical),
            "canonical merged row must be stored verbatim in queue"
        );
    }
}
