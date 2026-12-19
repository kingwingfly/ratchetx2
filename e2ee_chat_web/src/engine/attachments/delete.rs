//! Durable relay attachment deletion, explicit "Delete from server", chat-deletion cleanup,
//! and `gone` marking.
//!
//! All relay deletions funnel through ONE durable queue (`AppState.pending_attachment_deletes`)
//! drained strictly outside `Engine::inner` and `peer_flush_lock` (preserving Invariants A & B).

use super::copy_zeroizing_array;
use super::machine::{
    AttemptEvent, HARD_MAX_PENDING_ATTACHMENT_DELETES, MAX_PENDING_ATTACHMENT_DELETES, OutboxLink,
    RelayDeleteOutcome, SettledPeerTarget, apply_relay_delete_outcome, detach_peer_pending_deletes,
    enqueue_pending_delete, enqueue_pending_delete_canonical, prune_expired_pending_deletes,
    transition_attempt,
};
use crate::content::{AttachmentPointer, Kind};
use crate::engine::{Engine, Inner, VaultStore};
use crate::state::Delivery;
use crate::transport::Fetch;
use crate::util::{describe, monotonic_now_ms, sanitize_filename};
use crate::vault::{
    HistoryEntry, OutgoingRecord, PendingAttachmentDelete, UploadMutation, ZeroizingHistoryEntry,
};
use leptos::prelude::*;
use pq_identity::AccountId;
use session::ErrorKind;
use session::attachment::{self, Upload};
use std::collections::{HashMap, HashSet};
use zeroize::Zeroizing;

/// Verify that `entry` owns `relay_id` (and optionally matches `expected_key`) before an explicit
/// delete or upload retirement mutates `entry.delivery` / `entry.gone` (`P1-2`).
fn entry_owns_attachment(
    entry: &HistoryEntry,
    relay_id: &[u8; 16],
    expected_key: Option<&[u8; attachment::KEY_LENGTH]>,
) -> bool {
    let Some(Kind::Attachment(ptr)) = entry.content.as_ref().and_then(|c| c.kind.as_ref()) else {
        return false;
    };
    if ptr.id.as_slice() != relay_id.as_slice() {
        return false;
    }
    expected_key.is_none_or(|k| ptr.key.is_empty() || ptr.key.as_slice() == k.as_slice())
}

/// Zeroize all secrets inside a vector of pending history updates before discarding it (`P2-22`).
fn zeroize_history_updates(updates: &mut Vec<(AccountId, u64, HistoryEntry)>) {
    for (_, _, entry) in updates.drain(..) {
        let mut entry = entry;
        entry.zeroize_secrets();
    }
}

/// Move as many staged-in-RAM peerless delete rows as fit from
/// `inner.pending_unsaved_peerless_deletes` into `inner.state.pending_attachment_deletes` before a
/// vault save (`P2-12`). Returns `Some((saved_pending, saved_unsaved))` when at least one row was
/// promoted so the caller can roll both vectors back cleanly if `save()` fails.
pub(in crate::engine) fn promote_unsaved_peerless_deletes_locked<V: VaultStore>(
    inner: &mut Inner<V>,
) -> Option<(Vec<PendingAttachmentDelete>, Vec<PendingAttachmentDelete>)> {
    if inner.pending_unsaved_peerless_deletes.is_empty() {
        return None;
    }
    let saved_pending = inner.state.pending_attachment_deletes.clone();
    let saved_unsaved = inner.pending_unsaved_peerless_deletes.clone();
    let prune_now = inner.trusted_server_now_for_prune();
    let mut still_unsaved = Vec::new();
    let mut promoted_any = false;
    for row in std::mem::take(&mut inner.pending_unsaved_peerless_deletes) {
        if enqueue_pending_delete(
            &mut inner.state.pending_attachment_deletes,
            row.clone(),
            prune_now,
            HARD_MAX_PENDING_ATTACHMENT_DELETES,
        ) {
            promoted_any = true;
        } else {
            still_unsaved.push(row);
        }
    }
    inner.pending_unsaved_peerless_deletes = still_unsaved;
    if promoted_any {
        Some((saved_pending, saved_unsaved))
    } else {
        None
    }
}

/// Outcome of committing a non-transient relay delete response to local vault state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeleteSettleOutcome {
    Settled {
        removed_outbox: bool,
        unblocked_outbox: bool,
    },
    StorageFailed,
}

/// Execute ONE [`PendingAttachmentDelete`] row against the relay strictly outside `Engine::inner`.
///
/// Tries `upload_token` first (when present), falling back to `delete_token(key)` on permanent
/// `Protocol` refusal. Enforces `retry_after_until()` immediately before EACH relay RPC (including
/// credential fallback, `DR-P2-8`). Returns `(outcome, optional_error_message, optional_retry_after_ms)`.
pub(super) async fn execute_relay_delete(
    server: &str,
    row: &PendingAttachmentDelete,
    is_live: impl Fn() -> bool,
    retry_after_until: impl Fn() -> u64,
) -> (RelayDeleteOutcome, Option<String>, Option<u64>) {
    if !is_live() {
        return (
            RelayDeleteOutcome::TransientError,
            Some("locked".into()),
            None,
        );
    }
    let Ok(relay_id) = <[u8; 16]>::try_from(row.id.as_slice()) else {
        return (
            RelayDeleteOutcome::PermanentRefusal,
            Some("malformed attachment ID".into()),
            None,
        );
    };
    let rate_limit_err = |until_ms: u64,
                          now_ms: u64|
     -> (RelayDeleteOutcome, Option<String>, Option<u64>) {
        let wait_secs = until_ms.saturating_sub(now_ms).div_ceil(1000).max(1);
        (
            RelayDeleteOutcome::DeferredRateLimit,
            Some(format!(
                "the server asked to wait {wait_secs}s before deleting attachments; deletion is queued and will retry automatically"
            )),
            None,
        )
    };
    let client = Fetch::client_without_refused_hook(server);
    let mut last_protocol_err: Option<String> = None;

    // 1. Try `upload_token` first if present (valid for both incomplete & completed blobs).
    if let Some(token) = copy_zeroizing_array::<{ attachment::TOKEN_LENGTH }>(&row.upload_token) {
        if !is_live() {
            return (
                RelayDeleteOutcome::TransientError,
                Some("locked".into()),
                None,
            );
        }
        let now_ms = monotonic_now_ms();
        let until_ms = retry_after_until();
        if now_ms < until_ms {
            return rate_limit_err(until_ms, now_ms);
        }
        let upload = Upload::resume(relay_id, token, Zeroizing::new([0u8; 32]), 1);
        let res = if row.only_if_incomplete {
            upload.cancel_if_incomplete(&client).await
        } else {
            upload.cancel(&client).await.map(|()| true)
        };
        match res {
            Ok(true) => return (RelayDeleteOutcome::Deleted, None, None),
            Ok(false) => return (RelayDeleteOutcome::PreservedComplete, None, None),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return (RelayDeleteOutcome::Deleted, None, None);
            }
            Err(e) if e.is_server_refusal() && e.kind() == ErrorKind::Unimplemented => {
                return (
                    RelayDeleteOutcome::Unsupported,
                    Some("this server does not support deleting attachments".into()),
                    None,
                );
            }
            Err(e) if e.is_server_refusal() && e.kind() == ErrorKind::Protocol => {
                last_protocol_err = Some(describe(&e));
            }
            Err(e) => {
                return (
                    RelayDeleteOutcome::TransientError,
                    Some(describe(&e)),
                    e.retry_after_ms(),
                );
            }
        }
    }

    // 2. Try `delete_token(key)` if present.
    if let Some(key) = copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(&row.key) {
        if !is_live() {
            return (
                RelayDeleteOutcome::TransientError,
                Some("locked".into()),
                None,
            );
        }
        // DR-P2-8: Recheck server-imposed `Retry-After` right before credential fallback too.
        let now_ms = monotonic_now_ms();
        let until_ms = retry_after_until();
        if now_ms < until_ms {
            return rate_limit_err(until_ms, now_ms);
        }
        let res = if row.only_if_incomplete {
            attachment::delete_if_incomplete(&client, &relay_id, &key).await
        } else {
            attachment::delete(&client, &relay_id, &key)
                .await
                .map(|()| true)
        };
        match res {
            Ok(true) => return (RelayDeleteOutcome::Deleted, None, None),
            Ok(false) => return (RelayDeleteOutcome::PreservedComplete, None, None),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return (RelayDeleteOutcome::Deleted, None, None);
            }
            Err(e) if e.is_server_refusal() && e.kind() == ErrorKind::Unimplemented => {
                return (
                    RelayDeleteOutcome::Unsupported,
                    Some("this server does not support deleting attachments".into()),
                    None,
                );
            }
            Err(e) if e.is_server_refusal() && e.kind() == ErrorKind::Protocol => {
                last_protocol_err = Some(describe(&e));
            }
            Err(e) => {
                return (
                    RelayDeleteOutcome::TransientError,
                    Some(describe(&e)),
                    e.retry_after_ms(),
                );
            }
        }
    }

    (
        RelayDeleteOutcome::PermanentRefusal,
        Some(last_protocol_err.unwrap_or_else(|| "missing delete credentials".into())),
        None,
    )
}

impl<V: VaultStore> Engine<V> {
    /// Test convenience wrapper around [`Self::delete_attachment_for_gen`] without generation check.
    #[cfg(all(test, not(target_arch = "wasm32")))]
    #[allow(dead_code)]
    pub async fn delete_attachment(
        &self,
        peer: AccountId,
        index: u64,
        pointer: &AttachmentPointer,
    ) -> Result<(), String> {
        self.delete_attachment_for_gen(peer, index, 0, pointer)
            .await
    }

    /// Conversation-generation-bound variant of [`Self::delete_attachment`] used by the Files UI
    /// so a delayed Delete click never binds to a recreated conversation with the same peer.
    pub async fn delete_attachment_for_gen(
        &self,
        peer: AccountId,
        index: u64,
        expected_gen: u64,
        pointer: &AttachmentPointer,
    ) -> Result<(), String> {
        let vgen = self.vault_gen();
        let safe_name = sanitize_filename(&pointer.name);
        let not_there = || format!("{safe_name} is not on the server");
        let relay_id: [u8; 16] = pointer.id.as_slice().try_into().map_err(|_| not_there())?;
        let key = copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(&pointer.key)
            .ok_or_else(not_there)?;

        if !self.uploads.try_begin_delete(relay_id) {
            return Err("already deleting this attachment; please retry.".into());
        }
        let _del_guard = scopeguard::guard(relay_id, |id| {
            self.uploads.end_delete(&id);
        });

        let stage_res: Result<(String, PendingAttachmentDelete, bool), String> = {
            // Serialize with any in-flight `PushV2` / `SendInitialV2` for `peer` (Rank 1 -> Rank 5),
            // dropping `_peer_guard` strictly before `execute_relay_delete` and `drain_pending_deletes`.
            let peer_lock = self.queue.peer_flush_lock(&peer);
            let _peer_guard = peer_lock.lock().await;
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                Err("locked".into())
            } else if let Some(inner) = guard.as_mut() {
                let server = inner.server.clone();
                let prune_now = inner.trusted_server_now_for_prune();
                let Some(conv_gen) = inner
                    .contacts
                    .iter()
                    .find(|c| c.peer == peer)
                    .map(|c| c.state.conversation_gen)
                else {
                    drop(guard);
                    drop(_peer_guard);
                    drop(_del_guard);
                    if self.is_live(vgen) && self.uploads.delete_drain_dirty() {
                        self.kick_pending_deletes(true).await;
                    }
                    return Err("no such chat".into());
                };
                if expected_gen != 0 && conv_gen != expected_gen {
                    drop(guard);
                    drop(_peer_guard);
                    drop(_del_guard);
                    if self.is_live(vgen) && self.uploads.delete_drain_dirty() {
                        self.kick_pending_deletes(true).await;
                    }
                    return Err("chat changed".into());
                }

                // If an active local `PendingUpload` exists for this `(peer, conv_gen, relay_id)` AND
                // either its key matches `pointer.key` (preventing a bogus-key peer pointer from
                // hijacking our secret `upload_token`) or its record is corrupt at the exact same
                // `history_index`, retire it atomically alongside staging the durable delete row.
                let matching_attempt = inner
                    .vault
                    .tracked_upload_checkpoints(Some(&peer))
                    .into_iter()
                    .find(|cp| {
                        cp.is_uploading()
                            && cp.conversation_gen == conv_gen
                            && cp.relay_id.as_slice() == relay_id.as_slice()
                    });
                let mut upload_token = Zeroizing::new(Vec::new());
                let mut upload_mutation = UploadMutation::None;
                let mut cancelled_attempt_id: Option<[u8; 16]> = None;
                let mut history_updates: Vec<(AccountId, u64, HistoryEntry)> = Vec::new();
                let mut outbox_updates: Vec<(AccountId, u64, Option<OutgoingRecord>)> = Vec::new();
                let mut removed_outbox_indices: Vec<u64> = Vec::new();
                let saved_outbox = inner.contact(&peer).map(|c| c.state.outbox.clone());
                let saved_deleted = inner
                    .contact(&peer)
                    .map(|c| c.state.deleted_attachments.clone());
                let saved_pending = inner.state.pending_attachment_deletes.clone();
                let mut pre_err: Option<String> = None;

                if let Some(cp) = matching_attempt
                    && let Ok(attempt_id) = <[u8; 16]>::try_from(cp.attempt_id.as_slice())
                {
                    let matches_upload = match inner.vault.upload(&peer, &attempt_id).await {
                        Ok(Some(pending)) => {
                            if pending.key.as_slice() == key.as_slice() {
                                upload_token = Zeroizing::new(pending.token.clone());
                                true
                            } else {
                                false
                            }
                        }
                        Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {
                            cp.history_index == index
                        }
                        Err(e) => {
                            pre_err = Some(describe(&e));
                            false
                        }
                    };
                    if pre_err.is_none() && matches_upload {
                        upload_mutation = UploadMutation::Delete { peer, attempt_id };
                        cancelled_attempt_id = Some(attempt_id);
                        let relayed_in_flight = inner
                            .in_flight_push
                            .get(&peer)
                            .is_some_and(|f| f.history_index == cp.history_index && f.relayed);
                        let outbox_pos = if relayed_in_flight {
                            None
                        } else {
                            inner.contact(&peer).and_then(|contact| {
                                contact.state.outbox.iter().position(|o| {
                                    o.history_index == cp.history_index
                                        && !o.dispatched
                                        && !o.non_attachment
                                        && o.attachment_id.as_slice() == relay_id.as_slice()
                                        && (o.upload_attempt_id.is_empty()
                                            || o.upload_attempt_id.as_slice()
                                                == attempt_id.as_slice())
                                })
                            })
                        };
                        if let Some(pos) = outbox_pos {
                            match inner.vault.entry(&peer, cp.history_index).await {
                                Ok(entry_opt) => {
                                    let (removed, has_remaining_at_idx) = {
                                        let contact = inner.contact(&peer).unwrap();
                                        let removed = contact.state.outbox.remove(pos);
                                        let has_remaining = contact
                                            .state
                                            .outbox
                                            .iter()
                                            .any(|o| o.history_index == removed.history_index);
                                        (removed, has_remaining)
                                    };
                                    removed_outbox_indices.push(removed.history_index);
                                    // P2-9: Preserve `OutgoingRecord` if a surviving sibling row
                                    // still occupies `removed.history_index`.
                                    if !has_remaining_at_idx {
                                        outbox_updates.push((peer, removed.history_index, None));
                                    }
                                    // P1-2 & P2-22: Guard read entry and mutate history ONLY when
                                    // the entry actually owns this attachment pointer.
                                    if let Some(entry) = entry_opt {
                                        let mut entry_guard = ZeroizingHistoryEntry::new(entry);
                                        if entry_guard.as_ref().is_some_and(|e| {
                                            entry_owns_attachment(e, &relay_id, Some(&key))
                                        }) {
                                            let mut owned_entry = entry_guard.take().unwrap();
                                            // DR-P2-2: Only update delivery status for the retired
                                            // local undispatched upload during staging; defer
                                            // `entry.gone = true` until relay deletion or absence
                                            // is actually confirmed in `settle_deleted_targets_locked`.
                                            if owned_entry.delivery() == Delivery::Pending {
                                                if removed.previously_announced {
                                                    owned_entry.set_delivery(Delivery::Sent);
                                                    if owned_entry.place == 0
                                                        && removed.prior_place > 0
                                                    {
                                                        owned_entry.place = removed.prior_place;
                                                    }
                                                } else {
                                                    owned_entry.set_delivery(Delivery::Failed);
                                                }
                                                history_updates.push((
                                                    peer,
                                                    removed.history_index,
                                                    owned_entry,
                                                ));
                                            }
                                        }
                                    }
                                }
                                Err(crate::vault::Error::Corrupt(_)) => {
                                    let (removed, has_remaining_at_idx) = {
                                        let contact = inner.contact(&peer).unwrap();
                                        let removed = contact.state.outbox.remove(pos);
                                        let has_remaining = contact
                                            .state
                                            .outbox
                                            .iter()
                                            .any(|o| o.history_index == removed.history_index);
                                        (removed, has_remaining)
                                    };
                                    removed_outbox_indices.push(removed.history_index);
                                    if !has_remaining_at_idx {
                                        outbox_updates.push((peer, removed.history_index, None));
                                    }
                                }
                                Err(e) => pre_err = Some(describe(&e)),
                            }
                        }
                    }
                }

                if let Some(err) = pre_err {
                    zeroize_history_updates(&mut history_updates);
                    Err(err)
                } else {
                    let row = PendingAttachmentDelete {
                        id: relay_id.to_vec(),
                        key: key.to_vec(),
                        peer: peer.as_bytes().to_vec(),
                        conversation_gen: conv_gen,
                        history_index: Some(index),
                        upload_token: std::mem::take(&mut *upload_token),
                        only_if_incomplete: false,
                        expires: pointer.expires,
                    };
                    // DR-P3-2: Capture the canonical post-merge row stored in the queue so
                    // execution and exact-row refusal retirement operate on the exact queued row.
                    let Some(canonical_row) = enqueue_pending_delete_canonical(
                        &mut inner.state.pending_attachment_deletes,
                        row,
                        prune_now,
                        MAX_PENDING_ATTACHMENT_DELETES,
                    ) else {
                        zeroize_history_updates(&mut history_updates);
                        if let Some(saved) = saved_outbox
                            && let Some(c) = inner.contact(&peer)
                        {
                            c.state.outbox = saved;
                        }
                        if let Some(saved) = saved_deleted
                            && let Some(c) = inner.contact(&peer)
                        {
                            c.state.deleted_attachments = saved;
                        }
                        inner.state.pending_attachment_deletes = saved_pending;
                        return Err(
                            "too many pending attachment deletions; reconnect to sync and retry."
                                .into(),
                        );
                    };
                    let commit_res = inner
                        .commit_upload_tx(upload_mutation, &history_updates, &outbox_updates)
                        .await;
                    if let Err(e) = commit_res {
                        zeroize_history_updates(&mut history_updates);
                        if let Some(saved) = saved_outbox
                            && let Some(c) = inner.contact(&peer)
                        {
                            c.state.outbox = saved;
                        }
                        if let Some(saved) = saved_deleted
                            && let Some(c) = inner.contact(&peer)
                        {
                            c.state.deleted_attachments = saved;
                        }
                        inner.state.pending_attachment_deletes = saved_pending;
                        Err(describe(&e))
                    } else if !self.is_live(vgen) {
                        zeroize_history_updates(&mut history_updates);
                        Err("locked".into())
                    } else {
                        if let Some(attempt_id) = cancelled_attempt_id {
                            self.uploads.abort_attempt(&attempt_id);
                            self.uploads.clear_pending_termination(&attempt_id);
                            self.uploads.remove_upload_file(&attempt_id);
                            self.uploads.clear_paused_for_sign_in(&attempt_id);
                            self.reconcile_waiting_sign_in_latch(inner);
                            self.remove_upload_view(&attempt_id);
                            self.uploads
                                .remove_preview_files_for_relay_id(&peer, &relay_id);
                            self.media.remove_attachment_chunks(&peer, &relay_id);
                        }
                        for removed_idx in &removed_outbox_indices {
                            self.on_outbox_index_settled(inner, &peer, *removed_idx);
                        }
                        if !history_updates.is_empty() {
                            let ui_changes: Vec<(u64, HistoryEntry)> = history_updates
                                .drain(..)
                                .map(|(_, idx, e)| (idx, e))
                                .collect();
                            self.show_changes(inner, &peer, &ui_changes);
                            for (_, mut entry) in ui_changes {
                                entry.zeroize_secrets();
                            }
                            self.ui.files_revision.update(|v| {
                                *v = v.wrapping_add(1);
                            });
                        }
                        Ok((server, canonical_row, !removed_outbox_indices.is_empty()))
                    }
                }
            } else {
                Err("locked".into())
            }
        };

        let (server, staged_row, staged_removed_outbox) = match stage_res {
            Ok(v) => v,
            Err(e) => {
                drop(_del_guard);
                if self.is_live(vgen) && self.uploads.delete_drain_dirty() {
                    self.kick_pending_deletes(true).await;
                }
                return Err(e);
            }
        };

        // P2-4 & DR-P2-8: `execute_relay_delete` enforces `delete_drain_retry_after_until_ms()`
        // immediately before EVERY relay RPC (including credential fallback).
        let (outcome, err_msg, retry_after_ms) = execute_relay_delete(
            &server,
            &staged_row,
            || self.is_live(vgen),
            || self.uploads.delete_drain_retry_after_until_ms(),
        )
        .await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        if outcome == RelayDeleteOutcome::DeferredRateLimit {
            self.uploads.mark_delete_drain_dirty();
            drop(_del_guard);
            if staged_removed_outbox && self.is_live(vgen) {
                self.queue.clear_peer_sign_in_wait(&peer);
                #[cfg(target_arch = "wasm32")]
                self.schedule_peer_flush(vgen, peer);
                #[cfg(not(target_arch = "wasm32"))]
                {
                    let _ = self.flush_background(&peer).await;
                }
            }
            if self.is_live(vgen) {
                self.wake();
            }
            return Err(err_msg.unwrap_or_else(|| {
                "the server asked to wait before deleting attachments; deletion is queued and will retry automatically"
                    .into()
            }));
        }
        if outcome == RelayDeleteOutcome::TransientError {
            self.uploads
                .record_delete_drain_transient_failure(retry_after_ms);
        }
        let settle_outcome = self
            .apply_delete_outcome_locked(vgen, &staged_row, outcome)
            .await;
        let settled_removed_outbox = matches!(
            settle_outcome,
            DeleteSettleOutcome::Settled {
                removed_outbox: true,
                ..
            }
        );
        drop(_del_guard);

        if self.is_live(vgen) && self.uploads.delete_drain_dirty() {
            self.kick_pending_deletes(true).await;
        }
        if (staged_removed_outbox || settled_removed_outbox) && self.is_live(vgen) {
            self.queue.clear_peer_sign_in_wait(&peer);
            #[cfg(target_arch = "wasm32")]
            self.schedule_peer_flush(vgen, peer);
            #[cfg(not(target_arch = "wasm32"))]
            {
                let _ = self.flush_background(&peer).await;
            }
        }

        // P2-14: Separate remote disposition from local persistence failure so the UI never
        // reports full settlement when local history/state commit failed (durable row stays queued
        // for automatic reconciliation).
        match outcome {
            RelayDeleteOutcome::Deleted | RelayDeleteOutcome::PreservedComplete => {
                match settle_outcome {
                    DeleteSettleOutcome::Settled { .. } => Ok(()),
                    DeleteSettleOutcome::StorageFailed => {
                        if self.is_live(vgen) {
                            self.uploads.mark_delete_drain_dirty();
                            self.wake();
                        }
                        Err(
                            "deleted from the server, but local history could not be updated yet; \
                             it will finish syncing automatically"
                                .into(),
                        )
                    }
                }
            }
            RelayDeleteOutcome::Unsupported => Err(err_msg
                .unwrap_or_else(|| "this server does not support deleting attachments".into())),
            RelayDeleteOutcome::PermanentRefusal
            | RelayDeleteOutcome::TransientError
            | RelayDeleteOutcome::DeferredRateLimit => {
                Err(err_msg.unwrap_or_else(|| "could not delete attachment from server".into()))
            }
        }
    }

    /// Trigger the single-flight delete drainer.
    ///
    /// On `wasm32`, spawns a single detached background task (with exponential backoff on
    /// transient failures unless `immediate == true`) so stalled `DeleteAttachment` RPCs never
    /// delay mailbox polling or unrelated peer flushes in `Engine::sync()`. On native hosts,
    /// drains inline under the same single-flight and backoff guards.
    pub(in crate::engine) async fn kick_pending_deletes(&self, immediate: bool) {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return;
        }
        if immediate {
            self.uploads.reset_delete_drain_backoff();
            self.uploads.bump_delete_drain_kick_epoch();
            self.uploads.mark_delete_drain_dirty();
        }
        let now_ms = crate::util::monotonic_now_ms();
        // Never bypass a server-imposed `Retry-After` deadline (even on immediate or dirty kicks);
        // keep the drain dirty so periodic `sync()` retries as soon as the deadline passes.
        if now_ms < self.uploads.delete_drain_retry_after_until_ms() {
            self.uploads.mark_delete_drain_dirty();
            return;
        }
        if !immediate
            && !self.uploads.delete_drain_dirty()
            && now_ms < self.uploads.delete_drain_backoff_until_ms()
        {
            return;
        }
        if !self.uploads.try_begin_delete_drain() {
            return;
        }
        #[cfg(target_arch = "wasm32")]
        {
            let Some(engine) = self.handle.upgrade() else {
                self.uploads.end_delete_drain();
                return;
            };
            leptos::task::spawn_local(async move {
                let _guard = scopeguard::guard((), |()| {
                    engine.uploads.end_delete_drain();
                });
                engine.drain_pending_deletes().await;
            });
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _guard = scopeguard::guard((), |()| {
                self.uploads.end_delete_drain();
            });
            self.drain_pending_deletes().await;
        }
    }

    /// Single unified durable relay-delete drainer invoked by `kick_pending_deletes` and tests.
    /// Runs strictly outside `Engine::inner` and `peer_flush_lock`.
    pub(in crate::engine) async fn drain_pending_deletes(&self) {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return;
        }
        let mut transient_tried: HashSet<PendingAttachmentDelete> = HashSet::new();
        let mut any_progress = false;
        let mut any_transient = false;
        let mut max_retry_after_ms: Option<u64> = None;
        let mut logged_unsupported = false;
        loop {
            let start_epoch = self.uploads.delete_drain_kick_epoch();
            self.uploads.clear_delete_drain_dirty();
            let (server, mut rows, has_unsaved_peerless) = {
                let mut guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    return;
                }
                let Some(inner) = guard.as_mut() else {
                    return;
                };
                // P2-13 & DR-P2-3: Prune elapsed expiries during normal drain maintenance ONLY
                // when we have a recent, drift-bounded server HTTP `Date` observation.
                let trusted_server_now = inner.trusted_server_now_for_prune();
                if !inner.state.pending_attachment_deletes.is_empty() && trusted_server_now > 0 {
                    let saved = inner.state.pending_attachment_deletes.clone();
                    let pruned = prune_expired_pending_deletes(
                        &mut inner.state.pending_attachment_deletes,
                        trusted_server_now,
                    );
                    if pruned > 0 {
                        if inner.save(&[]).await.is_ok() {
                            any_progress = true;
                        } else {
                            inner.state.pending_attachment_deletes = saved;
                        }
                        if !self.is_live(vgen) {
                            return;
                        }
                    }
                }
                if inner.state.pending_attachment_deletes.is_empty() {
                    self.uploads.reset_delete_drain_backoff();
                    // DR-P2-4: Only wake sync for unsaved peerless deletes when promotion backoff
                    // has elapsed so repeated storage failures never tight-loop `sync()`.
                    if !inner.pending_unsaved_peerless_deletes.is_empty()
                        && monotonic_now_ms() >= self.uploads.peerless_promote_backoff_until_ms()
                    {
                        self.wake();
                    }
                    return;
                }
                (
                    inner.server.clone(),
                    inner.state.pending_attachment_deletes.clone(),
                    !inner.pending_unsaved_peerless_deletes.is_empty(),
                )
            };

            // Run unconditional deletes BEFORE conditional deletes so unconditional dominates.
            rows.sort_by_key(|r| r.only_if_incomplete);

            // P3-14: Track relay IDs settled during this pass to skip dominated rows in O(1)
            // without locking `Engine::inner` or re-scanning the queue.
            let mut settled_deleted_ids: HashSet<[u8; 16]> = HashSet::new();
            let mut preserved_complete_ids: HashSet<[u8; 16]> = HashSet::new();
            let mut ran_any = false;
            for row in rows {
                if !self.is_live(vgen) {
                    return;
                }
                if transient_tried.contains(&row) {
                    continue;
                }
                let Ok(relay_id) = <[u8; 16]>::try_from(row.id.as_slice()) else {
                    match self
                        .apply_delete_outcome_locked(
                            vgen,
                            &row,
                            RelayDeleteOutcome::PermanentRefusal,
                        )
                        .await
                    {
                        DeleteSettleOutcome::Settled {
                            removed_outbox,
                            unblocked_outbox,
                        } => {
                            any_progress = true;
                            if (removed_outbox || unblocked_outbox) && self.is_live(vgen) {
                                self.wake();
                            }
                        }
                        DeleteSettleOutcome::StorageFailed => {
                            any_transient = true;
                            transient_tried.insert(row);
                        }
                    }
                    continue;
                };
                if settled_deleted_ids.contains(&relay_id)
                    || (row.only_if_incomplete && preserved_complete_ids.contains(&relay_id))
                {
                    continue;
                }
                // Skip if another concurrent path already settled this exact row.
                let still_present = {
                    let guard = self.lock_inner().await;
                    if !self.is_live(vgen) {
                        return;
                    }
                    guard
                        .as_ref()
                        .is_some_and(|inner| inner.state.pending_attachment_deletes.contains(&row))
                };
                if !still_present {
                    continue;
                }
                // P2-4 & DR-P2-8: Check server-imposed `Retry-After` AFTER `lock_inner()` and
                // again inside `execute_relay_delete` immediately before each RPC (including
                // credential fallback).
                if monotonic_now_ms() < self.uploads.delete_drain_retry_after_until_ms() {
                    self.uploads.mark_delete_drain_dirty();
                    break;
                }
                if !self.uploads.try_begin_delete(relay_id) {
                    self.uploads.mark_delete_drain_dirty();
                    continue;
                }
                let _del_guard = scopeguard::guard(relay_id, |id| {
                    self.uploads.end_delete(&id);
                });
                let (outcome, err_msg, retry_after_ms) = execute_relay_delete(
                    &server,
                    &row,
                    || self.is_live(vgen),
                    || self.uploads.delete_drain_retry_after_until_ms(),
                )
                .await;
                if !self.is_live(vgen) {
                    return;
                }
                if outcome == RelayDeleteOutcome::DeferredRateLimit {
                    self.uploads.mark_delete_drain_dirty();
                    break;
                }
                ran_any = true;
                if outcome == RelayDeleteOutcome::TransientError {
                    any_transient = true;
                    if let Some(ms) = retry_after_ms {
                        max_retry_after_ms = Some(max_retry_after_ms.map_or(ms, |cur| cur.max(ms)));
                        self.uploads.record_delete_drain_retry_after(ms);
                    }
                    transient_tried.insert(row);
                    if retry_after_ms.is_some_and(|ms| ms > 0) {
                        // Server explicitly rate-limited deletes on this relay: pause the rest of
                        // this pass and keep the drain dirty for retry after `Retry-After`.
                        self.uploads.mark_delete_drain_dirty();
                        break;
                    }
                } else {
                    if outcome == RelayDeleteOutcome::Unsupported && !logged_unsupported {
                        logged_unsupported = true;
                        self.ui.log(err_msg.unwrap_or_else(|| {
                            "relay reported attachment deletion is unsupported; retiring queued delete"
                                .into()
                        }));
                    }
                    match self.apply_delete_outcome_locked(vgen, &row, outcome).await {
                        DeleteSettleOutcome::Settled {
                            removed_outbox,
                            unblocked_outbox,
                        } => {
                            any_progress = true;
                            match outcome {
                                RelayDeleteOutcome::Deleted => {
                                    settled_deleted_ids.insert(relay_id);
                                }
                                RelayDeleteOutcome::PreservedComplete => {
                                    preserved_complete_ids.insert(relay_id);
                                }
                                _ => {}
                            }
                            if (removed_outbox || unblocked_outbox) && self.is_live(vgen) {
                                self.wake();
                            }
                        }
                        DeleteSettleOutcome::StorageFailed => {
                            any_transient = true;
                            transient_tried.insert(row);
                        }
                    }
                }
            }
            if any_progress
                && has_unsaved_peerless
                && self.is_live(vgen)
                && monotonic_now_ms() >= self.uploads.peerless_promote_backoff_until_ms()
            {
                let has_capacity = {
                    let guard = self.lock_inner().await;
                    guard.as_ref().is_some_and(|inner| {
                        inner.state.pending_attachment_deletes.len()
                            < HARD_MAX_PENDING_ATTACHMENT_DELETES
                    })
                };
                if has_capacity {
                    // Freed queue slots can now admit overflow peerless delete rows in `sync()`.
                    self.wake();
                }
            }
            let externally_kicked = self.uploads.delete_drain_kick_epoch() != start_epoch;
            if !self.is_live(vgen)
                || monotonic_now_ms() < self.uploads.delete_drain_retry_after_until_ms()
                || (!externally_kicked && (!ran_any || !self.uploads.delete_drain_dirty()))
            {
                break;
            }
        }
        if self.is_live(vgen) {
            if any_progress {
                self.uploads.reset_delete_drain_backoff();
            }
            if any_transient {
                if any_progress {
                    // Mixed batch: keep any server-imposed `Retry-After` floor from the failed
                    // rows even though local exponential backoff was reset by successful siblings.
                    if let Some(ms) = max_retry_after_ms {
                        self.uploads.record_delete_drain_retry_after(ms);
                    }
                } else {
                    self.uploads
                        .record_delete_drain_transient_failure(max_retry_after_ms);
                }
            }
        }
    }

    /// Re-acquire `Engine::inner` after `execute_relay_delete`, reduce `pending_attachment_deletes`,
    /// mark any live-peer `HistoryEntry.gone = true` + `deleted_attachments`, and commit atomically.
    async fn apply_delete_outcome_locked(
        &self,
        vgen: u64,
        executed_row: &PendingAttachmentDelete,
        outcome: RelayDeleteOutcome,
    ) -> DeleteSettleOutcome {
        if matches!(
            outcome,
            RelayDeleteOutcome::TransientError | RelayDeleteOutcome::DeferredRateLimit
        ) {
            return DeleteSettleOutcome::StorageFailed;
        }
        if outcome == RelayDeleteOutcome::Deleted
            && self.warm_history_attachment_ids_index(vgen).await.is_err()
        {
            return DeleteSettleOutcome::StorageFailed;
        }
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return DeleteSettleOutcome::StorageFailed;
        }
        let Some(inner) = guard.as_mut() else {
            return DeleteSettleOutcome::StorageFailed;
        };
        let saved_pending = inner.state.pending_attachment_deletes.clone();
        let targets = apply_relay_delete_outcome(
            &mut inner.state.pending_attachment_deletes,
            executed_row,
            outcome,
        );
        if inner.state.pending_attachment_deletes == saved_pending && targets.is_empty() {
            return DeleteSettleOutcome::Settled {
                removed_outbox: false,
                unblocked_outbox: false,
            };
        }

        if outcome != RelayDeleteOutcome::Deleted {
            if inner.save_state().await.is_err() {
                inner.state.pending_attachment_deletes = saved_pending;
                return DeleteSettleOutcome::StorageFailed;
            }
            let unblocked_outbox = inner.contacts.iter().any(|c| {
                c.state
                    .outbox
                    .iter()
                    .any(|o| !o.dispatched && o.attachment_id == executed_row.id)
            });
            return DeleteSettleOutcome::Settled {
                removed_outbox: false,
                unblocked_outbox,
            };
        }

        let Ok(relay_id) = <[u8; 16]>::try_from(executed_row.id.as_slice()) else {
            if inner.save_state().await.is_err() {
                inner.state.pending_attachment_deletes = saved_pending;
                return DeleteSettleOutcome::StorageFailed;
            }
            return DeleteSettleOutcome::Settled {
                removed_outbox: false,
                unblocked_outbox: false,
            };
        };

        self.settle_deleted_targets_locked(
            vgen,
            inner,
            relay_id,
            executed_row.expires,
            &targets,
            saved_pending,
        )
        .await
    }

    async fn settle_deleted_targets_locked(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        relay_id: [u8; 16],
        row_expires: u64,
        targets: &[SettledPeerTarget],
        saved_pending: Vec<PendingAttachmentDelete>,
    ) -> DeleteSettleOutcome {
        let mut saved_contacts_deleted: HashMap<AccountId, Vec<crate::vault::DeletedAttachment>> =
            HashMap::new();
        let mut saved_contacts_outbox: HashMap<AccountId, Vec<crate::vault::Outgoing>> =
            HashMap::new();
        let mut history_updates: Vec<(AccountId, u64, HistoryEntry)> = Vec::new();
        let mut outbox_updates: Vec<(AccountId, u64, Option<OutgoingRecord>)> = Vec::new();
        let mut removed_outbox_meta: HashMap<(AccountId, u64), (bool, u64)> = HashMap::new();
        let mut removed_outbox_pairs: Vec<(AccountId, u64)> = Vec::new();
        let mut ui_gone_pairs: HashSet<(AccountId, u64)> = HashSet::new();
        let mut affected_live_peers: HashSet<AccountId> = HashSet::new();
        let server_now = inner.client.clock().now();
        let mut combined_expires = row_expires;

        for target in targets {
            combined_expires =
                crate::engine::contact::combine_expiry(combined_expires, target.expires);
            let relayed_in_flight = target.history_index.is_some_and(|idx| {
                inner
                    .in_flight_push
                    .get(&target.peer)
                    .is_some_and(|f| f.history_index == idx && f.relayed)
            });
            let Some(contact) = inner.contacts.iter_mut().find(|c| {
                c.peer == target.peer && c.state.conversation_gen == target.conversation_gen
            }) else {
                continue;
            };
            affected_live_peers.insert(target.peer);
            saved_contacts_deleted
                .entry(target.peer)
                .or_insert_with(|| contact.state.deleted_attachments.clone());
            saved_contacts_outbox
                .entry(target.peer)
                .or_insert_with(|| contact.state.outbox.clone());
            contact.record_deleted_attachment(&relay_id, target.expires, server_now);
            if let Some(idx) = target.history_index
                && !relayed_in_flight
                && let Some(pos) = contact.state.outbox.iter().position(|o| {
                    o.history_index == idx
                        && !o.dispatched
                        && !o.non_attachment
                        && o.attachment_id.as_slice() == relay_id.as_slice()
                })
            {
                let removed = contact.state.outbox.remove(pos);
                let has_remaining = contact.state.outbox.iter().any(|o| o.history_index == idx);
                if !has_remaining {
                    outbox_updates.push((target.peer, idx, None));
                }
                removed_outbox_pairs.push((target.peer, idx));
                removed_outbox_meta.insert(
                    (target.peer, idx),
                    (removed.previously_announced, removed.prior_place),
                );
                // DR-P2-9: Do NOT insert into `ui_gone_pairs` here before verifying history
                // ownership; a different attachment sharing `idx` must not appear deleted!
            }
        }

        // Reconcile any sibling live or isolated chat whose outbox, upload checkpoint, or
        // persisted history references this confirmed-deleted `relay_id`, so another chat cannot
        // later dispatch, resume, or unread-resend the dead blob, and open Files dialogs refresh.
        let history_ref_entries = match inner.ensure_history_attachment_ids_index().await {
            Ok(index) => index.entries_with_id(&relay_id),
            Err(_) => {
                inner.state.pending_attachment_deletes = saved_pending;
                for (p, del) in saved_contacts_deleted {
                    if let Some(c) = inner.contact(&p) {
                        c.state.deleted_attachments = del;
                    }
                }
                for (p, ob) in saved_contacts_outbox {
                    if let Some(c) = inner.contact(&p) {
                        c.state.outbox = ob;
                    }
                }
                return DeleteSettleOutcome::StorageFailed;
            }
        };
        let history_ref_peers: HashSet<AccountId> =
            history_ref_entries.iter().map(|(p, _)| *p).collect();
        let matching_cp_peers: HashSet<(AccountId, u64)> = inner
            .vault
            .tracked_upload_checkpoints(None)
            .into_iter()
            .filter_map(|cp| {
                (cp.relay_id.as_slice() == relay_id.as_slice())
                    .then(|| AccountId::from_slice(cp.peer.as_slice()).ok())
                    .flatten()
                    .map(|p| (p, cp.conversation_gen))
            })
            .collect();
        let mut sibling_checkpoint_matched = false;
        for contact in &mut inner.contacts {
            let has_cp =
                matching_cp_peers.contains(&(contact.peer, contact.state.conversation_gen));
            let has_outbox_ref =
                contact.state.outbox.iter().any(|o| {
                    !o.non_attachment && o.attachment_id.as_slice() == relay_id.as_slice()
                });
            let has_history_ref = history_ref_peers.contains(&contact.peer);
            if has_cp {
                sibling_checkpoint_matched = true;
            }
            if has_outbox_ref || has_cp || has_history_ref {
                affected_live_peers.insert(contact.peer);
                saved_contacts_deleted
                    .entry(contact.peer)
                    .or_insert_with(|| contact.state.deleted_attachments.clone());
                saved_contacts_outbox
                    .entry(contact.peer)
                    .or_insert_with(|| contact.state.outbox.clone());
                let mut sibling_exp = if has_history_ref && !has_outbox_ref {
                    // Preserve an unbounded tombstone when matched via history alone so a shorter
                    // expiry from another chat's delete row cannot prematurely expire it.
                    0
                } else {
                    combined_expires
                };
                for o in &contact.state.outbox {
                    if !o.non_attachment && o.attachment_id.as_slice() == relay_id.as_slice() {
                        sibling_exp = crate::engine::contact::combine_expiry(
                            sibling_exp,
                            o.attachment_expires.unwrap_or(0),
                        );
                    }
                }
                contact.record_deleted_attachment(&relay_id, sibling_exp, server_now);
            }
        }

        // P3-14: Collect all live `(peer, history_index)` targets via O(1) set deduplication.
        let live_peer_gens: HashMap<AccountId, u64> = inner
            .contacts
            .iter()
            .map(|c| (c.peer, c.state.conversation_gen))
            .collect();
        let mut history_targets_set: HashSet<(AccountId, u64)> = HashSet::new();
        let mut history_targets: Vec<(AccountId, u64)> = Vec::new();
        for target in targets {
            let Some(idx) = target.history_index else {
                continue;
            };
            if live_peer_gens.get(&target.peer) == Some(&target.conversation_gen)
                && history_targets_set.insert((target.peer, idx))
            {
                history_targets.push((target.peer, idx));
            }
        }
        for (peer, indices) in &history_ref_entries {
            if !live_peer_gens.contains_key(peer) {
                continue;
            }
            for &idx in indices {
                if history_targets_set.insert((*peer, idx)) {
                    history_targets.push((*peer, idx));
                }
            }
        }

        // Read & mark matching HistoryEntries `gone = true` (guarding reads with
        // `ZeroizingHistoryEntry` and verifying `entry_owns_attachment` before updating).
        for (target_peer, idx) in history_targets {
            match inner.vault.entry(&target_peer, idx).await {
                Ok(Some(entry)) => {
                    let mut entry_guard = ZeroizingHistoryEntry::new(entry);
                    let id_matches = entry_guard
                        .as_ref()
                        .is_some_and(|e| entry_owns_attachment(e, &relay_id, None));
                    if id_matches {
                        ui_gone_pairs.insert((target_peer, idx));
                        let removed_meta = removed_outbox_meta.get(&(target_peer, idx)).copied();
                        let entry_ref = entry_guard.as_mut().unwrap();
                        let mut changed = false;
                        if !entry_ref.gone {
                            entry_ref.gone = true;
                            changed = true;
                        }
                        if let Some((was_previously_announced, prior_place)) = removed_meta
                            && entry_ref.delivery() == Delivery::Pending
                        {
                            if was_previously_announced {
                                entry_ref.set_delivery(Delivery::Sent);
                                if entry_ref.place == 0 && prior_place > 0 {
                                    entry_ref.place = prior_place;
                                }
                            } else {
                                entry_ref.set_delivery(Delivery::Failed);
                            }
                            changed = true;
                        }
                        if changed {
                            history_updates.push((target_peer, idx, entry_guard.take().unwrap()));
                        }
                    }
                }
                Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {}
                Err(_) => {
                    zeroize_history_updates(&mut history_updates);
                    inner.state.pending_attachment_deletes = saved_pending;
                    for (p, del) in saved_contacts_deleted {
                        if let Some(c) = inner.contact(&p) {
                            c.state.deleted_attachments = del;
                        }
                    }
                    for (p, ob) in saved_contacts_outbox {
                        if let Some(c) = inner.contact(&p) {
                            c.state.outbox = ob;
                        }
                    }
                    return DeleteSettleOutcome::StorageFailed;
                }
            }
        }

        if inner
            .save_with(&history_updates, &outbox_updates)
            .await
            .is_err()
        {
            zeroize_history_updates(&mut history_updates);
            inner.state.pending_attachment_deletes = saved_pending;
            for (p, del) in saved_contacts_deleted {
                if let Some(c) = inner.contact(&p) {
                    c.state.deleted_attachments = del;
                }
            }
            for (p, ob) in saved_contacts_outbox {
                if let Some(c) = inner.contact(&p) {
                    c.state.outbox = ob;
                }
            }
            return DeleteSettleOutcome::StorageFailed;
        }
        if !self.is_live(vgen) {
            zeroize_history_updates(&mut history_updates);
            return DeleteSettleOutcome::StorageFailed;
        }
        for peer in &affected_live_peers {
            self.uploads
                .remove_preview_files_for_relay_id(peer, &relay_id);
            self.media.remove_attachment_chunks(peer, &relay_id);
        }
        if !ui_gone_pairs.is_empty() {
            self.ui.gone.update(|gone| {
                for &(peer, idx) in &ui_gone_pairs {
                    gone.insert((peer, idx));
                }
            });
            for &(peer, idx) in &ui_gone_pairs {
                let has_outbox = inner.contacts.iter().any(|c| {
                    c.peer == peer && c.state.outbox.iter().any(|o| o.history_index == idx)
                });
                if !has_outbox {
                    self.release_if_unheld(inner, &peer, idx);
                }
            }
        }
        for &(peer, idx) in &removed_outbox_pairs {
            self.on_outbox_index_settled(inner, &peer, idx);
        }
        if sibling_checkpoint_matched {
            self.uploads.abort_relay_id(&relay_id);
            self.uploads.set_restore_needed(true);
            self.wake();
        }
        // P3-14: Batch UI history updates per peer and zeroize temporary copies afterward.
        let had_history_updates = !history_updates.is_empty();
        if had_history_updates {
            let mut by_peer: HashMap<AccountId, Vec<(u64, HistoryEntry)>> = HashMap::new();
            for (peer, idx, entry) in history_updates.drain(..) {
                by_peer.entry(peer).or_default().push((idx, entry));
            }
            for (peer, mut changes) in by_peer {
                self.show_changes(inner, &peer, &changes);
                for (_, mut entry) in changes.drain(..) {
                    entry.zeroize_secrets();
                }
            }
        }
        if had_history_updates || !affected_live_peers.is_empty() {
            self.ui.files_revision.update(|v| {
                *v = v.wrapping_add(1);
            });
        }
        DeleteSettleOutcome::Settled {
            removed_outbox: !removed_outbox_pairs.is_empty(),
            unblocked_outbox: false,
        }
    }

    /// Compensating relay cancel for a freshly allocated `StartUpload` that could not be committed
    /// (because the contact/attempt vanished while `StartUpload` was in flight or IDB save failed).
    /// NEVER called on relay-ID collision or vault teardown (`!is_live(vgen)`).
    ///
    /// P2-12: Persists the peerless [`PendingAttachmentDelete`] row FIRST before dispatching the
    /// network delete via [`Self::kick_pending_deletes`]. If staging fails transiently or the hard
    /// cap is full and direct deletion fails transiently, the row is kept in
    /// `inner.pending_unsaved_peerless_deletes` (OUTSIDE `state.pending_attachment_deletes`) so
    /// `drain_pending_deletes` never drains uncommitted rows AND credentials are never discarded.
    pub(in crate::engine) async fn cancel_allocated_upload_or_stage_peerless(
        &self,
        vgen: u64,
        server: &str,
        upload: Upload,
    ) {
        if !self.is_live(vgen) {
            return;
        }
        let relay_id = *upload.id();
        let mut token = Zeroizing::new(upload.token().to_vec());
        let mut key = Zeroizing::new(upload.key().to_vec());
        let expires = upload.expires().unwrap_or_default();
        let row = PendingAttachmentDelete {
            id: relay_id.to_vec(),
            key: std::mem::take(&mut *key),
            peer: Vec::new(),
            conversation_gen: 0,
            history_index: None,
            upload_token: std::mem::take(&mut *token),
            only_if_incomplete: false,
            expires,
        };
        enum StageOutcome {
            Committed,
            PendingSave,
            QueueFull,
        }
        let stage = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return;
            }
            if let Some(inner) = guard.as_mut() {
                let prune_now = inner.trusted_server_now_for_prune();
                let saved_pending = inner.state.pending_attachment_deletes.clone();
                if enqueue_pending_delete(
                    &mut inner.state.pending_attachment_deletes,
                    row.clone(),
                    prune_now,
                    HARD_MAX_PENDING_ATTACHMENT_DELETES,
                ) {
                    // Use `inner.save(&[])` (not `save_state()`) so a failed staging attempt rolls
                    // back cleanly without leaving `inner.unsaved_state = true` blocking unrelated
                    // inbox acknowledgments (`DR-P2-4`).
                    if inner.save(&[]).await.is_ok() {
                        StageOutcome::Committed
                    } else {
                        // P2-12: Roll back the uncommitted row from `pending_attachment_deletes`
                        // and keep it in `pending_unsaved_peerless_deletes` until durable staging
                        // succeeds in `recover_local_changes()`.
                        inner.state.pending_attachment_deletes = saved_pending;
                        let _ = enqueue_pending_delete(
                            &mut inner.pending_unsaved_peerless_deletes,
                            row.clone(),
                            prune_now,
                            usize::MAX,
                        );
                        StageOutcome::PendingSave
                    }
                } else {
                    StageOutcome::QueueFull
                }
            } else {
                return;
            }
        };
        if !self.is_live(vgen) {
            return;
        }
        match stage {
            StageOutcome::Committed => self.kick_pending_deletes(true).await,
            StageOutcome::PendingSave => {
                self.uploads.record_peerless_promote_failure();
            }
            StageOutcome::QueueFull => {
                // P2-4 & P2-12: Respect an active server-imposed `Retry-After` deadline, and if
                // direct deletion is skipped or fails transiently, retain the credentials in
                // `pending_unsaved_peerless_deletes` for retry once queue slots free up!
                let (outcome, _, retry_after_ms) = execute_relay_delete(
                    server,
                    &row,
                    || self.is_live(vgen),
                    || self.uploads.delete_drain_retry_after_until_ms(),
                )
                .await;
                if !self.is_live(vgen) {
                    return;
                }
                let retain_for_retry = match outcome {
                    RelayDeleteOutcome::DeferredRateLimit => {
                        self.uploads.mark_delete_drain_dirty();
                        true
                    }
                    RelayDeleteOutcome::TransientError => {
                        self.uploads
                            .record_delete_drain_transient_failure(retry_after_ms);
                        true
                    }
                    RelayDeleteOutcome::Deleted
                    | RelayDeleteOutcome::PreservedComplete
                    | RelayDeleteOutcome::PermanentRefusal
                    | RelayDeleteOutcome::Unsupported => false,
                };
                if retain_for_retry && self.is_live(vgen) {
                    let mut guard = self.lock_inner().await;
                    if self.is_live(vgen)
                        && let Some(inner) = guard.as_mut()
                    {
                        let prune_now = inner.trusted_server_now_for_prune();
                        let _ = enqueue_pending_delete(
                            &mut inner.pending_unsaved_peerless_deletes,
                            row,
                            prune_now,
                            usize::MAX,
                        );
                    }
                }
            }
        }
    }

    /// Persist a download/stream-observed HTTP 404 (`NotFound`) gone mark, retaining a retryable
    /// in-memory reconciliation record if local storage fails transiently (`P2-14`, `P2-6`).
    pub(in crate::engine) async fn note_gone_or_defer(
        &self,
        vgen: u64,
        peer: AccountId,
        index_hint: Option<u64>,
        relay_id: [u8; 16],
        expected_gen: Option<u64>,
    ) {
        if !self.is_live(vgen) {
            return;
        }
        let key = (peer, index_hint, relay_id, expected_gen);
        match self
            .note_gone_by_id_for_gen(&peer, index_hint, &relay_id, expected_gen)
            .await
        {
            Ok(()) => {
                if self.is_live(vgen) {
                    self.media.clear_pending_gone_mark(&key);
                }
            }
            Err(_) => {
                if self.is_live(vgen) {
                    self.media.record_pending_gone_mark(key);
                    self.wake();
                }
            }
        }
    }

    /// Mark an attachment `gone = true` after observing HTTP 404 (`NotFound`) during download or
    /// streaming, strictly scoped to `expected_gen`.
    pub(in crate::engine) async fn note_gone_by_id_for_gen(
        &self,
        peer: &AccountId,
        index_hint: Option<u64>,
        relay_id: &[u8; 16],
        expected_gen: Option<u64>,
    ) -> Result<(), String> {
        let vgen = self.vault_gen();
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Ok(());
        }
        let inner = guard.as_mut().ok_or("locked")?;
        let Some(conv_gen) = inner.contacts.iter().find_map(|c| {
            (c.peer == *peer && expected_gen.is_none_or(|g| c.state.conversation_gen == g))
                .then_some(c.state.conversation_gen)
        }) else {
            return Ok(());
        };
        let saved_deleted = inner
            .contact(peer)
            .map(|c| c.state.deleted_attachments.clone())
            .unwrap_or_default();
        let mut history_updates: Vec<(AccountId, u64, HistoryEntry)> = Vec::new();
        let mut verified_gone_indices: Vec<u64> = Vec::new();
        let mut removed_outbox_indices: Vec<u64> = Vec::new();
        let mut expires = 0u64;
        if let Some(idx) = index_hint {
            match inner.vault.entry(peer, idx).await {
                Ok(Some(entry)) => {
                    let mut entry_guard = ZeroizingHistoryEntry::new(entry);
                    if let Some(Kind::Attachment(ptr)) = entry_guard
                        .as_ref()
                        .and_then(|e| e.content.as_ref())
                        .and_then(|c| c.kind.as_ref())
                        && ptr.id.as_slice() == relay_id.as_slice()
                    {
                        expires = ptr.expires;
                        verified_gone_indices.push(idx);
                        if !entry_guard.as_ref().unwrap().gone {
                            let mut owned_entry = entry_guard.take().unwrap();
                            owned_entry.gone = true;
                            history_updates.push((*peer, idx, owned_entry));
                        }
                    }
                }
                Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {}
                Err(e) => return Err(describe(&e)),
            }
        }
        // Also cancel any active `PendingUpload` matching `(peer, conv_gen, relay_id)` via the pure reducer.
        let matching_cp = inner
            .vault
            .tracked_upload_checkpoints(Some(peer))
            .into_iter()
            .find(|cp| {
                cp.is_uploading()
                    && cp.conversation_gen == conv_gen
                    && cp.relay_id.as_slice() == relay_id.as_slice()
            });
        let mut upload_mutation = UploadMutation::None;
        let mut cancelled_attempt: Option<[u8; 16]> = None;
        let mut outbox_updates: Vec<(AccountId, u64, Option<OutgoingRecord>)> = Vec::new();
        let saved_outbox = inner.contact(peer).map(|c| c.state.outbox.clone());
        if let Some(cp) = matching_cp
            && let Ok(attempt_id) = <[u8; 16]>::try_from(cp.attempt_id.as_slice())
        {
            upload_mutation = UploadMutation::Delete {
                peer: *peer,
                attempt_id,
            };
            cancelled_attempt = Some(attempt_id);
            let relayed_in_flight = inner
                .in_flight_push
                .get(peer)
                .is_some_and(|f| f.history_index == cp.history_index && f.relayed);
            let outbox_pos = if relayed_in_flight {
                None
            } else {
                inner.contact(peer).and_then(|contact| {
                    contact.state.outbox.iter().position(|o| {
                        // DR-P2-9: Require compatible attachment AND attempt identities so a
                        // cross-referenced attempt ID cannot remove a row owning a different
                        // nonempty `attachment_id`.
                        o.history_index == cp.history_index
                            && !o.dispatched
                            && !o.non_attachment
                            && !o.awaits_upload
                            && ((o.attachment_id.as_slice() == relay_id.as_slice()
                                && (o.upload_attempt_id.is_empty()
                                    || o.upload_attempt_id.as_slice() == attempt_id.as_slice()))
                                || (o.attachment_id.is_empty()
                                    && o.upload_attempt_id.as_slice() == attempt_id.as_slice()))
                    })
                })
            };
            if let Some(pos) = outbox_pos {
                let already_in_updates = history_updates
                    .iter()
                    .any(|(p, i, _)| p == peer && *i == cp.history_index);
                let loaded_opt = if already_in_updates {
                    None
                } else {
                    match inner.vault.entry(peer, cp.history_index).await {
                        Ok(e) => e.map(ZeroizingHistoryEntry::new),
                        Err(crate::vault::Error::Corrupt(_)) => None,
                        Err(e) => {
                            zeroize_history_updates(&mut history_updates);
                            return Err(describe(&e));
                        }
                    }
                };
                let (removed, has_remaining_at_idx) = {
                    let contact = inner.contact(peer).unwrap();
                    let removed = contact.state.outbox.remove(pos);
                    let has_remaining = contact
                        .state
                        .outbox
                        .iter()
                        .any(|o| o.history_index == removed.history_index);
                    (removed, has_remaining)
                };
                removed_outbox_indices.push(removed.history_index);
                if !has_remaining_at_idx {
                    outbox_updates.push((*peer, removed.history_index, None));
                }
                let apply_removed = |e: &mut HistoryEntry| {
                    if e.delivery() == Delivery::Pending {
                        if removed.previously_announced {
                            e.set_delivery(Delivery::Sent);
                            if e.place == 0 && removed.prior_place > 0 {
                                e.place = removed.prior_place;
                            }
                        } else {
                            e.set_delivery(Delivery::Failed);
                        }
                    }
                };
                if let Some((_, _, e)) = history_updates
                    .iter_mut()
                    .find(|(p, i, _)| p == peer && *i == removed.history_index)
                {
                    apply_removed(e);
                } else if let Some(mut entry_guard) = loaded_opt
                    && entry_guard
                        .as_ref()
                        .is_some_and(|e| entry_owns_attachment(e, relay_id, None))
                {
                    // R9-15: Only mark `entry.gone = true` when the history entry at
                    // `cp.history_index` actually owns `relay_id`.
                    let mut entry = entry_guard.take().unwrap();
                    apply_removed(&mut entry);
                    entry.gone = true;
                    if !verified_gone_indices.contains(&removed.history_index) {
                        verified_gone_indices.push(removed.history_index);
                    }
                    history_updates.push((*peer, removed.history_index, entry));
                }
            }
        }
        let server_now = inner.client.clock().now();
        if let Some(contact) = inner.contact(peer) {
            contact.record_deleted_attachment(relay_id, expires, server_now);
        }
        let commit_res = inner
            .commit_upload_tx(upload_mutation, &history_updates, &outbox_updates)
            .await;
        if let Err(e) = commit_res {
            zeroize_history_updates(&mut history_updates);
            if let Some(contact) = inner.contact(peer) {
                contact.state.deleted_attachments = saved_deleted;
                if let Some(saved_ob) = saved_outbox {
                    contact.state.outbox = saved_ob;
                }
            }
            return Err(describe(&e));
        }
        if !self.is_live(vgen) {
            zeroize_history_updates(&mut history_updates);
            return Ok(());
        }
        if let Some(attempt_id) = cancelled_attempt {
            self.uploads.abort_attempt(&attempt_id);
            self.uploads.remove_upload_file(&attempt_id);
            self.uploads.clear_paused_for_sign_in(&attempt_id);
            self.reconcile_waiting_sign_in_latch(inner);
            self.remove_upload_view(&attempt_id);
            self.uploads
                .remove_preview_files_for_relay_id(peer, relay_id);
            self.media.remove_attachment_chunks(peer, relay_id);
        }
        // R9-15: Apply per-index `ui.gone` / `ui.held` updates ONLY for verified owners of
        // `relay_id` (and removed matching outbox rows), never blindly for a mismatched hint.
        if !verified_gone_indices.is_empty() {
            self.ui.gone.update(|gone| {
                for &idx in &verified_gone_indices {
                    gone.insert((*peer, idx));
                }
            });
            for &idx in &verified_gone_indices {
                let has_outbox = inner.contacts.iter().any(|c| {
                    c.peer == *peer && c.state.outbox.iter().any(|o| o.history_index == idx)
                });
                if !has_outbox {
                    self.release_if_unheld(inner, peer, idx);
                }
            }
        }
        // P3-6: Consolidate outbox-settlement notification and held/sign-in reconciliation once
        // per removed index via `on_outbox_index_settled`.
        for &idx in &removed_outbox_indices {
            self.on_outbox_index_settled(inner, peer, idx);
        }
        if !history_updates.is_empty() {
            self.ui.gone.update(|gone| {
                for (_, idx, entry) in &history_updates {
                    if entry.gone {
                        gone.insert((*peer, *idx));
                    }
                }
            });
            let ui_changes: Vec<(u64, HistoryEntry)> = history_updates
                .drain(..)
                .map(|(_, idx, e)| (idx, e))
                .collect();
            self.show_changes(inner, peer, &ui_changes);
            for (_, mut entry) in ui_changes {
                entry.zeroize_secrets();
            }
        }
        // R8-14: Always bump `files_revision` after committing a durable deletion tombstone so open
        // `Dialog::Files` refreshes even when the target index was corrupt/mismatched and only
        // sibling rows depend on `contact.is_attachment_deleted(relay_id)`.
        self.ui.files_revision.update(|v| {
            *v = v.wrapping_add(1);
        });
        if !removed_outbox_indices.is_empty() {
            self.wake();
        }
        Ok(())
    }

    /// Collect durable peerless relay-delete credentials when retiring one or more quarantined
    /// (skipped) contact records for `peer` during atomic replacement (`Round 8e DR #5`).
    pub(in crate::engine) async fn stage_peerless_deletes_for_quarantined_peer(
        &self,
        inner: &mut Inner<V>,
        peer: &AccountId,
        staged_deletes: &mut Vec<PendingAttachmentDelete>,
    ) -> Result<(), String> {
        let mut quarantined_gens: HashSet<u64> = HashSet::new();
        let mut outbox: Vec<crate::vault::Outgoing> = Vec::new();
        let mut deleted_attachments: Vec<crate::vault::DeletedAttachment> = Vec::new();
        for c in &inner.preserved_invalid_contacts {
            if c.peer.as_slice() == peer.as_bytes() {
                quarantined_gens.insert(c.conversation_gen);
                outbox.extend(c.outbox.iter().cloned());
                deleted_attachments.extend(c.deleted_attachments.iter().cloned());
            }
        }
        self.stage_peerless_deletes_for_gens(
            inner,
            peer,
            &quarantined_gens,
            &outbox,
            &deleted_attachments,
            staged_deletes,
        )
        .await
    }

    /// Collect peerless [`PendingAttachmentDelete`] rows for all `Uploading` records AND all
    /// already-completed undispatched attachment outbox entries belonging to `peer` during chat
    /// deletion (`delete_inner`), and detach any existing peer-scoped pending delete rows so ZERO
    /// peer identity remains persisted after `Vault::forget(peer)`.
    pub(in crate::engine) async fn stage_peerless_deletes_for_chat_delete(
        &self,
        inner: &mut Inner<V>,
        peer: &AccountId,
        live_conv_gen: Option<u64>,
        outbox: &[crate::vault::Outgoing],
        deleted_attachments: &[crate::vault::DeletedAttachment],
        staged_deletes: &mut Vec<PendingAttachmentDelete>,
    ) -> Result<(), String> {
        let mut live_gens = HashSet::new();
        if let Some(g) = live_conv_gen {
            live_gens.insert(g);
        }
        self.stage_peerless_deletes_for_gens(
            inner,
            peer,
            &live_gens,
            outbox,
            deleted_attachments,
            staged_deletes,
        )
        .await
    }

    async fn stage_peerless_deletes_for_gens(
        &self,
        inner: &mut Inner<V>,
        peer: &AccountId,
        live_conv_gens: &HashSet<u64>,
        outbox: &[crate::vault::Outgoing],
        deleted_attachments: &[crate::vault::DeletedAttachment],
        staged_deletes: &mut Vec<PendingAttachmentDelete>,
    ) -> Result<(), String> {
        let prune_now = inner.trusted_server_now_for_prune();
        // 1. Detach any existing peer-scoped rows in `staged_deletes`.
        detach_peer_pending_deletes(staged_deletes, peer);

        // P3-14: Precompute protected/announced relay IDs, undispatched outbox matches, and active
        // deleted tombstones ONCE in O(M + D) instead of scanning `outbox` inside nested loops.
        let relayed_in_flight_idx = inner
            .in_flight_push
            .get(peer)
            .filter(|f| f.relayed)
            .map(|f| f.history_index);
        let mut protected_relay_ids: HashSet<&[u8]> = HashSet::new();
        let mut undispatched_index_and_id: HashSet<(u64, &[u8])> = HashSet::new();
        for o in outbox {
            if o.non_attachment || o.attachment_id.is_empty() {
                continue;
            }
            if o.dispatched
                || o.protects_completed_blob()
                || relayed_in_flight_idx == Some(o.history_index)
            {
                protected_relay_ids.insert(o.attachment_id.as_slice());
            } else {
                undispatched_index_and_id.insert((o.history_index, o.attachment_id.as_slice()));
            }
        }
        let active_deleted_ids: HashSet<&[u8]> = deleted_attachments
            .iter()
            .filter(|d| inner.trusted_expiry(d.expires) != crate::engine::TrustedExpiry::Expired)
            .map(|d| d.id.as_slice())
            .collect();
        // P2-22 & P3-14: Cache `HistoryEntry` reads per index guarded by `ZeroizingHistoryEntry`.
        let mut cached_history: HashMap<u64, Option<ZeroizingHistoryEntry>> = HashMap::new();

        // 2. Inspect every tracked upload checkpoint for `peer` via `transition_attempt(..., ChatDeleted)`.
        let checkpoints = inner.vault.tracked_upload_checkpoints(Some(peer));
        for cp in checkpoints {
            if !cp.is_uploading() {
                continue;
            }
            let any_dispatched_or_relayed = protected_relay_ids.contains(cp.relay_id.as_slice());
            if let std::collections::hash_map::Entry::Vacant(slot) =
                cached_history.entry(cp.history_index)
            {
                let loaded = match inner.vault.entry(peer, cp.history_index).await {
                    Ok(v) => v.map(ZeroizingHistoryEntry::new),
                    Err(crate::vault::Error::Corrupt(_)) => None,
                    Err(e) => return Err(describe(&e)),
                };
                slot.insert(loaded);
            }
            let history_entry_ref = cached_history
                .get(&cp.history_index)
                .and_then(|opt| opt.as_ref())
                .and_then(ZeroizingHistoryEntry::as_ref);
            let already_sent_in_history = history_entry_ref.is_some_and(|entry| {
                entry.outgoing
                    && !entry.gone
                    && matches!(
                        entry.delivery(),
                        Delivery::Sent | Delivery::Read | Delivery::Downloaded
                    )
            });
            let outbox_link = if live_conv_gens.contains(&cp.conversation_gen)
                && !any_dispatched_or_relayed
                && !already_sent_in_history
                && undispatched_index_and_id.contains(&(cp.history_index, cp.relay_id.as_slice()))
            {
                OutboxLink::Undispatched
            } else {
                OutboxLink::DispatchedOrSent
            };
            let (relay_id, mut key, mut upload_token, expires, only_if_incomplete) =
                match inner.vault.upload(peer, &cp.attempt_id).await {
                    Ok(Some(pending)) => {
                        let only_if_incomplete =
                            super::machine::AttemptState::from_pending(&pending, outbox_link)
                                .map(|state| {
                                    transition_attempt(state, AttemptEvent::ChatDeleted)
                                        .effects
                                        .iter()
                                        .find_map(|e| match e {
                                            super::machine::AttemptEffect::EnqueueRelayDelete {
                                                only_if_incomplete,
                                                ..
                                            } => Some(*only_if_incomplete),
                                            _ => None,
                                        })
                                        .unwrap_or(outbox_link == OutboxLink::DispatchedOrSent)
                                })
                                .unwrap_or(outbox_link == OutboxLink::DispatchedOrSent);
                        (
                            pending.relay_id.clone(),
                            Zeroizing::new(pending.key.clone()),
                            Zeroizing::new(pending.token.clone()),
                            pending.expires,
                            only_if_incomplete,
                        )
                    }
                    Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {
                        // Corrupt PendingUpload: harvest `(relay_id, key, expires)` from intact HistoryEntry if possible.
                        let mut harvested_key = Zeroizing::new(Vec::new());
                        let mut harvested_expires = 0u64;
                        if let Some(entry) = history_entry_ref
                            && let Some(Kind::Attachment(ptr)) =
                                entry.content.as_ref().and_then(|c| c.kind.as_ref())
                            && ptr.id == cp.relay_id
                        {
                            harvested_key = Zeroizing::new(ptr.key.clone());
                            harvested_expires = ptr.expires;
                        }
                        (
                            cp.relay_id.clone(),
                            harvested_key,
                            Zeroizing::new(Vec::new()),
                            harvested_expires,
                            outbox_link == OutboxLink::DispatchedOrSent,
                        )
                    }
                    Err(e) => return Err(describe(&e)),
                };
            if relay_id.len() == 16
                && (key.len() == 32 || upload_token.len() == 16)
                && inner.trusted_expiry(expires) != crate::engine::TrustedExpiry::Expired
                && !enqueue_pending_delete(
                    staged_deletes,
                    PendingAttachmentDelete {
                        id: relay_id,
                        key: std::mem::take(&mut *key),
                        peer: Vec::new(),
                        conversation_gen: 0,
                        history_index: None,
                        upload_token: std::mem::take(&mut *upload_token),
                        only_if_incomplete,
                        expires,
                    },
                    prune_now,
                    HARD_MAX_PENDING_ATTACHMENT_DELETES,
                )
            {
                return Err(
                    "too many pending attachment deletions; reconnect to sync and retry.".into(),
                );
            }
        }

        // 3. Also stage peerless unconditional deletes for already-completed uploads whose
        //    `PendingUpload` / `UploadCheckpoint` was already retired while `Outgoing` stayed
        //    never-dispatched (`!o.dispatched && !o.protects_completed_blob() && !o.awaits_upload
        //    && !o.non_attachment`, and NOT a requeued resend of a sent/possibly-announced
        //    attachment).
        for o in outbox {
            if o.dispatched
                || o.protects_completed_blob()
                || o.awaits_upload
                || o.non_attachment
                || o.attachment_id.len() != 16
            {
                continue;
            }
            if protected_relay_ids.contains(o.attachment_id.as_slice()) {
                continue;
            }
            if active_deleted_ids.contains(o.attachment_id.as_slice()) {
                continue;
            }
            let mut key = Zeroizing::new(Vec::new());
            let mut expires = o.attachment_expires.unwrap_or(0);
            if let std::collections::hash_map::Entry::Vacant(slot) =
                cached_history.entry(o.history_index)
            {
                let loaded = match inner.vault.entry(peer, o.history_index).await {
                    Ok(v) => v.map(ZeroizingHistoryEntry::new),
                    Err(crate::vault::Error::Corrupt(_)) => None,
                    Err(e) => return Err(describe(&e)),
                };
                slot.insert(loaded);
            }
            if let Some(entry) = cached_history
                .get(&o.history_index)
                .and_then(|opt| opt.as_ref())
                .and_then(ZeroizingHistoryEntry::as_ref)
            {
                if entry.outgoing
                    && !entry.gone
                    && matches!(
                        entry.delivery(),
                        Delivery::Sent | Delivery::Read | Delivery::Downloaded
                    )
                {
                    // Requeued resend of an already-sent completed attachment: preserve the
                    // completed relay blob for the recipient rather than deleting it!
                    continue;
                }
                if let Some(Kind::Attachment(ptr)) =
                    entry.content.as_ref().and_then(|c| c.kind.as_ref())
                    && ptr.id == o.attachment_id
                {
                    key = Zeroizing::new(ptr.key.clone());
                    if ptr.expires > 0 {
                        expires = ptr.expires;
                    }
                }
            }
            if key.len() != 32 && !o.sealed {
                match inner.vault.outgoing(peer, o.history_index).await {
                    Ok(rec) => {
                        let parsed = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                        if let Some(Kind::Attachment(ptr)) =
                            parsed.as_ref().and_then(|k| k.as_ref())
                            && ptr.id == o.attachment_id
                        {
                            key = Zeroizing::new(ptr.key.clone());
                            if ptr.expires > 0 {
                                expires = ptr.expires;
                            }
                        }
                    }
                    Err(crate::vault::Error::Corrupt(_)) => {}
                    Err(e) => return Err(describe(&e)),
                }
            }
            if key.len() == 32
                && inner.trusted_expiry(expires) != crate::engine::TrustedExpiry::Expired
                && !enqueue_pending_delete(
                    staged_deletes,
                    PendingAttachmentDelete {
                        id: o.attachment_id.clone(),
                        key: std::mem::take(&mut *key),
                        peer: Vec::new(),
                        conversation_gen: 0,
                        history_index: None,
                        upload_token: Vec::new(),
                        only_if_incomplete: false,
                        expires,
                    },
                    prune_now,
                    HARD_MAX_PENDING_ATTACHMENT_DELETES,
                )
            {
                return Err(
                    "too many pending attachment deletions; reconnect to sync and retry.".into(),
                );
            }
        }

        // 4. Also stage peerless deletes for any in-memory `staged_allocations` held for this peer
        //    from a transient post-`StartUpload` collision check (`R7-9`), unless colliding/expired.
        for mut staged in self.uploads.staged_allocations_for_peer(peer) {
            if inner.trusted_expiry(staged.expires) == crate::engine::TrustedExpiry::Expired {
                continue;
            }
            let collides = self.uploads.is_delete_in_flight(&staged.relay_id)
                || inner
                    .has_relay_upload_id_collision(&staged.relay_id)
                    .await?;
            if collides {
                continue;
            }
            if !enqueue_pending_delete(
                staged_deletes,
                PendingAttachmentDelete {
                    id: staged.relay_id.to_vec(),
                    key: std::mem::take(&mut staged.key),
                    peer: Vec::new(),
                    conversation_gen: 0,
                    history_index: None,
                    upload_token: std::mem::take(&mut staged.token),
                    only_if_incomplete: false,
                    expires: staged.expires,
                },
                prune_now,
                HARD_MAX_PENDING_ATTACHMENT_DELETES,
            ) {
                return Err(
                    "too many pending attachment deletions; reconnect to sync and retry.".into(),
                );
            }
        }
        Ok(())
    }
}
