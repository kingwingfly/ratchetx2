//! Durable relay attachment deletion, explicit "Delete from server", chat-deletion cleanup,
//! and `gone` marking.
//!
//! All relay deletions funnel through ONE durable queue (`AppState.pending_attachment_deletes`)
//! drained strictly outside `Engine::inner` and `peer_flush_lock` (preserving Invariants A & B).

use super::copy_zeroizing_array;
use super::machine::{
    AttemptEvent, HARD_MAX_PENDING_ATTACHMENT_DELETES, MAX_PENDING_ATTACHMENT_DELETES, OutboxLink,
    RelayDeleteOutcome, SettledPeerTarget, apply_relay_delete_outcome, detach_peer_pending_deletes,
    enqueue_pending_delete, transition_attempt,
};
use crate::content::{AttachmentPointer, Kind};
use crate::engine::{Engine, Inner, VaultStore};
use crate::state::Delivery;
use crate::transport::Fetch;
use crate::util::describe;
use crate::vault::{HistoryEntry, OutgoingRecord, PendingAttachmentDelete, UploadMutation};
use leptos::prelude::*;
use session::attachment::{self, Upload};
use session::{ErrorKind, PublicKey};
use zeroize::Zeroizing;

/// Execute ONE [`PendingAttachmentDelete`] row against the relay strictly outside `Engine::inner`.
///
/// Tries `upload_token` first (when present), falling back to `delete_token(key)` on permanent
/// `Protocol` refusal. Returns `(outcome, optional_error_message)`.
pub(super) async fn execute_relay_delete(
    server: &str,
    row: &PendingAttachmentDelete,
) -> (RelayDeleteOutcome, Option<String>) {
    let Ok(relay_id) = <[u8; 16]>::try_from(row.id.as_slice()) else {
        return (
            RelayDeleteOutcome::PermanentRefusal,
            Some("malformed attachment ID".into()),
        );
    };
    let client = Fetch::client_without_refused_hook(server);
    let mut last_protocol_err: Option<String> = None;

    // 1. Try `upload_token` first if present (valid for both incomplete & completed blobs).
    if let Some(token) = copy_zeroizing_array::<{ attachment::TOKEN_LENGTH }>(&row.upload_token) {
        let upload = Upload::resume(relay_id, token, Zeroizing::new([0u8; 32]), 1);
        let res = if row.only_if_incomplete {
            upload.cancel_if_incomplete(&client).await
        } else {
            upload.cancel(&client).await.map(|()| true)
        };
        match res {
            Ok(true) => return (RelayDeleteOutcome::Deleted, None),
            Ok(false) => return (RelayDeleteOutcome::PreservedComplete, None),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return (RelayDeleteOutcome::Deleted, None);
            }
            Err(e) if e.is_server_refusal() && e.kind() == ErrorKind::Protocol => {
                last_protocol_err = Some(describe(&e));
            }
            Err(e) => return (RelayDeleteOutcome::TransientError, Some(describe(&e))),
        }
    }

    // 2. Try `delete_token(key)` if present.
    if let Some(key) = copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(&row.key) {
        let res = if row.only_if_incomplete {
            attachment::delete_if_incomplete(&client, &relay_id, &key).await
        } else {
            attachment::delete(&client, &relay_id, &key)
                .await
                .map(|()| true)
        };
        match res {
            Ok(true) => return (RelayDeleteOutcome::Deleted, None),
            Ok(false) => return (RelayDeleteOutcome::PreservedComplete, None),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return (RelayDeleteOutcome::Deleted, None);
            }
            Err(e) if e.is_server_refusal() && e.kind() == ErrorKind::Protocol => {
                last_protocol_err = Some(describe(&e));
            }
            Err(e) => return (RelayDeleteOutcome::TransientError, Some(describe(&e))),
        }
    }

    (
        RelayDeleteOutcome::PermanentRefusal,
        Some(last_protocol_err.unwrap_or_else(|| "missing delete credentials".into())),
    )
}

impl<V: VaultStore> Engine<V> {
    /// Explicit "Delete from server" action from the Files browser (`app/files.rs`).
    ///
    /// Atomically stages a durable unconditional [`PendingAttachmentDelete`] (and cancels any
    /// still-active local `PendingUpload` for the same `relay_id`), runs `DeleteAttachment`
    /// outside `Engine::inner`, and settles local history/UI on confirmation.
    pub async fn delete_attachment(
        &self,
        peer: PublicKey,
        index: u64,
        pointer: &AttachmentPointer,
    ) -> Result<(), String> {
        let vgen = self.vault_gen();
        let not_there = || format!("{} is not on the server", pointer.name);
        let relay_id: [u8; 16] = pointer.id.as_slice().try_into().map_err(|_| not_there())?;
        let key = copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(&pointer.key)
            .ok_or_else(not_there)?;

        if !self.uploads.try_begin_delete(relay_id) {
            return Err("already deleting this attachment; please retry.".into());
        }
        let _del_guard = scopeguard::guard(relay_id, |id| {
            self.uploads.end_delete(&id);
        });

        let (server, staged_row) = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_mut().ok_or("locked")?;
            let server = inner.server.clone();
            let server_now = inner.client.clock().now();
            let conv_gen = inner
                .contacts
                .iter()
                .find(|c| c.peer == peer)
                .map(|c| c.state.conversation_gen)
                .ok_or("no such chat")?;

            // If an active local `PendingUpload` exists for this `(peer, conv_gen, relay_id)`,
            // retire it atomically alongside staging the durable delete row.
            let matching_attempt = inner
                .vault
                .tracked_upload_checkpoints(Some(&peer))
                .into_iter()
                .find(|cp| {
                    cp.is_uploading()
                        && cp.conversation_gen == conv_gen
                        && cp.relay_id.as_slice() == relay_id.as_slice()
                });
            let mut upload_token = Vec::new();
            let mut upload_mutation = UploadMutation::None;
            let mut cancelled_attempt_id: Option<[u8; 16]> = None;
            let mut history_updates: Vec<(PublicKey, u64, HistoryEntry)> = Vec::new();
            let mut outbox_updates: Vec<(PublicKey, u64, Option<OutgoingRecord>)> = Vec::new();
            let saved_outbox = inner.contact(&peer).map(|c| c.state.outbox.clone());
            let saved_deleted = inner
                .contact(&peer)
                .map(|c| c.state.deleted_attachments.clone());
            let saved_pending = inner.state.pending_attachment_deletes.clone();

            if let Some(cp) = matching_attempt
                && let Ok(attempt_id) = <[u8; 16]>::try_from(cp.attempt_id.as_slice())
            {
                self.uploads.abort_attempt(&attempt_id);
                if let Ok(Some(pending)) = inner.vault.upload(&peer, &attempt_id).await {
                    upload_token = pending.token.clone();
                }
                upload_mutation = UploadMutation::Delete { peer, attempt_id };
                cancelled_attempt_id = Some(attempt_id);
                // If undispatched in outbox, fail & remove the outbox head atomically too.
                if let Some(contact) = inner.contact(&peer)
                    && let Some(pos) = contact.state.outbox.iter().position(|o| {
                        o.history_index == cp.history_index
                            && !o.dispatched
                            && o.attachment_id.as_slice() == relay_id.as_slice()
                    })
                {
                    let removed = contact.state.outbox.remove(pos);
                    outbox_updates.push((peer, removed.history_index, None));
                    if let Ok(Some(mut entry)) =
                        inner.vault.entry(&peer, removed.history_index).await
                    {
                        entry.set_delivery(Delivery::Failed);
                        entry.gone = true;
                        history_updates.push((peer, removed.history_index, entry));
                    }
                }
            }

            let row = PendingAttachmentDelete {
                id: relay_id.to_vec(),
                key: key.to_vec(),
                peer: peer.to_vec(),
                conversation_gen: conv_gen,
                history_index: Some(index),
                upload_token,
                only_if_incomplete: false,
                expires: pointer.expires,
            };
            if !enqueue_pending_delete(
                &mut inner.state.pending_attachment_deletes,
                row.clone(),
                server_now,
                MAX_PENDING_ATTACHMENT_DELETES,
            ) {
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
                    "too many pending attachment deletions; reconnect to sync and retry.".into(),
                );
            }

            let commit_res = inner
                .commit_upload_tx(upload_mutation, &history_updates, &outbox_updates)
                .await;
            if let Err(e) = commit_res {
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
                return Err(describe(&e));
            }
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            if let Some(attempt_id) = cancelled_attempt_id {
                self.uploads.remove_upload_file(&attempt_id);
                self.uploads.clear_paused_for_sign_in(&attempt_id);
                self.remove_upload_view(&attempt_id);
            }
            if !history_updates.is_empty() {
                let ui_changes: Vec<(u64, HistoryEntry)> = history_updates
                    .iter()
                    .map(|(_, idx, e)| (*idx, e.clone()))
                    .collect();
                self.show_changes(inner, &peer, &ui_changes);
            }
            (server, row)
        };

        let (outcome, err_msg) = execute_relay_delete(&server, &staged_row).await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        self.apply_delete_outcome_locked(vgen, &staged_row, outcome)
            .await;

        match outcome {
            RelayDeleteOutcome::Deleted => Ok(()),
            RelayDeleteOutcome::PreservedComplete => Ok(()),
            RelayDeleteOutcome::PermanentRefusal | RelayDeleteOutcome::TransientError => {
                Err(err_msg.unwrap_or_else(|| "could not delete attachment from server".into()))
            }
        }
    }

    /// Single unified durable relay-delete drainer invoked by `sync()`, unlock, cancel, outbox
    /// refusal, and chat deletion. Runs strictly outside `Engine::inner` and `peer_flush_lock`.
    pub(in crate::engine) async fn drain_pending_deletes(&self) {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return;
        }
        let (server, mut rows) = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return;
            }
            let Some(inner) = guard.as_ref() else {
                return;
            };
            if inner.state.pending_attachment_deletes.is_empty() {
                return;
            }
            (
                inner.server.clone(),
                inner.state.pending_attachment_deletes.clone(),
            )
        };

        // Run unconditional deletes BEFORE conditional deletes so unconditional dominates.
        rows.sort_by_key(|r| r.only_if_incomplete);

        for row in rows {
            if !self.is_live(vgen) {
                return;
            }
            let Ok(relay_id) = <[u8; 16]>::try_from(row.id.as_slice()) else {
                self.apply_delete_outcome_locked(vgen, &row, RelayDeleteOutcome::PermanentRefusal)
                    .await;
                continue;
            };
            // Skip if another row for `relay_id` already settled it earlier in this pass.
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
            if !self.uploads.try_begin_delete(relay_id) {
                continue;
            }
            let _del_guard = scopeguard::guard(relay_id, |id| {
                self.uploads.end_delete(&id);
            });
            let (outcome, _) = execute_relay_delete(&server, &row).await;
            if !self.is_live(vgen) {
                return;
            }
            self.apply_delete_outcome_locked(vgen, &row, outcome).await;
        }
    }

    /// Re-acquire `Engine::inner` after `execute_relay_delete`, reduce `pending_attachment_deletes`,
    /// mark any live-peer `HistoryEntry.gone = true` + `deleted_attachments`, and commit atomically.
    async fn apply_delete_outcome_locked(
        &self,
        vgen: u64,
        executed_row: &PendingAttachmentDelete,
        outcome: RelayDeleteOutcome,
    ) {
        if outcome == RelayDeleteOutcome::TransientError {
            return;
        }
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return;
        }
        let Some(inner) = guard.as_mut() else {
            return;
        };
        let saved_pending = inner.state.pending_attachment_deletes.clone();
        let targets = apply_relay_delete_outcome(
            &mut inner.state.pending_attachment_deletes,
            executed_row,
            outcome,
        );
        if inner.state.pending_attachment_deletes == saved_pending && targets.is_empty() {
            return;
        }

        if outcome != RelayDeleteOutcome::Deleted {
            if inner.save_state().await.is_err() {
                inner.state.pending_attachment_deletes = saved_pending;
            }
            return;
        }

        let Ok(relay_id) = <[u8; 16]>::try_from(executed_row.id.as_slice()) else {
            if inner.save_state().await.is_err() {
                inner.state.pending_attachment_deletes = saved_pending;
            }
            return;
        };

        self.settle_deleted_targets_locked(vgen, inner, relay_id, &targets, saved_pending)
            .await;
    }

    async fn settle_deleted_targets_locked(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        relay_id: [u8; 16],
        targets: &[SettledPeerTarget],
        saved_pending: Vec<PendingAttachmentDelete>,
    ) {
        let mut saved_contacts_deleted: Vec<(PublicKey, Vec<crate::vault::DeletedAttachment>)> =
            Vec::new();
        let mut saved_contacts_outbox: Vec<(PublicKey, Vec<crate::vault::Outgoing>)> = Vec::new();
        let mut history_updates: Vec<(PublicKey, u64, HistoryEntry)> = Vec::new();
        let mut outbox_updates: Vec<(PublicKey, u64, Option<OutgoingRecord>)> = Vec::new();
        let mut ui_gone_pairs: Vec<(PublicKey, u64)> = Vec::new();

        for target in targets {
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
            if !saved_contacts_deleted
                .iter()
                .any(|(p, _)| *p == target.peer)
            {
                saved_contacts_deleted
                    .push((target.peer, contact.state.deleted_attachments.clone()));
                saved_contacts_outbox.push((target.peer, contact.state.outbox.clone()));
            }
            let server_now = inner.client.clock().now();
            contact.record_deleted_attachment(&relay_id, target.expires, server_now);
            if let Some(idx) = target.history_index {
                ui_gone_pairs.push((target.peer, idx));
                if !relayed_in_flight
                    && let Some(pos) = contact.state.outbox.iter().position(|o| {
                        o.history_index == idx
                            && !o.dispatched
                            && o.attachment_id.as_slice() == relay_id.as_slice()
                    })
                {
                    contact.state.outbox.remove(pos);
                    outbox_updates.push((target.peer, idx, None));
                }
            }
        }

        // Read & mark matching HistoryEntries `gone = true`.
        for target in targets {
            let Some(idx) = target.history_index else {
                continue;
            };
            let matches_live = inner.contacts.iter().any(|c| {
                c.peer == target.peer && c.state.conversation_gen == target.conversation_gen
            });
            if !matches_live {
                continue;
            }
            if let Ok(Some(mut entry)) = inner.vault.entry(&target.peer, idx).await {
                let id_matches = matches!(
                    entry
                        .content
                        .as_ref()
                        .and_then(|c| c.kind.as_ref()),
                    Some(Kind::Attachment(ptr)) if ptr.id.as_slice() == relay_id.as_slice()
                );
                if id_matches {
                    let was_removed_outbox = outbox_updates
                        .iter()
                        .any(|(p, i, rec)| *p == target.peer && *i == idx && rec.is_none());
                    let mut changed = false;
                    if !entry.gone {
                        entry.gone = true;
                        changed = true;
                    }
                    if was_removed_outbox && entry.delivery() == Delivery::Pending {
                        entry.set_delivery(Delivery::Failed);
                        changed = true;
                    }
                    if changed {
                        history_updates.push((target.peer, idx, entry));
                    }
                }
            }
        }

        if inner
            .save_with(&history_updates, &outbox_updates)
            .await
            .is_err()
        {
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
            return;
        }
        if !self.is_live(vgen) {
            return;
        }
        for (peer, idx) in &ui_gone_pairs {
            self.uploads
                .remove_preview_files_for_relay_id(peer, &relay_id);
            self.media.remove_attachment_chunks(peer, &relay_id);
            self.ui.gone.update(|gone| {
                gone.insert((*peer, *idx));
            });
            self.ui.held.update(|held| {
                held.remove(&(*peer, *idx));
            });
        }
        // Push per-row UI updates for any displayed chat.
        for (peer, idx, entry) in &history_updates {
            self.show_changes(inner, peer, &[(*idx, entry.clone())]);
        }
    }

    /// Compensating relay cancel for a freshly allocated `StartUpload` that could not be committed
    /// (because the contact/attempt vanished while `StartUpload` was in flight or IDB save failed).
    /// NEVER called on relay-ID collision or vault teardown (`!is_live(vgen)`).
    pub(super) async fn cancel_allocated_upload_or_stage_peerless(
        &self,
        vgen: u64,
        server: &str,
        upload: Upload,
    ) {
        if !self.is_live(vgen) {
            return;
        }
        let relay_id = *upload.id();
        let token = upload.token().to_vec();
        let key = upload.key().to_vec();
        let expires = upload.expires().unwrap_or_default();
        let row = PendingAttachmentDelete {
            id: relay_id.to_vec(),
            key,
            peer: Vec::new(),
            conversation_gen: 0,
            history_index: None,
            upload_token: token,
            only_if_incomplete: false,
            expires,
        };
        let (outcome, _) = execute_relay_delete(server, &row).await;
        if outcome != RelayDeleteOutcome::TransientError || !self.is_live(vgen) {
            return;
        }
        // Persist peerless durable delete so `sync()` finishes cleaning up once online.
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return;
        }
        if let Some(inner) = guard.as_mut() {
            let server_now = inner.client.clock().now();
            let saved = inner.state.pending_attachment_deletes.clone();
            if enqueue_pending_delete(
                &mut inner.state.pending_attachment_deletes,
                row,
                server_now,
                HARD_MAX_PENDING_ATTACHMENT_DELETES,
            ) && inner.save_state().await.is_err()
            {
                inner.state.pending_attachment_deletes = saved;
            }
        }
    }

    /// Mark an attachment `gone = true` after observing HTTP 404 (`NotFound`) during download or
    /// streaming, strictly scoped to `expected_gen`.
    pub(in crate::engine) async fn note_gone_by_id_for_gen(
        &self,
        peer: &PublicKey,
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
        let mut history_updates: Vec<(PublicKey, u64, HistoryEntry)> = Vec::new();
        let mut expires = 0u64;
        if let Some(idx) = index_hint
            && let Ok(Some(mut entry)) = inner.vault.entry(peer, idx).await
            && let Some(Kind::Attachment(ptr)) =
                entry.content.as_ref().and_then(|c| c.kind.as_ref())
            && ptr.id.as_slice() == relay_id.as_slice()
        {
            expires = ptr.expires;
            if !entry.gone {
                entry.gone = true;
                history_updates.push((*peer, idx, entry));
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
        let mut outbox_updates: Vec<(PublicKey, u64, Option<OutgoingRecord>)> = Vec::new();
        let saved_outbox = inner.contact(peer).map(|c| c.state.outbox.clone());
        if let Some(cp) = matching_cp
            && let Ok(attempt_id) = <[u8; 16]>::try_from(cp.attempt_id.as_slice())
        {
            self.uploads.abort_attempt(&attempt_id);
            upload_mutation = UploadMutation::Delete {
                peer: *peer,
                attempt_id,
            };
            cancelled_attempt = Some(attempt_id);
            if let Some(contact) = inner.contact(peer)
                && let Some(pos) = contact.state.outbox.iter().position(|o| {
                    o.history_index == cp.history_index
                        && !o.dispatched
                        && o.attachment_id.as_slice() == relay_id.as_slice()
                })
            {
                let removed = contact.state.outbox.remove(pos);
                outbox_updates.push((*peer, removed.history_index, None));
                if let Some((_, _, e)) = history_updates
                    .iter_mut()
                    .find(|(p, i, _)| p == peer && *i == removed.history_index)
                {
                    e.set_delivery(Delivery::Failed);
                } else if let Ok(Some(mut entry)) =
                    inner.vault.entry(peer, removed.history_index).await
                {
                    entry.set_delivery(Delivery::Failed);
                    entry.gone = true;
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
            if let Some(contact) = inner.contact(peer) {
                contact.state.deleted_attachments = saved_deleted;
                if let Some(saved_ob) = saved_outbox {
                    contact.state.outbox = saved_ob;
                }
            }
            return Err(describe(&e));
        }
        if !self.is_live(vgen) {
            return Ok(());
        }
        if let Some(attempt_id) = cancelled_attempt {
            self.uploads.remove_upload_file(&attempt_id);
            self.uploads.clear_paused_for_sign_in(&attempt_id);
            self.remove_upload_view(&attempt_id);
        }
        if let Some(idx) = index_hint {
            self.ui.gone.update(|gone| {
                gone.insert((*peer, idx));
            });
            self.ui.held.update(|held| {
                held.remove(&(*peer, idx));
            });
        }
        if !history_updates.is_empty() {
            let ui_changes: Vec<(u64, HistoryEntry)> = history_updates
                .iter()
                .map(|(_, idx, e)| (*idx, e.clone()))
                .collect();
            self.show_changes(inner, peer, &ui_changes);
        }
        Ok(())
    }

    /// Collect peerless [`PendingAttachmentDelete`] rows for all `Uploading` records belonging to
    /// `peer` during chat deletion (`delete_inner`) and detach any existing peer-scoped pending
    /// delete rows so ZERO peer identity remains persisted after `Vault::forget(peer)`.
    pub(in crate::engine) async fn stage_peerless_deletes_for_chat_delete(
        &self,
        inner: &Inner<V>,
        peer: &PublicKey,
        outbox: &[crate::vault::Outgoing],
        staged_deletes: &mut Vec<PendingAttachmentDelete>,
    ) {
        let server_now = inner.client.clock().now();
        // 1. Detach any existing peer-scoped rows in `staged_deletes`.
        detach_peer_pending_deletes(staged_deletes, peer);

        // 2. Inspect every tracked upload checkpoint for `peer` via `transition_attempt(..., ChatDeleted)`.
        let checkpoints = inner.vault.tracked_upload_checkpoints(Some(peer));
        for cp in checkpoints {
            if !cp.is_uploading() {
                continue;
            }
            let outbox_link = if outbox
                .iter()
                .any(|o| o.history_index == cp.history_index && !o.dispatched)
            {
                OutboxLink::Undispatched
            } else {
                OutboxLink::DispatchedOrSent
            };
            let (relay_id, key, upload_token, expires, only_if_incomplete) =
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
                            pending.key.clone(),
                            pending.token.clone(),
                            pending.expires,
                            only_if_incomplete,
                        )
                    }
                    Ok(None) | Err(_) => {
                        // Corrupt PendingUpload: harvest `(relay_id, key, expires)` from intact HistoryEntry if possible.
                        let mut harvested_key = Vec::new();
                        let mut harvested_expires = 0u64;
                        if let Ok(Some(entry)) = inner.vault.entry(peer, cp.history_index).await
                            && let Some(Kind::Attachment(ptr)) =
                                entry.content.as_ref().and_then(|c| c.kind.as_ref())
                            && ptr.id == cp.relay_id
                        {
                            harvested_key = ptr.key.clone();
                            harvested_expires = ptr.expires;
                        }
                        (
                            cp.relay_id.clone(),
                            harvested_key,
                            Vec::new(),
                            harvested_expires,
                            outbox_link == OutboxLink::DispatchedOrSent,
                        )
                    }
                };
            if relay_id.len() == 16 && (key.len() == 32 || upload_token.len() == 16) {
                enqueue_pending_delete(
                    staged_deletes,
                    PendingAttachmentDelete {
                        id: relay_id,
                        key,
                        peer: Vec::new(),
                        conversation_gen: 0,
                        history_index: None,
                        upload_token,
                        only_if_incomplete,
                        expires,
                    },
                    server_now,
                    HARD_MAX_PENDING_ATTACHMENT_DELETES,
                );
            }
        }
    }
}
