use super::*;
use crate::content::Kind;
use crate::engine::TrustedExpiry;
use crate::engine::attachments::expected_chunk_len;
use crate::engine::attachments::machine::{
    HARD_MAX_PENDING_ATTACHMENT_DELETES, enqueue_pending_delete,
};
use crate::engine::{Engine, VaultStore, WAITS_SIGN_IN};
use crate::state::{Delivery, UploadPauseReason, UploadState};
use crate::vault::{
    HistoryEntry, LoadedUpload, PendingAttachmentDelete, UploadMutation, ZeroizingHistoryEntry,
};
use leptos::prelude::*;
use pq_identity::AccountId;
use session::attachment;
use sha2::{Digest, Sha256};
use std::collections::HashSet;

impl<V: VaultStore> Engine<V> {
    /// Reconcile persisted `UploadCheckpoint` / `PendingUpload` records on unlock (or retry on
    /// sync after a transient IDB error):
    /// - Preserves isolated-contact uploads untouched.
    /// - Validates every persisted `PendingUpload` (`P2-8`), recovering missing or untrusted
    ///   credentials from digest-verified unsealed outgoing records (`P2-10`, `#8`, `#9`) before
    ///   retiring corrupt/expired rows, and respecting competing relay owners (`#2`).
    /// - Quarantines waiting ownership conflicts (`#16`) instead of repeatedly re-allocating.
    /// - Reconciles batch scheduler state once at the end of the pass (`#28`).
    pub(in crate::engine) async fn restore_uploads_from_vault(&self) {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return;
        }
        // Consume the retry flag BEFORE snapshotting `pending_terminations` so any concurrent
        // termination failure arriving during this pass is never erased on exit.
        self.uploads.set_restore_needed(false);
        let mut had_transient_err = false;
        let mut needs_delete_drain = false;

        // First retry any authoritative relay terminal events (`RelayNotFound` / `RelayPermanentError`)
        // whose vault commit failed transiently, strictly outside `Engine::inner` so
        // `apply_attempt_termination` acquires `peer_flush_lock -> Engine::inner` cleanly.
        for (attempt_id, peer, expected_gen, event) in self.uploads.pending_terminations() {
            if !self.is_live(vgen) {
                return;
            }
            let matches_gen = {
                let guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    return;
                }
                guard.as_ref().is_some_and(|inner| {
                    inner
                        .vault
                        .tracked_upload_checkpoint(&peer, &attempt_id)
                        .is_some_and(|cp| cp.conversation_gen == expected_gen)
                })
            };
            if !matches_gen {
                if self.is_live(vgen) {
                    self.uploads.clear_pending_termination(&attempt_id);
                }
                continue;
            }
            if self.uploads.is_cancelling(&attempt_id) {
                had_transient_err = true;
                continue;
            }
            if self
                .apply_attempt_termination(vgen, peer, attempt_id, event)
                .await
                .is_err()
            {
                had_transient_err = true;
            }
        }

        {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return;
            }
            let Some(inner) = guard.as_mut() else {
                return;
            };
            let loaded_uploads = match inner.vault.load_uploads_for_checkpoints(None).await {
                _ if !self.is_live(vgen) => return,
                Ok(list) => list,
                Err(_) => {
                    had_transient_err = true;
                    Vec::new()
                }
            };
            let mut retired_any = false;

            for (peer, cp, outcome) in loaded_uploads {
                if !self.is_live(vgen) {
                    return;
                }
                let Ok(attempt_id) = <[u8; 16]>::try_from(cp.attempt_id.as_slice()) else {
                    continue;
                };
                // R8-3: Never advance, retire, or call `forget_upload` on an attempt whose user
                // cancellation is latched waiting on `peer_flush_lock`.
                if self.uploads.is_cancelling(&attempt_id) {
                    had_transient_err = true;
                    continue;
                }

                let live_contact_gen = inner
                    .contacts
                    .iter()
                    .find(|c| c.peer == peer)
                    .map(|c| c.state.conversation_gen);
                let loaded = match outcome {
                    LoadedUpload::Intact(v) => Some(*v),
                    LoadedUpload::MissingOrCorrupt => None,
                };

                // Round 8e M1: Preserve upload checkpoints belonging to a quarantined (skipped)
                // contact without activating, transmitting, or orphan-deleting them.
                if live_contact_gen.is_none()
                    && inner.quarantined_contact_gen(&peer) == Some(cp.conversation_gen)
                {
                    continue;
                }

                // Orphan or stale conversation generation: retire and stage peerless cleanup.
                if live_contact_gen != Some(cp.conversation_gen) {
                    let saved_pending = inner.state.pending_attachment_deletes.clone();
                    let (staged_enqueued, staged_alloc) = match self
                        .stage_delete_for_staged_allocation(vgen, inner, peer, &attempt_id)
                        .await
                    {
                        Ok(res) => res,
                        Err(_) => {
                            inner.state.pending_attachment_deletes = saved_pending;
                            had_transient_err = true;
                            needs_delete_drain = true;
                            continue;
                        }
                    };
                    if !self.is_live(vgen) {
                        return;
                    }
                    if staged_enqueued {
                        needs_delete_drain = true;
                    }
                    if let Some(pending) = loaded.as_ref()
                        && pending.is_uploading()
                        && pending.relay_id.len() == 16
                        && (pending.key.len() == 32 || pending.token.len() == 16)
                        && inner.trusted_expiry(pending.expires) != TrustedExpiry::Expired
                    {
                        let prune_now = inner.trusted_server_now_for_prune();
                        if !enqueue_pending_delete(
                            &mut inner.state.pending_attachment_deletes,
                            PendingAttachmentDelete {
                                id: pending.relay_id.clone(),
                                key: pending.key.clone(),
                                peer: Vec::new(),
                                conversation_gen: 0,
                                history_index: None,
                                upload_token: pending.token.clone(),
                                only_if_incomplete: true,
                                expires: pending.expires,
                            },
                            prune_now,
                            HARD_MAX_PENDING_ATTACHMENT_DELETES,
                        ) {
                            inner.state.pending_attachment_deletes = saved_pending;
                            if self.is_live(vgen)
                                && let Some(staged) = staged_alloc
                            {
                                self.uploads.put_staged_allocation(attempt_id, peer, staged);
                            }
                            had_transient_err = true;
                            needs_delete_drain = true;
                            continue;
                        }
                        needs_delete_drain = true;
                    }
                    if inner
                        .commit_upload_tx(UploadMutation::Delete { peer, attempt_id }, &[], &[])
                        .await
                        .is_err()
                    {
                        inner.state.pending_attachment_deletes = saved_pending;
                        if self.is_live(vgen)
                            && let Some(staged) = staged_alloc
                        {
                            self.uploads.put_staged_allocation(attempt_id, peer, staged);
                        }
                        had_transient_err = true;
                    } else if self.is_live(vgen) {
                        retired_any = true;
                        self.uploads.abort_attempt(&attempt_id);
                        self.uploads.remove_upload_file(&attempt_id);
                        self.uploads.clear_paused_for_sign_in(&attempt_id);
                        self.uploads.clear_deferred_retry(&attempt_id);
                        self.uploads.clear_quarantined(&attempt_id);
                        self.remove_upload_view(&attempt_id);
                        if let Ok(rid) = <[u8; 16]>::try_from(cp.relay_id.as_slice()) {
                            self.uploads.remove_preview_files_for_relay_id(&peer, &rid);
                            self.media.remove_attachment_chunks(&peer, &rid);
                        }
                    }
                    continue;
                }

                // P2-8 / `#9`: Validate `PendingUpload`; malformed records route through the
                // corrupt-upload recovery branch with `key_from_invalid_record = true` so a
                // digest-verified `HistoryEntry` or `OutgoingRecord` overrides any untrusted key.
                let (validated_pending, invalid_creds) = match loaded {
                    Some(p) => match p.validate() {
                        Ok(total_chunks) => {
                            (Some((p, total_chunks)), UploadDeleteCredentials::default())
                        }
                        Err(_) => (None, UploadDeleteCredentials::from_invalid_pending(&p)),
                    },
                    None => (None, UploadDeleteCredentials::default()),
                };

                // Missing, corrupt, or invalid `PendingUpload` for a live contact.
                let Some((mut pending, total_chunks)) = validated_pending else {
                    let mut entry_opt = match inner.vault.entry(&peer, cp.history_index).await {
                        _ if !self.is_live(vgen) => return,
                        Ok(v) => v.map(ZeroizingHistoryEntry::new),
                        Err(crate::vault::Error::Corrupt(_)) => None,
                        Err(_) => {
                            had_transient_err = true;
                            continue;
                        }
                    };
                    let mut creds = invalid_creds;
                    let saved_outbox = inner.contact(&peer).map(|c| c.state.outbox.clone());
                    let saved_pending = inner.state.pending_attachment_deletes.clone();
                    let mut history_updates =
                        scopeguard::guard(Vec::<(AccountId, u64, HistoryEntry)>::new(), |mut v| {
                            for (_, _, e) in &mut v {
                                e.zeroize_secrets();
                            }
                        });
                    let mut outbox_updates = Vec::new();
                    let mut removed_any_outbox = false;
                    let mut removed_undispatched_fresh = false;
                    let mut removed_previously_announced = false;
                    let mut removed_prior_place = 0u64;
                    let relayed_in_flight = inner
                        .in_flight_push
                        .get(&peer)
                        .is_some_and(|f| f.history_index == cp.history_index && f.relayed);
                    let cp_is_deleted = cp.is_uploading()
                        && inner
                            .contacts
                            .iter()
                            .find(|c| c.peer == peer)
                            .is_some_and(|c| c.is_attachment_deleted(&cp.relay_id));
                    let expected_digest: Vec<u8> = inner
                        .contacts
                        .iter()
                        .find(|c| c.peer == peer && c.state.conversation_gen == cp.conversation_gen)
                        .and_then(|c| {
                            c.state
                                .outbox
                                .iter()
                                .find(|o| {
                                    outbox_row_matches_attempt(
                                        o,
                                        cp.history_index,
                                        &attempt_id,
                                        &cp.relay_id,
                                        cp.is_waiting(),
                                    )
                                })
                                .map(|o| o.content_digest.clone())
                        })
                        .unwrap_or_default();

                    let entry_matches_cp =
                        entry_opt
                            .as_ref()
                            .and_then(|g| g.as_ref())
                            .is_some_and(|entry| {
                                history_entry_matches_upload_attempt(
                                    entry,
                                    cp.is_waiting(),
                                    &cp.relay_id,
                                    None,
                                    &expected_digest,
                                )
                            });
                    if cp.is_uploading()
                        && entry_matches_cp
                        && let Some(Kind::Attachment(ptr)) = entry_opt
                            .as_ref()
                            .and_then(|g| g.as_ref())
                            .and_then(|e| e.content.as_ref())
                            .and_then(|c| c.kind.as_ref())
                    {
                        creds.absorb_pointer(ptr, &cp.relay_id);
                    }
                    // P2-10 / `#8` / `#9`: Recover digest-verified unsealed outgoing pointer's key
                    // & expiry whenever `creds` lacks a verified 32-byte key.
                    if cp.is_uploading()
                        && !cp_is_deleted
                        && creds.needs_verified_key()
                        && cp.relay_id.len() == 16
                    {
                        if recover_credentials_from_unsealed_outgoing(
                            inner,
                            &peer,
                            cp.history_index,
                            &cp.relay_id,
                            &expected_digest,
                            &mut creds,
                        )
                        .await
                        .is_err()
                        {
                            had_transient_err = true;
                            continue;
                        }
                        if !self.is_live(vgen) {
                            return;
                        }
                    }
                    let cp_relay_arr = <[u8; 16]>::try_from(cp.relay_id.as_slice()).ok();
                    let ptr_is_expired = cp.is_uploading()
                        && inner.trusted_expiry(creds.expires) == TrustedExpiry::Expired;

                    // Inspect owned outbox row BEFORE removing so we know whether a competing
                    // owner exists (`#2`)!
                    let owned_pos = if !relayed_in_flight {
                        inner.contacts.iter().find_map(|c| {
                            (c.peer == peer && c.state.conversation_gen == cp.conversation_gen)
                                .then(|| {
                                    c.state.outbox.iter().position(|o| {
                                        !o.dispatched
                                            && outbox_row_matches_attempt(
                                                o,
                                                cp.history_index,
                                                &attempt_id,
                                                &cp.relay_id,
                                                cp.is_waiting(),
                                            )
                                    })
                                })?
                        })
                    } else {
                        None
                    };
                    // `#2`: Suppress ALL relay-level cleanup (both conditional and unconditional
                    // deletes, and relay-wide preview/chunk eviction) if ANY competing checkpoint
                    // or surviving outbox row references `cp_relay_arr`!
                    let allow_relay_cleanup = cp_relay_arr.is_some_and(|rid| {
                        !relay_id_has_competing_owner(
                            inner,
                            &peer,
                            cp.conversation_gen,
                            Some(&attempt_id),
                            owned_pos,
                            &rid,
                        )
                    });
                    let can_stage_delete = cp.is_uploading()
                        && allow_relay_cleanup
                        && creds.has_valid_credential()
                        && !ptr_is_expired
                        && !cp_is_deleted;

                    if let Some(pos) = owned_pos
                        && let Some(contact) = inner.contact(&peer)
                    {
                        let keep_resend_for_conditional =
                            contact.state.outbox[pos].protects_completed_blob() && can_stage_delete;
                        if !keep_resend_for_conditional {
                            let removed_row = contact.state.outbox.remove(pos);
                            removed_any_outbox = true;
                            removed_undispatched_fresh = !removed_row.protects_completed_blob();
                            removed_previously_announced = removed_row.previously_announced;
                            removed_prior_place = removed_row.prior_place;
                            let has_remaining = contact
                                .state
                                .outbox
                                .iter()
                                .any(|o| o.history_index == cp.history_index);
                            if !has_remaining {
                                outbox_updates.push((peer, cp.history_index, None));
                            }
                        }
                    }
                    let has_remaining_at_cp = inner
                        .contacts
                        .iter()
                        .find(|c| c.peer == peer && c.state.conversation_gen == cp.conversation_gen)
                        .is_some_and(|c| {
                            c.state
                                .outbox
                                .iter()
                                .any(|o| o.history_index == cp.history_index)
                        });
                    if can_stage_delete {
                        let prune_now = inner.trusted_server_now_for_prune();
                        if !enqueue_pending_delete(
                            &mut inner.state.pending_attachment_deletes,
                            PendingAttachmentDelete {
                                id: cp.relay_id.clone(),
                                key: creds.key.clone(),
                                peer: peer.as_bytes().to_vec(),
                                conversation_gen: cp.conversation_gen,
                                history_index: (entry_matches_cp && !has_remaining_at_cp)
                                    .then_some(cp.history_index),
                                upload_token: creds.token.clone(),
                                only_if_incomplete: !removed_undispatched_fresh,
                                expires: creds.expires,
                            },
                            prune_now,
                            HARD_MAX_PENDING_ATTACHMENT_DELETES,
                        ) {
                            if let Some(ob) = saved_outbox
                                && let Some(c) = inner.contact(&peer)
                            {
                                c.state.outbox = ob;
                            }
                            inner.state.pending_attachment_deletes = saved_pending;
                            had_transient_err = true;
                            needs_delete_drain = true;
                            continue;
                        }
                        needs_delete_drain = true;
                    }
                    if !has_remaining_at_cp
                        && entry_matches_cp
                        && let Some(mut entry) = entry_opt.as_mut().and_then(|g| g.take())
                    {
                        let mark_gone = (removed_undispatched_fresh
                            && (cp.is_waiting() || allow_relay_cleanup))
                            || ptr_is_expired
                            || cp_is_deleted;
                        if mark_gone || removed_any_outbox {
                            let mut changed = false;
                            if removed_any_outbox && entry.delivery() == Delivery::Pending {
                                if removed_previously_announced {
                                    entry.set_delivery(Delivery::Sent);
                                    if entry.place == 0 && removed_prior_place > 0 {
                                        entry.place = removed_prior_place;
                                    }
                                } else {
                                    entry.set_delivery(Delivery::Failed);
                                }
                                changed = true;
                            } else if removed_previously_announced
                                && entry.place == 0
                                && removed_prior_place > 0
                            {
                                entry.place = removed_prior_place;
                                changed = true;
                            }
                            if mark_gone && !entry.gone {
                                entry.gone = true;
                                changed = true;
                            }
                            if changed {
                                history_updates.push((peer, cp.history_index, entry));
                            } else {
                                entry.zeroize_secrets();
                            }
                        } else {
                            entry.zeroize_secrets();
                        }
                    }
                    let (staged_enqueued, staged_alloc) = match self
                        .stage_delete_for_staged_allocation(vgen, inner, peer, &attempt_id)
                        .await
                    {
                        Ok(res) => res,
                        Err(_) => {
                            if let Some(ob) = saved_outbox
                                && let Some(c) = inner.contact(&peer)
                            {
                                c.state.outbox = ob;
                            }
                            inner.state.pending_attachment_deletes = saved_pending;
                            had_transient_err = true;
                            needs_delete_drain = true;
                            continue;
                        }
                    };
                    if !self.is_live(vgen) {
                        return;
                    }
                    if staged_enqueued {
                        needs_delete_drain = true;
                    }
                    if inner
                        .commit_upload_tx(
                            UploadMutation::Delete { peer, attempt_id },
                            &history_updates,
                            &outbox_updates,
                        )
                        .await
                        .is_err()
                    {
                        if let Some(ob) = saved_outbox
                            && let Some(c) = inner.contact(&peer)
                        {
                            c.state.outbox = ob;
                        }
                        inner.state.pending_attachment_deletes = saved_pending;
                        if self.is_live(vgen)
                            && let Some(staged) = staged_alloc
                        {
                            self.uploads.put_staged_allocation(attempt_id, peer, staged);
                        }
                        had_transient_err = true;
                    } else if self.is_live(vgen) {
                        retired_any = true;
                        self.uploads.abort_attempt(&attempt_id);
                        self.uploads.remove_upload_file(&attempt_id);
                        self.uploads.clear_paused_for_sign_in(&attempt_id);
                        self.uploads.clear_deferred_retry(&attempt_id);
                        self.uploads.clear_quarantined(&attempt_id);
                        self.remove_upload_view(&attempt_id);
                        if allow_relay_cleanup && let Some(rid) = cp_relay_arr {
                            self.uploads.remove_preview_files_for_relay_id(&peer, &rid);
                            self.media.remove_attachment_chunks(&peer, &rid);
                        }
                        if removed_any_outbox {
                            for (p, idx, rec) in &outbox_updates {
                                if rec.is_none() {
                                    self.on_outbox_index_settled(inner, p, *idx);
                                }
                            }
                            if outbox_updates.is_empty() {
                                self.reconcile_peer_sign_in_wait(inner, &peer);
                            }
                        }
                        // `#26`: Only remove `(peer, cp.history_index)` from `ui.held` when NO
                        // outbox row survives at `cp.history_index`.
                        if !has_remaining_at_cp && (removed_any_outbox || entry_matches_cp) {
                            self.ui.held.update(|held| {
                                held.remove(&(peer, cp.history_index));
                            });
                        }
                        if !history_updates.is_empty() {
                            if history_updates.iter().any(|(_, _, e)| e.gone) {
                                self.ui.gone.update(|gone| {
                                    gone.insert((peer, cp.history_index));
                                });
                            }
                            let ui_changes = scopeguard::guard(
                                history_updates
                                    .iter()
                                    .map(|(_, idx, e)| (*idx, e.clone()))
                                    .collect::<Vec<_>>(),
                                |mut v| {
                                    for (_, e) in &mut v {
                                        e.zeroize_secrets();
                                    }
                                },
                            );
                            self.show_changes(inner, &peer, &ui_changes);
                            self.ui.files_revision.update(|v| {
                                *v = v.wrapping_add(1);
                            });
                        }
                    }
                    continue;
                };

                // Live intact & validated `PendingUpload`: check crash recovery, completion,
                // staleness, expiry, or deletion (`P2-8`).
                if pending.is_uploading()
                    && pending.encrypted > pending.uploaded
                    && pending.uploaded < total_chunks
                    && !self.uploads.is_active(&attempt_id)
                    && pending.sealed_chunk_hash.len() == 32
                    && let Ok(rid) = <[u8; 16]>::try_from(pending.relay_id.as_slice())
                    && let Some(key) = crate::engine::attachments::copy_zeroizing_array::<
                        { attachment::KEY_LENGTH },
                    >(&pending.key)
                    && let Some(expected_len) =
                        expected_chunk_len(pending.size, pending.uploaded, total_chunks)
                {
                    let idx = pending.uploaded;
                    match inner.vault.chunk(&peer, &rid, idx).await {
                        _ if !self.is_live(vgen) => return,
                        Ok(Some(ct)) => {
                            let last = idx + 1 == total_chunks;
                            if let Ok(plain) = attachment::decrypt_chunk(&key, &rid, idx, last, &ct)
                            {
                                let plain = zeroize::Zeroizing::new(plain);
                                if plain.len() == expected_len
                                    && Sha256::digest(plain.as_slice()).as_slice()
                                        == pending.sealed_chunk_hash.as_slice()
                                {
                                    pending.uploaded = idx + 1;
                                    pending.clear_sealed_chunk_hash();
                                    if pending.uploaded < total_chunks
                                        && inner.vault.save_upload(&peer, &pending).await.is_err()
                                    {
                                        had_transient_err = true;
                                        continue;
                                    }
                                    if !self.is_live(vgen) {
                                        return;
                                    }
                                }
                            }
                        }
                        Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {}
                        Err(_) => {
                            had_transient_err = true;
                        }
                    }
                }
                if self.uploads.is_cancelling(&attempt_id) {
                    had_transient_err = true;
                    continue;
                }
                // P2-8: Completion requires exact equality with validated `total_chunks`.
                if pending.is_uploading() && pending.uploaded == total_chunks {
                    if inner.vault.forget_upload(&peer, &attempt_id).await.is_err() {
                        had_transient_err = true;
                    } else if self.is_live(vgen) {
                        retired_any = true;
                        self.uploads.abort_attempt(&attempt_id);
                        self.uploads.remove_upload_file(&attempt_id);
                        self.uploads.clear_paused_for_sign_in(&attempt_id);
                        self.uploads.clear_deferred_retry(&attempt_id);
                        self.uploads.clear_quarantined(&attempt_id);
                        self.remove_upload_view(&attempt_id);
                    }
                    continue;
                }
                if pending.is_waiting() {
                    let placeholder_digest = waiting_placeholder_digest(&pending);
                    let waiting_row_digest = inner.contacts.iter().find_map(|c| {
                        (c.peer == peer && c.state.conversation_gen == pending.conversation_gen)
                            .then(|| {
                                c.state
                                    .outbox
                                    .iter()
                                    .find(|o| {
                                        outbox_row_matches_waiting_attempt(
                                            o,
                                            pending.history_index,
                                            &attempt_id,
                                            &placeholder_digest,
                                        )
                                    })
                                    .map(|o| o.content_digest.clone())
                            })?
                    });
                    if waiting_row_digest.is_none() {
                        let saved_pending = inner.state.pending_attachment_deletes.clone();
                        let (staged_enqueued, staged_alloc) = match self
                            .stage_delete_for_staged_allocation(vgen, inner, peer, &attempt_id)
                            .await
                        {
                            Ok(res) => res,
                            Err(_) => {
                                inner.state.pending_attachment_deletes = saved_pending;
                                had_transient_err = true;
                                needs_delete_drain = true;
                                continue;
                            }
                        };
                        if !self.is_live(vgen) {
                            return;
                        }
                        if staged_enqueued {
                            needs_delete_drain = true;
                        }
                        let drop_res = if staged_enqueued {
                            inner
                                .commit_upload_tx(
                                    UploadMutation::Delete { peer, attempt_id },
                                    &[],
                                    &[],
                                )
                                .await
                        } else {
                            inner.vault.forget_upload(&peer, &attempt_id).await
                        };
                        if drop_res.is_err() {
                            inner.state.pending_attachment_deletes = saved_pending;
                            if self.is_live(vgen)
                                && let Some(staged) = staged_alloc
                            {
                                self.uploads.put_staged_allocation(attempt_id, peer, staged);
                            }
                            had_transient_err = true;
                        } else if self.is_live(vgen) {
                            retired_any = true;
                            self.uploads.abort_attempt(&attempt_id);
                            self.uploads.remove_upload_file(&attempt_id);
                            self.uploads.clear_paused_for_sign_in(&attempt_id);
                            self.uploads.clear_deferred_retry(&attempt_id);
                            self.uploads.clear_quarantined(&attempt_id);
                            self.remove_upload_view(&attempt_id);
                            let still_at_idx = inner
                                .contacts
                                .iter()
                                .find(|c| {
                                    c.peer == peer
                                        && c.state.conversation_gen == pending.conversation_gen
                                })
                                .is_some_and(|c| {
                                    c.state
                                        .outbox
                                        .iter()
                                        .any(|o| o.history_index == pending.history_index)
                                });
                            if !still_at_idx {
                                self.ui.held.update(|held| {
                                    held.remove(&(peer, pending.history_index));
                                });
                            }
                        }
                        continue;
                    }
                    // `#16`: Detect readable ownership conflict at `pending.history_index` during
                    // restore and quarantine the attempt from automatic `StartUpload` retry loops!
                    let row_digest = waiting_row_digest.unwrap_or_default();
                    let entry_conflict = match inner.vault.entry(&peer, pending.history_index).await
                    {
                        _ if !self.is_live(vgen) => return,
                        Ok(Some(entry)) => {
                            let guard = ZeroizingHistoryEntry::new(entry);
                            guard.as_ref().is_some_and(|e| {
                                !history_entry_matches_waiting_upload(e, &pending, &row_digest)
                            })
                        }
                        Ok(None) | Err(crate::vault::Error::Corrupt(_)) => false,
                        Err(_) => {
                            had_transient_err = true;
                            continue;
                        }
                    };
                    if entry_conflict {
                        self.uploads.mark_quarantined(attempt_id);
                        if !self.uploads.is_active(&attempt_id) {
                            let msg = format!(
                                "the upload of {} no longer matches its message",
                                crate::util::sanitize_filename(&pending.name)
                            );
                            self.show_upload_view_with_reason(
                                peer,
                                &pending,
                                UploadState::Paused(msg),
                                Some(UploadPauseReason::Error),
                            );
                        }
                        continue;
                    }
                    self.uploads.clear_quarantined(&attempt_id);
                    if !self.uploads.is_active(&attempt_id) {
                        // Round 8e H2: Automatically restore persisted encrypted browser voice
                        // recordings from Vault v4 so reloading while offline/waiting never asks
                        // the user to pick a non-existent disk file.
                        if pending.voice_note && !self.uploads.has_upload_file(&attempt_id) {
                            match inner
                                .vault
                                .upload_source(&peer, &attempt_id, pending.conversation_gen)
                                .await
                            {
                                _ if !self.is_live(vgen) => return,
                                Ok(Some(bytes)) if bytes.len() as u64 == pending.size => {
                                    let restored = crate::engine::attachments::ChunkSource::from_zeroizing_bytes(
                                        pending.name.clone(),
                                        pending.mime.clone(),
                                        bytes,
                                    );
                                    self.uploads.insert_upload_file(attempt_id, peer, restored);
                                }
                                Ok(_) | Err(crate::vault::Error::Corrupt(_)) => {}
                                Err(_) => {
                                    had_transient_err = true;
                                }
                            }
                        }
                        self.ui.held.update(|held| {
                            held.insert((peer, pending.history_index));
                        });
                        let (msg, pause_reason) = if !self.uploads.has_upload_file(&attempt_id) {
                            (RESUME_PICK_FILE, UploadPauseReason::PickFile)
                        } else if self.uploads.waiting_uploads_wait_sign_in()
                            || self.uploads.is_paused_for_sign_in(&attempt_id)
                        {
                            (WAITS_SIGN_IN, UploadPauseReason::SignIn)
                        } else {
                            self.uploads.mark_start_waiting_needed();
                            (WAITS_RETRY, UploadPauseReason::Error)
                        };
                        self.show_upload_view_with_reason(
                            peer,
                            &pending,
                            UploadState::Paused(msg.into()),
                            Some(pause_reason),
                        );
                    }
                    continue;
                }

                // Uploading phase: check if expired (strictly via trustworthy server time) or
                // already marked deleted/failed (`Round 8e H3`).
                let is_expired = inner.trusted_expiry(pending.expires) == TrustedExpiry::Expired;
                let is_deleted = inner
                    .contacts
                    .iter()
                    .find(|c| c.peer == peer)
                    .is_some_and(|c| c.is_attachment_deleted(&pending.relay_id));
                let mut loaded_entry = match inner.vault.entry(&peer, pending.history_index).await {
                    _ if !self.is_live(vgen) => return,
                    Ok(v) => v.map(ZeroizingHistoryEntry::new),
                    Err(crate::vault::Error::Corrupt(_)) => None,
                    Err(_) => {
                        had_transient_err = true;
                        continue;
                    }
                };
                let expected_digest: Vec<u8> = inner
                    .contacts
                    .iter()
                    .find(|c| {
                        c.peer == peer && c.state.conversation_gen == pending.conversation_gen
                    })
                    .and_then(|c| {
                        c.state
                            .outbox
                            .iter()
                            .find(|o| {
                                outbox_row_matches_attempt(
                                    o,
                                    pending.history_index,
                                    &attempt_id,
                                    &pending.relay_id,
                                    false,
                                )
                            })
                            .map(|o| o.content_digest.clone())
                    })
                    .unwrap_or_default();
                let entry_matches_pending = loaded_entry
                    .as_ref()
                    .and_then(|g| g.as_ref())
                    .is_some_and(|e| {
                        history_entry_matches_upload_attempt(
                            e,
                            false,
                            &pending.relay_id,
                            Some(&pending),
                            &expected_digest,
                        )
                    });
                let entry_failed_or_gone = entry_matches_pending
                    && loaded_entry
                        .as_ref()
                        .and_then(|g| g.as_ref())
                        .is_some_and(|e| e.gone || e.delivery() == Delivery::Failed);
                if is_expired || is_deleted || entry_failed_or_gone {
                    let saved_outbox = inner.contact(&peer).map(|c| c.state.outbox.clone());
                    let saved_pending = inner.state.pending_attachment_deletes.clone();
                    let mut history_updates =
                        scopeguard::guard(Vec::<(AccountId, u64, HistoryEntry)>::new(), |mut v| {
                            for (_, _, e) in &mut v {
                                e.zeroize_secrets();
                            }
                        });
                    let mut outbox_updates = Vec::new();
                    let relayed_in_flight = inner
                        .in_flight_push
                        .get(&peer)
                        .is_some_and(|f| f.history_index == pending.history_index && f.relayed);
                    let entry_is_gone = entry_matches_pending
                        && loaded_entry
                            .as_ref()
                            .and_then(|g| g.as_ref())
                            .is_some_and(|e| e.gone);
                    let mut removed_any_outbox = false;
                    let mut removed_undispatched_fresh = false;
                    let mut removed_previously_announced = false;
                    let mut removed_prior_place = 0u64;
                    if !relayed_in_flight
                        && let Some(contact) = inner.contact(&peer)
                        && let Some(pos) = contact.state.outbox.iter().position(|o| {
                            !o.dispatched
                                && outbox_row_matches_attempt(
                                    o,
                                    pending.history_index,
                                    &attempt_id,
                                    &pending.relay_id,
                                    false,
                                )
                        })
                    {
                        let removed_row = contact.state.outbox.remove(pos);
                        removed_any_outbox = true;
                        removed_undispatched_fresh = !removed_row.protects_completed_blob();
                        removed_previously_announced = removed_row.previously_announced;
                        removed_prior_place = removed_row.prior_place;
                        let has_remaining = contact
                            .state
                            .outbox
                            .iter()
                            .any(|o| o.history_index == pending.history_index);
                        if !has_remaining {
                            outbox_updates.push((peer, pending.history_index, None));
                        }
                    }
                    // `#2`: Check competing owners AFTER removing this attempt's own row.
                    let pending_relay_arr = pending.relay_id_array();
                    let allow_relay_cleanup = pending_relay_arr.is_some_and(|rid| {
                        !relay_id_has_competing_owner(
                            inner,
                            &peer,
                            pending.conversation_gen,
                            Some(&attempt_id),
                            None,
                            &rid,
                        )
                    });
                    let has_remaining_at_pending = inner
                        .contacts
                        .iter()
                        .find(|c| {
                            c.peer == peer && c.state.conversation_gen == pending.conversation_gen
                        })
                        .is_some_and(|c| {
                            c.state
                                .outbox
                                .iter()
                                .any(|o| o.history_index == pending.history_index)
                        });
                    let mark_gone = (removed_undispatched_fresh && allow_relay_cleanup)
                        || is_expired
                        || is_deleted;
                    if !has_remaining_at_pending
                        && entry_matches_pending
                        && (mark_gone || removed_any_outbox)
                        && let Some(mut entry) = loaded_entry.as_mut().and_then(|g| g.take())
                    {
                        let mut changed = false;
                        if removed_any_outbox && entry.delivery() == Delivery::Pending {
                            if removed_previously_announced {
                                entry.set_delivery(Delivery::Sent);
                                if entry.place == 0 && removed_prior_place > 0 {
                                    entry.place = removed_prior_place;
                                }
                            } else {
                                entry.set_delivery(Delivery::Failed);
                            }
                            changed = true;
                        } else if removed_previously_announced
                            && entry.place == 0
                            && removed_prior_place > 0
                        {
                            entry.place = removed_prior_place;
                            changed = true;
                        }
                        if mark_gone && !entry.gone {
                            entry.gone = true;
                            changed = true;
                        }
                        if changed {
                            history_updates.push((peer, pending.history_index, entry));
                        } else {
                            entry.zeroize_secrets();
                        }
                    }
                    if !is_expired
                        && !is_deleted
                        && allow_relay_cleanup
                        && pending.relay_id.len() == 16
                        && (pending.key.len() == 32 || pending.token.len() == 16)
                    {
                        let prune_now = inner.trusted_server_now_for_prune();
                        if !enqueue_pending_delete(
                            &mut inner.state.pending_attachment_deletes,
                            PendingAttachmentDelete {
                                id: pending.relay_id.clone(),
                                key: pending.key.clone(),
                                peer: peer.as_bytes().to_vec(),
                                conversation_gen: pending.conversation_gen,
                                history_index: (entry_matches_pending && !has_remaining_at_pending)
                                    .then_some(pending.history_index),
                                upload_token: pending.token.clone(),
                                only_if_incomplete: !entry_is_gone && !removed_undispatched_fresh,
                                expires: pending.expires,
                            },
                            prune_now,
                            HARD_MAX_PENDING_ATTACHMENT_DELETES,
                        ) {
                            if let Some(ob) = saved_outbox
                                && let Some(c) = inner.contact(&peer)
                            {
                                c.state.outbox = ob;
                            }
                            inner.state.pending_attachment_deletes = saved_pending;
                            had_transient_err = true;
                            needs_delete_drain = true;
                            continue;
                        }
                        needs_delete_drain = true;
                    }
                    let (staged_enqueued, staged_alloc) = match self
                        .stage_delete_for_staged_allocation(vgen, inner, peer, &attempt_id)
                        .await
                    {
                        Ok(res) => res,
                        Err(_) => {
                            if let Some(ob) = saved_outbox
                                && let Some(c) = inner.contact(&peer)
                            {
                                c.state.outbox = ob;
                            }
                            inner.state.pending_attachment_deletes = saved_pending;
                            had_transient_err = true;
                            needs_delete_drain = true;
                            continue;
                        }
                    };
                    if !self.is_live(vgen) {
                        return;
                    }
                    if staged_enqueued {
                        needs_delete_drain = true;
                    }
                    if inner
                        .commit_upload_tx(
                            UploadMutation::Delete { peer, attempt_id },
                            &history_updates,
                            &outbox_updates,
                        )
                        .await
                        .is_err()
                    {
                        if let Some(ob) = saved_outbox
                            && let Some(c) = inner.contact(&peer)
                        {
                            c.state.outbox = ob;
                        }
                        inner.state.pending_attachment_deletes = saved_pending;
                        if self.is_live(vgen)
                            && let Some(staged) = staged_alloc
                        {
                            self.uploads.put_staged_allocation(attempt_id, peer, staged);
                        }
                        had_transient_err = true;
                    } else if self.is_live(vgen) {
                        retired_any = true;
                        self.uploads.abort_attempt(&attempt_id);
                        self.uploads.remove_upload_file(&attempt_id);
                        self.uploads.clear_paused_for_sign_in(&attempt_id);
                        self.uploads.clear_deferred_retry(&attempt_id);
                        self.uploads.clear_quarantined(&attempt_id);
                        self.remove_upload_view(&attempt_id);
                        if allow_relay_cleanup && let Some(rid) = pending_relay_arr {
                            self.uploads.remove_preview_files_for_relay_id(&peer, &rid);
                            self.media.remove_attachment_chunks(&peer, &rid);
                        }
                        if removed_any_outbox {
                            for (p, idx, rec) in &outbox_updates {
                                if rec.is_none() {
                                    self.on_outbox_index_settled(inner, p, *idx);
                                }
                            }
                            if outbox_updates.is_empty() {
                                self.reconcile_peer_sign_in_wait(inner, &peer);
                            }
                        }
                        // `#26`: Only remove from `ui.held` when NO outbox row survives at index.
                        if !has_remaining_at_pending
                            && (removed_any_outbox || entry_matches_pending)
                        {
                            self.ui.held.update(|held| {
                                held.remove(&(peer, pending.history_index));
                            });
                        }
                        if !history_updates.is_empty() {
                            if history_updates.iter().any(|(_, _, e)| e.gone) {
                                self.ui.gone.update(|gone| {
                                    gone.insert((peer, pending.history_index));
                                });
                            }
                            let ui_changes = scopeguard::guard(
                                history_updates
                                    .iter()
                                    .map(|(_, idx, e)| (*idx, e.clone()))
                                    .collect::<Vec<_>>(),
                                |mut v| {
                                    for (_, e) in &mut v {
                                        e.zeroize_secrets();
                                    }
                                },
                            );
                            self.show_changes(inner, &peer, &ui_changes);
                            self.ui.files_revision.update(|v| {
                                *v = v.wrapping_add(1);
                            });
                        }
                    }
                    continue;
                }

                // Intact resumable upload: automatically restore persisted voice source if needed
                // (`Round 8e H2`), then show paused card (unless already actively running).
                if !self.uploads.is_active(&attempt_id) {
                    if pending.voice_note && !self.uploads.has_upload_file(&attempt_id) {
                        match inner
                            .vault
                            .upload_source(&peer, &attempt_id, pending.conversation_gen)
                            .await
                        {
                            _ if !self.is_live(vgen) => return,
                            Ok(Some(bytes)) if bytes.len() as u64 == pending.size => {
                                let restored =
                                    crate::engine::attachments::ChunkSource::from_zeroizing_bytes(
                                        pending.name.clone(),
                                        pending.mime.clone(),
                                        bytes,
                                    );
                                self.uploads.insert_upload_file(attempt_id, peer, restored);
                            }
                            Ok(_) | Err(crate::vault::Error::Corrupt(_)) => {}
                            Err(_) => {
                                had_transient_err = true;
                            }
                        }
                    }
                    let (msg, pause_reason) = if self.uploads.has_upload_file(&attempt_id)
                        && self.uploads.is_paused_for_sign_in(&attempt_id)
                    {
                        (WAITS_SIGN_IN, UploadPauseReason::SignIn)
                    } else if self.uploads.has_upload_file(&attempt_id) {
                        // `#12`: Register deferred retry so the scheduler actually resumes it!
                        self.uploads.mark_deferred_retry(attempt_id, peer);
                        self.uploads.mark_start_waiting_needed();
                        (WAITS_RETRY, UploadPauseReason::Error)
                    } else {
                        (RESUME_PICK_FILE, UploadPauseReason::PickFile)
                    };
                    self.show_upload_view_with_reason(
                        peer,
                        &pending,
                        UploadState::Paused(msg.into()),
                        Some(pause_reason),
                    );
                }
            }

            // `#28`: Reconcile batch scheduler state ONCE after all retirements in this pass.
            if retired_any && self.is_live(vgen) {
                self.reconcile_waiting_sign_in_latch(inner);
            }

            // R9-9 / P3-13: Build a `HashSet` of tracked checkpoint IDs once before sweeping any
            // orphaned `staged_allocations` whose `UploadCheckpoint` was already retired.
            let staged_keys = self.uploads.staged_allocation_keys();
            if !staged_keys.is_empty() {
                let tracked_ids: HashSet<[u8; 16]> = inner
                    .vault
                    .tracked_upload_checkpoints(None)
                    .into_iter()
                    .filter_map(|cp| <[u8; 16]>::try_from(cp.attempt_id.as_slice()).ok())
                    .collect();
                for (aid, staged_peer) in staged_keys {
                    if !self.is_live(vgen) {
                        return;
                    }
                    if self.uploads.is_cancelling(&aid) {
                        had_transient_err = true;
                        continue;
                    }
                    if self.uploads.is_active(&aid) || tracked_ids.contains(&aid) {
                        continue;
                    }
                    let saved_pending = inner.state.pending_attachment_deletes.clone();
                    match self
                        .stage_delete_for_staged_allocation(vgen, inner, staged_peer, &aid)
                        .await
                    {
                        Ok((true, staged_alloc)) => {
                            if inner.save_state().await.is_err() {
                                inner.state.pending_attachment_deletes = saved_pending;
                                if self.is_live(vgen)
                                    && let Some(staged) = staged_alloc
                                {
                                    self.uploads.put_staged_allocation(aid, staged_peer, staged);
                                }
                                had_transient_err = true;
                            } else {
                                needs_delete_drain = true;
                            }
                        }
                        Ok((false, _)) => {}
                        Err(_) => {
                            inner.state.pending_attachment_deletes = saved_pending;
                            had_transient_err = true;
                            needs_delete_drain = true;
                        }
                    }
                }
            }
        }
        if self.is_live(vgen) && (had_transient_err || self.uploads.has_any_pending_terminations())
        {
            self.uploads.set_restore_needed(true);
        }
        if needs_delete_drain && self.is_live(vgen) {
            self.kick_pending_deletes(true).await;
        }
    }
}
