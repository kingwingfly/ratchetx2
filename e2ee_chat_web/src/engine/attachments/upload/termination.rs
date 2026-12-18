use super::*;
use crate::content::Kind;
use crate::engine::attachments::machine::{
    AttemptEffect, AttemptEvent, AttemptState, HARD_MAX_PENDING_ATTACHMENT_DELETES,
    enqueue_pending_delete, transition_attempt,
};
use crate::engine::{Engine, Inner, VaultStore};
use crate::state::{Delivery, UploadPauseReason, UploadState};
use crate::util::describe;
use crate::vault::{
    HistoryEntry, Outgoing, OutgoingRecord, PendingAttachmentDelete, UploadMutation,
    ZeroizingHistoryEntry,
};
use leptos::prelude::*;
use pq_identity::AccountId;
use session::attachment::Upload;

impl<V: VaultStore> Engine<V> {
    /// Cancel an active or paused upload card identified by its immutable `attempt_id`.
    pub async fn cancel_upload_attempt(&self, attempt_id: [u8; 16]) -> Result<(), String> {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return Err("locked".into());
        }

        let peer = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_ref().ok_or("locked")?;
            let cp = inner
                .vault
                .tracked_upload_checkpoints(None)
                .into_iter()
                .find(|c| c.attempt_id.as_slice() == attempt_id.as_slice());
            match cp {
                Some(cp) => {
                    let peer = AccountId::from_slice(cp.peer.as_slice()).ok();
                    if peer.is_some() {
                        // Atomically latch cancellation + signal abort BEFORE releasing
                        // `Engine::inner` to wait on `peer_flush_lock`, so an active chunk worker
                        // cannot finish and call `forget_upload` while cancellation waits (`R7-2`).
                        self.uploads.latch_cancel(attempt_id);
                    }
                    peer
                }
                None => None,
            }
        };
        let Some(peer) = peer else {
            if self.is_live(vgen) {
                self.uploads.abort_attempt(&attempt_id);
                self.uploads.remove_upload_file(&attempt_id);
                self.uploads.clear_paused_for_sign_in(&attempt_id);
                self.uploads.clear_deferred_retry(&attempt_id);
                self.uploads.clear_quarantined(&attempt_id);
                self.remove_upload_view(&attempt_id);
            }
            return Ok(());
        };
        let cancel_guard = scopeguard::guard((), |()| {
            if self.is_live(vgen) {
                self.uploads.clear_cancelling(&attempt_id);
            }
        });
        let res = self
            .apply_attempt_termination(vgen, peer, attempt_id, AttemptEvent::UserCancel)
            .await;
        drop(cancel_guard);
        // R8-4: If cancellation failed transiently after an active worker exited early on the
        // cancel latch, reconcile any surviving non-Paused upload card into `Paused(msg)` so the
        // card is never frozen in `Running` without a worker or Resume button.
        if let Err(ref msg) = res
            && self.is_live(vgen)
            && !self.uploads.is_cancelling(&attempt_id)
            && !self.uploads.is_active(&attempt_id)
        {
            let mut rearm_waiting = false;
            let mut rearm_uploading = false;
            if !self.shutting_down.get() && !crate::glue::lock_released() {
                self.ui.uploads.update(|uploads| {
                    if let Some(view) = uploads.iter_mut().find(|u| u.attempt_id == attempt_id) {
                        if !matches!(view.state, UploadState::Paused(_)) {
                            view.state = UploadState::Paused(msg.clone());
                            view.pause_reason = Some(UploadPauseReason::Error);
                        }
                        if view.awaiting_allocation {
                            rearm_waiting = true;
                        } else {
                            rearm_uploading = true;
                        }
                    }
                });
            }
            if self.uploads.has_upload_file(&attempt_id) {
                if rearm_waiting {
                    self.uploads.mark_start_waiting_needed();
                    self.uploads.record_start_waiting_transient_failure(None);
                } else if rearm_uploading {
                    self.uploads.mark_deferred_retry(attempt_id, peer);
                    self.uploads.mark_start_waiting_needed();
                }
            }
        }
        res
    }

    /// Apply a terminal event (`UserCancel`, `RelayNotFound`, `RelayPermanentError`) to
    /// `(peer, attempt_id)` using the pure [`transition_attempt`] reducer and ONE atomic vault tx.
    pub(in crate::engine) async fn apply_attempt_termination(
        &self,
        vgen: u64,
        peer: AccountId,
        attempt_id: [u8; 16],
        event: AttemptEvent,
    ) -> Result<(), String> {
        let (needs_delete_drain, should_flush) = {
            // Serialize with any in-flight `PushV2` for this peer (Rank 1 -> Rank 5) so an
            // already-relayed pointer announcement commits `Delivery::Sent` before termination
            // inspects `outbox`, and release `peer_flush_lock` strictly BEFORE `kick_pending_deletes`.
            let peer_lock = self.queue.peer_flush_lock(&peer);
            let _peer_guard = peer_lock.lock().await;
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_mut().ok_or("locked")?;
            self.apply_attempt_termination_locked_with_options(
                vgen, inner, peer, attempt_id, event, None, None,
            )
            .await?
        };

        if needs_delete_drain && self.is_live(vgen) {
            self.kick_pending_deletes(true).await;
        }
        if should_flush && self.is_live(vgen) {
            #[cfg(target_arch = "wasm32")]
            self.schedule_peer_flush(vgen, peer);
            #[cfg(not(target_arch = "wasm32"))]
            {
                let _ = self.flush_background(&peer).await;
            }
        }
        Ok(())
    }

    /// Inner termination transaction invoked while ALREADY holding both `peer_flush_lock` (R1)
    /// and `Engine::inner` (R5). Returns `(needs_delete_drain, should_flush)`.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn apply_attempt_termination_locked_with_options(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: AccountId,
        attempt_id: [u8; 16],
        event: AttemptEvent,
        allow_relay_cleanup_override: Option<bool>,
        target_outbox_index: Option<u64>,
    ) -> Result<(bool, bool), String> {
        // R9-5: While explicit `UserCancel` is latched (waiting on R1), never allow a racing
        // automatic termination (`RelayPermanentError`, `RelayNotFound`, `OutboxPermanentRefusal`)
        // to consume the checkpoint first; keep the checkpoint and pending termination intact so
        // `UserCancel` commits its unconditional delete (or restore retries if cancel fails).
        if event != AttemptEvent::UserCancel && self.uploads.is_cancelling(&attempt_id) {
            return Err("cancellation in progress".into());
        }
        let Some(cp) = inner.vault.tracked_upload_checkpoint(&peer, &attempt_id) else {
            // R8-13: Even if the checkpoint was already retired (e.g. concurrent `delete_inner`),
            // drain any staged allocation held for `attempt_id` so cancel-vs-delete never leaks
            // deleted peer keys or relay credentials in `staged_allocations`.
            let saved_pending_deletes = inner.state.pending_attachment_deletes.clone();
            let (staged_enqueued, staged_alloc) = self
                .stage_delete_for_staged_allocation(vgen, inner, peer, &attempt_id)
                .await?;
            if staged_enqueued && let Err(e) = inner.save_state().await {
                inner.state.pending_attachment_deletes = saved_pending_deletes;
                if self.is_live(vgen)
                    && let Some(staged) = staged_alloc
                {
                    self.uploads.put_staged_allocation(attempt_id, peer, staged);
                }
                return Err(describe(&e));
            }
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            self.uploads.abort_attempt(&attempt_id);
            self.uploads.clear_pending_termination(&attempt_id);
            self.uploads.remove_upload_file(&attempt_id);
            self.uploads.clear_paused_for_sign_in(&attempt_id);
            self.uploads.clear_deferred_retry(&attempt_id);
            self.uploads.clear_quarantined(&attempt_id);
            self.reconcile_waiting_sign_in_latch(inner);
            self.remove_upload_view(&attempt_id);
            return Ok((staged_enqueued, false));
        };
        let loaded = match inner.vault.upload(&peer, &attempt_id).await {
            _ if !self.is_live(vgen) => return Err("locked".into()),
            Ok(v) => v,
            Err(crate::vault::Error::Corrupt(_)) => None,
            Err(e) => return Err(describe(&e)),
        };
        let relay_id_bytes = loaded
            .as_ref()
            .map(|p| p.relay_id.clone())
            .unwrap_or_else(|| cp.relay_id.clone());
        let relay_id_arr = <[u8; 16]>::try_from(relay_id_bytes.as_slice()).ok();

        // `#18`: Resolve the target outbox index (honoring explicit relocated resend index from
        // `cancel_held`, or locating any relocated outbox row owned by this attempt).
        let effective_outbox_index = target_outbox_index.unwrap_or_else(|| {
            inner
                .contacts
                .iter()
                .find(|c| c.peer == peer && c.state.conversation_gen == cp.conversation_gen)
                .and_then(|c| {
                    c.state
                        .outbox
                        .iter()
                        .find(|o| {
                            !o.dispatched
                                && outbox_row_matches_attempt(
                                    o,
                                    cp.history_index,
                                    &attempt_id,
                                    &relay_id_bytes,
                                    cp.is_waiting(),
                                )
                        })
                        .or_else(|| {
                            c.state.outbox.iter().find(|o| {
                                !o.dispatched
                                    && outbox_row_matches_attempt_any_index(
                                        o,
                                        &attempt_id,
                                        &relay_id_bytes,
                                        cp.is_waiting(),
                                    )
                            })
                        })
                        .map(|o| o.history_index)
                })
                .unwrap_or(cp.history_index)
        });
        let outbox_link = outbox_link_for(
            inner,
            &peer,
            cp.conversation_gen,
            effective_outbox_index,
            &attempt_id,
            &relay_id_bytes,
            cp.is_waiting(),
        );
        let state = match loaded
            .as_ref()
            .and_then(|p| AttemptState::from_pending(p, outbox_link))
        {
            Some(s) => s,
            None => {
                // Corrupt `PendingUpload`: synthesize state from authenticated `UploadCheckpoint`.
                if cp.is_waiting() {
                    AttemptState::WaitingSignIn {
                        history_index: cp.history_index,
                        total_chunks: 1,
                    }
                } else {
                    AttemptState::Uploading {
                        history_index: cp.history_index,
                        total_chunks: cp.encrypted.max(cp.uploaded).max(1),
                        uploaded: cp.uploaded,
                        encrypted: cp.encrypted,
                        outbox: outbox_link,
                    }
                }
            }
        };
        let tr = transition_attempt(state, event);
        if tr.effects.is_empty() {
            // `#20`: If the checkpoint is already `Completed`, retire it cleanly instead of
            // leaving a completed checkpoint stuck forever when cancelled.
            if matches!(state, AttemptState::Completed) {
                inner
                    .vault
                    .forget_upload(&peer, &attempt_id)
                    .await
                    .map_err(|e| describe(&e))?;
                if !self.is_live(vgen) {
                    return Err("locked".into());
                }
                self.uploads.abort_attempt(&attempt_id);
                self.uploads.clear_pending_termination(&attempt_id);
                self.uploads.remove_upload_file(&attempt_id);
                self.uploads.clear_paused_for_sign_in(&attempt_id);
                self.uploads.clear_deferred_retry(&attempt_id);
                self.uploads.clear_quarantined(&attempt_id);
                self.reconcile_waiting_sign_in_latch(inner);
                self.remove_upload_view(&attempt_id);
                return Ok((false, false));
            }
            if self.is_live(vgen) {
                self.uploads.clear_pending_termination(&attempt_id);
            }
            return Ok((false, false));
        }

        let mut creds = UploadDeleteCredentials::from_pending(loaded.as_ref());

        let live_same_gen = inner
            .contacts
            .iter()
            .any(|c| c.peer == peer && c.state.conversation_gen == cp.conversation_gen);

        let fail_outbox = tr.effects.contains(&AttemptEffect::FailUndispatchedOutbox);
        let mark_gone = tr.effects.contains(&AttemptEffect::MarkHistoryGone);
        let needs_key_for_delete = creds.needs_verified_key()
            && tr
                .effects
                .iter()
                .any(|e| matches!(e, AttemptEffect::EnqueueRelayDelete { .. }));
        let mut loaded_entry =
            if live_same_gen && (fail_outbox || mark_gone || needs_key_for_delete) {
                match inner.vault.entry(&peer, effective_outbox_index).await {
                    _ if !self.is_live(vgen) => return Err("locked".into()),
                    Ok(v) => v.map(ZeroizingHistoryEntry::new),
                    Err(crate::vault::Error::Corrupt(_)) => None,
                    Err(e) => return Err(describe(&e)),
                }
            } else {
                None
            };

        let saved_outbox = inner.contact(&peer).map(|c| c.state.outbox.clone());
        let saved_deleted = inner
            .contact(&peer)
            .map(|c| c.state.deleted_attachments.clone());
        let saved_history_len = inner.contact(&peer).map(|c| c.state.history_len);
        let saved_pending_deletes = inner.state.pending_attachment_deletes.clone();

        let mut history_updates =
            scopeguard::guard(Vec::<(AccountId, u64, HistoryEntry)>::new(), |mut v| {
                for (_, _, e) in &mut v {
                    e.zeroize_secrets();
                }
            });
        let mut outbox_updates: Vec<(AccountId, u64, Option<OutgoingRecord>)> = Vec::new();
        let mut removed_outgoing: Option<Outgoing> = None;
        let mut removed_outbox = false;
        let mut removed_previously_announced = false;
        let mut removed_prior_place = 0u64;
        let mut history_entry_matched = false;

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
                            effective_outbox_index,
                            &attempt_id,
                            &relay_id_bytes,
                            cp.is_waiting(),
                        )
                    })
                    .map(|o| o.content_digest.clone())
            })
            .unwrap_or_default();

        if live_same_gen {
            let relayed_in_flight = inner
                .in_flight_push
                .get(&peer)
                .is_some_and(|f| f.history_index == effective_outbox_index && f.relayed);
            // Retire any undispatched outbox row strictly owned by this attempt (including a
            // relocated resend at `effective_outbox_index`).
            if (fail_outbox || mark_gone)
                && !relayed_in_flight
                && let Some(contact) = inner.contact(&peer)
                && let Some(pos) = contact.state.outbox.iter().position(|o| {
                    !o.dispatched
                        && outbox_row_matches_attempt(
                            o,
                            effective_outbox_index,
                            &attempt_id,
                            &relay_id_bytes,
                            cp.is_waiting(),
                        )
                })
            {
                let removed = contact.state.outbox.remove(pos);
                removed_previously_announced = removed.previously_announced;
                removed_prior_place = removed.prior_place;
                removed_outgoing = Some(removed);
                let has_remaining = contact
                    .state
                    .outbox
                    .iter()
                    .any(|o| o.history_index == effective_outbox_index);
                if !has_remaining {
                    outbox_updates.push((peer, effective_outbox_index, None));
                }
                removed_outbox = true;
            }
        }

        // `#1`: Compute centralized relay-cleanup authorization AFTER removing this attempt's own
        // outbox row so surviving siblings (INCLUDING legacy rows with empty `upload_attempt_id`)
        // AND the caller's `allow_relay_cleanup_override` both block destructive relay cleanup.
        let allow_relay_cleanup = allow_relay_cleanup_override.unwrap_or(true)
            && relay_id_arr.is_some_and(|rid| {
                !relay_id_has_competing_owner(
                    inner,
                    &peer,
                    cp.conversation_gen,
                    Some(&attempt_id),
                    None,
                    &rid,
                )
            });

        if live_same_gen {
            let has_remaining_at_target = inner
                .contacts
                .iter()
                .find(|c| c.peer == peer && c.state.conversation_gen == cp.conversation_gen)
                .is_some_and(|c| {
                    c.state
                        .outbox
                        .iter()
                        .any(|o| o.history_index == effective_outbox_index)
                });

            // P1-2 / `#6`: Verify `loaded_entry` strictly belongs to this upload attempt before
            // reading credentials or marking `gone` / `Failed`.
            if !has_remaining_at_target
                && let Some(mut entry) = loaded_entry.as_mut().and_then(|g| g.take())
            {
                let entry_matches = history_entry_matches_upload_attempt(
                    &entry,
                    cp.is_waiting(),
                    &relay_id_bytes,
                    loaded.as_ref(),
                    &expected_digest,
                );
                if entry_matches {
                    history_entry_matched = true;
                    if let Some(Kind::Attachment(ptr)) =
                        entry.content.as_ref().and_then(|c| c.kind.as_ref())
                    {
                        creds.absorb_pointer(ptr, &relay_id_bytes);
                    }
                    if fail_outbox || removed_outbox || mark_gone {
                        if (fail_outbox || removed_outbox) && entry.delivery() == Delivery::Pending
                        {
                            if removed_previously_announced {
                                entry.set_delivery(Delivery::Sent);
                                if entry.place == 0 && removed_prior_place > 0 {
                                    entry.place = removed_prior_place;
                                }
                            } else {
                                entry.set_delivery(Delivery::Failed);
                            }
                        }
                        if cp.is_waiting() || allow_relay_cleanup {
                            entry.gone = true;
                        }
                        history_updates.push((peer, effective_outbox_index, entry));
                    } else {
                        entry.zeroize_secrets();
                    }
                } else {
                    entry.zeroize_secrets();
                }
            } else if !has_remaining_at_target && let Some(ref rem) = removed_outgoing {
                // R9-11 & P2-10: When `HistoryEntry` is corrupt/missing and we are deleting the
                // `OutgoingRecord` and `PendingUpload`, reconstruct a digest-verified tombstone
                // AND harvest `ptr.key` / `ptr.expires` into `creds` BEFORE committing deletions.
                let tombstone = match inner
                    .build_failed_tombstone_entry(
                        &peer,
                        effective_outbox_index,
                        rem.sealed,
                        rem.awaits_upload,
                        rem.non_attachment,
                        &rem.attachment_id,
                        &rem.content_digest,
                        rem.previously_announced,
                        rem.prior_place,
                    )
                    .await
                {
                    Ok(t) => ZeroizingHistoryEntry::new(t),
                    Err(e) => {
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
                        if let Some(saved) = saved_history_len
                            && let Some(c) = inner.contact(&peer)
                        {
                            c.state.history_len = saved;
                        }
                        inner.state.pending_attachment_deletes = saved_pending_deletes;
                        return Err(describe(&e));
                    }
                };
                if !self.is_live(vgen) {
                    return Err("locked".into());
                }
                let mut tombstone = tombstone;
                if let Some(mut t) = tombstone.take() {
                    if let Some(Kind::Attachment(ptr)) =
                        t.content.as_ref().and_then(|c| c.kind.as_ref())
                    {
                        creds.absorb_pointer(ptr, &relay_id_bytes);
                    }
                    if let Some(ref p) = loaded
                        && let Some(Kind::Attachment(ptr)) =
                            t.content.as_mut().and_then(|c| c.kind.as_mut())
                    {
                        if ptr.name.is_empty() {
                            ptr.name = p.name.clone();
                        }
                        if ptr.mime.is_empty() {
                            ptr.mime = p.mime.clone();
                        }
                        if ptr.size == 0 {
                            ptr.size = p.size;
                        }
                        if ptr.expires == 0 {
                            ptr.expires = p.expires;
                        }
                        if ptr.id.is_empty() && p.is_uploading() && p.relay_id.len() == 16 {
                            ptr.id = p.relay_id.clone();
                        }
                    }
                    if cp.is_waiting() || allow_relay_cleanup {
                        t.gone = true;
                    }
                    if t.content.is_some() || rem.previously_announced {
                        history_entry_matched = true;
                        if let Some(c) = inner.contact(&peer) {
                            c.state.history_len = c
                                .state
                                .history_len
                                .max(effective_outbox_index.saturating_add(1));
                        }
                        history_updates.push((peer, effective_outbox_index, t));
                    } else {
                        t.zeroize_secrets();
                    }
                }
            }

            // P2-10 / `#8` / `#9`: Recover digest-verified unsealed outgoing pointer's key &
            // expiry BEFORE retiring records whenever `creds` lacks a verified 32-byte key.
            if needs_key_for_delete && creds.needs_verified_key() && allow_relay_cleanup {
                if let Err(msg) = recover_credentials_from_unsealed_outgoing(
                    inner,
                    &peer,
                    effective_outbox_index,
                    &relay_id_bytes,
                    &expected_digest,
                    &mut creds,
                )
                .await
                {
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
                    if let Some(saved) = saved_history_len
                        && let Some(c) = inner.contact(&peer)
                    {
                        c.state.history_len = saved;
                    }
                    inner.state.pending_attachment_deletes = saved_pending_deletes;
                    return Err(msg);
                }
                if !self.is_live(vgen) {
                    return Err("locked".into());
                }
            }

            let server_now = inner.client.clock().now();
            if mark_gone
                && allow_relay_cleanup
                && let Some(rid) = relay_id_arr
                && let Some(contact) = inner.contact(&peer)
            {
                contact.record_deleted_attachment(&rid, creds.expires, server_now);
            }
        }

        let mut enqueued_delete = false;
        for eff in &tr.effects {
            if let AttemptEffect::EnqueueRelayDelete {
                only_if_incomplete,
                peerless,
            } = *eff
                && allow_relay_cleanup
                && relay_id_bytes.len() == 16
                && creds.has_valid_credential()
            {
                let server_now = inner.client.clock().now();
                if !(creds.expires > 0 && creds.expires <= server_now) {
                    let row = PendingAttachmentDelete {
                        id: relay_id_bytes.clone(),
                        key: creds.key.clone(),
                        peer: if peerless || !live_same_gen {
                            Vec::new()
                        } else {
                            peer.as_bytes().to_vec()
                        },
                        conversation_gen: if peerless || !live_same_gen {
                            0
                        } else {
                            cp.conversation_gen
                        },
                        history_index: (!peerless && live_same_gen && history_entry_matched)
                            .then_some(effective_outbox_index),
                        upload_token: creds.token.clone(),
                        only_if_incomplete,
                        expires: creds.expires,
                    };
                    let prune_now = inner.trusted_server_now_for_prune();
                    if !enqueue_pending_delete(
                        &mut inner.state.pending_attachment_deletes,
                        row,
                        prune_now,
                        HARD_MAX_PENDING_ATTACHMENT_DELETES,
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
                        if let Some(saved) = saved_history_len
                            && let Some(c) = inner.contact(&peer)
                        {
                            c.state.history_len = saved;
                        }
                        inner.state.pending_attachment_deletes = saved_pending_deletes;
                        return Err(
                            "too many pending attachment deletions; reconnect to sync and retry."
                                .into(),
                        );
                    }
                    enqueued_delete = true;
                }
            }
        }

        // If this `WaitingSignIn` attempt held a staged allocation from an earlier transient
        // collision check (`R7-9`, `R8-13`), check collision now and stage its peerless delete in
        // the same atomic commit if non-colliding so cancelling never orphans that relay allocation.
        let mut staged_alloc_for_delete: Option<Upload> = None;
        if cp.is_waiting() && tr.effects.contains(&AttemptEffect::DeletePendingUpload) {
            match self
                .stage_delete_for_staged_allocation(vgen, inner, peer, &attempt_id)
                .await
            {
                Ok((did_enqueue, taken)) => {
                    enqueued_delete |= did_enqueue;
                    staged_alloc_for_delete = taken;
                }
                Err(msg) => {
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
                    if let Some(saved) = saved_history_len
                        && let Some(c) = inner.contact(&peer)
                    {
                        c.state.history_len = saved;
                    }
                    inner.state.pending_attachment_deletes = saved_pending_deletes;
                    return Err(msg);
                }
            }
        }

        let upload_mut = if tr.effects.contains(&AttemptEffect::DeletePendingUpload) {
            UploadMutation::Delete { peer, attempt_id }
        } else {
            UploadMutation::None
        };

        if let Err(e) = inner
            .commit_upload_tx(upload_mut, &history_updates, &outbox_updates)
            .await
        {
            if self.is_live(vgen)
                && let Some(staged) = staged_alloc_for_delete
            {
                self.uploads.put_staged_allocation(attempt_id, peer, staged);
            }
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
            if let Some(saved) = saved_history_len
                && let Some(c) = inner.contact(&peer)
            {
                c.state.history_len = saved;
            }
            inner.state.pending_attachment_deletes = saved_pending_deletes;
            return Err(describe(&e));
        }
        if !self.is_live(vgen) {
            return Err("locked".into());
        }

        // Signal abort INSIDE `Engine::inner` strictly AFTER commit succeeds.
        self.uploads.abort_attempt(&attempt_id);
        self.uploads.clear_pending_termination(&attempt_id);
        self.uploads.remove_upload_file(&attempt_id);
        self.uploads.clear_paused_for_sign_in(&attempt_id);
        self.uploads.clear_deferred_retry(&attempt_id);
        self.uploads.clear_quarantined(&attempt_id);
        self.reconcile_waiting_sign_in_latch(inner);
        self.remove_upload_view(&attempt_id);
        // `#1`: Gate relay-wide preview/chunk eviction strictly on `allow_relay_cleanup` so a
        // surviving sibling owning the same relay blob never loses its cached preview/chunks.
        if allow_relay_cleanup && let Some(rid) = relay_id_arr {
            self.uploads.remove_preview_files_for_relay_id(&peer, &rid);
            self.media.remove_attachment_chunks(&peer, &rid);
        }
        if removed_outbox {
            for (p, idx, rec) in &outbox_updates {
                if rec.is_none() {
                    self.on_outbox_index_settled(inner, p, *idx);
                }
            }
            if outbox_updates.is_empty() {
                self.reconcile_peer_sign_in_wait(inner, &peer);
            }
        }
        // `#26`: Only remove `(peer, effective_outbox_index)` from `ui.held` when no outbox row
        // survives at that index!
        let still_has_outbox_at_target = inner
            .contacts
            .iter()
            .find(|c| c.peer == peer && c.state.conversation_gen == cp.conversation_gen)
            .is_some_and(|c| {
                c.state
                    .outbox
                    .iter()
                    .any(|o| o.history_index == effective_outbox_index)
            });
        if !still_has_outbox_at_target && (removed_outbox || history_entry_matched) {
            self.ui.held.update(|held| {
                held.remove(&(peer, effective_outbox_index));
            });
        }
        if live_same_gen {
            if history_entry_matched && history_updates.iter().any(|(_, _, e)| e.gone) {
                self.ui.gone.update(|gone| {
                    gone.insert((peer, effective_outbox_index));
                });
            }
            if !history_updates.is_empty() {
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
            }
            if history_entry_matched || removed_outbox {
                self.ui.files_revision.update(|v| {
                    *v = v.wrapping_add(1);
                });
            }
        }
        let has_relayed_in_flight = inner.in_flight_push.get(&peer).is_some_and(|f| f.relayed);
        Ok((enqueued_delete, removed_outbox || has_relayed_in_flight))
    }
}
