//! Outbox item addition, local sealing, dead-head settlement, and delivery commits.

use super::{
    CommitOutcome, CorruptOutboxRecovery, LocalSealOutcome, attachment_pointer_only_key_damaged,
    validate_inline_kind_size,
};
use crate::content::{Content, Kind, stamp};
use crate::engine::attachments::machine::{
    HARD_MAX_PENDING_ATTACHMENT_DELETES, enqueue_pending_delete,
};
use crate::engine::contact::keep_last;
use crate::engine::{Engine, Inner, VaultStore, records};
use crate::state::{Delivery, MessageView, Step};
use crate::util::{describe, now, short};
use crate::vault::{
    Awaiting, HistoryEntry, Outgoing, OutgoingRecord, PendingAttachmentDelete,
    UPLOAD_PHASE_UPLOADING, UploadMutation,
};
use leptos::prelude::*;
use pq_identity::AccountId;

impl<V: VaultStore> Engine<V> {
    /// Abort any active task and drop in-memory upload/preview/stream caches for a retired
    /// attachment upload attempt.
    pub(in crate::engine) fn cleanup_aborted_upload_ram(
        &self,
        inner: &Inner<impl VaultStore>,
        peer: &AccountId,
        attempt_id: Option<[u8; 16]>,
        relay_id: Option<[u8; 16]>,
    ) {
        if let Some(aid) = attempt_id {
            self.uploads.abort_attempt(&aid);
            self.uploads.remove_upload_file(&aid);
            self.uploads.clear_paused_for_sign_in(&aid);
            // R9-9: Do NOT take/drop `staged_allocations` here; callers that roll back a failed
            // delete/forget transaction restore `staged_allocations` for later retry (and
            // `restore_uploads_from_vault` sweeps any orphaned staged allocations safely).
            self.remove_upload_view(&aid);
            self.reconcile_waiting_sign_in_latch(inner);
        }
        if let Some(rid) = relay_id {
            self.uploads.abort_relay_id(&rid);
            self.uploads.remove_preview_files_for_relay_id(peer, &rid);
            self.media.remove_attachment_chunks(peer, &rid);
        }
    }

    /// Shared post-drop cleanup when `seal_head_on_active_session`, `vault.outgoing`, or
    /// `OutgoingRecord::to_sealed` drops a corrupt/incomplete outbox head (`B3-P3-11`): settles
    /// waiters/holds/sign-in latches, stages any pending upload allocation deletion, clears RAM
    /// upload caches, updates UI, and runs deferred `requeue_before_push` if a dispatched head
    /// settled. Returns `Ok(true)` if live, `Ok(false)` if locked, or `Err(msg)` on requeue error.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn finish_corrupt_outbox_drop(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: &AccountId,
        outgoing: &Outgoing,
        dropped_index: u64,
        dropped_att_id: &[u8],
        history: &[(u64, HistoryEntry)],
        was_dispatched: bool,
        unconfirmed_digest_reject: bool,
        dropped_attempt_id: Option<[u8; 16]>,
        log_msg: Option<String>,
        needs_delete_drain: &mut bool,
    ) -> Result<bool, String> {
        self.on_outbox_index_settled(inner, peer, dropped_index);
        let stayed_delivered = !history.is_empty()
            && history.iter().all(|(_, e)| {
                !e.gone
                    && matches!(
                        e.delivery(),
                        Delivery::Sent | Delivery::Read | Delivery::Downloaded
                    )
            });
        if !was_dispatched
            && !unconfirmed_digest_reject
            && !outgoing.non_attachment
            && !stayed_delivered
        {
            let conv_gen = inner
                .contacts
                .iter()
                .find(|c| c.peer == *peer)
                .map_or(0, |c| c.state.conversation_gen);
            let surviving_outbox: Vec<Outgoing> = inner
                .contacts
                .iter()
                .find(|c| c.peer == *peer)
                .map(|c| c.state.outbox.clone())
                .unwrap_or_default();
            let candidate_aid = dropped_attempt_id
                .or_else(|| <[u8; 16]>::try_from(outgoing.upload_attempt_id.as_slice()).ok());
            let candidate_rid = if !outgoing.protects_completed_blob() {
                <[u8; 16]>::try_from(dropped_att_id).ok()
            } else {
                None
            };
            let cleanup_auth = inner
                .authorize_outbox_upload_cleanup(
                    peer,
                    conv_gen,
                    outgoing,
                    &surviving_outbox,
                    candidate_aid,
                    candidate_rid,
                    Ok(None),
                )
                .await
                .unwrap_or(crate::engine::outbox::AuthorizedUploadCleanup {
                    attempt_id: None,
                    allow_relay_cleanup: false,
                });
            if !self.is_live(vgen) {
                return Ok(false);
            }
            let attempt_opt = cleanup_auth.attempt_id;
            let relay_opt = cleanup_auth
                .allow_relay_cleanup
                .then_some(candidate_rid)
                .flatten();
            if let Some(aid) = attempt_opt {
                let saved_pending = inner.state.pending_attachment_deletes.clone();
                match self
                    .stage_delete_for_staged_allocation(vgen, inner, *peer, &aid)
                    .await
                {
                    Ok((true, staged_alloc)) => {
                        if inner.save_state().await.is_err() {
                            inner.state.pending_attachment_deletes = saved_pending;
                            if self.is_live(vgen)
                                && let Some(staged) = staged_alloc
                            {
                                self.uploads.put_staged_allocation(aid, *peer, staged);
                            }
                            self.uploads.set_restore_needed(true);
                        }
                        if !self.is_live(vgen) {
                            return Ok(false);
                        }
                        *needs_delete_drain = true;
                    }
                    Ok((false, _)) => {}
                    Err(_) => {
                        inner.state.pending_attachment_deletes = saved_pending;
                        self.uploads.set_restore_needed(true);
                        *needs_delete_drain = true;
                    }
                }
            }
            if attempt_opt.is_some() || relay_opt.is_some() {
                self.cleanup_aborted_upload_ram(inner, peer, attempt_opt, relay_opt);
                *needs_delete_drain = true;
            }
        }
        if let Some(msg) = log_msg {
            self.ui.log(msg);
        }
        if !outgoing.non_attachment && !history.is_empty() {
            self.ui.files_revision.update(|v| {
                *v = v.wrapping_add(1);
            });
        }
        self.show_changes(inner, peer, history);
        // R16-P1-1: Settling a dispatched head unblocks deferred `needs_requeue_sealed` before
        // the next item seals/pushes.
        if was_dispatched
            && inner
                .contact(peer)
                .is_some_and(|c| c.state.needs_requeue_sealed)
        {
            match inner.requeue_before_push(peer).await {
                Ok(Some(outcome)) => {
                    if !self.is_live(vgen) {
                        return Ok(false);
                    }
                    outcome.log_missing(&self.ui, peer);
                    self.finalize_requeue_gone(vgen, inner, peer, &outcome)
                        .await;
                    if !self.is_live(vgen) {
                        return Ok(false);
                    }
                    self.show_changes_or_new(inner, peer, &outcome.history);
                }
                Ok(None) => {
                    if !self.is_live(vgen) {
                        return Ok(false);
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(true)
    }

    /// Atomically settle an undispatched attachment outbox head that is dead (deleted, expired,
    /// corrupt, or orphaned): removes pos 0, deletes `OutgoingRecord` if no sibling shares
    /// `history_index`, marks `HistoryEntry` `Failed` + `gone = true` when matching, deletes any
    /// authorized `PendingUpload` atomically in the same transaction, and optionally stages an
    /// unconditional `PendingAttachmentDelete` when relay cleanup is authorized and required.
    ///
    /// When `allow_relay_cleanup == false` (`DR2-P1-1`), neither `PendingAttachmentDelete` nor
    /// `cleanup_aborted_upload_ram(..., Some(relay_id))` will touch the relay ID, preserving any
    /// surviving sibling or live upload sharing that relay ID.
    ///
    /// Returns `Ok(Some(staged_delete))`, `Ok(None)` if vault locked, or `Err(msg)` on transient
    /// storage failure.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::engine) async fn settle_dead_undispatched_outbox_head(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: &AccountId,
        outgoing: &Outgoing,
        attempt_id: Option<[u8; 16]>,
        pending: Option<&crate::vault::PendingUpload>,
        stage_relay_delete: bool,
        allow_relay_cleanup: bool,
    ) -> Result<Option<bool>, String> {
        let stage_relay_delete = stage_relay_delete && allow_relay_cleanup;
        let idx = outgoing.history_index;
        let conv_gen = inner
            .contacts
            .iter()
            .find(|c| c.peer == *peer)
            .map_or(0, |c| c.state.conversation_gen);
        let server_now = inner.client.clock().now();

        let mut entry_opt = match inner.vault.entry(peer, idx).await {
            _ if !self.is_live(vgen) => return Ok(None),
            Ok(entry) => entry.map(crate::vault::ZeroizingHistoryEntry::new),
            Err(crate::vault::Error::Corrupt(_)) => None,
            Err(e) => return Err(describe(&e)),
        };

        // Recover relay_id / key / token / expires from pending, entry, or unsealed OutgoingRecord
        // ONLY when relay cleanup is authorized (`DR2-P1-1`). Wrap key & upload_token in
        // `Zeroizing` so fallback recovery never leaves raw attachment key material unwiped on
        // error/drop (`B3-P3-11`).
        let mut relay_id = allow_relay_cleanup
            .then(|| {
                <[u8; 16]>::try_from(outgoing.attachment_id.as_slice())
                    .ok()
                    .or_else(|| {
                        pending.and_then(|p| <[u8; 16]>::try_from(p.relay_id.as_slice()).ok())
                    })
            })
            .flatten();
        let mut key = zeroize::Zeroizing::new(if allow_relay_cleanup {
            pending
                .filter(|p| p.key.len() == session::attachment::KEY_LENGTH)
                .map(|p| p.key.clone())
                .unwrap_or_default()
        } else {
            Vec::new()
        });
        let mut upload_token = zeroize::Zeroizing::new(if allow_relay_cleanup {
            pending
                .filter(|p| p.phase == UPLOAD_PHASE_UPLOADING)
                .map(|p| p.token.clone())
                .unwrap_or_default()
        } else {
            Vec::new()
        });
        let mut expires = outgoing
            .attachment_expires
            .unwrap_or_else(|| pending.map_or(0, |p| p.expires));

        if allow_relay_cleanup
            && let Some(entry) = entry_opt.as_ref().and_then(|g| g.as_ref())
            && entry.outgoing
            && let Some(Kind::Attachment(ptr)) =
                entry.content.as_ref().and_then(|c| c.kind.as_ref())
        {
            if relay_id.is_none() {
                relay_id = <[u8; 16]>::try_from(ptr.id.as_slice()).ok();
            }
            if key.len() != session::attachment::KEY_LENGTH
                && ptr.key.len() == session::attachment::KEY_LENGTH
                && relay_id.is_some_and(|rid| ptr.id.as_slice() == rid.as_slice())
            {
                *key = ptr.key.clone();
            }
            if expires == 0 {
                expires = ptr.expires;
            }
        }
        // B3-P2-6: Propagate transient vault errors when recovering fallback relay delete
        // credentials from an unsealed `OutgoingRecord` instead of swallowing `Err` and deleting
        // the outbox/upload without staging `PendingAttachmentDelete`.
        if stage_relay_delete && key.len() != session::attachment::KEY_LENGTH && !outgoing.sealed {
            match inner.vault.outgoing(peer, idx).await {
                _ if !self.is_live(vgen) => return Ok(None),
                Ok(rec) => {
                    let kind = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                    if let Some(Kind::Attachment(ptr)) = kind.as_ref().and_then(|k| k.as_ref()) {
                        if relay_id.is_none() {
                            relay_id = <[u8; 16]>::try_from(ptr.id.as_slice()).ok();
                        }
                        if ptr.key.len() == session::attachment::KEY_LENGTH
                            && relay_id.is_some_and(|rid| ptr.id.as_slice() == rid.as_slice())
                        {
                            *key = ptr.key.clone();
                        }
                    }
                }
                Err(crate::vault::Error::Corrupt(_)) => {}
                Err(e) => return Err(describe(&e)),
            }
        }
        if !self.is_live(vgen) {
            return Ok(None);
        }

        let entry_matches = match entry_opt.as_ref().and_then(|g| g.as_ref()) {
            Some(entry) => inner
                .entry_matches_outbox_item(
                    peer,
                    idx,
                    entry,
                    &outgoing.attachment_id,
                    outgoing.awaits_upload,
                    outgoing.non_attachment,
                    &outgoing.content_digest,
                    false,
                )
                .await
                .map_err(|e| describe(&e))?,
            None => false,
        };
        if !self.is_live(vgen) {
            return Ok(None);
        }

        let defer_gone_until_relay_confirm =
            stage_relay_delete && outgoing.protects_completed_blob();
        let mut persisted = scopeguard::guard(Vec::<(u64, HistoryEntry)>::new(), |mut entries| {
            for (_, e) in &mut entries {
                e.zeroize_secrets();
            }
        });
        let mut mark_ui_gone = false;
        if defer_gone_until_relay_confirm {
            // Preserve `entry.gone == false` until conditional relay cleanup confirms `Deleted`,
            // while restoring `Delivery::Sent` and `prior_place` if `previously_announced` (or
            // marking `Failed` if only `blob_may_be_announced` from an unconfirmed push) so
            // abandoning this resend never leaves a permanent `Pending` spinner on `PreservedComplete`.
            if entry_matches && let Some(mut entry) = entry_opt.as_mut().and_then(|g| g.take()) {
                let mut changed = false;
                if entry.delivery() == Delivery::Pending {
                    if outgoing.previously_announced {
                        entry.set_delivery(Delivery::Sent);
                    } else {
                        entry.set_delivery(Delivery::Failed);
                    }
                    changed = true;
                }
                if outgoing.previously_announced && entry.place == 0 && outgoing.prior_place > 0 {
                    entry.place = outgoing.prior_place;
                    changed = true;
                }
                if changed {
                    persisted.push((idx, entry));
                }
            }
        } else {
            if entry_matches && let Some(mut entry) = entry_opt.as_mut().and_then(|g| g.take()) {
                if !matches!(
                    entry.delivery(),
                    Delivery::Sent | Delivery::Read | Delivery::Downloaded
                ) {
                    if outgoing.previously_announced {
                        entry.set_delivery(Delivery::Sent);
                    } else {
                        entry.set_delivery(Delivery::Failed);
                    }
                }
                if outgoing.previously_announced && entry.place == 0 && outgoing.prior_place > 0 {
                    entry.place = outgoing.prior_place;
                }
                entry.gone = true;
                mark_ui_gone = true;
                persisted.push((idx, entry));
            } else if entry_opt.is_none() {
                let mut tombstone = inner
                    .build_failed_tombstone_entry(
                        peer,
                        idx,
                        outgoing.sealed,
                        outgoing.awaits_upload,
                        outgoing.non_attachment,
                        &outgoing.attachment_id,
                        &outgoing.content_digest,
                        outgoing.previously_announced,
                        outgoing.prior_place,
                    )
                    .await
                    .map_err(|e| describe(&e))?;
                if !self.is_live(vgen) {
                    return Ok(None);
                }
                tombstone.gone = true;
                mark_ui_gone = true;
                persisted.push((idx, tombstone));
            }
        }

        let (staged_delete, _has_remaining_at_idx) = inner
            .with_contact_tx(peer, async |inner| {
                let contact = inner
                    .contact(peer)
                    .ok_or_else(|| "no such chat".to_string())?;
                if !contact.state.outbox.is_empty() && contact.state.outbox[0].history_index == idx
                {
                    contact.state.outbox.remove(0);
                }
                let has_remaining_at_idx =
                    contact.state.outbox.iter().any(|o| o.history_index == idx);
                if !persisted.is_empty() {
                    contact.state.history_len =
                        contact.state.history_len.max(idx.saturating_add(1));
                }
                let already_deleted =
                    relay_id.is_some_and(|rid| contact.is_attachment_deleted(&rid));
                let saved_deletes = inner.state.pending_attachment_deletes.clone();
                let mut did_stage = false;
                let mut staged_alloc_for_rollback: Option<session::attachment::Upload> = None;
                if let Some(aid) = attempt_id {
                    match self
                        .stage_delete_for_staged_allocation(vgen, inner, *peer, &aid)
                        .await
                    {
                        Ok((did_enqueue, taken)) => {
                            did_stage |= did_enqueue;
                            staged_alloc_for_rollback = taken;
                        }
                        Err(msg) => {
                            inner.state.pending_attachment_deletes = saved_deletes;
                            return Err(msg);
                        }
                    }
                }
                if stage_relay_delete
                    && !already_deleted
                    && !(expires > 0 && expires <= server_now)
                    && let Some(rid) = relay_id
                    && (key.len() == session::attachment::KEY_LENGTH || !upload_token.is_empty())
                {
                    let prune_now = inner.trusted_server_now_for_prune();
                    if !enqueue_pending_delete(
                        &mut inner.state.pending_attachment_deletes,
                        PendingAttachmentDelete {
                            id: rid.to_vec(),
                            key: std::mem::take(&mut *key),
                            peer: peer.as_bytes().to_vec(),
                            conversation_gen: conv_gen,
                            history_index: Some(idx),
                            upload_token: std::mem::take(&mut *upload_token),
                            only_if_incomplete: outgoing.protects_completed_blob(),
                            expires,
                        },
                        prune_now,
                        HARD_MAX_PENDING_ATTACHMENT_DELETES,
                    ) {
                        inner.state.pending_attachment_deletes = saved_deletes;
                        if self.is_live(vgen)
                            && let (Some(aid), Some(staged)) =
                                (attempt_id, staged_alloc_for_rollback)
                        {
                            self.uploads.put_staged_allocation(aid, *peer, staged);
                        }
                        return Err(
                            "too many pending attachment deletions; reconnect to sync and retry."
                                .into(),
                        );
                    }
                    did_stage = true;
                }
                let outbox_deletes: Vec<(AccountId, u64, Option<OutgoingRecord>)> =
                    if has_remaining_at_idx {
                        Vec::new()
                    } else {
                        vec![(*peer, idx, None)]
                    };
                let upload_mut = match attempt_id {
                    Some(aid) => UploadMutation::Delete {
                        peer: *peer,
                        attempt_id: aid,
                    },
                    None => UploadMutation::None,
                };
                let recs = scopeguard::guard(records(peer, &persisted), |mut v| {
                    for (_, _, e) in &mut v {
                        e.zeroize_secrets();
                    }
                });
                if let Err(e) = inner
                    .commit_upload_tx(upload_mut, &recs, &outbox_deletes)
                    .await
                {
                    inner.state.pending_attachment_deletes = saved_deletes;
                    if self.is_live(vgen)
                        && let (Some(aid), Some(staged)) = (attempt_id, staged_alloc_for_rollback)
                    {
                        self.uploads.put_staged_allocation(aid, *peer, staged);
                    }
                    return Err(describe(&e));
                }
                Ok((did_stage, has_remaining_at_idx))
            })
            .await?;

        if !self.is_live(vgen) {
            return Ok(None);
        }
        self.cleanup_aborted_upload_ram(inner, peer, attempt_id, relay_id);
        self.on_outbox_index_settled(inner, peer, idx);
        if mark_ui_gone {
            self.ui.gone.update(|gone| {
                gone.insert((*peer, idx));
            });
        }
        if mark_ui_gone || !persisted.is_empty() {
            self.ui.files_revision.update(|v| {
                *v = v.wrapping_add(1);
            });
        }
        self.show_changes(inner, peer, &persisted);
        Ok(Some(staged_delete))
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::engine) async fn commit_outbox_item(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: &AccountId,
        outgoing: &Outgoing,
        step: Step,
        clock: u64,
        confirm_session: bool,
        allow_resend_after_delete: bool,
        needs_delete_drain: &mut bool,
    ) -> Result<CommitOutcome, String> {
        let index = outgoing.history_index;
        let (
            conv_gen,
            live_previously_announced,
            live_blob_may_be_announced,
            live_resend_after_delete,
            live_prior_place,
        ) = inner.contacts.iter().find(|c| c.peer == *peer).map_or(
            (
                0,
                outgoing.previously_announced,
                outgoing.protects_completed_blob(),
                outgoing.resend_after_delete,
                outgoing.prior_place,
            ),
            |c| {
                let live = c
                    .state
                    .outbox
                    .iter()
                    .find(|o| {
                        o.history_index == index
                            && o.sealed == outgoing.sealed
                            && o.clock == outgoing.clock
                    })
                    .or_else(|| c.state.outbox.iter().find(|o| o.history_index == index));
                let prev =
                    outgoing.previously_announced || live.is_some_and(|o| o.previously_announced);
                let may_ann = outgoing.protects_completed_blob()
                    || live.is_some_and(Outgoing::protects_completed_blob);
                let resend_del =
                    outgoing.resend_after_delete || live.is_some_and(|o| o.resend_after_delete);
                let prior = live
                    .map(|o| o.prior_place)
                    .filter(|&p| p > 0)
                    .unwrap_or(outgoing.prior_place);
                (c.state.conversation_gen, prev, may_ann, resend_del, prior)
            },
        );
        let server_now = inner.client.clock().now();
        let mut entry_opt = match inner.vault.entry(peer, index).await {
            _ if !self.is_live(vgen) => return Ok(CommitOutcome::Aborted),
            Err(crate::vault::Error::Corrupt(reason)) => {
                self.ui.log(format!(
                    "History entry #{index} for {} is corrupt ({reason}); settling outbox head without updating history",
                    short(peer)
                ));
                None
            }
            // M-18: Do NOT delete the outbox entry when reading its history entry fails transiently!
            Err(e) => return Err(describe(&e)),
            Ok(entry) => entry.map(crate::vault::ZeroizingHistoryEntry::new),
        };
        let expected_att_id = (!outgoing.awaits_upload && !outgoing.non_attachment)
            .then(|| <[u8; 16]>::try_from(outgoing.attachment_id.as_slice()).ok())
            .flatten();
        let mut entries = vec![];
        let mut new_awaiting = None;
        let mut entry_matches = match entry_opt.as_ref().and_then(|g| g.as_ref()) {
            Some(entry) => {
                let matched = inner
                    .entry_matches_outbox_item(
                        peer,
                        index,
                        entry,
                        &outgoing.attachment_id,
                        outgoing.awaits_upload,
                        outgoing.non_attachment,
                        &outgoing.content_digest,
                        true,
                    )
                    .await
                    .map_err(|e| describe(&e))?;
                if !self.is_live(vgen) {
                    return Ok(CommitOutcome::Aborted);
                }
                matched
            }
            None => false,
        };
        if !entry_matches
            && step == Step::Refused
            && let Some(entry) = entry_opt.as_mut().and_then(|g| g.as_mut())
        {
            entry_matches = inner
                .try_heal_damaged_pending_attachment_key(
                    peer,
                    index,
                    outgoing.sealed,
                    outgoing.awaits_upload,
                    outgoing.non_attachment,
                    &outgoing.attachment_id,
                    &outgoing.content_digest,
                    entry,
                )
                .await
                .map_err(|e| describe(&e))?;
            if !self.is_live(vgen) {
                return Ok(CommitOutcome::Aborted);
            }
        }
        let mut entry_stayed_delivered = live_previously_announced;
        let mut refused_pointer_key: Option<([u8; 16], zeroize::Zeroizing<Vec<u8>>, u64)> = None;
        struct ResendAfterDeletePlan {
            target_idx: u64,
            outgoing: Outgoing,
            record_bytes: zeroize::Zeroizing<Vec<u8>>,
        }
        let mut resend_after_delete_plan: Option<ResendAfterDeletePlan> = None;
        if entry_matches && let Some(mut entry) = entry_opt.as_mut().and_then(|g| g.take()) {
            if step == Step::Refused {
                inner
                    .heal_missing_attachment_key_from_outgoing(
                        peer,
                        index,
                        outgoing.sealed,
                        outgoing.awaits_upload,
                        &outgoing.attachment_id,
                        &outgoing.content_digest,
                        &mut entry,
                    )
                    .await
                    .map_err(|e| describe(&e))?;
                if !self.is_live(vgen) {
                    return Ok(CommitOutcome::Aborted);
                }
            }
            let was_pending = entry.delivery() == Delivery::Pending;
            if matches!(step, Step::Pushed | Step::Unknown) && live_resend_after_delete {
                // Peer deleted the chat while this dispatched row was in flight (`R6-1`):
                // re-queue it onto the replacement chat in place unless already Read/Downloaded,
                // deleted, expired, or unreadable, and never add dead-session rows to `awaiting`.
                let mut resend_marked_gone = false;
                if allow_resend_after_delete
                    && !entry.gone
                    && !matches!(entry.delivery(), Delivery::Read | Delivery::Downloaded)
                {
                    let loaded_content = match inner.vault.content(peer, index, &entry).await {
                        _ if !self.is_live(vgen) => return Ok(CommitOutcome::Aborted),
                        Ok(content) => content.map(crate::vault::ZeroizingKind::new),
                        Err(crate::vault::Error::Corrupt(_)) => None,
                        Err(e) => return Err(describe(&e)),
                    };
                    if let Some(kind) = loaded_content.as_ref().and_then(|k| k.as_ref()) {
                        let bytes = zeroize::Zeroizing::new(kind.to_bytes());
                        let digest_ok = outgoing.content_digest.len() != 32
                            || crate::vault::content_kind_digest(&bytes)
                                == outgoing.content_digest.as_slice();
                        if digest_ok {
                            let (can_resend_kind, att_id, is_non_att, att_exp) = match kind {
                                Kind::Attachment(ptr) => {
                                    if let Ok(rid) = <[u8; 16]>::try_from(ptr.id.as_slice()) {
                                        let exp = match outgoing.attachment_expires {
                                            Some(e) if e > 0 && ptr.expires == 0 => e,
                                            Some(e) if e > 0 && ptr.expires > 0 => {
                                                e.min(ptr.expires)
                                            }
                                            _ => ptr.expires,
                                        };
                                        let expired = exp > 0 && exp <= server_now;
                                        let deleted_att = inner
                                            .contacts
                                            .iter()
                                            .find(|c| c.peer == *peer)
                                            .is_some_and(|c| c.is_attachment_deleted(&rid));
                                        if expired || deleted_att {
                                            resend_marked_gone = true;
                                            (false, None, false, None)
                                        } else {
                                            (true, Some(rid.to_vec()), false, Some(exp))
                                        }
                                    } else {
                                        (false, None, false, None)
                                    }
                                }
                                _ => (true, None, true, None),
                            };
                            if can_resend_kind {
                                let other_outbox_at_index =
                                    inner.contacts.iter().find(|c| c.peer == *peer).is_some_and(
                                        |c| {
                                            let matching_pos = c
                                                .state
                                                .outbox
                                                .iter()
                                                .position(|o| {
                                                    o.history_index == index
                                                        && o.sealed == outgoing.sealed
                                                        && o.clock == outgoing.clock
                                                })
                                                .or_else(|| {
                                                    c.state
                                                        .outbox
                                                        .iter()
                                                        .position(|o| o.history_index == index)
                                                });
                                            c.state.outbox.iter().enumerate().any(|(i, o)| {
                                                Some(i) != matching_pos && o.history_index == index
                                            })
                                        },
                                    );
                                let target_idx_opt = if other_outbox_at_index {
                                    let mut next_free = inner
                                        .contacts
                                        .iter()
                                        .find(|c| c.peer == *peer)
                                        .map_or(0, |c| {
                                            let mut m = c
                                                .state
                                                .history_len
                                                .max(inner.history_scan_bound(peer));
                                            for o in &c.state.outbox {
                                                m = m.max(o.history_index.saturating_add(1));
                                            }
                                            for a in &c.state.awaiting {
                                                m = m.max(a.history_index.saturating_add(1));
                                            }
                                            m
                                        });
                                    if next_free == u64::MAX {
                                        None
                                    } else {
                                        next_free = next_free.max(index.saturating_add(1));
                                        (next_free != u64::MAX).then_some(next_free)
                                    }
                                } else {
                                    Some(index)
                                };
                                if let Some(target_idx) = target_idx_opt {
                                    let upload_attempt_id =
                                        if !outgoing.upload_attempt_id.is_empty() {
                                            outgoing.upload_attempt_id.clone()
                                        } else if !is_non_att
                                            && let Some(rid) = att_id.as_ref()
                                            && rid.len() == 16
                                        {
                                            inner
                                                .vault
                                                .tracked_upload_checkpoints(Some(peer))
                                                .into_iter()
                                                .find(|cp| {
                                                    cp.conversation_gen == conv_gen
                                                        && cp.relay_id.as_slice() == rid.as_slice()
                                                })
                                                .map(|mut cp| std::mem::take(&mut cp.attempt_id))
                                                .unwrap_or_default()
                                        } else {
                                            Vec::new()
                                        };
                                    let prior_place = if target_idx != index {
                                        0
                                    } else if live_prior_place > 0 {
                                        live_prior_place
                                    } else if entry.place > 0 {
                                        entry.place
                                    } else {
                                        clock
                                    };
                                    if target_idx != index {
                                        if entry.file > 0 {
                                            let mut loaded = loaded_content;
                                            if let Some(full_kind) =
                                                loaded.as_mut().and_then(|k| k.take())
                                            {
                                                let cclock =
                                                    entry.content.as_ref().map_or(0, |c| c.clock);
                                                entry.content = Some(Content {
                                                    clock: cclock,
                                                    kind: Some(full_kind),
                                                    events: None,
                                                    call_signal: None,
                                                });
                                                entry.file = 0;
                                            }
                                        }
                                        entry.set_delivery(Delivery::Pending);
                                        entry.place = 0;
                                        entries.push((target_idx, entry.clone()));
                                    } else {
                                        if entry.place == 0 && clock > 0 {
                                            entry.content.get_or_insert_default().clock = clock;
                                        }
                                        entry.set_delivery(Delivery::Pending);
                                        entry.place = 0;
                                        entries.push((index, entry.clone()));
                                    }
                                    resend_after_delete_plan = Some(ResendAfterDeletePlan {
                                        target_idx,
                                        outgoing: Outgoing {
                                            history_index: target_idx,
                                            content_digest: outgoing.content_digest.clone(),
                                            attachment_id: att_id.unwrap_or_default(),
                                            non_attachment: is_non_att,
                                            attachment_expires: att_exp,
                                            upload_attempt_id,
                                            previously_announced: live_previously_announced
                                                || step == Step::Pushed,
                                            prior_place,
                                            blob_may_be_announced: true,
                                            ..Default::default()
                                        },
                                        record_bytes: bytes,
                                    });
                                }
                            }
                        }
                    }
                }
                if resend_after_delete_plan.is_none() {
                    if resend_marked_gone {
                        entry.gone = true;
                    }
                    if !matches!(entry.delivery(), Delivery::Read | Delivery::Downloaded) {
                        if step == Step::Pushed || live_previously_announced {
                            entry.set_delivery(Delivery::Sent);
                            if entry.place == 0 {
                                entry.place = if live_prior_place > 0 {
                                    live_prior_place
                                } else {
                                    clock
                                };
                            }
                        } else {
                            entry.set_delivery(Delivery::Failed);
                        }
                    }
                    entries.push((index, entry));
                }
            } else {
                if matches!(step, Step::Refused | Step::Unknown) && live_previously_announced {
                    if was_pending {
                        entry.set_delivery(Delivery::Sent);
                    }
                    // R7-7: Always restore the pre-resend display position (`prior_place`) when
                    // abandoning a previously announced resend (even on `Step::Unknown` with a
                    // positive retry clock), recording `entry.place` on `Awaiting.entry_place`
                    // below so late receipts for the retry clock still match!
                    if entry.place == 0 && live_prior_place > 0 {
                        entry.place = live_prior_place;
                    }
                } else {
                    entry.set_delivery(entry.delivery().after(step));
                }
                if step == Step::Refused {
                    if !entry.gone
                        && matches!(
                            entry.delivery(),
                            Delivery::Sent | Delivery::Read | Delivery::Downloaded
                        )
                    {
                        entry_stayed_delivered = true;
                    } else if !entry.gone
                        && let Some(Kind::Attachment(ptr)) =
                            entry.content.as_ref().and_then(|c| c.kind.as_ref())
                        && let Ok(rid) = <[u8; 16]>::try_from(ptr.id.as_slice())
                        && expected_att_id.is_none_or(|want| want == rid)
                    {
                        refused_pointer_key =
                            Some((rid, zeroize::Zeroizing::new(ptr.key.clone()), ptr.expires));
                    }
                }
                // Pushed (or delivery-unknown after a prior wire dispatch): record its clock and
                // await a peer receipt so history settles if the peer receives/reads it.
                if step == Step::Pushed || (step == Step::Unknown && clock > 0) {
                    if entry.place == 0 {
                        entry.place = clock;
                    }
                    let content = entry.content.get_or_insert_default();
                    if content.clock == 0 {
                        content.clock = clock;
                    }
                    if step == Step::Pushed || was_pending {
                        let attachment = matches!(content.kind, Some(Kind::Attachment(_)));
                        let entry_place = if entry.place > 0 && entry.place != clock {
                            entry.place
                        } else {
                            0
                        };
                        new_awaiting = Some(Awaiting {
                            place: clock,
                            history_index: index,
                            read: false,
                            attachment,
                            content_digest: outgoing.content_digest.clone(),
                            entry_place,
                            cancelled_by_sender: !allow_resend_after_delete,
                            delivery_unconfirmed: step == Step::Unknown
                                && !live_previously_announced
                                && entry.delivery() == Delivery::Pending,
                        });
                    }
                }
                entries.push((index, entry));
            }
        } else if step == Step::Refused && entry_opt.is_none() {
            let tombstone = inner
                .build_failed_tombstone_entry(
                    peer,
                    index,
                    outgoing.sealed,
                    outgoing.awaits_upload,
                    outgoing.non_attachment,
                    &outgoing.attachment_id,
                    &outgoing.content_digest,
                    live_previously_announced,
                    live_prior_place,
                )
                .await
                .map_err(|e| describe(&e))?;
            if !self.is_live(vgen) {
                return Ok(CommitOutcome::Aborted);
            }
            if let Some(Kind::Attachment(ptr)) =
                tombstone.content.as_ref().and_then(|c| c.kind.as_ref())
                && let Ok(rid) = <[u8; 16]>::try_from(ptr.id.as_slice())
                && expected_att_id.is_none_or(|want| want == rid)
            {
                refused_pointer_key =
                    Some((rid, zeroize::Zeroizing::new(ptr.key.clone()), ptr.expires));
            }
            entries.push((index, tombstone));
        }

        // On `Step::Refused` (which only fires when `first_dispatch == true`, i.e., peer never
        // received this pointer), pre-read any active `PendingUpload` and validate destructive
        // ownership (`DR2-P1-3`) before deleting it or staging an unconditional relay delete.
        let mut refused_attempt_id: Option<[u8; 16]> = None;
        let mut refused_pending: Option<crate::vault::PendingUpload> = None;
        let mut refused_allow_relay_cleanup = false;
        if step == Step::Refused
            && !entry_stayed_delivered
            && !outgoing.awaits_upload
            && !outgoing.non_attachment
        {
            let candidate_rid =
                expected_att_id.or(refused_pointer_key.as_ref().map(|(r, _, _)| *r));
            let aid_opt = <[u8; 16]>::try_from(outgoing.upload_attempt_id.as_slice())
                .ok()
                .or_else(|| {
                    let rid = candidate_rid?;
                    inner
                        .vault
                        .tracked_upload_checkpoints(Some(peer))
                        .into_iter()
                        .find(|cp| {
                            cp.relay_id.as_slice() == rid.as_slice()
                                && cp.conversation_gen == conv_gen
                                && cp.history_index == index
                        })
                        .and_then(|cp| <[u8; 16]>::try_from(cp.attempt_id.as_slice()).ok())
                });
            let pending_lookup: Result<Option<crate::vault::PendingUpload>, ()> =
                if let Some(aid) = aid_opt {
                    match inner.vault.upload(peer, &aid).await {
                        _ if !self.is_live(vgen) => return Ok(CommitOutcome::Aborted),
                        Ok(opt) => Ok(opt),
                        Err(crate::vault::Error::Corrupt(_)) => Err(()),
                        Err(e) => return Err(describe(&e)),
                    }
                } else {
                    Ok(None)
                };
            let surviving_outbox: Vec<Outgoing> = inner
                .contacts
                .iter()
                .find(|c| c.peer == *peer)
                .map(|c| {
                    let match_pos = c.state.outbox.iter().position(|o| {
                        o.history_index == index
                            && o.sealed == outgoing.sealed
                            && o.clock == outgoing.clock
                            && o.awaits_upload == outgoing.awaits_upload
                    });
                    c.state
                        .outbox
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| Some(*i) != match_pos)
                        .map(|(_, o)| o.clone())
                        .collect()
                })
                .unwrap_or_default();
            let pending_ref = match &pending_lookup {
                Ok(opt) => Ok(opt.as_ref()),
                Err(()) => Err(()),
            };
            let auth = inner
                .authorize_outbox_upload_cleanup(
                    peer,
                    conv_gen,
                    outgoing,
                    &surviving_outbox,
                    aid_opt,
                    candidate_rid,
                    pending_ref,
                )
                .await?;
            if !self.is_live(vgen) {
                return Ok(CommitOutcome::Aborted);
            }
            refused_attempt_id = auth.attempt_id;
            refused_allow_relay_cleanup = auth.allow_relay_cleanup;
            if refused_attempt_id.is_some()
                && let Ok(Some(pending)) = pending_lookup
            {
                refused_pending = Some(pending);
            }
        }

        let snapshot = inner.contact(peer).map(|c| c.snapshot());
        let saved_pending_deletes = if step == Step::Refused {
            Some(inner.state.pending_attachment_deletes.clone())
        } else {
            None
        };
        let mut has_remaining_outbox_at_index = false;
        let mut already_deleted = false;
        let mut refused_relay_id: Option<[u8; 16]> = None;
        let mut staged_delete = false;

        if let Some(contact) = inner.contact(peer) {
            if let Some(pos) = contact
                .state
                .outbox
                .iter()
                .position(|o| {
                    o.history_index == index
                        && o.sealed == outgoing.sealed
                        && o.clock == outgoing.clock
                })
                .or_else(|| {
                    contact
                        .state
                        .outbox
                        .iter()
                        .position(|o| o.history_index == index)
                })
            {
                if let Some(ref plan) = resend_after_delete_plan {
                    contact.state.outbox[pos] = plan.outgoing.clone();
                } else {
                    contact.state.outbox.remove(pos);
                }
            } else if let Some(ref plan) = resend_after_delete_plan {
                contact.state.outbox.push(plan.outgoing.clone());
            }
            has_remaining_outbox_at_index = contact
                .state
                .outbox
                .iter()
                .any(|o| o.history_index == index);
            if let Some(max_idx) = entries.iter().map(|(i, _)| *i).max() {
                contact.state.history_len =
                    contact.state.history_len.max(max_idx.saturating_add(1));
            }
            if step == Step::Pushed && confirm_session && !live_resend_after_delete {
                contact.mark_greeting_confirmed();
                contact.state.awaiting_peer_acceptance = false;
            }
            if !allow_resend_after_delete {
                // R8-1: Explicit sender cancellation (`cancel_held`) marks every awaiting row for
                // this index as receipt-only so a subsequent peer chat deletion never resends it.
                for a in &mut contact.state.awaiting {
                    if a.history_index == index {
                        a.cancelled_by_sender = true;
                    }
                }
            }
            if let Some(awaiting) = new_awaiting {
                contact.state.awaiting.push(awaiting);
                keep_last(&mut contact.state.awaiting);
            }
            if step == Step::Refused && !entry_stayed_delivered && !outgoing.non_attachment {
                refused_relay_id = expected_att_id
                    .or_else(|| {
                        refused_pending
                            .as_ref()
                            .and_then(|p| <[u8; 16]>::try_from(p.relay_id.as_slice()).ok())
                    })
                    .or_else(|| refused_pointer_key.as_ref().map(|(r, _, _)| *r));
                already_deleted =
                    refused_relay_id.is_some_and(|rid| contact.is_attachment_deleted(&rid));
            }
        }

        if step == Step::Refused
            && !entry_stayed_delivered
            && !outgoing.awaits_upload
            && !outgoing.non_attachment
            && !already_deleted
            && refused_allow_relay_cleanup
            && (!live_blob_may_be_announced || refused_pending.is_some())
            && let Some(rid) = refused_relay_id
        {
            let mut key = zeroize::Zeroizing::new(
                refused_pending
                    .as_ref()
                    .filter(|p| p.key.len() == session::attachment::KEY_LENGTH)
                    .map(|p| p.key.clone())
                    .or_else(|| {
                        refused_pointer_key
                            .as_ref()
                            .filter(|(_, k, _)| k.len() == session::attachment::KEY_LENGTH)
                            .map(|(_, k, _)| k.to_vec())
                    })
                    .unwrap_or_default(),
            );
            let mut upload_token = zeroize::Zeroizing::new(
                refused_pending
                    .as_ref()
                    .filter(|p| p.phase == UPLOAD_PHASE_UPLOADING)
                    .map(|p| p.token.clone())
                    .unwrap_or_default(),
            );
            let expires = outgoing.attachment_expires.unwrap_or_else(|| {
                refused_pending.as_ref().map_or_else(
                    || refused_pointer_key.as_ref().map_or(0, |(_, _, e)| *e),
                    |p| p.expires,
                )
            });
            if !(expires > 0 && expires <= server_now)
                && (key.len() == session::attachment::KEY_LENGTH || !upload_token.is_empty())
            {
                let prune_now = inner.trusted_server_now_for_prune();
                if !enqueue_pending_delete(
                    &mut inner.state.pending_attachment_deletes,
                    PendingAttachmentDelete {
                        id: rid.to_vec(),
                        key: std::mem::take(&mut *key),
                        peer: peer.as_bytes().to_vec(),
                        conversation_gen: conv_gen,
                        history_index: Some(index),
                        upload_token: std::mem::take(&mut *upload_token),
                        only_if_incomplete: live_blob_may_be_announced,
                        expires,
                    },
                    prune_now,
                    HARD_MAX_PENDING_ATTACHMENT_DELETES,
                ) {
                    if let Some(prev) = saved_pending_deletes {
                        inner.state.pending_attachment_deletes = prev;
                    }
                    if let Some(snapshot) = snapshot {
                        inner.roll_back(peer, snapshot)?;
                    }
                    return Err(
                        "too many pending attachment deletions; reconnect to sync and retry."
                            .into(),
                    );
                }
                staged_delete = true;
            }
        }

        let outbox_updates: Vec<(AccountId, u64, Option<OutgoingRecord>)> =
            if let Some(mut plan) = resend_after_delete_plan {
                let mut updates = vec![(
                    *peer,
                    plan.target_idx,
                    Some(OutgoingRecord::unsealed(std::mem::take(
                        &mut *plan.record_bytes,
                    ))),
                )];
                if plan.target_idx != index && !has_remaining_outbox_at_index {
                    updates.push((*peer, index, None));
                }
                updates
            } else if has_remaining_outbox_at_index {
                Vec::new()
            } else {
                vec![(*peer, index, None)]
            };
        let upload_mut = match refused_attempt_id {
            Some(aid) => UploadMutation::Delete {
                peer: *peer,
                attempt_id: aid,
            },
            None => UploadMutation::None,
        };
        let recs = scopeguard::guard(records(peer, &entries), |mut v| {
            for (_, _, e) in &mut v {
                e.zeroize_secrets();
            }
        });
        if let Err(e) = inner
            .commit_upload_tx(upload_mut, &recs, &outbox_updates)
            .await
        {
            if let Some(prev) = saved_pending_deletes {
                inner.state.pending_attachment_deletes = prev;
            }
            if let Some(snapshot) = snapshot {
                inner.roll_back(peer, snapshot)?;
            }
            if !self.is_live(vgen) {
                return Ok(CommitOutcome::Aborted);
            }
            return Err(describe(&e));
        }
        if !self.is_live(vgen) {
            return Ok(CommitOutcome::Aborted);
        }
        let _ = has_remaining_outbox_at_index;
        self.on_outbox_index_settled(inner, peer, index);
        let gone_indices: Vec<u64> = entries
            .iter()
            .filter_map(|(idx, e)| e.gone.then_some(*idx))
            .collect();
        if !gone_indices.is_empty() {
            self.ui.gone.update(|gone| {
                for &idx in &gone_indices {
                    gone.insert((*peer, idx));
                }
            });
        }
        let has_attachment_change = entries.iter().any(|(_, e)| {
            e.gone
                || matches!(
                    e.content.as_ref().and_then(|c| c.kind.as_ref()),
                    Some(Kind::Attachment(_))
                )
        });
        if !gone_indices.is_empty() || has_attachment_change {
            self.ui.files_revision.update(|v| {
                *v = v.wrapping_add(1);
            });
        }
        self.show_changes(inner, peer, &entries);
        if step == Step::Pushed {
            self.refresh_contacts(inner);
        }
        if step == Step::Refused && !entry_stayed_delivered && !outgoing.non_attachment {
            let ram_relay_id = (refused_allow_relay_cleanup && !live_blob_may_be_announced)
                .then_some(refused_relay_id)
                .flatten();
            if refused_attempt_id.is_some() || ram_relay_id.is_some() {
                self.cleanup_aborted_upload_ram(inner, peer, refused_attempt_id, ram_relay_id);
            }
            if staged_delete {
                *needs_delete_drain = true;
            }
        }
        Ok(CommitOutcome::Committed)
    }
}

impl<V: VaultStore> Inner<V> {
    /// Add `content` to the chat with `peer`, to be pushed in its turn, see `flush`: one that
    /// `awaits_upload` waits, with those after it, for its attachment's upload to start. Saved,
    /// or else forgotten; returns how it shows.
    pub(in crate::engine) async fn add(
        &mut self,
        peer: &AccountId,
        content: Kind,
        awaits_upload: bool,
    ) -> Result<MessageView, String> {
        if let Kind::Text(ref text) = content
            && text.len() > crate::engine::MAX_TEXT_BYTES
        {
            return Err(format!(
                "Message is too long (maximum {} KiB).",
                crate::engine::MAX_TEXT_BYTES / 1024
            ));
        }
        let contact = self.contact(peer).ok_or("no such chat")?;
        if contact.state.request {
            return Err("accept the request first".into());
        }
        if contact.state.provisional {
            return Err("chat is still starting; please wait.".into());
        }
        // Pre-seal v3 size guard: check combined inline <= 64 KiB + carried initial <= 24 KiB
        // BEFORE persisting anything to history or outbox (§7), using `Kind::encoded_len` without
        // allocating a temporary serialized plaintext buffer (`B3-P2-4`, `B3-P3-11`).
        validate_inline_kind_size(&contact.session, &content, 0)?;
        // If saving fails, the message is forgotten: it never left.
        self.with_contact_tx(peer, async |inner| {
            let server_now = inner.client.clock().now();
            let contact = inner
                .contact(peer)
                .ok_or_else(|| "no such chat".to_string())?;
            let index = contact.next_history_index().map_err(str::to_string)?;
            contact.mark_non_unread_index_acked(index);
            // Encrypted as it goes, once its place in the chat is known, see `flush`.
            let content_bytes = content.to_bytes();
            let content_digest = crate::vault::content_kind_digest(&content_bytes);
            let (attachment_id, non_attachment, attachment_expires) = match &content {
                Kind::Attachment(pointer) => (
                    pointer.id.clone(),
                    false,
                    (!awaits_upload).then_some(pointer.expires),
                ),
                _ => (vec![], true, None),
            };
            let record = OutgoingRecord::unsealed(content_bytes);
            contact.state.last_activity = now();
            contact.state.outbox.push(Outgoing {
                history_index: index,
                sealed: false,
                clock: 0,
                awaits_upload,
                content_digest,
                dispatched: false,
                attachment_id,
                non_attachment,
                attachment_expires,
                upload_attempt_id: Vec::new(),
                previously_announced: false,
                resend_after_delete: false,
                prior_place: 0,
                blob_may_be_announced: false,
            });
            let entry = HistoryEntry {
                outgoing: true,
                at: now(),
                content: Some(Content {
                    kind: Some(content),
                    ..Content::default()
                }),
                delivery: Delivery::Pending.into(),
                ..HistoryEntry::default()
            };
            contact.record_last_message(&entry);
            let view = contact.message_at(index, entry.clone(), server_now);
            inner
                .save_with(&[(*peer, index, entry)], &[(*peer, index, Some(record))])
                .await
                .map_err(|e| describe(&e))?;
            Ok(view)
        })
        .await
    }

    /// Encrypt the next unsealed outbox item for `peer` on its already-active session and persist
    /// the sealed [`OutgoingRecord`] to IndexedDB (pure local crypto + storage, zero network RPCs).
    pub(in crate::engine) async fn seal_head_on_active_session(
        &mut self,
        peer: &AccountId,
    ) -> Result<LocalSealOutcome, String> {
        let contact = self.contact(peer).ok_or("no such chat")?;
        let Some(next) = contact
            .state
            .outbox
            .iter()
            .position(|outgoing| !outgoing.sealed)
        else {
            return Ok(LocalSealOutcome::Ready);
        };
        let index = contact.state.outbox[next].history_index;
        let attachment_id = if contact.state.outbox[next].non_attachment {
            Vec::new()
        } else {
            contact.state.outbox[next].attachment_id.clone()
        };
        let expected_digest = contact.state.outbox[next].content_digest.clone();
        // R43-P2-6 + R43-P3-4: Verify `expected_digest` BEFORE accepting unsealed `OutgoingRecord`
        // plaintext (routing any mismatch through `recover_corrupt_outbox`), and copy into a
        // preallocated `Zeroizing<Vec<u8>>` with slack for `stamp` so plaintext is never freed
        // unwiped or reallocated outside `Zeroizing`.
        let mut content = match self.vault.outgoing(peer, index).await {
            Ok(record)
                if expected_digest.len() != 32
                    || crate::vault::content_kind_digest(&record.content) == expected_digest =>
            {
                let mut buf = zeroize::Zeroizing::new(Vec::with_capacity(
                    record.content.len().saturating_add(16),
                ));
                buf.extend_from_slice(&record.content);
                drop(record);
                buf
            }
            Ok(record) => {
                drop(record);
                match self.recover_corrupt_outbox(peer, index).await? {
                    CorruptOutboxRecovery::Rebuilt(bytes) => bytes,
                    CorruptOutboxRecovery::Dropped {
                        history,
                        unconfirmed_digest_reject,
                        dropped_attempt_id,
                        ..
                    } => {
                        return Ok(LocalSealOutcome::CorruptDropped {
                            index,
                            history,
                            attachment_id,
                            unconfirmed_digest_reject,
                            dropped_attempt_id,
                        });
                    }
                }
            }
            Err(crate::vault::Error::Corrupt(_)) => {
                match self.recover_corrupt_outbox(peer, index).await? {
                    CorruptOutboxRecovery::Rebuilt(bytes) => bytes,
                    CorruptOutboxRecovery::Dropped {
                        history,
                        unconfirmed_digest_reject,
                        dropped_attempt_id,
                        ..
                    } => {
                        return Ok(LocalSealOutcome::CorruptDropped {
                            index,
                            history,
                            attachment_id,
                            unconfirmed_digest_reject,
                            dropped_attempt_id,
                        });
                    }
                }
            }
            Err(e) => return Err(describe(&e)),
        };
        // R42-P2-5 + R43-P2-5 + R43-P2-7 + R59-P2-9: Backfill `outgoing.attachment_id`,
        // `non_attachment`, and `attachment_expires` from digest-verified unsealed plaintext
        // BEFORE sealing, and atomically repair an unambiguous pending `HistoryEntry` whose
        // `AttachmentPointer.key` was damaged so post-push `commit_outbox_item(Step::Pushed)`
        // matches strict 32-byte digest verification and creates `Awaiting`.
        let (backfill_att_id, backfill_non_att, backfill_att_expires, verified_att_ptr) = {
            let decoded = crate::vault::ZeroizingKind::from_bytes(&content);
            match decoded.as_ref().and_then(|k| k.as_ref()) {
                Some(Kind::Attachment(ptr)) => (
                    (attachment_id.len() != 16 && ptr.id.len() == 16).then(|| ptr.id.clone()),
                    false,
                    Some(ptr.expires),
                    (ptr.id.len() == 16 && ptr.key.len() == session::attachment::KEY_LENGTH)
                        .then(|| ptr.clone()),
                ),
                Some(_) => (None, true, None, None),
                None => (None, false, None, None),
            }
        };
        let verified_att_ptr = scopeguard::guard(verified_att_ptr, |mut ptr| {
            if let Some(ref mut p) = ptr {
                zeroize::Zeroize::zeroize(&mut p.key);
            }
        });
        let mut healed_history = scopeguard::guard(
            Vec::<(AccountId, u64, HistoryEntry)>::new(),
            |mut entries| {
                for (_, _, e) in &mut entries {
                    e.zeroize_secrets();
                }
            },
        );
        if let Some(ref verified_ptr) = *verified_att_ptr {
            match self.vault.entry(peer, index).await {
                Ok(Some(entry)) => {
                    let mut guard = crate::vault::ZeroizingHistoryEntry::new(entry);
                    if let Some(e) = guard.as_mut()
                        && e.outgoing
                        && !e.gone
                        && !matches!(
                            e.delivery(),
                            Delivery::Sent | Delivery::Read | Delivery::Downloaded
                        )
                        && let Some(Kind::Attachment(h_ptr)) =
                            e.content.as_ref().and_then(|c| c.kind.as_ref())
                        && h_ptr.id == verified_ptr.id
                        && h_ptr.key != verified_ptr.key
                        && attachment_pointer_only_key_damaged(
                            h_ptr,
                            verified_ptr,
                            &expected_digest,
                        )
                    {
                        if let Some(Kind::Attachment(h_ptr_mut)) =
                            e.content.as_mut().and_then(|c| c.kind.as_mut())
                        {
                            zeroize::Zeroize::zeroize(&mut h_ptr_mut.key);
                            h_ptr_mut.key = verified_ptr.key.clone();
                        }
                        if let Some(healed) = guard.take() {
                            healed_history.push((*peer, index, healed));
                        }
                    }
                }
                Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {}
                Err(e) => return Err(describe(&e)),
            }
        }
        let mut permanent_fail: Option<String> = None;
        let sealed_result = self
            .with_contact_tx(peer, async |inner| {
                let contact = inner
                    .contact(peer)
                    .ok_or_else(|| "no such chat".to_string())?;
                let Some(next) = contact
                    .state
                    .outbox
                    .iter()
                    .position(|outgoing| outgoing.history_index == index && !outgoing.sealed)
                else {
                    return Ok(LocalSealOutcome::Ready);
                };
                let clock = contact.state.clock.saturating_add(1);
                stamp(&mut content, clock);
                if let Some(max_plain) = contact.session.max_inline_plaintext_len()
                    && content.len() > max_plain
                {
                    let reason =
                        "Message is too large to send inline (maximum 64 KiB encrypted envelope)."
                            .to_string();
                    permanent_fail = Some(reason.clone());
                    return Err(reason);
                }
                let session_id = contact
                    .session
                    .active_handshake_id()
                    .map(|id| id.to_vec())
                    .unwrap_or_default();
                let sealed = contact
                    .session
                    .encrypt(&content)
                    .map_err(|e| describe(&e))?;
                if let Err(e) = sealed.validate_push_v3_limits() {
                    let reason = describe(&e);
                    permanent_fail = Some(reason.clone());
                    return Err(reason);
                }
                contact.state.clock = clock;
                let outgoing = &mut contact.state.outbox[next];
                (outgoing.sealed, outgoing.clock, outgoing.dispatched) = (true, clock, false);
                if outgoing.attachment_id.len() != 16
                    && let Some(ref att_id) = backfill_att_id
                {
                    outgoing.attachment_id = att_id.clone();
                }
                if backfill_non_att {
                    outgoing.non_attachment = true;
                    outgoing.awaits_upload = false;
                    outgoing.attachment_id.clear();
                    outgoing.attachment_expires = None;
                }
                if !outgoing.non_attachment
                    && outgoing.attachment_expires.is_none()
                    && let Some(exp) = backfill_att_expires
                {
                    outgoing.attachment_expires = Some(exp);
                }
                let record = OutgoingRecord::sealed(sealed, &session_id);
                let record_for_reuse = record.clone();
                inner
                    .save_with(&healed_history, &[(*peer, index, Some(record))])
                    .await
                    .map_err(|e| describe(&e))?;
                Ok(LocalSealOutcome::Sealed {
                    index,
                    clock,
                    record: Box::new(record_for_reuse),
                })
            })
            .await;
        if let Some(reason) = permanent_fail {
            return Ok(LocalSealOutcome::PermanentFailed { index, reason });
        }
        sealed_result
    }
}
