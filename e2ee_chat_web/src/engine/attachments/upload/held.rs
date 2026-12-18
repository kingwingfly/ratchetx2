use super::*;
use crate::content::Kind;
use crate::engine::attachments::machine::{
    AttemptEvent, HARD_MAX_PENDING_ATTACHMENT_DELETES, enqueue_pending_delete,
};
use crate::engine::{Engine, VaultStore};
use crate::state::{Delivery, Step, UploadPauseReason, UploadState};
use crate::util::describe;
use crate::vault::{
    HistoryEntry, Outgoing, OutgoingRecord, PendingAttachmentDelete, ZeroizingHistoryEntry,
};
use leptos::prelude::*;
use pq_identity::AccountId;
use zeroize::Zeroizing;

/// Stable target row identity carried between Phase 1 (pre-latch) and Phase 2 (peer-locked)
/// (`#17`) so both phases evaluate the exact same outbox row.
#[derive(Clone, PartialEq, Eq)]
struct HeldRowIdentity {
    history_index: u64,
    dispatched: bool,
    awaits_upload: bool,
    non_attachment: bool,
    attachment_id: Vec<u8>,
    upload_attempt_id: Vec<u8>,
    content_digest: Vec<u8>,
}

impl HeldRowIdentity {
    fn from_outgoing(o: &Outgoing) -> Self {
        Self {
            history_index: o.history_index,
            dispatched: o.dispatched,
            awaits_upload: o.awaits_upload,
            non_attachment: o.non_attachment,
            attachment_id: o.attachment_id.clone(),
            upload_attempt_id: o.upload_attempt_id.clone(),
            content_digest: o.content_digest.clone(),
        }
    }

    fn matches(&self, o: &Outgoing) -> bool {
        o.history_index == self.history_index
            && o.dispatched == self.dispatched
            && o.awaits_upload == self.awaits_upload
            && o.non_attachment == self.non_attachment
            && o.attachment_id == self.attachment_id
            && o.upload_attempt_id == self.upload_attempt_id
            && o.content_digest == self.content_digest
    }
}

/// Select the primary held outbox row position for `index` consistently across both phases (`#17`).
fn select_held_outbox_pos(outbox: &[Outgoing], index: u64) -> Option<usize> {
    outbox
        .iter()
        .position(|o| o.history_index == index && !o.dispatched)
        .or_else(|| {
            outbox
                .iter()
                .position(|o| o.history_index == index && o.dispatched)
        })
}

/// Resolve a phase- and identity-consistent candidate upload attempt for an attachment outbox row
/// (`#4`), returning `(None, None)` immediately for `non_attachment` rows.
fn resolve_candidate_attempt_and_relay(
    inner: &crate::engine::Inner<impl VaultStore>,
    peer: &AccountId,
    conv_gen: u64,
    index: u64,
    target_outgoing: &Outgoing,
) -> (Option<[u8; 16]>, Option<[u8; 16]>) {
    if target_outgoing.non_attachment {
        return (None, None);
    }
    let candidate_rid = <[u8; 16]>::try_from(target_outgoing.attachment_id.as_slice()).ok();
    if target_outgoing.dispatched || target_outgoing.protects_completed_blob() {
        return (None, candidate_rid);
    }
    let candidate_aid = <[u8; 16]>::try_from(target_outgoing.upload_attempt_id.as_slice())
        .ok()
        .or_else(|| {
            inner
                .vault
                .tracked_upload_checkpoints(Some(peer))
                .into_iter()
                .find(|cp| {
                    cp.conversation_gen == conv_gen
                        && cp.history_index == index
                        && cp.is_waiting() == target_outgoing.awaits_upload
                        && if target_outgoing.awaits_upload {
                            target_outgoing.attachment_id.is_empty() && cp.relay_id.is_empty()
                        } else {
                            candidate_rid
                                .is_some_and(|rid| cp.relay_id.as_slice() == rid.as_slice())
                        }
                })
                .and_then(|cp| <[u8; 16]>::try_from(cp.attempt_id.as_slice()).ok())
        });
    (candidate_aid, candidate_rid)
}

impl<V: VaultStore> Engine<V> {
    /// Cancel a held outgoing message at `(peer, index, expected_gen)` so trailing messages go.
    ///
    /// Makes the upload-cancellation vs outbox-settlement decision atomically under
    /// `peer_flush_lock` (R1) + `Engine::inner` (R5) so a concurrent flush cannot dispatch a
    /// promoted pointer between inspection and cancellation, enforces full upload ownership
    /// authorization (`P1-1`, `#1`, `#4`, `#5`) in both phases, and carries target identity
    /// between phases (`#17`) so surviving interrupted workers are always reconciled.
    pub async fn cancel_held(
        &self,
        peer: AccountId,
        index: u64,
        expected_gen: u64,
    ) -> Result<(), String> {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return Err("locked".into());
        }

        // Phase 1 (R9-2 / P1-1 / #4 / #17): Select the exact target row using the same selector as
        // Phase 2 and latch cancellation ONLY on a strictly ownership-authorized, phase- and
        // identity-consistent attachment upload attempt under R5 BEFORE waiting on R1.
        let (pre_latched_attempt, pre_target_identity): (
            Option<[u8; 16]>,
            Option<HeldRowIdentity>,
        ) = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let Some(inner) = guard.as_ref() else {
                return Err("locked".into());
            };
            let contact_snapshot = inner
                .contacts
                .iter()
                .find(|c| c.peer == peer)
                .map(|c| (c.state.conversation_gen, c.state.outbox.clone()));
            match contact_snapshot {
                Some((conv_gen, outbox_snapshot)) => {
                    if expected_gen != 0 && conv_gen != expected_gen {
                        return Err("chat changed".into());
                    }
                    let relayed_in_flight = inner
                        .in_flight_push
                        .get(&peer)
                        .is_some_and(|f| f.history_index == index && f.relayed);
                    if relayed_in_flight {
                        (None, None)
                    } else if let Some(pos) = select_held_outbox_pos(&outbox_snapshot, index) {
                        let target_outgoing = outbox_snapshot[pos].clone();
                        let target_id = HeldRowIdentity::from_outgoing(&target_outgoing);
                        let (candidate_aid, candidate_rid) = resolve_candidate_attempt_and_relay(
                            inner,
                            &peer,
                            conv_gen,
                            index,
                            &target_outgoing,
                        );
                        if candidate_aid.is_none() {
                            (None, Some(target_id))
                        } else {
                            let surviving_outbox: Vec<Outgoing> = outbox_snapshot
                                .iter()
                                .enumerate()
                                .filter(|&(i, _)| i != pos)
                                .map(|(_, o)| o.clone())
                                .collect();
                            let pending_lookup = if let Some(aid) = candidate_aid {
                                match inner.vault.upload(&peer, &aid).await {
                                    _ if !self.is_live(vgen) => return Err("locked".into()),
                                    Ok(opt) => Some(Ok(opt)),
                                    Err(crate::vault::Error::Corrupt(_)) => Some(Err(())),
                                    Err(_) => None,
                                }
                            } else {
                                Some(Ok(None))
                            };
                            let latched = if let Some(pending_lookup) = pending_lookup {
                                let pending_ref = match &pending_lookup {
                                    Ok(opt) => Ok(opt.as_ref()),
                                    Err(()) => Err(()),
                                };
                                match inner
                                    .authorize_outbox_upload_cleanup(
                                        &peer,
                                        conv_gen,
                                        &target_outgoing,
                                        &surviving_outbox,
                                        candidate_aid,
                                        candidate_rid,
                                        pending_ref,
                                    )
                                    .await
                                {
                                    _ if !self.is_live(vgen) => return Err("locked".into()),
                                    Ok(auth) => {
                                        let tracked = auth.attempt_id.filter(|aid| {
                                            inner
                                                .vault
                                                .tracked_upload_checkpoint(&peer, aid)
                                                .is_some_and(|cp| {
                                                    cp.conversation_gen == conv_gen
                                                        && cp.is_waiting()
                                                            == target_outgoing.awaits_upload
                                                })
                                        });
                                        if let Some(aid) = tracked {
                                            self.uploads.latch_cancel(aid);
                                        }
                                        tracked
                                    }
                                    Err(_) => None,
                                }
                            } else {
                                None
                            };
                            (latched, Some(target_id))
                        }
                    } else {
                        (None, None)
                    }
                }
                None => {
                    if expected_gen != 0 {
                        return Err("chat changed".into());
                    }
                    (None, None)
                }
            }
        };
        let cancel_guard = scopeguard::guard(pre_latched_attempt, |latched| {
            if let Some(aid) = latched
                && self.is_live(vgen)
            {
                self.uploads.clear_cancelling(&aid);
            }
        });

        let res: Result<(bool, bool, Option<[u8; 16]>), String> = async {
            let peer_lock = self.queue.peer_flush_lock(&peer);
            let _peer_guard = peer_lock.lock().await;
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_mut().ok_or("locked")?;
            let Some(conv_gen) = inner
                .contacts
                .iter()
                .find(|c| c.peer == peer)
                .map(|c| c.state.conversation_gen)
            else {
                if expected_gen != 0 {
                    return Err("chat changed".into());
                }
                self.ui.held.update(|held| {
                    held.remove(&(peer, index));
                });
                return Ok((false, false, None));
            };
            if expected_gen != 0 && conv_gen != expected_gen {
                return Err("chat changed".into());
            }
            let relayed_in_flight = inner
                .in_flight_push
                .get(&peer)
                .is_some_and(|f| f.history_index == index && f.relayed);
            let pos = if relayed_in_flight {
                None
            } else {
                inner.contact(&peer).and_then(|c| {
                    // `#17`: Prefer the exact row identity selected in Phase 1 if still present.
                    pre_target_identity
                        .as_ref()
                        .and_then(|id| c.state.outbox.iter().position(|o| id.matches(o)))
                        .or_else(|| select_held_outbox_pos(&c.state.outbox, index))
                })
            };
            let Some(pos) = pos else {
                let has_any_at_index = inner
                    .contacts
                    .iter()
                    .find(|c| c.peer == peer)
                    .is_some_and(|c| c.state.outbox.iter().any(|o| o.history_index == index));
                if !has_any_at_index {
                    self.ui.held.update(|held| {
                        held.remove(&(peer, index));
                    });
                }
                return Ok((false, false, None));
            };

            let target_outgoing = inner.contact(&peer).unwrap().state.outbox[pos].clone();
            let surviving_outbox: Vec<Outgoing> = inner
                .contacts
                .iter()
                .find(|c| c.peer == peer)
                .map(|c| {
                    c.state
                        .outbox
                        .iter()
                        .enumerate()
                        .filter(|&(i, _)| i != pos)
                        .map(|(_, o)| o.clone())
                        .collect()
                })
                .unwrap_or_default();
            let (candidate_aid, candidate_rid) = resolve_candidate_attempt_and_relay(
                inner,
                &peer,
                conv_gen,
                index,
                &target_outgoing,
            );
            let pending_lookup = if let Some(aid) = candidate_aid {
                match inner.vault.upload(&peer, &aid).await {
                    _ if !self.is_live(vgen) => return Err("locked".into()),
                    Ok(opt) => Ok(opt),
                    Err(crate::vault::Error::Corrupt(_)) => Err(()),
                    Err(e) => return Err(describe(&e)),
                }
            } else {
                Ok(None)
            };
            let pending_ref = match &pending_lookup {
                Ok(opt) => Ok(opt.as_ref()),
                Err(()) => Err(()),
            };
            let cleanup_auth = inner
                .authorize_outbox_upload_cleanup(
                    &peer,
                    conv_gen,
                    &target_outgoing,
                    &surviving_outbox,
                    candidate_aid,
                    candidate_rid,
                    pending_ref,
                )
                .await?;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let tracked_attempt = cleanup_auth.attempt_id.filter(|aid| {
                inner
                    .vault
                    .tracked_upload_checkpoint(&peer, aid)
                    .is_some_and(|cp| {
                        cp.conversation_gen == conv_gen
                            && cp.is_waiting() == target_outgoing.awaits_upload
                    })
            });

            if let Some(attempt_id) = tracked_attempt {
                // `#1` & `#18`: Propagate BOTH `cleanup_auth.allow_relay_cleanup` AND the exact
                // held outbox `index` (supporting relocated resends) into termination.
                let (drain, flush) = self
                    .apply_attempt_termination_locked_with_options(
                        vgen,
                        inner,
                        peer,
                        attempt_id,
                        AttemptEvent::UserCancel,
                        Some(cleanup_auth.allow_relay_cleanup),
                        Some(index),
                    )
                    .await?;
                Ok((drain, flush, Some(attempt_id)))
            } else if target_outgoing.dispatched {
                // Already dispatched once before retry hit `SignInRequired`: settle via
                // `Step::Unknown` semantics with `allow_resend_after_delete = false` (`R7-3`).
                let mut unused_drain = false;
                let commit = self
                    .commit_outbox_item(
                        vgen,
                        inner,
                        &peer,
                        &target_outgoing,
                        Step::Unknown,
                        target_outgoing.clock,
                        false,
                        false,
                        &mut unused_drain,
                    )
                    .await?;
                if matches!(commit, crate::engine::outbox::CommitOutcome::Aborted)
                    || !self.is_live(vgen)
                {
                    return Err("locked".into());
                }
                let has_remaining = inner
                    .contacts
                    .iter()
                    .find(|c| c.peer == peer)
                    .is_some_and(|c| c.state.outbox.iter().any(|o| o.history_index == index));
                if !has_remaining {
                    self.on_outbox_index_settled(inner, &peer, index);
                } else {
                    self.reconcile_peer_sign_in_wait(inner, &peer);
                }
                Ok((false, true, None))
            } else {
                let saved_outbox = inner.contact(&peer).unwrap().state.outbox.clone();
                let saved_deleted = inner
                    .contact(&peer)
                    .unwrap()
                    .state
                    .deleted_attachments
                    .clone();
                let saved_history_len = inner.contact(&peer).unwrap().state.history_len;
                let saved_pending_deletes = inner.state.pending_attachment_deletes.clone();

                let mut loaded_entry = match inner.vault.entry(&peer, index).await {
                    _ if !self.is_live(vgen) => return Err("locked".into()),
                    Ok(v) => v.map(ZeroizingHistoryEntry::new),
                    Err(crate::vault::Error::Corrupt(_)) => None,
                    Err(e) => return Err(describe(&e)),
                };
                // R9-3 & `#5`: Use strict attachment digest verification BEFORE reading
                // `already_sent`, mutating `HistoryEntry`, or staging relay cleanup.
                let entry_matches = match loaded_entry.as_ref().and_then(|g| g.as_ref()) {
                    Some(entry) => inner
                        .entry_matches_outbox_item(
                            &peer,
                            index,
                            entry,
                            &target_outgoing.attachment_id,
                            target_outgoing.awaits_upload,
                            target_outgoing.non_attachment,
                            &target_outgoing.content_digest,
                            true,
                        )
                        .await
                        .map_err(|e| describe(&e))?,
                    None => false,
                };
                if !self.is_live(vgen) {
                    return Err("locked".into());
                }
                let already_sent = target_outgoing.previously_announced
                    || (entry_matches
                        && loaded_entry
                            .as_ref()
                            .and_then(|g| g.as_ref())
                            .is_some_and(|e| {
                                e.outgoing
                                    && !e.gone
                                    && matches!(
                                        e.delivery(),
                                        Delivery::Sent | Delivery::Read | Delivery::Downloaded
                                    )
                            }));
                let protect_blob = already_sent || target_outgoing.blob_may_be_announced;

                inner.contact(&peer).unwrap().state.outbox.remove(pos);
                let has_remaining_outbox = inner
                    .contact(&peer)
                    .unwrap()
                    .state
                    .outbox
                    .iter()
                    .any(|o| o.history_index == index);

                // `#5`: When another outbox row still survives at `(peer, index)`, preserve shared
                // history and `OutgoingRecord` intact rather than mutating delivery/gone or
                // writing a tombstone for a competing row.
                let mut recovered_tombstone =
                    if !has_remaining_outbox && loaded_entry.is_none() && !target_outgoing.sealed {
                        let tombstone = inner
                            .build_failed_tombstone_entry(
                                &peer,
                                index,
                                target_outgoing.sealed,
                                target_outgoing.awaits_upload,
                                target_outgoing.non_attachment,
                                &target_outgoing.attachment_id,
                                &target_outgoing.content_digest,
                                already_sent,
                                target_outgoing.prior_place,
                            )
                            .await
                            .map_err(|e| {
                                if let Some(c) = inner.contact(&peer) {
                                    c.state.outbox = saved_outbox.clone();
                                }
                                describe(&e)
                            })?;
                        if !self.is_live(vgen) {
                            return Err("locked".into());
                        }
                        Some(ZeroizingHistoryEntry::new(tombstone))
                    } else {
                        None
                    };

                // Determine fallback pointer & authorize relay cleanup BEFORE mutating `entry.gone`
                // (`#5`, `P1-1`).
                let fallback_ptr_info: Option<(Vec<u8>, Zeroizing<Vec<u8>>, u64)> =
                    if !has_remaining_outbox && !target_outgoing.non_attachment && !protect_blob {
                        if entry_matches
                            && let Some(entry) = loaded_entry.as_ref().and_then(|g| g.as_ref())
                            && let Some(kind @ Kind::Attachment(ptr)) =
                                entry.content.as_ref().and_then(|c| c.kind.as_ref())
                            && (target_outgoing.attachment_id.len() != 16
                                || ptr.id == target_outgoing.attachment_id)
                            && (target_outgoing.content_digest.len() != 32
                                || crate::vault::content_kind_digest_of(kind)
                                    == target_outgoing.content_digest)
                        {
                            Some((
                                ptr.id.clone(),
                                Zeroizing::new(ptr.key.clone()),
                                ptr.expires,
                            ))
                        } else if let Some(tombstone) =
                            recovered_tombstone.as_ref().and_then(|g| g.as_ref())
                            && let Some(Kind::Attachment(ptr)) =
                                tombstone.content.as_ref().and_then(|c| c.kind.as_ref())
                            && (target_outgoing.attachment_id.len() != 16
                                || ptr.id == target_outgoing.attachment_id)
                        {
                            Some((
                                ptr.id.clone(),
                                Zeroizing::new(ptr.key.clone()),
                                ptr.expires,
                            ))
                        } else {
                            None
                        }
                    } else {
                        None
                    };

                let allow_relay_for_ptr = if let Some((ref ptr_id, _, _)) = fallback_ptr_info
                    && let Ok(rid) = <[u8; 16]>::try_from(ptr_id.as_slice())
                {
                    let auth_ok = if candidate_rid == Some(rid) {
                        cleanup_auth.allow_relay_cleanup
                    } else {
                        match inner
                            .authorize_outbox_upload_cleanup(
                                &peer,
                                conv_gen,
                                &target_outgoing,
                                &surviving_outbox,
                                candidate_aid,
                                Some(rid),
                                Ok(None),
                            )
                            .await
                        {
                            Ok(auth) => auth.allow_relay_cleanup,
                            Err(e) => {
                                if let Some(c) = inner.contact(&peer) {
                                    c.state.outbox = saved_outbox;
                                    c.state.deleted_attachments = saved_deleted;
                                    c.state.history_len = saved_history_len;
                                }
                                inner.state.pending_attachment_deletes = saved_pending_deletes;
                                return Err(e);
                            }
                        }
                    };
                    if !self.is_live(vgen) {
                        return Err("locked".into());
                    }
                    auth_ok
                        && !relay_id_has_competing_owner(inner, &peer, conv_gen, None, None, &rid)
                } else {
                    false
                };

                let mut history_updates =
                    scopeguard::guard(Vec::<(AccountId, u64, HistoryEntry)>::new(), |mut v| {
                        for (_, _, e) in &mut v {
                            e.zeroize_secrets();
                        }
                    });
                let mut enqueued_delete = false;
                let mut cleared_relay_id: Option<[u8; 16]> = None;

                if !has_remaining_outbox {
                    if let Some(mut entry) = loaded_entry.as_mut().and_then(|g| g.take()) {
                        if entry_matches {
                            if already_sent {
                                let mut changed = false;
                                if entry.delivery() == Delivery::Pending {
                                    entry.set_delivery(Delivery::Sent);
                                    changed = true;
                                }
                                if entry.place == 0 && target_outgoing.prior_place > 0 {
                                    entry.place = target_outgoing.prior_place;
                                    changed = true;
                                }
                                if changed {
                                    history_updates.push((peer, index, entry));
                                } else {
                                    entry.zeroize_secrets();
                                }
                            } else if target_outgoing.non_attachment
                                || protect_blob
                                || allow_relay_for_ptr
                                || target_outgoing.awaits_upload
                            {
                                if entry.delivery() == Delivery::Pending {
                                    entry.set_delivery(Delivery::Failed);
                                }
                                if allow_relay_for_ptr || target_outgoing.awaits_upload {
                                    entry.gone = true;
                                }
                                history_updates.push((peer, index, entry));
                            } else {
                                // `#5`: Relay cleanup was denied for this attachment pointer; do
                                // NOT mark shared/competing attachment history Failed or gone.
                                entry.zeroize_secrets();
                            }
                        } else {
                            entry.zeroize_secrets();
                        }
                    } else if let Some(mut tombstone) =
                        recovered_tombstone.as_mut().and_then(|g| g.take())
                    {
                        if allow_relay_for_ptr || target_outgoing.awaits_upload {
                            tombstone.gone = true;
                        }
                        if (tombstone.content.is_some() || already_sent)
                            && (target_outgoing.non_attachment
                                || protect_blob
                                || allow_relay_for_ptr
                                || target_outgoing.awaits_upload)
                        {
                            if let Some(c) = inner.contact(&peer) {
                                c.state.history_len =
                                    c.state.history_len.max(index.saturating_add(1));
                            }
                            history_updates.push((peer, index, tombstone));
                        } else {
                            tombstone.zeroize_secrets();
                        }
                    }
                }

                if allow_relay_for_ptr
                    && let Some((ptr_id, mut ptr_key, ptr_expires)) = fallback_ptr_info
                    && let Ok(rid) = <[u8; 16]>::try_from(ptr_id.as_slice())
                {
                    cleared_relay_id = Some(rid);
                    let server_now = inner.client.clock().now();
                    inner.contact(&peer).unwrap().record_deleted_attachment(
                        &rid,
                        ptr_expires,
                        server_now,
                    );
                    let prune_now = inner.trusted_server_now_for_prune();
                    if ptr_key.len() == 32 && !(prune_now > 0 && ptr_expires > 0 && ptr_expires <= prune_now) {
                        if !enqueue_pending_delete(
                            &mut inner.state.pending_attachment_deletes,
                            PendingAttachmentDelete {
                                id: ptr_id,
                                key: std::mem::take(&mut *ptr_key),
                                peer: peer.as_bytes().to_vec(),
                                conversation_gen: conv_gen,
                                history_index: Some(index),
                                upload_token: Vec::new(),
                                only_if_incomplete: false,
                                expires: ptr_expires,
                            },
                            prune_now,
                            HARD_MAX_PENDING_ATTACHMENT_DELETES,
                        ) {
                            if let Some(c) = inner.contact(&peer) {
                                c.state.outbox = saved_outbox;
                                c.state.deleted_attachments = saved_deleted;
                                c.state.history_len = saved_history_len;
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
                let outbox_updates: Vec<(AccountId, u64, Option<OutgoingRecord>)> =
                    if has_remaining_outbox {
                        Vec::new()
                    } else {
                        vec![(peer, index, None)]
                    };
                if let Err(e) = inner.save_with(&history_updates, &outbox_updates).await {
                    if let Some(c) = inner.contact(&peer) {
                        c.state.outbox = saved_outbox;
                        c.state.deleted_attachments = saved_deleted;
                        c.state.history_len = saved_history_len;
                    }
                    inner.state.pending_attachment_deletes = saved_pending_deletes;
                    return Err(describe(&e));
                }
                if !self.is_live(vgen) {
                    return Err("locked".into());
                }
                if let Some(rid) = cleared_relay_id {
                    self.uploads.remove_preview_files_for_relay_id(&peer, &rid);
                    self.media.remove_attachment_chunks(&peer, &rid);
                }
                // `#26`: Only remove `(peer, index)` from `ui.held` when NO outbox row survives
                // at `index` (delegated cleanly to `on_outbox_index_settled`).
                if !has_remaining_outbox {
                    self.on_outbox_index_settled(inner, &peer, index);
                } else {
                    self.reconcile_peer_sign_in_wait(inner, &peer);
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
                    if history_updates[0].2.gone {
                        self.ui.gone.update(|gone| {
                            gone.insert((peer, index));
                        });
                    }
                    self.show_changes(inner, &peer, &ui_changes);
                    self.ui.files_revision.update(|v| {
                        *v = v.wrapping_add(1);
                    });
                }
                Ok((enqueued_delete, true, None))
            }
        }
        .await;
        drop(cancel_guard);

        // `#17`: Reconcile any pre-latched attempt that survived Phase 2 (on EITHER `Err` OR `Ok`
        // when Phase 2 settled a different row) so an interrupted worker never leaves a frozen
        // `Running` card.
        let (needs_delete_drain, should_flush) = match res {
            Ok((drain, flush, terminated_aid)) => {
                if let Some(aid) = pre_latched_attempt
                    && terminated_aid != Some(aid)
                    && self.is_live(vgen)
                    && !self.uploads.is_cancelling(&aid)
                    && !self.uploads.is_active(&aid)
                {
                    self.reconcile_interrupted_upload_card(aid, peer, WAITS_RETRY.to_string());
                }
                (drain, flush)
            }
            Err(msg) => {
                if let Some(aid) = pre_latched_attempt
                    && self.is_live(vgen)
                    && !self.uploads.is_cancelling(&aid)
                    && !self.uploads.is_active(&aid)
                {
                    self.reconcile_interrupted_upload_card(aid, peer, msg.clone());
                }
                return Err(msg);
            }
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

    fn reconcile_interrupted_upload_card(&self, aid: [u8; 16], peer: AccountId, msg: String) {
        let mut rearm_waiting = false;
        let mut rearm_uploading = false;
        if !self.shutting_down.get() && !crate::glue::lock_released() {
            self.ui.uploads.update(|uploads| {
                if let Some(view) = uploads.iter_mut().find(|u| u.attempt_id == aid) {
                    if !matches!(view.state, UploadState::Paused(_)) {
                        view.state = UploadState::Paused(msg);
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
        if self.uploads.has_upload_file(&aid) {
            if rearm_waiting {
                self.uploads.mark_start_waiting_needed();
                self.uploads.record_start_waiting_transient_failure(None);
            } else if rearm_uploading {
                self.uploads.mark_deferred_retry(aid, peer);
                self.uploads.mark_start_waiting_needed();
            }
        }
    }
}
