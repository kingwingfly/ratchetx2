//! Session-rotation and peer-deletion outbox rebuild planning and post-commit cleanup.

use super::recovery::entry_matches_expected_attachment_id;
use crate::content::{Content, Kind};
use crate::engine::attachments::machine::{
    HARD_MAX_PENDING_ATTACHMENT_DELETES, enqueue_pending_delete,
};
use crate::engine::contact::keep_last;
use crate::engine::{Engine, Inner, VaultStore, records};
use crate::state::{Delivery, Step, Ui};
use crate::util::{describe, now, short};
use crate::vault::{
    ContactState, HistoryEntry, Outgoing, OutgoingRecord, PendingAttachmentDelete,
    UPLOAD_PHASE_UPLOADING, UploadMutation,
};
use leptos::prelude::*;
use pq_identity::AccountId;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

impl<V: VaultStore> Inner<V> {
    /// Rebuild ciphertext from the retired session, and messages the peer had not read when
    /// they deleted the chat. Delivery changes from this mailbox page take precedence over disk.
    #[cfg(test)]
    #[allow(dead_code)]
    pub(in crate::engine) async fn requeue(
        &mut self,
        peer: &AccountId,
        deleted: bool,
        entries: &BTreeMap<u64, HistoryEntry>,
    ) -> Result<RequeueOutcome, String> {
        self.requeue_excluding_gone(peer, deleted, entries).await
    }

    /// Rebuild ciphertext from the retired session and unread resends, excluding durably deleted
    /// or unconditionally pending-deleted attachments.
    pub(in crate::engine) async fn requeue_excluding_gone(
        &mut self,
        peer: &AccountId,
        deleted: bool,
        entries: &BTreeMap<u64, HistoryEntry>,
    ) -> Result<RequeueOutcome, String> {
        let contact = self.contact(peer).ok_or("no such chat")?;
        let again = if deleted {
            contact
                .state
                .awaiting
                .iter()
                .filter(|a| !a.read && !a.cancelled_by_sender)
                .map(|a| a.history_index)
                .collect()
        } else {
            BTreeSet::new()
        };
        let all_sealed = contact.state.needs_requeue_sealed || contact.session.needs_new_session();
        let outcome = self
            .rebuild_outbox_with_delete(peer, again, all_sealed, entries, deleted)
            .await?;
        if deleted {
            let contact = self.contact(peer).ok_or("no such chat")?;
            // R9-6: Retain bounded receipt-only (`cancelled_by_sender == true`) `Awaiting` rows
            // across peer deletion so deferred `Read`/`Downloaded` receipts replayed afterwards
            // can still match the cancelled message's clock in `Contact::told`.
            contact.state.awaiting.retain(|a| a.cancelled_by_sender);
            keep_last(&mut contact.state.awaiting);
            contact.state.events = None;
            contact.state.sealed_events = None;
            contact.state.unseen.clear();
        }
        Ok(outcome)
    }

    /// Complete a deferred requeue before flush can read or transmit any sealed record.
    pub(in crate::engine) async fn requeue_before_push(
        &mut self,
        peer: &AccountId,
    ) -> Result<Option<RequeueOutcome>, String> {
        let Some(contact) = self.contact(peer) else {
            return Ok(None);
        };
        let prev_needs_requeue_sealed = contact.state.needs_requeue_sealed;
        let retired =
            contact.session.needs_new_session() && contact.state.outbox.iter().any(|o| o.sealed);
        if !prev_needs_requeue_sealed && !retired {
            return Ok(None);
        }
        self.with_contact_tx(peer, async |inner| {
            let saved_pending_deletes = inner.state.pending_attachment_deletes.clone();
            let outcome = match inner.requeue_sealed(peer).await {
                Ok(outcome) => outcome,
                Err(e) => {
                    inner.state.pending_attachment_deletes = saved_pending_deletes;
                    return Err(e);
                }
            };
            let flag_changed = inner
                .contact(peer)
                .is_some_and(|c| c.state.needs_requeue_sealed != prev_needs_requeue_sealed);
            if !outcome.has_changes() && !flag_changed {
                return Ok(None);
            }
            if let Err(e) = inner
                .save_with(&records(peer, &outcome.history), &outcome.outbox)
                .await
            {
                inner.state.pending_attachment_deletes = saved_pending_deletes;
                return Err(describe(&e));
            }
            Ok(Some(outcome))
        })
        .await
    }

    /// Re-encrypt every sealed outbox item after an active session replacement.
    pub(in crate::engine) async fn requeue_sealed(
        &mut self,
        peer: &AccountId,
    ) -> Result<RequeueOutcome, String> {
        self.rebuild_outbox(peer, BTreeSet::new(), true, &BTreeMap::new())
            .await
    }

    pub(in crate::engine) async fn rebuild_outbox(
        &mut self,
        peer: &AccountId,
        again: BTreeSet<u64>,
        all_sealed: bool,
        entries: &BTreeMap<u64, HistoryEntry>,
    ) -> Result<RequeueOutcome, String> {
        self.rebuild_outbox_with_delete(peer, again, all_sealed, entries, false)
            .await
    }

    async fn rebuild_outbox_with_delete(
        &mut self,
        peer: &AccountId,
        again: BTreeSet<u64>,
        all_sealed: bool,
        entries: &BTreeMap<u64, HistoryEntry>,
        peer_deleted: bool,
    ) -> Result<RequeueOutcome, String> {
        let in_flight = self.in_flight_push.get(peer).copied();
        let vault_history_upper = self.history_scan_bound(peer);
        let contact = self
            .contacts
            .iter()
            .find(|c| c.peer == *peer)
            .ok_or("no such chat")?;
        let conversation_gen = contact.state.conversation_gen;
        // Only confirmed `deleted_attachments` tombstones exclude attachments from requeue;
        // unconfirmed `pending_attachment_deletes` rows (which might carry a wrong key from
        // another row) must NOT drop a valid resend until the relay confirms deletion.
        let mut effective_gone: HashSet<[u8; 16]> = HashSet::new();
        for deleted in &contact.state.deleted_attachments {
            if let Ok(id) = <[u8; 16]>::try_from(deleted.id.as_slice()) {
                effective_gone.insert(id);
            }
        }
        // R47-P2-7 + R48-P2-14 + R49-P2-4 + R50-P2-7 + R50-P2-8: Build unread ownership evidence
        // STRICTLY from unread (`!a.read`) `Awaiting` rows, initialize fresh-slot allocation
        // against the authenticated `history_scan_bound(peer)` with checked overflow handling, and
        // track colliding rows individually by position + per-index occupancy counts.
        let mut unread_candidates: BTreeMap<u64, Vec<(bool, Vec<u8>, bool)>> = BTreeMap::new();
        for a in &contact.state.awaiting {
            if !a.read && !a.cancelled_by_sender && again.contains(&a.history_index) {
                unread_candidates.entry(a.history_index).or_default().push((
                    a.attachment,
                    a.content_digest.clone(),
                    !a.delivery_unconfirmed,
                ));
            }
        }
        struct ExistingRowSnap {
            pos: usize,
            history_index: u64,
            sealed: bool,
            dispatched: bool,
            previously_announced: bool,
            blob_may_be_announced: bool,
            prior_place: u64,
            awaits_upload: bool,
            non_attachment: bool,
            attachment_id: Option<[u8; 16]>,
            attachment_expires: Option<u64>,
            upload_attempt_id: Option<[u8; 16]>,
            content_digest: Vec<u8>,
            requeue_sealed: bool,
        }
        let mut next_free_idx = contact.state.history_len.max(vault_history_upper);
        let mut next_free_exhausted = next_free_idx == u64::MAX;
        let mut bump_next_free = |idx: u64| match idx.checked_add(1) {
            Some(next) => {
                next_free_idx = next_free_idx.max(next);
                if next_free_idx == u64::MAX {
                    next_free_exhausted = true;
                }
            }
            None => {
                next_free_idx = u64::MAX;
                next_free_exhausted = true;
            }
        };
        for o in &contact.state.outbox {
            bump_next_free(o.history_index);
        }
        for a in &contact.state.awaiting {
            bump_next_free(a.history_index);
        }
        for &idx in &again {
            bump_next_free(idx);
        }
        for &idx in entries.keys() {
            bump_next_free(idx);
        }
        let mut alloc_fresh_idx = || -> Result<u64, String> {
            if next_free_exhausted || next_free_idx == u64::MAX {
                return Err("history index overflow".to_string());
            }
            let alloc = next_free_idx;
            match next_free_idx.checked_add(1) {
                Some(next) => {
                    next_free_idx = next;
                    if next_free_idx == u64::MAX {
                        next_free_exhausted = true;
                    }
                }
                None => {
                    next_free_exhausted = true;
                }
            }
            Ok(alloc)
        };
        let active_session_id = (!peer_deleted && !contact.session.needs_new_session())
            .then(|| contact.session.active_handshake_id().copied())
            .flatten();
        let outbox_snapshot: Vec<Outgoing> = contact.state.outbox.clone();
        let mut deferred_in_flight = false;
        let mut resend_after_delete_positions: BTreeSet<usize> = BTreeSet::new();
        let mut existing_rows: Vec<ExistingRowSnap> = Vec::with_capacity(outbox_snapshot.len());
        let mut surviving_other_counts: BTreeMap<u64, usize> = BTreeMap::new();
        let mut remaining_requeue_sealed_counts: BTreeMap<u64, usize> = BTreeMap::new();
        for (pos, o) in outbox_snapshot.iter().enumerate() {
            let att_id = (!o.awaits_upload && !o.non_attachment)
                .then(|| <[u8; 16]>::try_from(o.attachment_id.as_slice()).ok())
                .flatten();
            let att_exp = (!o.non_attachment)
                .then_some(o.attachment_expires)
                .flatten();
            let is_in_flight = o.dispatched
                || in_flight.is_some_and(|f| {
                    f.conversation_gen == conversation_gen
                        && f.history_index == o.history_index
                        && f.clock == o.clock
                });
            if peer_deleted && o.sealed && is_in_flight {
                resend_after_delete_positions.insert(pos);
            }
            // B3-P2-2: When `all_sealed` runs on a live active session, inspect the sealed
            // record's `session_id` and NEVER unseal or defer rows already sealed on
            // `active_session_id` (only rebuild/defer rows from retired/older/unknown sessions).
            let sealed_on_active = if all_sealed
                && o.sealed
                && let Some(active_id) = active_session_id
            {
                match self.vault.outgoing(peer, o.history_index).await {
                    Ok(rec) => {
                        !rec.session_id.is_empty()
                            && rec.session_id.as_slice() == active_id.as_slice()
                    }
                    Err(crate::vault::Error::Corrupt(_)) => false,
                    Err(e) => return Err(describe(&e)),
                }
            } else {
                false
            };
            let requeue_sealed = if all_sealed && o.sealed && !sealed_on_active {
                if is_in_flight {
                    // Defer unsealing any older-session outbox row that is either in flight in
                    // `PushV3` right now OR durably marked `dispatched` so `flush` reconciles its
                    // exact `client_message_id` with the relay first.
                    deferred_in_flight = true;
                    false
                } else {
                    true
                }
            } else {
                false
            };
            if requeue_sealed {
                *remaining_requeue_sealed_counts
                    .entry(o.history_index)
                    .or_insert(0) += 1;
            } else {
                *surviving_other_counts.entry(o.history_index).or_insert(0) += 1;
            }
            existing_rows.push(ExistingRowSnap {
                pos,
                history_index: o.history_index,
                sealed: o.sealed,
                dispatched: o.dispatched,
                previously_announced: o.previously_announced,
                blob_may_be_announced: o.protects_completed_blob(),
                prior_place: o.prior_place,
                awaits_upload: o.awaits_upload,
                non_attachment: o.non_attachment,
                attachment_id: att_id,
                attachment_expires: att_exp,
                upload_attempt_id: <[u8; 16]>::try_from(o.upload_attempt_id.as_slice()).ok(),
                content_digest: o.content_digest.clone(),
                requeue_sealed,
            });
        }
        // DR2-P3-3: Fast-path out before building lookup maps or scanning checkpoints when there
        // are no unread resends, no undispatched rows to unseal, and no peer-delete tags to set.
        if again.is_empty()
            && remaining_requeue_sealed_counts.is_empty()
            && resend_after_delete_positions.is_empty()
        {
            if all_sealed && let Some(contact) = self.contact(peer) {
                contact.state.needs_requeue_sealed = deferred_in_flight;
            }
            return Ok(RequeueOutcome::default());
        }
        // B3-P3-10: Pre-index outbox rows by `history_index` and tracked upload checkpoints by
        // `relay_id` once so Phase-1 matching and cleanup avoid repeated O(N) scans.
        let mut rows_by_index: HashMap<u64, Vec<usize>> =
            HashMap::with_capacity(existing_rows.len());
        for (i, row) in existing_rows.iter().enumerate() {
            rows_by_index.entry(row.history_index).or_default().push(i);
        }
        let mut checkpoints_by_relay: HashMap<[u8; 16], Vec<[u8; 16]>> = HashMap::new();
        for cp in self.vault.tracked_upload_checkpoints(Some(peer)) {
            if cp.conversation_gen == conversation_gen
                && let Ok(rid) = <[u8; 16]>::try_from(cp.relay_id.as_slice())
                && let Ok(aid) = <[u8; 16]>::try_from(cp.attempt_id.as_slice())
            {
                checkpoints_by_relay.entry(rid).or_default().push(aid);
            }
        }
        let dec_count = |counts: &mut BTreeMap<u64, usize>, idx: u64| {
            if let std::collections::btree_map::Entry::Occupied(mut e) = counts.entry(idx) {
                if *e.get() <= 1 {
                    e.remove();
                } else {
                    *e.get_mut() -= 1;
                }
            }
        };
        let server_now = self.client.clock().now();
        let mut outcome = RequeueOutcome {
            resend_after_delete_positions,
            outbox: Vec::new(),
            history: Vec::new(),
            dropped_missing: BTreeSet::new(),
            dropped_non_gone_attachments: Vec::new(),
            dropped_history_writes: Vec::new(),
            dropped_attachment_ids: Vec::new(),
            protected_dropped_attachment_ids: Vec::new(),
            gone_indices: BTreeSet::new(),
            gone_attachment_ids: Vec::new(),
            dropped_attempt_ids: Vec::new(),
            staged_deletes: false,
            sealed_updates: BTreeMap::new(),
            previously_announced_backfills: BTreeSet::new(),
            blob_may_be_announced_backfills: BTreeSet::new(),
            expiry_backfills: BTreeMap::new(),
            removed_positions: BTreeSet::new(),
            spliced_again: Vec::new(),
        };
        let mut claimed_outbox_indices: BTreeSet<u64> = BTreeSet::new();
        let mut superseded_sealed_positions: BTreeSet<usize> = BTreeSet::new();
        let mut delete_candidate_indices: BTreeSet<u64> = BTreeSet::new();

        let mut cached_unsealed_digests: BTreeMap<u64, Option<Vec<u8>>> = BTreeMap::new();
        let mut preserved_attachment_ids: std::collections::HashSet<[u8; 16]> =
            std::collections::HashSet::new();

        // Phase 1: Stage unread `again` resends (`Awaiting` rows with `!a.read`), matching existing
        // colliding outbox rows STRICTLY against `again`'s own 32-byte `expected` digest (never
        // against a colliding sibling's history digest), unconditionally retiring positively
        // matched existing rows (updating per-index occupancy counts so siblings stay intact), and
        // allocating a fresh slot whenever a distinct sibling occupies `index` (`R49-P2-4`,
        // `R50-P2-7`, `R50-P2-8`).
        for &index in &again {
            let mut entry_was_corrupt = false;
            let entry = match entries.get(&index) {
                Some(entry) => Some(crate::vault::ZeroizingHistoryEntry::new(entry.clone())),
                None => match self.vault.entry(peer, index).await {
                    Ok(entry) => entry.map(crate::vault::ZeroizingHistoryEntry::new),
                    Err(crate::vault::Error::Corrupt(_)) => {
                        entry_was_corrupt = true;
                        None
                    }
                    Err(e) => return Err(describe(&e)),
                },
            };
            let content = match entry.as_ref().and_then(|g| g.as_ref()) {
                Some(entry) => match self.vault.content(peer, index, entry).await {
                    Ok(content) => content.map(crate::vault::ZeroizingKind::new),
                    Err(crate::vault::Error::Corrupt(_)) => None,
                    Err(e) => return Err(describe(&e)),
                },
                None => None,
            };
            let (resolved_unread_att, resolved_unread_digest, resolved_unread_confirmed) =
                if let Some(cands) = unread_candidates.get(&index) {
                    if cands.len() == 1 {
                        (Some(cands[0].0), Some(cands[0].1.clone()), cands[0].2)
                    } else {
                        let content_meta = content.as_ref().and_then(|k| k.as_ref()).map(|kind| {
                            let is_att = matches!(kind, Kind::Attachment(_));
                            let concrete_att = matches!(
                                kind,
                                Kind::Attachment(ptr) if !ptr.id.is_empty()
                            );
                            let digest = crate::vault::content_kind_digest_of(kind);
                            (is_att, concrete_att, digest)
                        });
                        let matched =
                            content_meta
                                .as_ref()
                                .and_then(|(is_att, concrete_att, digest)| {
                                    cands
                                        .iter()
                                        .find(|(cand_att, cand_digest, _)| {
                                            let kind_ok =
                                                if *cand_att { *concrete_att } else { !*is_att };
                                            kind_ok
                                                && cand_digest.len() == 32
                                                && cand_digest.as_slice() == digest.as_slice()
                                        })
                                        .or_else(|| {
                                            cands.iter().find(|(cand_att, cand_digest, _)| {
                                                let kind_ok = if *cand_att {
                                                    *concrete_att
                                                } else {
                                                    !*is_att
                                                };
                                                kind_ok && cand_digest.len() != 32
                                            })
                                        })
                                });
                        if let Some((cand_att, cand_digest, cand_confirmed)) = matched {
                            let matched_confirmed = if cand_digest.len() == 32 {
                                cands.iter().any(|(att, d, conf)| {
                                    *conf && *att == *cand_att && d == cand_digest
                                })
                            } else {
                                *cand_confirmed
                            };
                            (
                                Some(*cand_att),
                                Some(cand_digest.clone()),
                                matched_confirmed,
                            )
                        } else {
                            // R9-7: Derive fallback kind, digest, and confirmation exclusively
                            // from the same selected candidate (matching its digest & kind) rather
                            // than OR-ing confirmation across unrelated candidates at this index.
                            let all_same_att = cands.iter().all(|(att, _, _)| *att == cands[0].0);
                            let fallback_cand = cands
                                .iter()
                                .find(|(_, d, _)| d.len() == 32)
                                .unwrap_or(&cands[0]);
                            let fallback_confirmed = if fallback_cand.1.len() == 32 {
                                cands.iter().any(|(att, d, conf)| {
                                    *conf && *att == fallback_cand.0 && d == &fallback_cand.1
                                })
                            } else {
                                fallback_cand.2
                            };
                            let fallback_att = if fallback_cand.1.len() == 32 {
                                Some(fallback_cand.0)
                            } else {
                                all_same_att.then_some(fallback_cand.0)
                            };
                            (
                                fallback_att,
                                Some(fallback_cand.1.clone()),
                                fallback_confirmed,
                            )
                        }
                    }
                } else {
                    (None, None, true)
                };
            let expected = resolved_unread_digest.as_deref().unwrap_or(&[]);
            let idx_non_attachment = resolved_unread_att == Some(false);
            let idx_awaiting_attachment = resolved_unread_att == Some(true);
            // Only treat `HistoryEntry` content as verified metadata for THIS unread resend when
            // `entry.outgoing` is true and its digest and kind match `expected` (`R50-P2-7`, `R9-7`).
            let verified_kind_meta = if expected.len() == 32
                && entry
                    .as_ref()
                    .and_then(|g| g.as_ref())
                    .is_some_and(|e| e.outgoing)
            {
                content.as_ref().and_then(|k| k.as_ref()).and_then(|kind| {
                    let bytes = zeroize::Zeroizing::new(kind.to_bytes());
                    let digest = crate::vault::content_kind_digest(&bytes);
                    if digest.as_slice() != expected {
                        return None;
                    }
                    let (att_id, is_non_att) = match kind {
                        Kind::Attachment(ptr) => {
                            ((!ptr.id.is_empty()).then(|| ptr.id.clone()), false)
                        }
                        _ => (None, true),
                    };
                    if (idx_non_attachment && !is_non_att)
                        || (idx_awaiting_attachment && (is_non_att || att_id.is_none()))
                    {
                        return None;
                    }
                    Some((digest, att_id, is_non_att))
                })
            } else {
                None
            };
            // R8-6 + R9-7: Carry confirmation provenance so an unconfirmed `Step::Unknown`
            // `Awaiting` row (`delivery_unconfirmed == true`) still protects completed relay blobs
            // without fabricating `Delivery::Sent` from an unverified or unrelated `HistoryEntry`.
            let unread_confirmed = resolved_unread_confirmed
                || (verified_kind_meta.is_some()
                    && entry.as_ref().and_then(|g| g.as_ref()).is_some_and(|e| {
                        e.outgoing
                            && !e.gone
                            && matches!(
                                e.delivery(),
                                Delivery::Sent | Delivery::Read | Delivery::Downloaded
                            )
                    }));
            let mut slot_has_distinct_occupant = false;
            let mut matching_existing_positions: Vec<usize> = Vec::new();
            if let Some(row_indices) = rows_by_index.get(&index) {
                for &row_idx in row_indices {
                    let row = &existing_rows[row_idx];
                    if outcome.removed_positions.contains(&row.pos) {
                        continue;
                    }
                    let matches_this_again = if expected.len() != 32
                        || row.awaits_upload
                        || row.dispatched
                        || (idx_non_attachment && !row.non_attachment)
                        || (idx_awaiting_attachment && row.non_attachment)
                    {
                        false
                    } else if row.content_digest.len() == 32 {
                        if row.content_digest.as_slice() != expected {
                            false
                        } else if let Some((_, ref att_id, is_non_att)) = verified_kind_meta {
                            row.non_attachment == is_non_att
                                && match (row.attachment_id, att_id.as_deref()) {
                                    (Some(rid), Some(aid)) => rid.as_slice() == aid,
                                    (None, _) => true,
                                    (Some(_), None) => false,
                                }
                        } else {
                            true
                        }
                    } else if let Some((_, ref att_id, is_non_att)) = verified_kind_meta {
                        // Legacy row with empty `content_digest`: require verified history match plus
                        // unsealed `OutgoingRecord` digest match against `expected`.
                        let kind_and_id_ok = row.non_attachment == is_non_att
                            && match (row.attachment_id, att_id.as_deref()) {
                                (Some(rid), Some(aid)) => rid.as_slice() == aid,
                                (None, _) => true,
                                (Some(_), None) => false,
                            };
                        if !kind_and_id_ok {
                            false
                        } else if !row.sealed {
                            if let std::collections::btree_map::Entry::Vacant(e) =
                                cached_unsealed_digests.entry(index)
                            {
                                let rec_digest = match self.vault.outgoing(peer, index).await {
                                    Ok(rec) => {
                                        Some(crate::vault::content_kind_digest(&rec.content))
                                    }
                                    Err(crate::vault::Error::Corrupt(_)) => None,
                                    Err(e) => return Err(describe(&e)),
                                };
                                e.insert(rec_digest);
                            }
                            cached_unsealed_digests
                                .get(&index)
                                .and_then(|d| d.as_ref())
                                .is_some_and(|rd| rd.as_slice() == expected)
                        } else {
                            true
                        }
                    } else {
                        false
                    };
                    if matches_this_again {
                        matching_existing_positions.push(row.pos);
                    } else {
                        slot_has_distinct_occupant = true;
                    }
                }
            }
            let slot_occupied_by_sibling =
                slot_has_distinct_occupant || claimed_outbox_indices.contains(&index);
            // R51-P2-14 + R52-P2-13 + R52-P2-14: When history is missing/corrupt/mismatched (so
            // `stage_item` cannot requeue from history) and `entry` did NOT mark THIS message gone
            // (never letting an unrelated colliding sibling's `entry.gone` veto a text resend or a
            // different digest), check whether a matched existing unsealed undispatched row already
            // owns a digest-verified, non-gone `OutgoingRecord` at `index`. Preserve that sendable
            // row, record its verified attachment ID into `preserved_attachment_ids`, and keep its
            // `OutgoingRecord` instead of superseding and deleting it.
            let entry_marked_gone = !idx_non_attachment
                && entry.as_ref().and_then(|g| g.as_ref()).is_some_and(|e| {
                    e.outgoing
                        && e.gone
                        && content
                            .as_ref()
                            .and_then(|k| k.as_ref())
                            .is_none_or(|kind| {
                                let kind_ok = if idx_awaiting_attachment {
                                    matches!(kind, Kind::Attachment(ptr) if !ptr.id.is_empty())
                                } else {
                                    matches!(kind, Kind::Attachment(_))
                                };
                                kind_ok
                                    && (expected.len() != 32
                                        || crate::vault::content_kind_digest_of(kind) == expected)
                            })
                });
            // R57-P2-14 + R58-P2-9: Fold ALL matching authenticated `Outgoing.attachment_expires`
            // deadlines BEFORE deciding Phase-1 preservation (taking the earliest positive expiry
            // if multiple matched rows exist) so a duplicate row carrying an expired or tighter
            // authenticated deadline is never discarded in favor of an earlier `Some(0)` row.
            let mut matched_row_expires: Option<u64> = None;
            let mut matched_row_prior_place = 0u64;
            for &pos in &matching_existing_positions {
                if matched_row_prior_place == 0 && existing_rows[pos].prior_place > 0 {
                    matched_row_prior_place = existing_rows[pos].prior_place;
                }
                if let Some(exp) = existing_rows[pos].attachment_expires {
                    matched_row_expires = Some(match matched_row_expires {
                        Some(cur) if cur > 0 && exp > 0 => cur.min(exp),
                        Some(cur) if cur > 0 => cur,
                        _ => exp,
                    });
                }
            }
            let mut preserved_unsealed_pos: Option<usize> = None;
            let mut preserved_unsealed_att: Option<([u8; 16], u64)> = None;
            if verified_kind_meta.is_none()
                && !entry_marked_gone
                && expected.len() == 32
                && let Some(&unsealed_pos) = matching_existing_positions.iter().find(|&&pos| {
                    let r = &existing_rows[pos];
                    !r.sealed && !r.dispatched && !r.awaits_upload
                })
            {
                match self.vault.outgoing(peer, index).await {
                    Ok(rec) => {
                        let rec_digest = crate::vault::content_kind_digest(&rec.content);
                        if rec_digest.as_slice() == expected {
                            let kind = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                            let sendable = match kind.as_ref().and_then(|k| k.as_ref()) {
                                Some(Kind::Attachment(ptr)) => {
                                    if let Ok(att_id) = <[u8; 16]>::try_from(ptr.id.as_slice()) {
                                        let expired = match matched_row_expires {
                                            Some(exp) => exp > 0 && exp <= server_now,
                                            None => ptr.expires > 0 && ptr.expires <= server_now,
                                        };
                                        let gone = effective_gone.contains(&att_id);
                                        if !expired && !gone {
                                            preserved_unsealed_att = Some((att_id, ptr.expires));
                                            true
                                        } else {
                                            false
                                        }
                                    } else {
                                        false
                                    }
                                }
                                Some(_) => true,
                                None => false,
                            };
                            if sendable {
                                preserved_unsealed_pos = Some(unsealed_pos);
                            }
                        }
                    }
                    Err(crate::vault::Error::Corrupt(_)) => {}
                    Err(e) => return Err(describe(&e)),
                }
            }
            if let Some(keep_pos) = preserved_unsealed_pos {
                if unread_confirmed {
                    outcome.previously_announced_backfills.insert(keep_pos);
                }
                outcome.blob_may_be_announced_backfills.insert(keep_pos);
                if let Some((att_id, _ptr_exp)) = preserved_unsealed_att {
                    preserved_attachment_ids.insert(att_id);
                    if let Some(folded_exp) = matched_row_expires
                        && folded_exp > 0
                    {
                        outcome.expiry_backfills.insert(keep_pos, folded_exp);
                    }
                }
                for pos in matching_existing_positions {
                    if pos == keep_pos {
                        continue;
                    }
                    outcome.removed_positions.insert(pos);
                    superseded_sealed_positions.insert(pos);
                    if existing_rows[pos].requeue_sealed {
                        dec_count(&mut remaining_requeue_sealed_counts, index);
                    } else {
                        dec_count(&mut surviving_other_counts, index);
                    }
                }
                continue;
            }
            let staged = outcome.stage_item(
                StageItemInput {
                    peer,
                    index,
                    needs_fresh_idx: slot_occupied_by_sibling,
                    slot_occupied_by_sibling,
                    entry,
                    entry_was_corrupt,
                    content,
                    expected_digest: expected,
                    resend: true,
                    previously_announced: unread_confirmed,
                    blob_may_be_announced: true,
                    outbox_prior_place: matched_row_prior_place,
                    pending_gone_ids: &effective_gone,
                    server_now,
                    outbox_att_id: None,
                    outbox_att_expires: matched_row_expires,
                    outbox_non_attachment: idx_non_attachment,
                    awaiting_attachment: idx_awaiting_attachment,
                },
                &mut alloc_fresh_idx,
            )?;
            // R50-P2-7: Unconditionally retire every positively matched existing row (even when a
            // distinct sibling forced a fresh `target_idx`), decrementing per-index occupancy
            // counts so distinct siblings keep their outbox slot and `OutgoingRecord`.
            for pos in matching_existing_positions {
                outcome.removed_positions.insert(pos);
                superseded_sealed_positions.insert(pos);
                if existing_rows[pos].requeue_sealed {
                    dec_count(&mut remaining_requeue_sealed_counts, index);
                } else {
                    dec_count(&mut surviving_other_counts, index);
                }
            }
            match staged {
                StagedItemResult::Requeued {
                    target_idx: out_idx,
                    att_id,
                    non_attachment,
                    att_expires,
                    prior_place,
                } => {
                    let upload_attempt_id = if !non_attachment
                        && let Some(rid) =
                            att_id.as_deref().and_then(|b| <[u8; 16]>::try_from(b).ok())
                    {
                        checkpoints_by_relay
                            .get(&rid)
                            .and_then(|aids| aids.first())
                            .map(|aid| aid.to_vec())
                            .unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    claimed_outbox_indices.insert(out_idx);
                    outcome.spliced_again.push(Outgoing {
                        history_index: out_idx,
                        content_digest: resolved_unread_digest.unwrap_or_default(),
                        attachment_id: att_id.unwrap_or_default(),
                        non_attachment,
                        attachment_expires: att_expires,
                        upload_attempt_id,
                        previously_announced: unread_confirmed,
                        prior_place,
                        blob_may_be_announced: true,
                        ..Default::default()
                    });
                }
                StagedItemResult::Dropped => {
                    delete_candidate_indices.insert(index);
                }
            }
        }

        // Phase 2: Stage every non-deferred `requeue_sealed` outbox row individually by position
        // using ONLY that row's own metadata (`R49-P2-4`, `R50-P2-8`).
        for row in &existing_rows {
            if !row.requeue_sealed || superseded_sealed_positions.contains(&row.pos) {
                continue;
            }
            let index = row.history_index;
            dec_count(&mut remaining_requeue_sealed_counts, index);
            let mut entry_was_corrupt = false;
            let entry = match entries.get(&index) {
                Some(entry) => Some(crate::vault::ZeroizingHistoryEntry::new(entry.clone())),
                None => match self.vault.entry(peer, index).await {
                    Ok(entry) => entry.map(crate::vault::ZeroizingHistoryEntry::new),
                    Err(crate::vault::Error::Corrupt(_)) => {
                        entry_was_corrupt = true;
                        None
                    }
                    Err(e) => return Err(describe(&e)),
                },
            };
            let content = match entry.as_ref().and_then(|g| g.as_ref()) {
                Some(entry) => match self.vault.content(peer, index, entry).await {
                    Ok(content) => content.map(crate::vault::ZeroizingKind::new),
                    Err(crate::vault::Error::Corrupt(_)) => None,
                    Err(e) => return Err(describe(&e)),
                },
                None => None,
            };
            let slot_in_use = surviving_other_counts.contains_key(&index)
                || claimed_outbox_indices.contains(&index);
            let slot_occupied_by_sibling =
                slot_in_use || remaining_requeue_sealed_counts.contains_key(&index);
            let staged = outcome.stage_item(
                StageItemInput {
                    peer,
                    index,
                    needs_fresh_idx: slot_in_use,
                    slot_occupied_by_sibling,
                    entry,
                    entry_was_corrupt,
                    content,
                    expected_digest: &row.content_digest,
                    resend: false,
                    previously_announced: row.previously_announced,
                    blob_may_be_announced: row.blob_may_be_announced,
                    outbox_prior_place: row.prior_place,
                    pending_gone_ids: &effective_gone,
                    server_now,
                    outbox_att_id: row.attachment_id,
                    outbox_att_expires: row.attachment_expires,
                    outbox_non_attachment: row.non_attachment,
                    awaiting_attachment: false,
                },
                &mut alloc_fresh_idx,
            )?;
            match staged {
                StagedItemResult::Requeued {
                    target_idx: out_idx,
                    att_id,
                    non_attachment,
                    att_expires,
                    prior_place,
                } => {
                    claimed_outbox_indices.insert(out_idx);
                    outcome.sealed_updates.insert(
                        row.pos,
                        SealedRowUpdate {
                            new_history_index: out_idx,
                            attachment_id: att_id,
                            non_attachment,
                            attachment_expires: att_expires,
                            prior_place,
                        },
                    );
                }
                StagedItemResult::Dropped => {
                    outcome.removed_positions.insert(row.pos);
                    delete_candidate_indices.insert(index);
                    if let Some(aid) = row.upload_attempt_id
                        && !outcome.dropped_attempt_ids.contains(&aid)
                    {
                        outcome.dropped_attempt_ids.push(aid);
                    }
                }
            }
        }
        // Collect every attachment ID still referenced by any surviving or requeued outbox row,
        // and exclude those IDs from dropped relay cleanup and `gone` tombstones while canceling
        // a dropped row's `Delivery::Failed` history write ONLY when a surviving or requeued row
        // still owns that exact `history_index`.
        let mut surviving_attachment_ids: std::collections::HashSet<[u8; 16]> =
            preserved_attachment_ids;
        let mut surviving_attempt_ids: std::collections::HashSet<[u8; 16]> =
            std::collections::HashSet::new();
        {
            let contact_outbox = self
                .contacts
                .iter()
                .find(|c| c.peer == *peer)
                .map(|c| c.state.outbox.as_slice())
                .unwrap_or(&[]);
            for row in &existing_rows {
                if outcome.removed_positions.contains(&row.pos) {
                    continue;
                }
                if let Some(aid) = row.upload_attempt_id.or_else(|| {
                    contact_outbox
                        .get(row.pos)
                        .and_then(|o| <[u8; 16]>::try_from(o.upload_attempt_id.as_slice()).ok())
                }) {
                    surviving_attempt_ids.insert(aid);
                }
                if let Some(upd) = outcome.sealed_updates.get(&row.pos) {
                    if !upd.non_attachment
                        && let Some(id) = upd
                            .attachment_id
                            .as_deref()
                            .and_then(|b| <[u8; 16]>::try_from(b).ok())
                            .or(row.attachment_id)
                    {
                        surviving_attachment_ids.insert(id);
                    }
                } else if !row.non_attachment
                    && let Some(id) = row.attachment_id.or_else(|| {
                        contact_outbox
                            .get(row.pos)
                            .and_then(|o| <[u8; 16]>::try_from(o.attachment_id.as_slice()).ok())
                    })
                {
                    surviving_attachment_ids.insert(id);
                }
            }
            for o in &outcome.spliced_again {
                if !o.non_attachment
                    && let Ok(id) = <[u8; 16]>::try_from(o.attachment_id.as_slice())
                {
                    surviving_attachment_ids.insert(id);
                }
                if let Ok(aid) = <[u8; 16]>::try_from(o.upload_attempt_id.as_slice()) {
                    surviving_attempt_ids.insert(aid);
                }
            }
            // R9-13: Also preserve any tracked upload attempt whose relay ID is still owned by a
            // surviving outbox sibling so dropping one duplicate row never forgets the live
            // sibling's checkpoint or aborts its active upload worker.
            for rid in &surviving_attachment_ids {
                if let Some(aids) = checkpoints_by_relay.get(rid) {
                    surviving_attempt_ids.extend(aids.iter().copied());
                }
            }
        }
        if !surviving_attempt_ids.is_empty() {
            outcome
                .dropped_attempt_ids
                .retain(|aid| !surviving_attempt_ids.contains(aid));
        }
        if !surviving_attachment_ids.is_empty() {
            outcome
                .dropped_attachment_ids
                .retain(|id| !surviving_attachment_ids.contains(id));
            outcome
                .protected_dropped_attachment_ids
                .retain(|id| !surviving_attachment_ids.contains(id));
            outcome
                .gone_attachment_ids
                .retain(|id| !surviving_attachment_ids.contains(id));
            outcome.dropped_non_gone_attachments.retain(|cleanup| {
                if let Some(id) = cleanup.expected_att_id
                    && surviving_attachment_ids.contains(&id)
                {
                    return false;
                }
                if let Some(hpos) = cleanup.history_pos
                    && let Some((_, entry)) = outcome.history.get(hpos)
                    && let Some(Kind::Attachment(ptr)) =
                        entry.content.as_ref().and_then(|c| c.kind.as_ref())
                    && let Ok(id) = <[u8; 16]>::try_from(ptr.id.as_slice())
                    && surviving_attachment_ids.contains(&id)
                {
                    return false;
                }
                true
            });
        }
        // R52-P2-15 + R53-P2-5 + R54-P2-10: Cancel a dropped row's `Delivery::Failed` history
        // write ONLY when a surviving or requeued outbox row still owns that exact `history_index`
        // (`claimed_outbox_indices` or `surviving_other_counts`). If no survivor owns `h_idx` but
        // `h_att_id` survives at a DIFFERENT history index, keep `Delivery::Failed` (so `h_idx`
        // does not stay permanently `Pending`) while clearing `entry.gone` and `gone_indices` ONLY
        // when the dropped row's `HistoryEntry` was NOT already `gone == true` and `h_att_id` is
        // NOT in `effective_gone`.
        if !outcome.dropped_history_writes.is_empty() {
            let mut cancelled_hpos: std::collections::HashSet<usize> =
                std::collections::HashSet::new();
            let mut clear_gone_hpos: std::collections::HashSet<usize> =
                std::collections::HashSet::new();
            for &(hpos, h_idx, h_att_id, was_already_gone) in &outcome.dropped_history_writes {
                let slot_survives = claimed_outbox_indices.contains(&h_idx)
                    || surviving_other_counts.contains_key(&h_idx);
                let att_survives =
                    h_att_id.is_some_and(|id| surviving_attachment_ids.contains(&id));
                let att_durably_gone = h_att_id.is_some_and(|id| effective_gone.contains(&id));
                if slot_survives {
                    cancelled_hpos.insert(hpos);
                } else if att_survives && !was_already_gone && !att_durably_gone {
                    clear_gone_hpos.insert(hpos);
                }
            }
            for &hpos in &clear_gone_hpos {
                if let Some((h_idx, entry)) = outcome.history.get_mut(hpos) {
                    entry.gone = false;
                    outcome.gone_indices.remove(h_idx);
                }
            }
            if !cancelled_hpos.is_empty() {
                let mut index_map: Vec<Option<usize>> = vec![None; outcome.history.len()];
                let mut new_history =
                    Vec::with_capacity(outcome.history.len().saturating_sub(cancelled_hpos.len()));
                for (old_pos, (h_idx, mut entry)) in outcome.history.drain(..).enumerate() {
                    if cancelled_hpos.contains(&old_pos) {
                        entry.zeroize_secrets();
                        outcome.gone_indices.remove(&h_idx);
                    } else {
                        index_map[old_pos] = Some(new_history.len());
                        new_history.push((h_idx, entry));
                    }
                }
                outcome.history = new_history;
                for cleanup in &mut outcome.dropped_non_gone_attachments {
                    cleanup.history_pos = cleanup
                        .history_pos
                        .and_then(|p| index_map.get(p).copied().flatten());
                }
            }
        }
        // Emit `OutgoingRecord` deletions ONLY for indices that no surviving outbox row owns.
        for idx in delete_candidate_indices {
            if !surviving_other_counts.contains_key(&idx) && !claimed_outbox_indices.contains(&idx)
            {
                outcome.outbox.push((*peer, idx, None));
            }
        }
        // Pre-read surviving `PendingUpload` credentials for any dropped non-gone attachment so
        // unconditional `PendingAttachmentDelete` rows are staged atomically before mutating state.
        type DroppedUploadCreds = (
            [u8; 16],
            [u8; 16],
            zeroize::Zeroizing<Vec<u8>>,
            zeroize::Zeroizing<Vec<u8>>,
            u64,
            bool,
        );
        let row_protects_completed_blob = |aid: [u8; 16], rid: [u8; 16]| {
            existing_rows.iter().any(|r| {
                (r.previously_announced || r.blob_may_be_announced)
                    && (r.upload_attempt_id == Some(aid) || r.attachment_id == Some(rid))
            })
        };
        let mut dropped_uploads: Vec<DroppedUploadCreds> = Vec::new();
        let surviving_outbox_rows: Vec<Outgoing> = outbox_snapshot
            .iter()
            .enumerate()
            .filter(|(pos, _)| !outcome.removed_positions.contains(pos))
            .map(|(_, o)| o.clone())
            .chain(outcome.spliced_again.iter().cloned())
            .collect();
        let mut authorized_dropped_attempts: Vec<[u8; 16]> = Vec::new();
        for &aid in &outcome.dropped_attempt_ids {
            let pending_lookup: Result<Option<crate::vault::PendingUpload>, ()> =
                match self.vault.upload(peer, &aid).await {
                    Ok(opt) => Ok(opt),
                    Err(crate::vault::Error::Corrupt(_)) => Err(()),
                    Err(e) => return Err(describe(&e)),
                };
            let pending_ref = match &pending_lookup {
                Ok(opt) => Ok(opt.as_ref()),
                Err(()) => Err(()),
            };
            let mut aid_authorized = false;
            let mut relay_cleanup_authorized = false;
            for row in &existing_rows {
                if !outcome.removed_positions.contains(&row.pos)
                    || row.upload_attempt_id != Some(aid)
                {
                    continue;
                }
                let auth = self
                    .authorize_outbox_upload_cleanup(
                        peer,
                        conversation_gen,
                        &outbox_snapshot[row.pos],
                        &surviving_outbox_rows,
                        Some(aid),
                        row.attachment_id,
                        pending_ref,
                    )
                    .await?;
                if auth.attempt_id == Some(aid) {
                    aid_authorized = true;
                    relay_cleanup_authorized |= auth.allow_relay_cleanup;
                    break;
                }
            }
            if !aid_authorized {
                continue;
            }
            authorized_dropped_attempts.push(aid);
            if relay_cleanup_authorized
                && let Ok(Some(pending)) = pending_lookup
                && pending.phase == UPLOAD_PHASE_UPLOADING
                && let Ok(rid) = <[u8; 16]>::try_from(pending.relay_id.as_slice())
                && !surviving_attachment_ids.contains(&rid)
                && !outcome.gone_attachment_ids.contains(&rid)
            {
                dropped_uploads.push((
                    aid,
                    rid,
                    zeroize::Zeroizing::new(pending.key.clone()),
                    zeroize::Zeroizing::new(pending.token.clone()),
                    pending.expires,
                    row_protects_completed_blob(aid, rid),
                ));
            }
        }
        outcome.dropped_attempt_ids = authorized_dropped_attempts;
        // Also find any tracked `PendingUpload` matching dropped attachment IDs (both unprotected
        // and `protects_completed_blob()` rows) if `Outgoing.upload_attempt_id` was empty.
        let lookup_rids: Vec<[u8; 16]> = outcome
            .dropped_attachment_ids
            .iter()
            .chain(outcome.protected_dropped_attachment_ids.iter())
            .copied()
            .collect();
        for rid in lookup_rids {
            if outcome.gone_attachment_ids.contains(&rid)
                || surviving_attachment_ids.contains(&rid)
                || dropped_uploads.iter().any(|(_, r, _, _, _, _)| *r == rid)
            {
                continue;
            }
            let matching_aid = checkpoints_by_relay
                .get(&rid)
                .and_then(|aids| aids.first())
                .copied();
            if let Some(aid) = matching_aid {
                if !outcome.dropped_attempt_ids.contains(&aid) {
                    outcome.dropped_attempt_ids.push(aid);
                }
                match self.vault.upload(peer, &aid).await {
                    Ok(Some(pending)) if pending.phase == UPLOAD_PHASE_UPLOADING => {
                        dropped_uploads.push((
                            aid,
                            rid,
                            zeroize::Zeroizing::new(pending.key.clone()),
                            zeroize::Zeroizing::new(pending.token.clone()),
                            pending.expires,
                            row_protects_completed_blob(aid, rid),
                        ));
                    }
                    Ok(_) | Err(crate::vault::Error::Corrupt(_)) => {}
                    Err(e) => return Err(describe(&e)),
                }
            }
        }

        // Stage all pending relay deletions into a cloned queue BEFORE mutating contact state so
        // capacity failures leave contact state and `pending_attachment_deletes` untouched.
        let deleted_ids: HashSet<[u8; 16]> = self
            .contacts
            .iter()
            .find(|c| c.peer == *peer)
            .ok_or("no such chat")?
            .state
            .deleted_attachments
            .iter()
            .filter_map(|d| <[u8; 16]>::try_from(d.id.as_slice()).ok())
            .collect();
        let mut staged_deletes = self.state.pending_attachment_deletes.clone();
        let mut did_stage_delete = false;
        for cleanup in &outcome.dropped_non_gone_attachments {
            if let Some(hpos) = cleanup.history_pos
                && let Some((drop_idx, entry)) = outcome.history.get(hpos)
                && !entry.gone
                && let Some(Kind::Attachment(ptr)) =
                    entry.content.as_ref().and_then(|c| c.kind.as_ref())
                && let Ok(rid) = <[u8; 16]>::try_from(ptr.id.as_slice())
                && cleanup.expected_att_id.is_none_or(|want| want == rid)
                && !deleted_ids.contains(&rid)
                && !(ptr.expires > 0 && ptr.expires <= server_now)
                && ptr.key.len() == session::attachment::KEY_LENGTH
            {
                if !enqueue_pending_delete(
                    &mut staged_deletes,
                    PendingAttachmentDelete {
                        id: rid.to_vec(),
                        key: ptr.key.clone(),
                        peer: peer.as_bytes().to_vec(),
                        conversation_gen,
                        history_index: Some(*drop_idx),
                        upload_token: Vec::new(),
                        only_if_incomplete: false,
                        expires: ptr.expires,
                    },
                    self.trusted_server_now_for_prune(),
                    HARD_MAX_PENDING_ATTACHMENT_DELETES,
                ) {
                    return Err(
                        "too many pending attachment deletions; reconnect to sync and retry."
                            .into(),
                    );
                }
                did_stage_delete = true;
            }
        }
        for (_aid, rid, mut key, mut token, expires, only_if_incomplete) in dropped_uploads {
            if deleted_ids.contains(&rid) || (expires > 0 && expires <= server_now) {
                continue;
            }
            if key.len() == session::attachment::KEY_LENGTH || !token.is_empty() {
                if !enqueue_pending_delete(
                    &mut staged_deletes,
                    PendingAttachmentDelete {
                        id: rid.to_vec(),
                        key: std::mem::take(&mut *key),
                        peer: peer.as_bytes().to_vec(),
                        conversation_gen,
                        history_index: None,
                        upload_token: std::mem::take(&mut *token),
                        only_if_incomplete,
                        expires,
                    },
                    self.trusted_server_now_for_prune(),
                    HARD_MAX_PENDING_ATTACHMENT_DELETES,
                ) {
                    return Err(
                        "too many pending attachment deletions; reconnect to sync and retry."
                            .into(),
                    );
                }
                did_stage_delete = true;
            }
        }

        // No contact state changes until every fallible read and delete-queue check has succeeded.
        let state = &mut self.contact(peer).ok_or("no such chat")?.state;
        outcome.apply(state);
        if all_sealed {
            state.needs_requeue_sealed = deferred_in_flight;
        }
        self.state.pending_attachment_deletes = staged_deletes;
        outcome.staged_deletes = did_stage_delete;
        Ok(outcome)
    }
}

struct SealedRowUpdate {
    new_history_index: u64,
    attachment_id: Option<Vec<u8>>,
    non_attachment: bool,
    attachment_expires: Option<u64>,
    prior_place: u64,
}

enum StagedItemResult {
    Requeued {
        target_idx: u64,
        att_id: Option<Vec<u8>>,
        non_attachment: bool,
        att_expires: Option<u64>,
        prior_place: u64,
    },
    Dropped,
}

struct DroppedAttachmentCleanup {
    history_pos: Option<usize>,
    expected_att_id: Option<[u8; 16]>,
}

#[derive(Default)]
pub(in crate::engine) struct RequeueOutcome {
    pub(in crate::engine) outbox: Vec<(AccountId, u64, Option<OutgoingRecord>)>,
    pub(in crate::engine) history: Vec<(u64, HistoryEntry)>,
    dropped_missing: BTreeSet<u64>,
    dropped_non_gone_attachments: Vec<DroppedAttachmentCleanup>,
    dropped_history_writes: Vec<(usize, u64, Option<[u8; 16]>, bool)>,
    pub(in crate::engine) dropped_attachment_ids: Vec<[u8; 16]>,
    protected_dropped_attachment_ids: Vec<[u8; 16]>,
    pub(in crate::engine) gone_indices: BTreeSet<u64>,
    pub(in crate::engine) gone_attachment_ids: Vec<[u8; 16]>,
    pub(in crate::engine) dropped_attempt_ids: Vec<[u8; 16]>,
    pub(in crate::engine) staged_deletes: bool,
    sealed_updates: BTreeMap<usize, SealedRowUpdate>,
    previously_announced_backfills: BTreeSet<usize>,
    blob_may_be_announced_backfills: BTreeSet<usize>,
    resend_after_delete_positions: BTreeSet<usize>,
    expiry_backfills: BTreeMap<usize, u64>,
    removed_positions: BTreeSet<usize>,
    spliced_again: Vec<Outgoing>,
}

impl Drop for RequeueOutcome {
    fn drop(&mut self) {
        for (_, entry) in &mut self.history {
            entry.zeroize_secrets();
        }
    }
}

struct StageItemInput<'a> {
    peer: &'a AccountId,
    index: u64,
    needs_fresh_idx: bool,
    slot_occupied_by_sibling: bool,
    entry: Option<crate::vault::ZeroizingHistoryEntry>,
    entry_was_corrupt: bool,
    content: Option<crate::vault::ZeroizingKind>,
    expected_digest: &'a [u8],
    resend: bool,
    previously_announced: bool,
    blob_may_be_announced: bool,
    outbox_prior_place: u64,
    pending_gone_ids: &'a HashSet<[u8; 16]>,
    server_now: u64,
    outbox_att_id: Option<[u8; 16]>,
    outbox_att_expires: Option<u64>,
    outbox_non_attachment: bool,
    awaiting_attachment: bool,
}

impl RequeueOutcome {
    fn has_changes(&self) -> bool {
        !self.outbox.is_empty()
            || !self.history.is_empty()
            || !self.sealed_updates.is_empty()
            || !self.previously_announced_backfills.is_empty()
            || !self.blob_may_be_announced_backfills.is_empty()
            || !self.resend_after_delete_positions.is_empty()
            || !self.expiry_backfills.is_empty()
            || !self.removed_positions.is_empty()
            || !self.spliced_again.is_empty()
            || self.staged_deletes
            || !self.dropped_missing.is_empty()
            || !self.gone_indices.is_empty()
            || !self.dropped_attachment_ids.is_empty()
            || !self.gone_attachment_ids.is_empty()
            || !self.dropped_attempt_ids.is_empty()
    }

    fn stage_item(
        &mut self,
        input: StageItemInput<'_>,
        alloc_fresh_idx: &mut dyn FnMut() -> Result<u64, String>,
    ) -> Result<StagedItemResult, String> {
        let StageItemInput {
            peer,
            index,
            needs_fresh_idx,
            slot_occupied_by_sibling,
            mut entry,
            entry_was_corrupt,
            mut content,
            expected_digest,
            resend,
            previously_announced,
            blob_may_be_announced,
            outbox_prior_place,
            pending_gone_ids,
            server_now,
            outbox_att_id,
            outbox_att_expires,
            outbox_non_attachment,
            awaiting_attachment,
        } = input;
        // R41-P2-6 + R42-P2-9 + R44-P3-3 + R46-P3-5 + R49-P3-1: Wrap serialized bytes in
        // `Zeroizing`, own decoded `content` in `ZeroizingKind`, and keep `entry` in
        // `ZeroizingHistoryEntry` so digest rejections wipe plaintext on drop.
        let content_bytes = content
            .as_ref()
            .and_then(|kind| kind.as_ref())
            .map(|kind| zeroize::Zeroizing::new(kind.to_bytes()));
        let digest_ok = content_bytes.as_ref().is_some_and(|bytes| {
            expected_digest.len() == 32
                && crate::vault::content_kind_digest(bytes) == expected_digest
        });
        // R46-P2-7 + R47-P2-7: Require `digest_ok` (when `expected_digest.len() == 32` and
        // `content` is readable) before mutating unrelated history rows, carry `Awaiting.attachment`
        // evidence (`outbox_non_attachment` / `awaiting_attachment`), and reject empty-ID
        // waiting upload placeholders (`ptr.id.is_empty()`) so unrelated attachment rows and
        // waiting placeholders are preserved untouched instead of overwritten with `content = None`.
        let entry_ref = entry.as_ref().and_then(|g| g.as_ref());
        let entry_matches_outbox = entry_ref.is_none_or(|e| {
            if !e.outgoing {
                return false;
            }
            let kind_ref = e.content.as_ref().and_then(|c| c.kind.as_ref());
            let entry_is_any_attachment = matches!(kind_ref, Some(Kind::Attachment(_)));
            let entry_is_concrete_attachment =
                matches!(kind_ref, Some(Kind::Attachment(ptr)) if !ptr.id.is_empty());
            if let Some(id) = outbox_att_id {
                let strict_digest = matches!(
                    e.delivery(),
                    Delivery::Sent | Delivery::Read | Delivery::Downloaded
                ) || slot_occupied_by_sibling;
                entry_matches_expected_attachment_id(
                    e,
                    &id,
                    false,
                    false,
                    expected_digest,
                    strict_digest,
                )
            } else if outbox_non_attachment {
                !entry_is_any_attachment
                    && (expected_digest.len() != 32 || content.is_none() || digest_ok)
            } else if awaiting_attachment {
                entry_is_concrete_attachment
                    && (expected_digest.len() != 32 || content.is_none() || digest_ok)
            } else if !entry_is_any_attachment {
                expected_digest.len() != 32 || content.is_none() || digest_ok
            } else {
                entry_is_concrete_attachment
                    && (expected_digest.len() != 32 || content.is_none() || digest_ok)
            }
        });
        let entry_present_mismatch = entry_ref.is_some() && !entry_matches_outbox;
        let unconfirmed_digest_reject_pre =
            outbox_att_id.is_none() && (content.is_none() || !digest_ok);
        // R44-P2-5: Prefer authenticated `Outgoing.attachment_expires` over a potentially damaged
        // `HistoryEntry` `ptr.expires`, and require `digest_ok` (or legacy empty digest) before
        // trusting `ptr.expires` on `outbox_att_id`-bound rows so a tampered past `ptr.expires`
        // cannot mark a live relay attachment `gone` and skip deletion.
        let att_expired = match outbox_att_expires {
            Some(exp) => exp > 0 && exp <= server_now,
            None => {
                (digest_ok || expected_digest.len() != 32)
                    && matches!(
                        content.as_ref().and_then(|k| k.as_ref()),
                        Some(Kind::Attachment(ptr)) if ptr.expires > 0 && ptr.expires <= server_now
                    )
            }
        };
        let excluded_gone_att_id = if unconfirmed_digest_reject_pre {
            None
        } else {
            match (entry_ref, content.as_ref().and_then(|k| k.as_ref())) {
                (Some(entry), Some(Kind::Attachment(ptr)))
                    if entry_matches_outbox
                        && (entry.gone
                            || att_expired
                            || <[u8; 16]>::try_from(ptr.id.as_slice())
                                .is_ok_and(|id| pending_gone_ids.contains(&id))) =>
                {
                    Some(<[u8; 16]>::try_from(ptr.id.as_slice()).ok())
                }
                _ => outbox_att_id
                    .filter(|id| att_expired || pending_gone_ids.contains(id))
                    .map(Some),
            }
        };
        let can_requeue = entry_ref.is_some_and(|e| !e.gone)
            && !unconfirmed_digest_reject_pre
            && entry_matches_outbox
            && excluded_gone_att_id.is_none()
            && content.as_ref().and_then(|k| k.as_ref()).is_some()
            && content_bytes.is_some()
            && digest_ok;
        if can_requeue {
            // R51-P3-5: Allocate a fresh index strictly AFTER confirming `can_requeue` so
            // dropping an already-gone or un-requeueable row never fails with `history index
            // overflow` when `history_len == u64::MAX`.
            let target_idx = if needs_fresh_idx {
                alloc_fresh_idx()?
            } else {
                index
            };
            let mut taken_entry = entry.as_mut().and_then(|g| g.take()).unwrap();
            let saved_prior_place = if target_idx != index {
                0
            } else if taken_entry.place > 0 {
                taken_entry.place
            } else {
                outbox_prior_place
            };
            let mut bytes = content_bytes.unwrap();
            let (att_id, is_non_att, att_exp) =
                match content.as_ref().and_then(|k| k.as_ref()).unwrap() {
                    Kind::Attachment(ptr) => (
                        (!ptr.id.is_empty()).then(|| ptr.id.clone()),
                        false,
                        Some(match outbox_att_expires {
                            Some(exp) if exp > 0 && ptr.expires == 0 => exp,
                            Some(exp) if exp > 0 && ptr.expires > 0 => exp.min(ptr.expires),
                            _ => ptr.expires,
                        }),
                    ),
                    _ => (None, true, None),
                };
            if target_idx != index {
                // R49-P2-4: `index` is occupied by a distinct surviving outbox sibling; materialize
                // a self-contained `Pending` history entry at `target_idx` (re-embedding any
                // separated inline `Kind::File` payload) so `target_idx` has its own consistent
                // `(HistoryEntry, OutgoingRecord)` without clobbering `index`.
                if taken_entry.file > 0
                    && let Some(full_kind) = content.as_mut().and_then(|k| k.take())
                {
                    let clock = taken_entry.content.as_ref().map_or(0, |c| c.clock);
                    taken_entry.content = Some(Content {
                        clock,
                        kind: Some(full_kind),
                        events: None,
                        call_signal: None,
                    });
                    taken_entry.file = 0;
                }
                taken_entry.set_delivery(Delivery::Pending);
                taken_entry.place = 0;
                self.history.push((target_idx, taken_entry));
            } else if resend {
                taken_entry.set_delivery(taken_entry.delivery().after(Step::Resent));
                if taken_entry.delivery() == Delivery::Pending {
                    taken_entry.place = 0;
                }
                self.history.push((index, taken_entry));
            } else {
                taken_entry.zeroize_secrets();
            }
            self.outbox.push((
                *peer,
                target_idx,
                Some(OutgoingRecord::unsealed(std::mem::take(&mut *bytes))),
            ));
            Ok(StagedItemResult::Requeued {
                target_idx,
                att_id,
                non_attachment: is_non_att,
                att_expires: att_exp,
                prior_place: saved_prior_place,
            })
        } else {
            let is_gone_attachment = excluded_gone_att_id.is_some();
            let digest_rejected = unconfirmed_digest_reject_pre || !digest_ok;
            let unconfirmed_digest_reject = digest_rejected && outbox_att_id.is_none();
            let mut history_pos: Option<usize> = None;
            // R50-P2-8 + R51-P2-15: Never overwrite an occupied sibling's readable history entry
            // when this row failed digest verification (`digest_rejected`, even if `outbox_att_id`
            // matches a colliding sibling's `attachment_id`), and never write a missing/corrupt
            // failure tombstone onto an index occupied by a surviving sibling.
            if entry_matches_outbox
                && !(slot_occupied_by_sibling && digest_rejected)
                && entry.as_ref().and_then(|g| g.as_ref()).is_some()
            {
                // R59-P1-2 + R59-P1-6 + R60-P3-1: Check delivery while borrowing the
                // `ZeroizingHistoryEntry` guard BEFORE calling `take()` so early return on an
                // already-delivered entry wipes its plaintext and key buffers on drop.
                if !is_gone_attachment
                    && entry.as_ref().and_then(|g| g.as_ref()).is_some_and(|e| {
                        matches!(
                            e.delivery(),
                            Delivery::Sent | Delivery::Read | Delivery::Downloaded
                        )
                    })
                {
                    self.dropped_missing.insert(index);
                    return Ok(StagedItemResult::Dropped);
                }
                let mut taken_entry = entry.as_mut().and_then(|g| g.take()).unwrap();
                let was_already_gone = taken_entry.gone;
                if !matches!(
                    taken_entry.delivery(),
                    Delivery::Sent | Delivery::Read | Delivery::Downloaded
                ) {
                    if previously_announced && !unconfirmed_digest_reject {
                        taken_entry.set_delivery(Delivery::Sent);
                    } else {
                        taken_entry.set_delivery(Delivery::Failed);
                    }
                }
                if previously_announced
                    && !unconfirmed_digest_reject
                    && taken_entry.place == 0
                    && outbox_prior_place > 0
                {
                    taken_entry.place = outbox_prior_place;
                }
                if unconfirmed_digest_reject {
                    // R41-P2-6: Strip the unverified content (and any tampered `gone` bit)
                    // from the persisted `Failed` tombstone so post-reload
                    // `started_upload_is_failed_or_gone` can never cancel an unrelated upload.
                    taken_entry.zeroize_secrets();
                    taken_entry.content = None;
                    taken_entry.gone = false;
                } else if is_gone_attachment {
                    // R24-P2-5: Heal `entry.gone = true` durably when requeue drops an
                    // expired or `deleted_attachments`-tombstoned attachment so it no longer
                    // depends on an unexpirable tombstone and immediately reflects gone in UI.
                    taken_entry.gone = true;
                } else if let Some(Kind::Attachment(ptr)) =
                    taken_entry.content.as_ref().and_then(|c| c.kind.as_ref())
                    && let Ok(att_id) = <[u8; 16]>::try_from(ptr.id.as_slice())
                {
                    if previously_announced || blob_may_be_announced {
                        if !self.protected_dropped_attachment_ids.contains(&att_id) {
                            self.protected_dropped_attachment_ids.push(att_id);
                        }
                    } else if !self.dropped_attachment_ids.contains(&att_id) {
                        self.dropped_attachment_ids.push(att_id);
                    }
                }
                let dropped_entry_att_id = taken_entry
                    .content
                    .as_ref()
                    .and_then(|c| c.kind.as_ref())
                    .and_then(|k| match k {
                        Kind::Attachment(ptr) => <[u8; 16]>::try_from(ptr.id.as_slice()).ok(),
                        _ => None,
                    })
                    .or(outbox_att_id);
                let hpos = self.history.len();
                history_pos = Some(hpos);
                self.history.push((index, taken_entry));
                self.dropped_history_writes.push((
                    hpos,
                    index,
                    dropped_entry_att_id,
                    was_already_gone,
                ));
            } else if !entry_present_mismatch
                && !slot_occupied_by_sibling
                && (outbox_att_id.is_some() || entry_was_corrupt || previously_announced)
            {
                // R39-P2-9 + R44-P2-9 + R50-P2-8 + R9-8: Overwrite a corrupt or missing history row
                // ONLY when no surviving sibling owns `index` and no unrelated readable
                // `HistoryEntry` sits at `index`, preserving `Delivery::Sent` + `outbox_prior_place`
                // whenever `previously_announced` proves the message was already delivered.
                let restored_place = if previously_announced {
                    outbox_prior_place
                } else {
                    0
                };
                let content = outbox_att_id.map(|att_id| Content {
                    clock: restored_place,
                    kind: Some(Kind::Attachment(crate::content::AttachmentPointer {
                        id: att_id.to_vec(),
                        key: Vec::new(),
                        size: 0,
                        name: String::new(),
                        mime: String::new(),
                        expires: 0,
                        voice_note: false,
                        duration_ms: 0,
                        waveform: Vec::new(),
                    })),
                    events: None,
                    call_signal: None,
                });
                let mut tombstone = HistoryEntry {
                    outgoing: true,
                    at: now(),
                    place: restored_place,
                    gone: is_gone_attachment,
                    synthetic_attachment_placeholder: content.is_some(),
                    content,
                    ..HistoryEntry::default()
                };
                tombstone.set_delivery(if previously_announced {
                    Delivery::Sent
                } else {
                    Delivery::Failed
                });
                let hpos = self.history.len();
                history_pos = Some(hpos);
                self.history.push((index, tombstone));
                self.dropped_history_writes
                    .push((hpos, index, outbox_att_id, false));
            }
            if is_gone_attachment {
                // R45-P1-1 + R50-P2-8: Never mark a mismatched or unowned sibling-occupied index
                // gone in `gone_indices` / `ui.gone`, while still keeping A in
                // `gone_attachment_ids` for ID-based cleanup.
                if !entry_present_mismatch && (!slot_occupied_by_sibling || history_pos.is_some()) {
                    self.gone_indices.insert(index);
                }
                if let Some(Some(att_id)) = excluded_gone_att_id
                    && !self.gone_attachment_ids.contains(&att_id)
                {
                    self.gone_attachment_ids.push(att_id);
                }
            } else {
                if let Some(att_id) = outbox_att_id {
                    if previously_announced || blob_may_be_announced {
                        if !self.protected_dropped_attachment_ids.contains(&att_id) {
                            self.protected_dropped_attachment_ids.push(att_id);
                        }
                    } else if !self.dropped_attachment_ids.contains(&att_id) {
                        self.dropped_attachment_ids.push(att_id);
                    }
                }
                if !previously_announced
                    && !blob_may_be_announced
                    && !unconfirmed_digest_reject
                    && !entry_present_mismatch
                {
                    self.dropped_non_gone_attachments
                        .push(DroppedAttachmentCleanup {
                            history_pos,
                            expected_att_id: outbox_att_id,
                        });
                }
            }
            self.dropped_missing.insert(index);
            Ok(StagedItemResult::Dropped)
        }
    }

    fn apply(&self, state: &mut ContactState) {
        if let Some(max_idx) = self.history.iter().map(|(idx, _)| *idx).max() {
            state.history_len = state.history_len.max(max_idx.saturating_add(1));
        }
        // R49-P2-4: Mutate and filter `state.outbox` strictly by original row position so
        // colliding siblings sharing `history_index` are never cross-contaminated or erased.
        let mut pos = 0usize;
        state.outbox.retain_mut(|outgoing| {
            let cur_pos = pos;
            pos += 1;
            if self.removed_positions.contains(&cur_pos) {
                return false;
            }
            if self.previously_announced_backfills.contains(&cur_pos) {
                outgoing.previously_announced = true;
            }
            if self.blob_may_be_announced_backfills.contains(&cur_pos) {
                outgoing.blob_may_be_announced = true;
            }
            if self.resend_after_delete_positions.contains(&cur_pos) {
                outgoing.resend_after_delete = true;
            }
            if let Some(upd) = self.sealed_updates.get(&cur_pos) {
                outgoing.history_index = upd.new_history_index;
                outgoing.sealed = false;
                outgoing.clock = 0;
                outgoing.dispatched = false;
                outgoing.resend_after_delete = false;
                if outgoing.prior_place == 0 && upd.prior_place > 0 {
                    outgoing.prior_place = upd.prior_place;
                }
                if !outgoing.awaits_upload
                    && outgoing.attachment_id.len() != 16
                    && let Some(ref id) = upd.attachment_id
                    && id.len() == 16
                {
                    outgoing.attachment_id = id.clone();
                }
                if upd.non_attachment {
                    outgoing.non_attachment = true;
                    outgoing.awaits_upload = false;
                    outgoing.attachment_id.clear();
                    outgoing.attachment_expires = None;
                }
                if !outgoing.non_attachment
                    && outgoing.attachment_expires.is_none()
                    && let Some(exp) = upd.attachment_expires
                {
                    outgoing.attachment_expires = Some(exp);
                }
            }
            if !outgoing.non_attachment
                && let Some(&folded_exp) = self.expiry_backfills.get(&cur_pos)
                && folded_exp > 0
            {
                outgoing.attachment_expires = Some(match outgoing.attachment_expires {
                    Some(cur) if cur > 0 => cur.min(folded_exp),
                    _ => folded_exp,
                });
            }
            true
        });
        if !self.spliced_again.is_empty() {
            state
                .outbox
                .splice(0..0, self.spliced_again.iter().cloned());
        }
    }

    pub(in crate::engine) fn log_missing(&self, ui: &Ui, peer: &AccountId) {
        for index in self.dropped_missing.difference(&self.gone_indices) {
            ui.log(format!(
                "Dropped pending message #{index} for {}: original history content missing or failed integrity check",
                short(peer)
            ));
        }
    }
}

impl<V: VaultStore> Engine<V> {
    /// Complete post-commit cleanup for any expired, deleted, or corrupt outbox items dropped
    /// during requeue: release sign-in holds, update reactive `ui.gone`, abort/forget matching
    /// upload attempts, clear preview/stream caches, and wake `sync()` to drain any staged
    /// `PendingAttachmentDelete` rows strictly outside `peer_flush_lock` and `Engine::inner`.
    pub(in crate::engine) async fn finalize_requeue_gone(
        &self,
        vgen: u64,
        inner: &mut Inner<impl VaultStore>,
        peer: &AccountId,
        outcome: &RequeueOutcome,
    ) {
        if !self.is_live(vgen)
            || (outcome.gone_indices.is_empty()
                && outcome.gone_attachment_ids.is_empty()
                && outcome.dropped_missing.is_empty()
                && outcome.dropped_attachment_ids.is_empty()
                && outcome.dropped_attempt_ids.is_empty()
                && !outcome.staged_deletes)
        {
            return;
        }
        for &idx in &outcome.dropped_missing {
            self.on_outbox_index_settled(inner, peer, idx);
        }
        for &idx in &outcome.gone_indices {
            self.on_outbox_index_settled(inner, peer, idx);
        }
        if !outcome.gone_indices.is_empty() {
            self.ui.gone.update(|gone| {
                for &idx in &outcome.gone_indices {
                    gone.insert((*peer, idx));
                }
            });
        }
        if !outcome.gone_indices.is_empty() || !outcome.dropped_missing.is_empty() {
            self.ui.files_revision.update(|v| {
                *v = v.wrapping_add(1);
            });
        }
        let conv_gen = inner
            .contacts
            .iter()
            .find(|c| c.peer == *peer)
            .map_or(0, |c| c.state.conversation_gen);
        let mut attempts_to_forget = outcome.dropped_attempt_ids.clone();
        let all_relay_ids: Vec<[u8; 16]> = outcome
            .gone_attachment_ids
            .iter()
            .chain(outcome.dropped_attachment_ids.iter())
            .copied()
            .collect();
        if !all_relay_ids.is_empty() {
            for cp in inner.vault.tracked_upload_checkpoints(Some(peer)) {
                if cp.conversation_gen == conv_gen
                    && let Ok(rid) = <[u8; 16]>::try_from(cp.relay_id.as_slice())
                    && all_relay_ids.contains(&rid)
                    && let Ok(aid) = <[u8; 16]>::try_from(cp.attempt_id.as_slice())
                    && !attempts_to_forget.contains(&aid)
                {
                    attempts_to_forget.push(aid);
                }
            }
        }
        let mut needs_wake = outcome.staged_deletes;
        for aid in attempts_to_forget {
            let saved_pending = inner.state.pending_attachment_deletes.clone();
            let (staged_enqueued, staged_alloc) = match self
                .stage_delete_for_staged_allocation(vgen, inner, *peer, &aid)
                .await
            {
                Ok(res) => res,
                Err(_) => {
                    inner.state.pending_attachment_deletes = saved_pending;
                    self.uploads.set_restore_needed(true);
                    needs_wake = true;
                    continue;
                }
            };
            let forget_res = if staged_enqueued {
                inner
                    .commit_upload_tx(
                        UploadMutation::Delete {
                            peer: *peer,
                            attempt_id: aid,
                        },
                        &[],
                        &[],
                    )
                    .await
            } else {
                inner.vault.forget_upload(peer, &aid).await
            };
            if forget_res.is_err() {
                inner.state.pending_attachment_deletes = saved_pending;
                if self.is_live(vgen)
                    && let Some(staged) = staged_alloc
                {
                    self.uploads.put_staged_allocation(aid, *peer, staged);
                }
                self.uploads.set_restore_needed(true);
            } else if staged_enqueued {
                needs_wake = true;
            }
            if !self.is_live(vgen) {
                return;
            }
            self.cleanup_aborted_upload_ram(inner, peer, Some(aid), None);
        }
        for rid in all_relay_ids {
            self.cleanup_aborted_upload_ram(inner, peer, None, Some(rid));
        }
        if needs_wake && self.is_live(vgen) {
            self.wake();
        }
    }
}
