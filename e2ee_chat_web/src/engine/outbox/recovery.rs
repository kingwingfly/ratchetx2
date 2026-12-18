//! Corrupt-outbox recovery, attachment key healing, failure tombstones, and row matching.

use super::{CorruptOutboxRecovery, FailWaitingOutcome, attachment_pointer_only_key_damaged};
use crate::content::{Content, Kind};
use crate::engine::attachments::machine::{
    HARD_MAX_PENDING_ATTACHMENT_DELETES, enqueue_pending_delete,
};
use crate::engine::contact::keep_last;
use crate::engine::{Inner, VaultStore, records};
use crate::state::{Delivery, Step};
use crate::util::{describe, now};
use crate::vault::{
    Awaiting, HistoryEntry, Outgoing, OutgoingRecord, PendingAttachmentDelete,
    UPLOAD_PHASE_UPLOADING, UploadMutation,
};
use pq_identity::AccountId;
use std::collections::{BTreeMap, BTreeSet, HashSet};

impl<V: VaultStore> Inner<V> {
    /// Heal a matched non-gone `HistoryEntry` whose `AttachmentPointer.key` is missing/invalid —
    /// OR whose full `AttachmentPointer` disagrees with `expected_digest` (`R41-P2-10`) — by
    /// recovering the intact 32-byte key from its unsealed `OutgoingRecord` BEFORE settlement
    /// deletes `OutgoingRecord` (`R40-P2-3`), propagating transient storage errors.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::engine) async fn heal_missing_attachment_key_from_outgoing(
        &self,
        peer: &AccountId,
        index: u64,
        sealed: bool,
        awaits_upload: bool,
        raw_att_id: &[u8],
        expected_digest: &[u8],
        entry: &mut HistoryEntry,
    ) -> crate::vault::Result<()> {
        if sealed
            || awaits_upload
            || entry.gone
            || matches!(
                entry.delivery(),
                Delivery::Sent | Delivery::Read | Delivery::Downloaded
            )
        {
            return Ok(());
        }
        let (want_id, wrong_length) = match entry.content.as_ref().and_then(|c| c.kind.as_ref()) {
            Some(kind @ Kind::Attachment(ptr)) => {
                let wrong_len = ptr.key.len() != session::attachment::KEY_LENGTH;
                let digest_mismatch = !wrong_len
                    && expected_digest.len() == 32
                    && crate::vault::content_kind_digest_of(kind) != expected_digest;
                if wrong_len || digest_mismatch {
                    let id = <[u8; 16]>::try_from(ptr.id.as_slice())
                        .ok()
                        .filter(|id| raw_att_id.len() != 16 || id.as_slice() == raw_att_id);
                    (id, wrong_len)
                } else {
                    (None, false)
                }
            }
            _ => (None, false),
        };
        let Some(want_id) = want_id else {
            return Ok(());
        };
        match self.vault.outgoing(peer, index).await {
            Ok(rec) => {
                let rec_digest_ok = expected_digest.len() == 32
                    && crate::vault::content_kind_digest(&rec.content) == expected_digest;
                if expected_digest.len() == 32 && !rec_digest_ok {
                    return Ok(());
                }
                let mut decoded = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                if let Some(Kind::Attachment(rec_ptr)) = decoded.as_mut().and_then(|k| k.as_mut())
                    && rec_ptr.id.as_slice() == want_id.as_slice()
                    && rec_ptr.key.len() == session::attachment::KEY_LENGTH
                    && (wrong_length || rec_digest_ok)
                    && let Some(Kind::Attachment(ptr)) =
                        entry.content.as_mut().and_then(|c| c.kind.as_mut())
                    && attachment_pointer_only_key_damaged(ptr, rec_ptr, expected_digest)
                {
                    if rec_digest_ok {
                        *ptr = std::mem::take(rec_ptr);
                    } else {
                        ptr.key = rec_ptr.key.clone();
                    }
                }
                Ok(())
            }
            Err(crate::vault::Error::Corrupt(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Narrow refusal-path healing fallback (`R40-P2-3`, `R41-P2-10`, `R58-P2-10`): when strict
    /// 32-byte digest matching rejected a `Delivery::Pending` outgoing attachment row whose
    /// `ptr.id == raw_att_id`, allow healing ONLY when the unsealed `OutgoingRecord` proves this
    /// exact item owns `index` (`rec_digest_ok`) AND only `ptr.key` was missing or corrupted
    /// (never mutating a `Delivery::Sent` row or a colliding message with different metadata).
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn try_heal_damaged_pending_attachment_key(
        &self,
        peer: &AccountId,
        index: u64,
        sealed: bool,
        awaits_upload: bool,
        non_attachment: bool,
        raw_att_id: &[u8],
        expected_digest: &[u8],
        entry: &mut HistoryEntry,
    ) -> crate::vault::Result<bool> {
        if sealed
            || awaits_upload
            || non_attachment
            || raw_att_id.len() != 16
            || !entry.outgoing
            || entry.gone
            || entry.delivery() != Delivery::Pending
        {
            return Ok(false);
        }
        let Some(Kind::Attachment(ptr)) = entry.content.as_ref().and_then(|c| c.kind.as_ref())
        else {
            return Ok(false);
        };
        if ptr.id.as_slice() != raw_att_id {
            return Ok(false);
        }
        match self.vault.outgoing(peer, index).await {
            Ok(rec) => {
                let rec_digest_ok = expected_digest.len() != 32
                    || crate::vault::content_kind_digest(&rec.content) == expected_digest;
                if !rec_digest_ok {
                    return Ok(false);
                }
                let mut decoded = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                if let Some(Kind::Attachment(rec_ptr)) = decoded.as_mut().and_then(|k| k.as_mut())
                    && rec_ptr.id.as_slice() == raw_att_id
                    && attachment_pointer_only_key_damaged(ptr, rec_ptr, expected_digest)
                    && let Some(Kind::Attachment(entry_ptr)) =
                        entry.content.as_mut().and_then(|c| c.kind.as_mut())
                {
                    *entry_ptr = std::mem::take(rec_ptr);
                    return Ok(true);
                }
                Ok(false)
            }
            Err(crate::vault::Error::Corrupt(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Build a `Delivery::Failed` outgoing tombstone [`HistoryEntry`] when a permanently failed
    /// or dropped outbox item's history row is missing, corrupt, or carries a mismatched
    /// attachment pointer (`R38-P2-4`, `R39-P2-2`, `R39-P2-3`, `R40-P2-5`, `R41-P2-5`). Recovers
    /// the full [`AttachmentPointer`] from an unsealed `OutgoingRecord` when available (requiring
    /// a matching `expected_digest` when `raw_att_id` is empty and propagating transient storage
    /// errors before settlement deletes `OutgoingRecord`), keeps `ptr.id` empty for unstarted
    /// `awaits_upload` rows so client-local `waiting.id` never leaks into history, and otherwise
    /// embeds a minimal pointer carrying `raw_att_id` (if 16 bytes).
    #[allow(clippy::too_many_arguments)]
    pub(in crate::engine) async fn build_failed_tombstone_entry(
        &self,
        peer: &AccountId,
        index: u64,
        sealed: bool,
        awaits_upload: bool,
        non_attachment: bool,
        raw_att_id: &[u8],
        expected_digest: &[u8],
        previously_announced: bool,
        prior_place: u64,
    ) -> crate::vault::Result<HistoryEntry> {
        let mut recovered_kind: Option<Kind> = None;
        if !sealed {
            match self.vault.outgoing(peer, index).await {
                Ok(rec) => {
                    let digest_matches = expected_digest.len() == 32
                        && crate::vault::content_kind_digest(&rec.content) == expected_digest;
                    let mut decoded = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                    if non_attachment {
                        // R7-8: Reconstruct non-attachment content (e.g. a restaged sent text
                        // message) from the digest-verified unsealed OutgoingRecord before
                        // retiring it so a corrupt HistoryEntry never destroys the last copy.
                        if digest_matches
                            && decoded
                                .as_ref()
                                .and_then(|k| k.as_ref())
                                .is_some_and(|k| !matches!(k, Kind::Attachment(_)))
                        {
                            recovered_kind = decoded.and_then(|mut k| k.take());
                        }
                    } else if digest_matches
                        && let Some(Kind::Attachment(ptr)) =
                            decoded.as_mut().and_then(|k| k.as_mut())
                    {
                        // R9-12: Require saved 32-byte digest match before copying attachment
                        // credentials or filename from an unsealed `OutgoingRecord`; on mismatch,
                        // fall through to the metadata-only synthetic placeholder below.
                        if awaits_upload {
                            if ptr.id.is_empty()
                                || (raw_att_id.len() == 16 && ptr.id.as_slice() == raw_att_id)
                            {
                                ptr.id.clear();
                                zeroize::Zeroize::zeroize(&mut ptr.key);
                                ptr.expires = 0;
                                recovered_kind = Some(Kind::Attachment(std::mem::take(ptr)));
                            }
                        } else if raw_att_id.len() != 16 || ptr.id.as_slice() == raw_att_id {
                            recovered_kind = Some(Kind::Attachment(std::mem::take(ptr)));
                        }
                    }
                }
                Err(crate::vault::Error::Corrupt(_)) => {}
                Err(e) => return Err(e),
            }
        }
        let mut fabricated_placeholder = false;
        if !non_attachment && recovered_kind.is_none() {
            if awaits_upload {
                fabricated_placeholder = true;
                recovered_kind = Some(Kind::Attachment(crate::content::AttachmentPointer {
                    id: Vec::new(),
                    key: Vec::new(),
                    size: 0,
                    name: String::new(),
                    mime: String::new(),
                    expires: 0,
                    voice_note: false,
                    duration_ms: 0,
                    waveform: Vec::new(),
                }));
            } else if let Ok(id) = <[u8; 16]>::try_from(raw_att_id) {
                fabricated_placeholder = true;
                recovered_kind = Some(Kind::Attachment(crate::content::AttachmentPointer {
                    id: id.to_vec(),
                    key: Vec::new(),
                    size: 0,
                    name: String::new(),
                    mime: String::new(),
                    expires: 0,
                    voice_note: false,
                    duration_ms: 0,
                    waveform: Vec::new(),
                }));
            }
        }
        let restored_place = if previously_announced { prior_place } else { 0 };
        let mut entry = HistoryEntry {
            outgoing: true,
            at: now(),
            place: restored_place,
            synthetic_attachment_placeholder: fabricated_placeholder,
            content: recovered_kind.map(|kind| Content {
                clock: restored_place,
                kind: Some(kind),
                events: None,
                call_signal: None,
            }),
            ..HistoryEntry::default()
        };
        entry.set_delivery(if previously_announced {
            Delivery::Sent
        } else {
            Delivery::Failed
        });
        Ok(entry)
    }

    /// Recover from a missing or corrupt `outbox/<peer>/<index>` record instead of permanently
    /// wedging all subsequent sends to `peer`: rebuild an unsealed outbox record from
    /// `vault.entry` + `vault.content` when intact AND the record was NEVER dispatched on the wire
    /// (`dispatched == false`), otherwise mark the history entry `Failed` and drop the corrupt
    /// outbox item without re-encrypting (preventing duplicate delivery of an already-dispatched
    /// message whose ciphertext record was damaged).
    pub(in crate::engine) async fn recover_corrupt_outbox(
        &mut self,
        peer: &AccountId,
        index: u64,
    ) -> Result<CorruptOutboxRecovery, String> {
        #[derive(Default)]
        struct RecoverCorruptMeta {
            conv_gen: u64,
            expected_digest: Vec<u8>,
            was_sealed: bool,
            was_dispatched: bool,
            was_previously_announced: bool,
            was_blob_may_be_announced: bool,
            was_resend_after_delete: bool,
            outgoing_prior_place: u64,
            was_awaits_upload: bool,
            was_non_attachment: bool,
            outgoing_clock: u64,
            outgoing_att_id: Vec<u8>,
            outgoing_att_expires: Option<u64>,
            outgoing_attempt_id: Vec<u8>,
        }
        let RecoverCorruptMeta {
            conv_gen,
            expected_digest,
            was_sealed,
            was_dispatched,
            was_previously_announced,
            was_blob_may_be_announced,
            was_resend_after_delete,
            outgoing_prior_place,
            was_awaits_upload,
            was_non_attachment,
            outgoing_clock,
            outgoing_att_id,
            outgoing_att_expires,
            outgoing_attempt_id,
        } = self
            .contact(peer)
            .and_then(|c| {
                let conv_gen = c.state.conversation_gen;
                c.state
                    .outbox
                    .iter()
                    .find(|o| o.history_index == index)
                    .map(|o| RecoverCorruptMeta {
                        conv_gen,
                        expected_digest: o.content_digest.clone(),
                        was_sealed: o.sealed,
                        was_dispatched: o.dispatched,
                        was_previously_announced: o.previously_announced,
                        was_blob_may_be_announced: o.protects_completed_blob(),
                        was_resend_after_delete: o.resend_after_delete,
                        outgoing_prior_place: o.prior_place,
                        was_awaits_upload: o.awaits_upload,
                        was_non_attachment: o.non_attachment,
                        outgoing_clock: o.clock,
                        outgoing_att_id: o.attachment_id.clone(),
                        outgoing_att_expires: o.attachment_expires,
                        outgoing_attempt_id: o.upload_attempt_id.clone(),
                    })
            })
            .unwrap_or_default();
        let server_now = self.client.clock().now();
        let entry = match self.vault.entry(peer, index).await {
            Ok(entry) => entry.map(crate::vault::ZeroizingHistoryEntry::new),
            Err(crate::vault::Error::Corrupt(_)) => None,
            Err(e) => return Err(describe(&e)),
        };
        let verified_bytes = if was_dispatched {
            None
        } else {
            let content = match entry.as_ref().and_then(|g| g.as_ref()) {
                Some(entry) => match self.vault.content(peer, index, entry).await {
                    Ok(content) => content.map(crate::vault::ZeroizingKind::new),
                    Err(crate::vault::Error::Corrupt(_)) => None,
                    Err(e) => return Err(describe(&e)),
                },
                None => None,
            };
            match (entry.as_ref(), &content) {
                (Some(_), Some(kind_guard)) => {
                    if let Some(kind) = kind_guard.as_ref() {
                        let bytes = zeroize::Zeroizing::new(kind.to_bytes());
                        let digest_ok = expected_digest.len() == 32
                            && crate::vault::content_kind_digest(&bytes) == expected_digest;
                        digest_ok.then_some(bytes)
                    } else {
                        None
                    }
                }
                _ => None,
            }
        };
        match verified_bytes {
            Some(mut bytes) => {
                let mut zeroizing_bytes =
                    zeroize::Zeroizing::new(Vec::with_capacity(bytes.len().saturating_add(16)));
                zeroizing_bytes.extend_from_slice(&bytes);
                let rebuilt = OutgoingRecord::unsealed(std::mem::take(&mut *bytes));
                self.with_contact_tx(peer, async |inner| {
                    let contact = inner
                        .contact(peer)
                        .ok_or_else(|| "no such chat".to_string())?;
                    if let Some(outgoing) = contact
                        .state
                        .outbox
                        .iter_mut()
                        .find(|o| o.history_index == index)
                    {
                        outgoing.sealed = false;
                        outgoing.clock = 0;
                        outgoing.dispatched = false;
                    }
                    inner
                        .save_with(&[], &[(*peer, index, Some(rebuilt))])
                        .await
                        .map_err(|e| describe(&e))
                })
                .await?;
                Ok(CorruptOutboxRecovery::Rebuilt(zeroizing_bytes))
            }
            None => {
                let expected_att_id = (!was_awaits_upload && !was_non_attachment)
                    .then(|| <[u8; 16]>::try_from(outgoing_att_id.as_slice()).ok())
                    .flatten();
                let entry_matches = match entry.as_ref().and_then(|g| g.as_ref()) {
                    Some(entry) => self
                        .entry_matches_outbox_item(
                            peer,
                            index,
                            entry,
                            &outgoing_att_id,
                            was_awaits_upload,
                            was_non_attachment,
                            &expected_digest,
                            true,
                        )
                        .await
                        .map_err(|e| describe(&e))?,
                    None => false,
                };
                let unconfirmed_digest_reject = !was_dispatched
                    && !was_awaits_upload
                    && expected_att_id.is_none()
                    && entry.as_ref().and_then(|g| g.as_ref()).is_some_and(|e| {
                        matches!(
                            e.content.as_ref().and_then(|c| c.kind.as_ref()),
                            Some(Kind::Attachment(ptr)) if !ptr.id.is_empty()
                        )
                    });
                let mut new_awaiting = None;
                let history = match entry {
                    Some(mut entry_guard) if entry_matches => {
                        let mut entry = entry_guard.take().unwrap();
                        if was_dispatched {
                            let was_pending = entry.delivery() == Delivery::Pending;
                            if was_previously_announced && was_pending {
                                entry.set_delivery(Delivery::Sent);
                            }
                            if was_previously_announced
                                && entry.place == 0
                                && outgoing_prior_place > 0
                            {
                                entry.place = outgoing_prior_place;
                            }
                            if !was_resend_after_delete && outgoing_clock > 0 {
                                if entry.place == 0 {
                                    entry.place = outgoing_clock;
                                }
                                let content = entry.content.get_or_insert_default();
                                if content.clock == 0 {
                                    content.clock = outgoing_clock;
                                }
                                if was_pending {
                                    let attachment =
                                        matches!(content.kind, Some(Kind::Attachment(_)));
                                    let entry_place =
                                        if entry.place > 0 && entry.place != outgoing_clock {
                                            entry.place
                                        } else {
                                            0
                                        };
                                    new_awaiting = Some(Awaiting {
                                        place: outgoing_clock,
                                        history_index: index,
                                        read: false,
                                        attachment,
                                        content_digest: expected_digest.clone(),
                                        entry_place,
                                        cancelled_by_sender: false,
                                        delivery_unconfirmed: !was_previously_announced
                                            && entry.delivery() == Delivery::Pending,
                                    });
                                }
                            } else if was_resend_after_delete
                                && !was_previously_announced
                                && !matches!(
                                    entry.delivery(),
                                    Delivery::Sent | Delivery::Read | Delivery::Downloaded
                                )
                            {
                                entry.set_delivery(Delivery::Failed);
                            }
                        } else if was_previously_announced {
                            if entry.delivery() == Delivery::Pending {
                                entry.set_delivery(Delivery::Sent);
                            }
                            if entry.place == 0 && outgoing_prior_place > 0 {
                                entry.place = outgoing_prior_place;
                            }
                        } else {
                            entry.set_delivery(entry.delivery().after(Step::Refused));
                        }
                        vec![(index, entry)]
                    }
                    Some(entry_guard)
                        if !was_dispatched
                            && !was_non_attachment
                            && entry_guard.as_ref().is_some_and(|e| {
                                e.outgoing
                                    && (e.gone
                                        || !matches!(
                                            e.delivery(),
                                            Delivery::Sent | Delivery::Read | Delivery::Downloaded
                                        ))
                            })
                            && unconfirmed_digest_reject =>
                    {
                        let mut tombstone = HistoryEntry {
                            outgoing: true,
                            at: now(),
                            content: None,
                            ..HistoryEntry::default()
                        };
                        tombstone.set_delivery(Delivery::Failed);
                        vec![(index, tombstone)]
                    }
                    Some(_) => vec![],
                    None if !was_dispatched => {
                        // R9-8: Preserve authenticated `Delivery::Sent` + `outgoing_prior_place`
                        // when fabricating a missing-history tombstone for a `previously_announced`
                        // resend instead of downgrading it to `Delivery::Failed` at place 0.
                        let restored_place = if was_previously_announced {
                            outgoing_prior_place
                        } else {
                            0
                        };
                        let content = if was_awaits_upload {
                            Some(Content {
                                clock: restored_place,
                                kind: Some(Kind::Attachment(crate::content::AttachmentPointer {
                                    id: Vec::new(),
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
                            })
                        } else {
                            expected_att_id.map(|id| Content {
                                clock: restored_place,
                                kind: Some(Kind::Attachment(crate::content::AttachmentPointer {
                                    id: id.to_vec(),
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
                            })
                        };
                        let mut tombstone = HistoryEntry {
                            outgoing: true,
                            at: now(),
                            place: restored_place,
                            synthetic_attachment_placeholder: content.is_some(),
                            content,
                            ..HistoryEntry::default()
                        };
                        tombstone.set_delivery(if was_previously_announced {
                            Delivery::Sent
                        } else {
                            Delivery::Failed
                        });
                        vec![(index, tombstone)]
                    }
                    None => vec![],
                };
                let entry_stayed_delivered = !was_dispatched
                    && history.iter().any(|(_, e)| {
                        !e.gone
                            && matches!(
                                e.delivery(),
                                Delivery::Sent | Delivery::Read | Delivery::Downloaded
                            )
                    });
                let mut recovered_key: Option<([u8; 16], zeroize::Zeroizing<Vec<u8>>, u64)> = None;
                if !was_dispatched
                    && !entry_stayed_delivered
                    && !unconfirmed_digest_reject
                    && !was_awaits_upload
                    && !was_non_attachment
                {
                    for (_, e) in &history {
                        if !e.gone
                            && let Some(Kind::Attachment(ptr)) =
                                e.content.as_ref().and_then(|c| c.kind.as_ref())
                            && let Ok(rid) = <[u8; 16]>::try_from(ptr.id.as_slice())
                            && expected_att_id.is_none_or(|want| want == rid)
                            && ptr.key.len() == session::attachment::KEY_LENGTH
                        {
                            recovered_key =
                                Some((rid, zeroize::Zeroizing::new(ptr.key.clone()), ptr.expires));
                            break;
                        }
                    }
                    if recovered_key.is_none()
                        && !was_sealed
                        && let Some(att_id) = expected_att_id
                    {
                        match self.vault.outgoing(peer, index).await {
                            Ok(rec) => {
                                let kind = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                                if let Some(Kind::Attachment(ptr)) =
                                    kind.as_ref().and_then(|k| k.as_ref())
                                    && ptr.id.as_slice() == att_id.as_slice()
                                    && ptr.key.len() == session::attachment::KEY_LENGTH
                                {
                                    recovered_key = Some((
                                        att_id,
                                        zeroize::Zeroizing::new(ptr.key.clone()),
                                        ptr.expires,
                                    ));
                                }
                            }
                            Err(crate::vault::Error::Corrupt(_)) => {}
                            Err(e) => return Err(describe(&e)),
                        }
                    }
                }
                let mut dropped_attempt_id: Option<[u8; 16]> = None;
                let mut dropped_pending: Option<crate::vault::PendingUpload> = None;
                if !was_dispatched
                    && !entry_stayed_delivered
                    && !unconfirmed_digest_reject
                    && !was_non_attachment
                {
                    let aid_opt = <[u8; 16]>::try_from(outgoing_attempt_id.as_slice())
                        .ok()
                        .or_else(|| {
                            let rid =
                                expected_att_id.or(recovered_key.as_ref().map(|(r, _, _)| *r))?;
                            self.vault
                                .tracked_upload_checkpoints(Some(peer))
                                .into_iter()
                                .find(|cp| {
                                    cp.relay_id.as_slice() == rid.as_slice()
                                        && cp.conversation_gen == conv_gen
                                        && cp.history_index == index
                                })
                                .and_then(|cp| <[u8; 16]>::try_from(cp.attempt_id.as_slice()).ok())
                        });
                    if let Some(aid) = aid_opt {
                        match self.vault.upload(peer, &aid).await {
                            Ok(Some(pending)) => {
                                dropped_attempt_id = Some(aid);
                                dropped_pending = Some(pending);
                            }
                            Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {
                                dropped_attempt_id = Some(aid);
                            }
                            Err(e) => return Err(describe(&e)),
                        }
                    }
                }
                self.with_contact_tx(peer, async |inner| {
                    let contact = inner
                        .contact(peer)
                        .ok_or_else(|| "no such chat".to_string())?;
                    if let Some(pos) = contact
                        .state
                        .outbox
                        .iter()
                        .position(|o| o.history_index == index)
                    {
                        contact.state.outbox.remove(pos);
                    }
                    let has_remaining_outbox_at_index = contact
                        .state
                        .outbox
                        .iter()
                        .any(|o| o.history_index == index);
                    if !history.is_empty() {
                        contact.state.history_len =
                            contact.state.history_len.max(index.saturating_add(1));
                    }
                    if let Some(awaiting) = new_awaiting.clone() {
                        contact.state.awaiting.push(awaiting);
                        keep_last(&mut contact.state.awaiting);
                    }
                    let rid_opt = expected_att_id
                        .or_else(|| {
                            dropped_pending
                                .as_ref()
                                .and_then(|p| <[u8; 16]>::try_from(p.relay_id.as_slice()).ok())
                        })
                        .or_else(|| recovered_key.as_ref().map(|(r, _, _)| *r));
                    let already_deleted =
                        rid_opt.is_some_and(|rid| contact.is_attachment_deleted(&rid));
                    let saved_pending_deletes = inner.state.pending_attachment_deletes.clone();
                    if !was_dispatched
                        && (!was_blob_may_be_announced || dropped_pending.is_some())
                        && !entry_stayed_delivered
                        && !unconfirmed_digest_reject
                        && !was_awaits_upload
                        && !was_non_attachment
                        && !already_deleted
                        && let Some(rid) = rid_opt
                    {
                        let key = dropped_pending
                            .as_ref()
                            .filter(|p| p.key.len() == session::attachment::KEY_LENGTH)
                            .map(|p| p.key.clone())
                            .or_else(|| recovered_key.as_ref().map(|(_, k, _)| k.to_vec()))
                            .unwrap_or_default();
                        let upload_token = dropped_pending
                            .as_ref()
                            .filter(|p| p.phase == UPLOAD_PHASE_UPLOADING)
                            .map(|p| p.token.clone())
                            .unwrap_or_default();
                        let expires = outgoing_att_expires.unwrap_or_else(|| {
                            dropped_pending.as_ref().map_or_else(
                                || recovered_key.as_ref().map_or(0, |(_, _, e)| *e),
                                |p| p.expires,
                            )
                        });
                        let prune_now = inner.trusted_server_now_for_prune();
                        if !(expires > 0 && expires <= server_now)
                            && (key.len() == session::attachment::KEY_LENGTH
                                || !upload_token.is_empty())
                            && !enqueue_pending_delete(
                                &mut inner.state.pending_attachment_deletes,
                                PendingAttachmentDelete {
                                    id: rid.to_vec(),
                                    key,
                                    peer: peer.as_bytes().to_vec(),
                                    conversation_gen: conv_gen,
                                    history_index: Some(index),
                                    upload_token,
                                    only_if_incomplete: was_blob_may_be_announced,
                                    expires,
                                },
                                prune_now,
                                HARD_MAX_PENDING_ATTACHMENT_DELETES,
                            )
                        {
                            inner.state.pending_attachment_deletes = saved_pending_deletes;
                            return Err(
                                "too many pending attachment deletions; reconnect to sync and retry."
                                    .into(),
                            );
                        }
                    }
                    let outbox_deletes: Vec<(AccountId, u64, Option<OutgoingRecord>)> =
                        if has_remaining_outbox_at_index {
                            Vec::new()
                        } else {
                            vec![(*peer, index, None)]
                        };
                    let upload_mut = match dropped_attempt_id {
                        Some(aid) => UploadMutation::Delete {
                            peer: *peer,
                            attempt_id: aid,
                        },
                        None => UploadMutation::None,
                    };
                    if let Err(e) = inner
                        .commit_upload_tx(upload_mut, &records(peer, &history), &outbox_deletes)
                        .await
                    {
                        inner.state.pending_attachment_deletes = saved_pending_deletes;
                        return Err(describe(&e));
                    }
                    Ok(())
                })
                .await?;
                Ok(CorruptOutboxRecovery::Dropped {
                    history,
                    was_dispatched,
                    unconfirmed_digest_reject,
                    dropped_attempt_id,
                })
            }
        }
    }

    /// Fail every unsealed outbox message waiting to `peer` (when rekey permanently fails with
    /// `NotFound` / `InvalidKeys`), staging durable unconditional `PendingAttachmentDelete` rows
    /// for any started attachment uploads in the same vault transaction.
    pub(in crate::engine) async fn fail_waiting(
        &mut self,
        peer: &AccountId,
        reason: String,
    ) -> Result<FailWaitingOutcome, String> {
        let server_now = self.client.clock().now();
        let (conv_gen, waiting_items, surviving_sealed, sealed_indices) = {
            let contact = self.contact(peer).ok_or("no such chat")?;
            let items: Vec<Outgoing> = contact
                .state
                .outbox
                .iter()
                .filter(|o| !o.sealed)
                .cloned()
                .collect();
            let sealed_rows: Vec<Outgoing> = contact
                .state
                .outbox
                .iter()
                .filter(|o| o.sealed)
                .cloned()
                .collect();
            let sealed: HashSet<u64> = sealed_rows.iter().map(|o| o.history_index).collect();
            (contact.state.conversation_gen, items, sealed_rows, sealed)
        };
        let mut persisted_entries: BTreeMap<u64, HistoryEntry> = BTreeMap::new();
        let mut released_indices: Vec<u64> = Vec::new();
        let mut aborted_attempts: Vec<[u8; 16]> = Vec::new();
        let mut cleared_relay_ids: Vec<[u8; 16]> = Vec::new();
        let mut deletes_to_stage: Vec<PendingAttachmentDelete> = Vec::new();

        for item in &waiting_items {
            let idx = item.history_index;
            released_indices.push(idx);
            let mut entry_opt = match self.vault.entry(peer, idx).await {
                Ok(entry) => entry.map(crate::vault::ZeroizingHistoryEntry::new),
                Err(crate::vault::Error::Corrupt(_)) => None,
                Err(e) => return Err(describe(&e)),
            };
            let mut entry_matches = match entry_opt.as_ref().and_then(|g| g.as_ref()) {
                Some(entry) => self
                    .entry_matches_outbox_item(
                        peer,
                        idx,
                        entry,
                        &item.attachment_id,
                        item.awaits_upload,
                        item.non_attachment,
                        &item.content_digest,
                        true,
                    )
                    .await
                    .map_err(|e| describe(&e))?,
                None => false,
            };
            if !entry_matches && let Some(entry) = entry_opt.as_mut().and_then(|g| g.as_mut()) {
                entry_matches = self
                    .try_heal_damaged_pending_attachment_key(
                        peer,
                        idx,
                        false,
                        item.awaits_upload,
                        item.non_attachment,
                        &item.attachment_id,
                        &item.content_digest,
                        entry,
                    )
                    .await
                    .map_err(|e| describe(&e))?;
            }
            let mut stayed_delivered = item.previously_announced;
            let mut entry_ptr: Option<([u8; 16], zeroize::Zeroizing<Vec<u8>>, u64)> = None;
            if entry_matches && let Some(mut entry) = entry_opt.as_mut().and_then(|g| g.take()) {
                if item.previously_announced {
                    if entry.delivery() == Delivery::Pending {
                        entry.set_delivery(Delivery::Sent);
                    }
                    if entry.place == 0 && item.prior_place > 0 {
                        entry.place = item.prior_place;
                    }
                } else {
                    entry.set_delivery(entry.delivery().after(Step::Refused));
                }
                self.heal_missing_attachment_key_from_outgoing(
                    peer,
                    idx,
                    false,
                    item.awaits_upload,
                    &item.attachment_id,
                    &item.content_digest,
                    &mut entry,
                )
                .await
                .map_err(|e| describe(&e))?;
                stayed_delivered |= !entry.gone
                    && matches!(
                        entry.delivery(),
                        Delivery::Sent | Delivery::Read | Delivery::Downloaded
                    );
                if !stayed_delivered
                    && !entry.gone
                    && let Some(Kind::Attachment(ptr)) =
                        entry.content.as_ref().and_then(|c| c.kind.as_ref())
                    && let Ok(rid) = <[u8; 16]>::try_from(ptr.id.as_slice())
                {
                    entry_ptr = Some((rid, zeroize::Zeroizing::new(ptr.key.clone()), ptr.expires));
                }
                persisted_entries.insert(idx, entry);
            } else if entry_opt.is_none() && !sealed_indices.contains(&idx) {
                let tombstone = self
                    .build_failed_tombstone_entry(
                        peer,
                        idx,
                        false,
                        item.awaits_upload,
                        item.non_attachment,
                        &item.attachment_id,
                        &item.content_digest,
                        item.previously_announced,
                        item.prior_place,
                    )
                    .await
                    .map_err(|e| describe(&e))?;
                if let Some(Kind::Attachment(ptr)) =
                    tombstone.content.as_ref().and_then(|c| c.kind.as_ref())
                    && let Ok(rid) = <[u8; 16]>::try_from(ptr.id.as_slice())
                {
                    entry_ptr = Some((rid, zeroize::Zeroizing::new(ptr.key.clone()), ptr.expires));
                }
                persisted_entries.insert(idx, tombstone);
            }

            if !item.non_attachment && !stayed_delivered {
                let protect_blob = item.protects_completed_blob();
                let rid_opt = (!item.awaits_upload)
                    .then(|| <[u8; 16]>::try_from(item.attachment_id.as_slice()).ok())
                    .flatten()
                    .or_else(|| entry_ptr.as_ref().map(|(r, _, _)| *r));
                let aid_opt = <[u8; 16]>::try_from(item.upload_attempt_id.as_slice())
                    .ok()
                    .or_else(|| {
                        let rid = rid_opt?;
                        self.vault
                            .tracked_upload_checkpoints(Some(peer))
                            .into_iter()
                            .find(|cp| {
                                cp.relay_id.as_slice() == rid.as_slice()
                                    && cp.conversation_gen == conv_gen
                                    && cp.history_index == idx
                            })
                            .and_then(|cp| <[u8; 16]>::try_from(cp.attempt_id.as_slice()).ok())
                    });
                let pending_lookup: Result<Option<crate::vault::PendingUpload>, ()> =
                    if let Some(aid) = aid_opt {
                        match self.vault.upload(peer, &aid).await {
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
                // DR2-P1-3: Authorize destructive upload/relay cleanup strictly against surviving
                // sealed rows, pending upload ownership, tracked checkpoints, and live history.
                let auth = self
                    .authorize_outbox_upload_cleanup(
                        peer,
                        conv_gen,
                        item,
                        &surviving_sealed,
                        aid_opt,
                        rid_opt,
                        pending_ref,
                    )
                    .await?;
                if let Some(aid) = auth.attempt_id
                    && !aborted_attempts.contains(&aid)
                {
                    aborted_attempts.push(aid);
                }
                let pending_opt = if auth.attempt_id.is_some() {
                    pending_lookup.ok().flatten()
                } else {
                    None
                };
                if !item.awaits_upload
                    && auth.allow_relay_cleanup
                    && (!protect_blob || pending_opt.is_some())
                    && let Some(rid) = rid_opt.or_else(|| {
                        pending_opt
                            .as_ref()
                            .and_then(|p| <[u8; 16]>::try_from(p.relay_id.as_slice()).ok())
                    })
                {
                    if !protect_blob && !cleared_relay_ids.contains(&rid) {
                        cleared_relay_ids.push(rid);
                    }
                    let mut key = zeroize::Zeroizing::new(
                        pending_opt
                            .as_ref()
                            .filter(|p| p.key.len() == session::attachment::KEY_LENGTH)
                            .map(|p| p.key.clone())
                            .or_else(|| {
                                entry_ptr
                                    .as_ref()
                                    .filter(|(_, k, _)| k.len() == session::attachment::KEY_LENGTH)
                                    .map(|(_, k, _)| k.to_vec())
                            })
                            .unwrap_or_default(),
                    );
                    let mut upload_token = zeroize::Zeroizing::new(
                        pending_opt
                            .as_ref()
                            .filter(|p| p.phase == UPLOAD_PHASE_UPLOADING)
                            .map(|p| p.token.clone())
                            .unwrap_or_default(),
                    );
                    let expires = item.attachment_expires.unwrap_or_else(|| {
                        pending_opt.as_ref().map_or_else(
                            || entry_ptr.as_ref().map_or(0, |(_, _, e)| *e),
                            |p| p.expires,
                        )
                    });
                    if !(expires > 0 && expires <= server_now)
                        && (key.len() == session::attachment::KEY_LENGTH
                            || !upload_token.is_empty())
                    {
                        deletes_to_stage.push(PendingAttachmentDelete {
                            id: rid.to_vec(),
                            key: std::mem::take(&mut *key),
                            peer: peer.as_bytes().to_vec(),
                            conversation_gen: conv_gen,
                            history_index: Some(idx),
                            upload_token: std::mem::take(&mut *upload_token),
                            only_if_incomplete: protect_blob,
                            expires,
                        });
                    }
                }
            }
        }

        let persisted_vec: Vec<(u64, HistoryEntry)> = persisted_entries.into_iter().collect();
        let staged_deletes = self
            .with_contact_tx(peer, async |inner| {
                let contact = inner
                    .contact(peer)
                    .ok_or_else(|| "no such chat".to_string())?;
                contact.state.outbox.retain(|outgoing| outgoing.sealed);
                if let Some(max_idx) = persisted_vec.iter().map(|(idx, _)| *idx).max() {
                    contact.state.history_len =
                        contact.state.history_len.max(max_idx.saturating_add(1));
                }
                let deleted_ids: HashSet<[u8; 16]> = contact
                    .state
                    .deleted_attachments
                    .iter()
                    .filter_map(|d| <[u8; 16]>::try_from(d.id.as_slice()).ok())
                    .collect();
                let saved_deletes = inner.state.pending_attachment_deletes.clone();
                let mut did_stage = false;
                let prune_now = inner.trusted_server_now_for_prune();
                for del in deletes_to_stage {
                    if let Ok(rid) = <[u8; 16]>::try_from(del.id.as_slice())
                        && deleted_ids.contains(&rid)
                    {
                        continue;
                    }
                    if !enqueue_pending_delete(
                        &mut inner.state.pending_attachment_deletes,
                        del,
                        prune_now,
                        HARD_MAX_PENDING_ATTACHMENT_DELETES,
                    ) {
                        inner.state.pending_attachment_deletes = saved_deletes;
                        return Err(
                            "too many pending attachment deletions; reconnect to sync and retry."
                                .into(),
                        );
                    }
                    did_stage = true;
                }
                let gone: Vec<_> = released_indices
                    .iter()
                    .copied()
                    .filter(|idx| !sealed_indices.contains(idx))
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .map(|index| (*peer, index, None))
                    .collect();
                if let Err(e) = inner.save_with(&records(peer, &persisted_vec), &gone).await {
                    inner.state.pending_attachment_deletes = saved_deletes;
                    return Err(describe(&e));
                }
                Ok(did_stage)
            })
            .await?;

        Ok(FailWaitingOutcome {
            reason,
            released_indices,
            aborted_attempts,
            cleared_relay_ids,
            staged_deletes,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::engine) async fn entry_matches_outbox_item(
        &self,
        peer: &AccountId,
        index: u64,
        entry: &HistoryEntry,
        raw_att_id: &[u8],
        awaits_upload: bool,
        non_attachment: bool,
        expected_digest: &[u8],
        verify_non_attachment_digest: bool,
    ) -> crate::vault::Result<bool> {
        if !entry_matches_expected_attachment_id(
            entry,
            raw_att_id,
            awaits_upload,
            non_attachment,
            expected_digest,
            verify_non_attachment_digest,
        ) {
            return Ok(false);
        }
        // R46-P2-7 + R46-P3-5: Verify file-backed non-attachment digests on EVERY settlement path
        // (wrapping the temporary `Kind` in `ZeroizingKind`), preserving unrelated readable rows
        // untouched while still allowing broken/missing files to fail when
        // `!verify_non_attachment_digest`.
        if entry.file > 0 && raw_att_id.len() != 16 && !awaits_upload && expected_digest.len() == 32
        {
            return match self.vault.content(peer, index, entry).await {
                Ok(Some(kind)) => {
                    let kind = crate::vault::ZeroizingKind::new(kind);
                    Ok(kind.as_ref().is_some_and(|k| {
                        crate::vault::content_kind_digest_of(k) == expected_digest
                    }))
                }
                Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {
                    Ok(!verify_non_attachment_digest)
                }
                Err(e) => Err(e),
            };
        }
        Ok(true)
    }
}

/// Whether `entry`'s content matches the outbox item metadata (`R39-P2-2`, `R40-P2-5`, `R41-P2-5`,
/// `R45-P2-1`, `R45-P2-2`, `R46-P2-4`, `R46-P2-7`), requiring `entry.outgoing == true`, validating
/// placeholder digests for `awaits_upload`, rejecting empty-ID placeholders for `!awaits_upload`,
/// and requiring saved `expected_digest` match before mutating any readable non-attachment row.
pub(super) fn entry_matches_expected_attachment_id(
    entry: &HistoryEntry,
    raw_att_id: &[u8],
    awaits_upload: bool,
    non_attachment: bool,
    expected_digest: &[u8],
    strict_attachment_digest: bool,
) -> bool {
    if !entry.outgoing {
        return false;
    }
    if awaits_upload {
        return matches!(
            entry.content.as_ref().and_then(|c| c.kind.as_ref()),
            Some(kind @ Kind::Attachment(ptr))
                if (ptr.id.is_empty()
                    && (expected_digest.len() != 32
                        || crate::vault::content_kind_digest_of(kind) == expected_digest))
                    || (raw_att_id.len() == 16
                        && ptr.id.as_slice() == raw_att_id
                        && (!strict_attachment_digest
                            || expected_digest.len() != 32
                            || crate::vault::content_kind_digest_of(kind) == expected_digest))
        );
    }
    if non_attachment {
        if matches!(
            entry.content.as_ref().and_then(|c| c.kind.as_ref()),
            Some(Kind::Attachment(_))
        ) {
            return false;
        }
        if entry.file == 0 && expected_digest.len() == 32 {
            return entry
                .content
                .as_ref()
                .and_then(|c| c.kind.as_ref())
                .is_some_and(|kind| crate::vault::content_kind_digest_of(kind) == expected_digest);
        }
        return true;
    }
    if raw_att_id.len() != 16 {
        if let Some(kind @ Kind::Attachment(ptr)) =
            entry.content.as_ref().and_then(|c| c.kind.as_ref())
        {
            return !ptr.id.is_empty()
                && expected_digest.len() == 32
                && crate::vault::content_kind_digest_of(kind) == expected_digest;
        }
        if entry.file == 0
            && expected_digest.len() == 32
            && let Some(kind) = entry.content.as_ref().and_then(|c| c.kind.as_ref())
        {
            return crate::vault::content_kind_digest_of(kind) == expected_digest;
        }
        return true;
    }
    matches!(
        entry.content.as_ref().and_then(|c| c.kind.as_ref()),
        Some(kind @ Kind::Attachment(ptr))
            if ptr.id.as_slice() == raw_att_id
                && (!strict_attachment_digest
                    || expected_digest.len() != 32
                    || crate::vault::content_kind_digest_of(kind) == expected_digest)
    )
}
