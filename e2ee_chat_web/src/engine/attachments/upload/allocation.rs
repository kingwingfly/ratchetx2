use super::*;
use crate::engine::attachments::machine::{
    HARD_MAX_PENDING_ATTACHMENT_DELETES, enqueue_pending_delete,
};
use crate::engine::{Engine, Inner, VaultStore};
use crate::util::describe;
use crate::vault::PendingAttachmentDelete;
use pq_identity::AccountId;
use session::attachment::Upload;

impl<V: VaultStore> Engine<V> {
    /// Count every live relay allocation that could require a durable `PendingAttachmentDelete`
    /// slot (active non-expired deletes, tracked `UPLOAD_PHASE_UPLOADING` checkpoints, undispatched
    /// fresh attachment outbox rows, plus in-flight and staged allocations), warm the cold
    /// `history_attachment_ids` index BEFORE calling `StartUpload` (`R7-9`), and atomically
    /// reserve one [`AllocationSlotGuard`] (`R7-10`).
    pub(super) async fn prepare_upload_allocation(
        &self,
        inner: &mut Inner<V>,
        already_staged: bool,
    ) -> Result<crate::engine::runtime::AllocationSlotGuard, UploadPrepError> {
        let prune_now = inner.trusted_server_now_for_prune();
        // R8-11 + Round 5c-2 Fix 3: Count EVERY active row in `pending_attachment_deletes` (only
        // discounting expired rows when we have a recent trusted server-time observation matching
        // `enqueue_pending_delete`'s pruning condition).
        let mut active_delete_rows = 0usize;
        let mut covered_delete_keys: std::collections::HashSet<(Vec<u8>, u64, u64, [u8; 16])> =
            std::collections::HashSet::new();
        for d in &inner.state.pending_attachment_deletes {
            if prune_now > 0 && d.expires > 0 && d.expires <= prune_now {
                continue;
            }
            active_delete_rows = active_delete_rows.saturating_add(1);
            if let (Some(idx), Ok(rid)) = (d.history_index, <[u8; 16]>::try_from(d.id.as_slice()))
                && !d.peer.is_empty()
            {
                covered_delete_keys.insert((d.peer.clone(), d.conversation_gen, idx, rid));
            }
        }
        // Deduplicate live uploading checkpoints against their own undispatched outbox row by
        // `(peer, conversation_gen, history_index, relay_id)` without collapsing distinct rows.
        let mut reserved_uploads: std::collections::HashSet<(Vec<u8>, u64, u64, [u8; 16])> =
            std::collections::HashSet::new();
        let mut extra_count = 0usize;
        for cp in inner.vault.tracked_upload_checkpoints(None) {
            if cp.is_uploading() {
                if let Ok(rid) = <[u8; 16]>::try_from(cp.relay_id.as_slice()) {
                    let key = (cp.peer.clone(), cp.conversation_gen, cp.history_index, rid);
                    if !covered_delete_keys.contains(&key) {
                        reserved_uploads.insert(key);
                    }
                } else {
                    extra_count = extra_count.saturating_add(1);
                }
            }
        }
        for c in &inner.contacts {
            for o in &c.state.outbox {
                if !o.awaits_upload
                    && !o.non_attachment
                    && !o.dispatched
                    && !o.protects_completed_blob()
                    && let Ok(rid) = <[u8; 16]>::try_from(o.attachment_id.as_slice())
                {
                    let key = (
                        c.peer.as_bytes().to_vec(),
                        c.state.conversation_gen,
                        o.history_index,
                        rid,
                    );
                    if !covered_delete_keys.contains(&key) {
                        reserved_uploads.insert(key);
                    }
                }
            }
        }
        let reserved_total = active_delete_rows
            .saturating_add(reserved_uploads.len())
            .saturating_add(extra_count)
            .saturating_add(self.uploads.in_flight_allocations())
            .saturating_add(self.uploads.staged_allocations_len());
        if !already_staged
            && reserved_total >= crate::engine::attachments::machine::MAX_PENDING_ATTACHMENT_DELETES
        {
            return Err(UploadPrepError::DeleteQueueFull);
        }
        inner
            .ensure_history_attachment_ids_index()
            .await
            .map_err(|e| UploadPrepError::Storage(describe(&e)))?;
        Ok(self.uploads.reserve_allocation_slot())
    }

    /// Take any in-memory staged relay allocation for `attempt_id` (`R7-9`, `R8-13`) and enqueue
    /// its peerless `PendingAttachmentDelete` into `inner.state.pending_attachment_deletes` unless
    /// it collides or is already expired. Returns `Ok((enqueued, taken_for_rollback))`; on queue
    /// saturation, re-inserts the staged allocation (only if `self.is_live(vgen)`) and returns Err.
    pub(in crate::engine) async fn stage_delete_for_staged_allocation(
        &self,
        vgen: u64,
        inner: &mut Inner<impl VaultStore>,
        peer: AccountId,
        attempt_id: &[u8; 16],
    ) -> Result<(bool, Option<Upload>), String> {
        let Some(staged) = self.uploads.take_staged_allocation(attempt_id) else {
            return Ok((false, None));
        };
        let collides = if self.uploads.is_delete_in_flight(staged.id()) {
            true
        } else {
            // R9-10: Propagate transient vault errors from `has_relay_upload_id_collision`
            // (preserving the staged allocation for retry) rather than collapsing `Err` to `true`
            // and silently dropping the staged relay cleanup credentials.
            match inner.has_relay_upload_id_collision(staged.id()).await {
                Ok(v) => v,
                Err(e) => {
                    if self.is_live(vgen) {
                        self.uploads
                            .put_staged_allocation(*attempt_id, peer, staged);
                    }
                    return Err(e);
                }
            }
        };
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        if !collides {
            let server_now = inner.client.clock().now();
            let prune_now = inner.trusted_server_now_for_prune();
            let staged_exp = staged.expires().unwrap_or_default();
            if !(staged_exp > 0 && staged_exp <= server_now) {
                if !enqueue_pending_delete(
                    &mut inner.state.pending_attachment_deletes,
                    PendingAttachmentDelete {
                        id: staged.id().to_vec(),
                        key: staged.key().to_vec(),
                        peer: Vec::new(),
                        conversation_gen: 0,
                        history_index: None,
                        upload_token: staged.token().to_vec(),
                        only_if_incomplete: false,
                        expires: staged_exp,
                    },
                    prune_now,
                    HARD_MAX_PENDING_ATTACHMENT_DELETES,
                ) {
                    if self.is_live(vgen) {
                        self.uploads
                            .put_staged_allocation(*attempt_id, peer, staged);
                    }
                    return Err(
                        "too many pending attachment deletions; reconnect to sync and retry."
                            .into(),
                    );
                }
                return Ok((true, Some(staged)));
            }
        }
        Ok((false, Some(staged)))
    }
}
