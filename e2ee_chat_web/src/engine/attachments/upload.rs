//! Single-source-of-truth attachment upload lifecycle keyed by immutable client `attempt_id`.
//!
//! Every durable state transition delegates to [`super::machine::transition_attempt`] and commits
//! atomically inside a single `Vault::commit_upload_tx` transaction, holding zero `Engine::inner`
//! locks across any network RPC (Invariant A) and running `drain_pending_deletes` strictly outside
//! `peer_flush_lock` and `Engine::inner` (Invariant B).

use super::machine::{
    AttemptEffect, AttemptEvent, AttemptState, HARD_MAX_PENDING_ATTACHMENT_DELETES, OutboxLink,
    enqueue_pending_delete, transition_attempt,
};
use super::{
    ChunkSource, VerifiedResume, expected_chunk_len, expires_elapsed, read_chunk,
    upload_of_with_digests, verify_resume_source,
};
use crate::content::{AttachmentPointer, Content, Kind};
use crate::engine::runtime::ActiveAttemptGuard;
use crate::engine::{
    Engine, Inner, NOT_SIGNED_IN_HERE, RETRY_MAX, RETRY_MIN, STALLED, VaultStore, WAITS_SIGN_IN,
    attachment_key_hash, origin, records, same_server,
};
use crate::state::{Delivery, Step, UploadState, UploadView};
use crate::transport::{Fetch, MAX_RETRY_AFTER_MS};
use crate::util::{describe, jittered_delay_ms, monotonic_now_ms, now, sleep};
use crate::vault::{
    HistoryEntry, LoadedUpload, Outgoing, OutgoingRecord, PendingAttachmentDelete, PendingUpload,
    UPLOAD_PHASE_UPLOADING, UPLOAD_PHASE_WAITING, UploadMutation, content_kind_digest_of,
};
use futures_util::future::{Either, select};
use leptos::prelude::*;
#[cfg(target_arch = "wasm32")]
use leptos::task::spawn_local;
use pq_identity::AccountId;
use session::ErrorKind;
use session::attachment::{self, CHUNK_SIZE, Upload};
use sha2::{Digest, Sha256};
use std::rc::Rc;

/// Optional voice-message metadata carried alongside an outgoing audio upload so it persists
/// across `PendingUpload` sign-in holds and retries into the final [`AttachmentPointer`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(in crate::engine) struct VoiceNoteMeta {
    pub(in crate::engine) duration_ms: u32,
    pub(in crate::engine) waveform: Vec<u8>,
}

/// Compute the bounded jittered sleep before the next automatic chunk PUT retry against an
/// absolute remaining stall budget. Returns `None` (caller pauses the upload) when the budget is
/// exhausted or the minimum delay (including a server-mandated `Retry-After`) would reach or
/// exceed the remaining automatic retry budget.
pub(in crate::engine) fn chunk_retry_sleep_ms(
    wait_ms: u64,
    server_delay_ms: u64,
    remaining_budget_ms: u64,
) -> Option<u64> {
    let min_delay = server_delay_ms.max(RETRY_MIN as u64);
    if remaining_budget_ms == 0 || min_delay >= remaining_budget_ms {
        return None;
    }
    let base_ms = wait_ms.max(server_delay_ms);
    Some(jittered_delay_ms(base_ms, min_delay, remaining_budget_ms))
}

const RESUME_PICK_FILE: &str = "choose the file again to go on";

fn new_attempt_id() -> Result<[u8; 16], String> {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).map_err(|e| format!("random attempt ID failed: {e}"))?;
    Ok(id)
}

fn upload_view_of(
    peer: AccountId,
    pending: &PendingUpload,
    state: UploadState,
) -> Option<UploadView> {
    let attempt_id = pending.attempt_id_array()?;
    Some(UploadView {
        attempt_id,
        peer,
        conversation_gen: pending.conversation_gen,
        history_index: pending.history_index,
        waiting_sign_in: pending.is_waiting(),
        name: pending.name.clone(),
        done: (u64::from(pending.uploaded) * CHUNK_SIZE as u64).min(pending.size),
        size: pending.size,
        state,
    })
}

fn outbox_link_for(
    inner: &Inner<impl VaultStore>,
    peer: &AccountId,
    history_index: u64,
) -> OutboxLink {
    let relayed_in_flight = inner
        .in_flight_push
        .get(peer)
        .is_some_and(|f| f.history_index == history_index && f.relayed);
    if !relayed_in_flight
        && inner.contacts.iter().any(|c| {
            c.peer == *peer
                && c.state.outbox.iter().any(|o| {
                    o.history_index == history_index
                        && !o.dispatched
                        && !o.protects_completed_blob()
                })
        })
    {
        OutboxLink::Undispatched
    } else {
        OutboxLink::DispatchedOrSent
    }
}

enum UploadPrepError {
    DeleteQueueFull,
    Storage(String),
}

impl<V: VaultStore> Engine<V> {
    /// Count every live relay allocation that could require a durable `PendingAttachmentDelete`
    /// slot (active non-expired deletes, tracked `UPLOAD_PHASE_UPLOADING` checkpoints, undispatched
    /// fresh attachment outbox rows, plus in-flight and staged allocations), warm the cold
    /// `history_attachment_ids` index BEFORE calling `StartUpload` (`R7-9`), and atomically
    /// reserve one [`AllocationSlotGuard`] (`R7-10`).
    async fn prepare_upload_allocation(
        &self,
        inner: &mut Inner<V>,
        already_staged: bool,
    ) -> Result<super::super::runtime::AllocationSlotGuard, UploadPrepError> {
        let server_now = inner.client.clock().now();
        // R8-11: Count EVERY active (non-expired) row in `pending_attachment_deletes` rather than
        // collapsing by relay ID, since `enqueue_pending_delete` retains distinct rows per
        // `(id, peer, conversation_gen, history_index)` / credentials and enforces `queue.len() < limit`.
        let mut active_delete_rows = 0usize;
        let mut covered_delete_keys: std::collections::HashSet<(Vec<u8>, u64, u64, [u8; 16])> =
            std::collections::HashSet::new();
        for d in &inner.state.pending_attachment_deletes {
            if d.expires > 0 && d.expires <= server_now {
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
        if !already_staged && reserved_total >= super::machine::MAX_PENDING_ATTACHMENT_DELETES {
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
        if !collides {
            let server_now = inner.client.clock().now();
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
                    server_now,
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

    /// Whether this tab still holds the local `File` handle for `attempt_id`, so Resume does not
    /// need the user to pick the file again.
    pub fn has_file_for_attempt(&self, attempt_id: &[u8; 16]) -> bool {
        self.uploads.has_upload_file(attempt_id)
    }

    pub(in crate::engine) fn show_upload_view(
        &self,
        peer: AccountId,
        pending: &PendingUpload,
        state: UploadState,
    ) {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return;
        }
        let Some(view) = upload_view_of(peer, pending, state) else {
            return;
        };
        self.ui.uploads.update(|uploads| {
            match uploads.iter_mut().find(|u| u.attempt_id == view.attempt_id) {
                Some(existing) => *existing = view,
                None => uploads.push(view),
            }
        });
    }

    pub(in crate::engine) fn remove_upload_view(&self, attempt_id: &[u8; 16]) {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return;
        }
        self.ui.uploads.update(|uploads| {
            uploads.retain(|u| u.attempt_id != *attempt_id);
        });
    }

    /// Send `file` to `peer` through the encrypted chunked attachment pipeline, attaching optional
    /// encrypted voice-note metadata (`voice_note`, `duration_ms`, `waveform`).
    pub(in crate::engine) async fn send_attachment_with_voice(
        self: &Rc<Self>,
        peer: AccountId,
        file: ChunkSource,
        voice: Option<VoiceNoteMeta>,
    ) -> Result<(), String> {
        if let Some(ref meta) = voice
            && meta.waveform.len() > crate::content::MAX_VOICE_WAVEFORM_BYTES
        {
            return Err(format!(
                "Voice waveform exceeds maximum of {} samples.",
                crate::content::MAX_VOICE_WAVEFORM_BYTES
            ));
        }
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let (_server, conv_gen) = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_ref().ok_or("locked")?;
            let contact = inner
                .contacts
                .iter()
                .find(|c| c.peer == peer)
                .ok_or("no such chat")?;
            if contact.state.request {
                return Err("accept the request first".into());
            }
            if contact.state.provisional {
                return Err("chat is still starting; please wait.".into());
            }
            let (voice_note, duration_ms, waveform) = match voice.as_ref() {
                Some(meta) => (true, meta.duration_ms, meta.waveform.clone()),
                None => (false, 0, Vec::new()),
            };
            let preview_kind = Kind::Attachment(AttachmentPointer {
                id: Vec::new(),
                key: Vec::new(),
                size: file.size(),
                name: file.name(),
                mime: file.mime(),
                expires: 0,
                voice_note,
                duration_ms,
                waveform,
            });
            super::super::outbox::validate_inline_kind_size(
                &contact.session,
                &preview_kind,
                super::super::outbox::ATTACHMENT_PLACEHOLDER_PROMOTE_OVERHEAD,
            )?;
            (inner.server.clone(), contact.state.conversation_gen)
        };

        // On wasm32, persist a durable `UPLOAD_PHASE_WAITING` placeholder in IndexedDB BEFORE any
        // network RPC (`StartUpload` / `PushV2`), then promote and upload chunks in a detached
        // task so `Engine::drain` immediately persists later submitted messages in FIFO order.
        #[cfg(target_arch = "wasm32")]
        {
            let attempt_id = self
                .park_waiting_upload(vgen, peer, conv_gen, file, false, voice)
                .await?;
            let Some(active_guard) = self
                .uploads
                .try_begin_active(attempt_id, peer, conv_gen, None)
            else {
                return Ok(());
            };
            let engine = self.clone();
            spawn_local(async move {
                match engine
                    .promote_and_run_waiting_with_guard(
                        vgen,
                        peer,
                        attempt_id,
                        false,
                        Some(active_guard),
                    )
                    .await
                {
                    Ok(()) => {}
                    Err(e) if e == WAITS_SIGN_IN => {}
                    Err(e) if engine.is_live(vgen) => {
                        engine.ui.notify(e);
                    }
                    Err(_) => {}
                }
            });
            Ok(())
        }

        #[cfg(not(target_arch = "wasm32"))]
        {
            // Warm the vault-wide attachment-ID collision index in bounded lock-free pages before
            // entering `Engine::inner` so large vaults never hold the global lock across a full scan.
            self.warm_history_attachment_ids_index(vgen)
                .await
                .map_err(|e| describe(&e))?;
            // Reserve durable cleanup capacity and ensure the attachment-ID collision index BEFORE
            // calling `StartUpload` so a later cancel or transient read error never orphans a relay
            // allocation (`R7-9`, `R7-10`).
            let alloc_slot = {
                let mut guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    return Err("locked".into());
                }
                let inner = guard.as_mut().ok_or("locked")?;
                match self.prepare_upload_allocation(inner, false).await {
                    Ok(slot) => {
                        if !self.is_live(vgen) {
                            return Err("locked".into());
                        }
                        slot
                    }
                    Err(UploadPrepError::DeleteQueueFull) => {
                        drop(guard);
                        self.kick_pending_deletes(true).await;
                        return Err(
                            "too many pending attachment deletions; reconnect to sync and retry."
                                .into(),
                        );
                    }
                    Err(UploadPrepError::Storage(msg)) => return Err(msg),
                }
            };
            let server = _server;
            let size = file.size();
            let signs_in_here = same_server(&server, &origin());
            let mut retried_after_auth = false;
            let upload = loop {
                let auth_epoch = self.startup.origin_auth_epoch();
                let sign_out_gen = self.startup.sign_out_gen();
                let started =
                    session::start_upload_with(&Fetch::client_without_refused_hook(&server), size)
                        .await;
                if !self.is_live(vgen) {
                    return Err("locked".into());
                }
                match started {
                    Ok(upload) => {
                        if signs_in_here {
                            self.on_origin_auth_proven_async(vgen, sign_out_gen).await;
                            if !self.is_live(vgen) {
                                return Err("locked".into());
                            }
                        }
                        break upload;
                    }
                    Err(e) if e.kind() == ErrorKind::SignInRequired && signs_in_here => {
                        if !retried_after_auth && self.startup.origin_auth_epoch() != auth_epoch {
                            retried_after_auth = true;
                            continue;
                        }
                        self.park_waiting_upload(vgen, peer, conv_gen, file, true, voice)
                            .await?;
                        if self.is_live(vgen) {
                            if self.startup.origin_auth_epoch() != auth_epoch {
                                self.uploads.set_waiting_uploads_wait_sign_in(false);
                                self.uploads.reset_start_waiting_backoff();
                                self.uploads.mark_start_waiting_needed();
                                self.wake();
                            } else {
                                self.ask_sign_in();
                            }
                        }
                        return Ok(());
                    }
                    Err(e) if e.kind() == ErrorKind::SignInRequired => {
                        return Err(format!(
                            "{} could not be sent: {NOT_SIGNED_IN_HERE}",
                            file.name()
                        ));
                    }
                    Err(e) => {
                        if signs_in_here && e.is_server_refusal() {
                            self.on_origin_auth_proven_async(vgen, sign_out_gen).await;
                        }
                        return Err(describe(&e));
                    }
                }
            };

            let attempt_id = new_attempt_id()?;
            let Some(active_guard) =
                self.uploads
                    .try_begin_active(attempt_id, peer, conv_gen, Some(*upload.id()))
            else {
                return Err("upload already running".into());
            };

            // Atomically commit `PendingUpload(Uploading) + HistoryEntry + Outgoing + OutgoingRecord`.
            let commit_result: Result<PendingUpload, CommitNewUploadErr> = {
                let mut guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    Err(CommitNewUploadErr::Locked)
                } else if let Some(inner) = guard.as_mut() {
                    let relay_collides = if self.uploads.is_delete_in_flight(upload.id()) {
                        Ok(true)
                    } else {
                        inner.has_relay_upload_id_collision(upload.id()).await
                    };
                    match relay_collides {
                        Ok(true) => Err(CommitNewUploadErr::Collided(
                            "the server returned a duplicate attachment ID".into(),
                        )),
                        Err(e) => Err(CommitNewUploadErr::Unresolved(e)),
                        Ok(false) => {
                            let valid_contact = inner.contacts.iter().any(|c| {
                                c.peer == peer
                                    && c.state.conversation_gen == conv_gen
                                    && !c.state.request
                                    && !c.state.provisional
                            });
                            if !valid_contact {
                                Err(CommitNewUploadErr::ContactGone)
                            } else if expires_elapsed(
                                upload.expires().unwrap_or_default(),
                                inner.client.clock().now(),
                            ) {
                                Err(CommitNewUploadErr::Storage(
                                    "the server returned an already-expired upload".into(),
                                ))
                            } else {
                                let (voice_note, duration_ms, waveform) = match voice {
                                    Some(meta) => (true, meta.duration_ms, meta.waveform),
                                    None => (false, 0, Vec::new()),
                                };
                                let pointer = AttachmentPointer {
                                    id: upload.id().to_vec(),
                                    key: upload.key().to_vec(),
                                    size,
                                    name: file.name(),
                                    mime: file.mime(),
                                    expires: upload.expires().unwrap_or_default(),
                                    voice_note,
                                    duration_ms,
                                    waveform: waveform.clone(),
                                };
                                let mut kind =
                                    crate::vault::ZeroizingKind::new(Kind::Attachment(pointer));
                                if let Some(err) = inner.contact(&peer).and_then(|c| {
                                    kind.as_ref().and_then(|k| {
                                        super::super::outbox::validate_inline_kind_size(
                                            &c.session, k, 0,
                                        )
                                        .err()
                                    })
                                }) {
                                    drop(kind);
                                    Err(CommitNewUploadErr::Storage(err))
                                } else {
                                    let kind = kind.take().expect("kind present");
                                    let content_digest = content_kind_digest_of(&kind);
                                    let content_bytes = kind.to_bytes();
                                    let at = now();
                                    let entry = HistoryEntry {
                                        outgoing: true,
                                        at,
                                        content: Some(Content {
                                            clock: 0,
                                            kind: Some(kind),
                                            events: None,
                                            call_signal: None,
                                        }),
                                        delivery: Delivery::Pending.into(),
                                        place: 0,
                                        ..HistoryEntry::default()
                                    };
                                    let contact =
                                        inner.contact(&peer).expect("checked valid_contact");
                                    let saved_history_len = contact.state.history_len;
                                    let saved_acked_ranges = contact.state.acked_ranges.clone();
                                    let saved_last_activity = contact.state.last_activity;
                                    let saved_last_message = contact.state.last_message.clone();
                                    let saved_outbox = contact.state.outbox.clone();
                                    let next_idx = contact.next_history_index();
                                    match next_idx {
                                        Err(e) => Err(CommitNewUploadErr::Storage(e.to_string())),
                                        Ok(index) => {
                                            contact.mark_non_unread_index_acked(index);
                                            contact.state.last_activity = at;
                                            contact.record_last_message(&entry);
                                            contact.state.outbox.push(Outgoing {
                                                history_index: index,
                                                sealed: false,
                                                clock: 0,
                                                awaits_upload: false,
                                                content_digest,
                                                dispatched: false,
                                                attachment_id: upload.id().to_vec(),
                                                non_attachment: false,
                                                attachment_expires: Some(
                                                    upload.expires().unwrap_or_default(),
                                                ),
                                                upload_attempt_id: attempt_id.to_vec(),
                                                previously_announced: false,
                                                resend_after_delete: false,
                                                prior_place: 0,
                                                blob_may_be_announced: false,
                                            });
                                            let pending = PendingUpload {
                                                attempt_id: attempt_id.to_vec(),
                                                relay_id: upload.id().to_vec(),
                                                token: upload.token().to_vec(),
                                                key: upload.key().to_vec(),
                                                name: file.name(),
                                                mime: file.mime(),
                                                size,
                                                uploaded: 0,
                                                encrypted: 0,
                                                prefix_hash: Sha256::digest([]).to_vec(),
                                                history_index: index,
                                                expires: upload.expires().unwrap_or_default(),
                                                phase: UPLOAD_PHASE_UPLOADING,
                                                sealed_chunk_hash: Vec::new(),
                                                conversation_gen: conv_gen,
                                                voice_note,
                                                duration_ms,
                                                waveform,
                                            };
                                            let entries = [(peer, index, entry.clone())];
                                            let outgoing_recs = [(
                                                peer,
                                                index,
                                                Some(OutgoingRecord::unsealed(content_bytes)),
                                            )];
                                            match inner
                                                .commit_upload_tx(
                                                    UploadMutation::Upsert {
                                                        peer,
                                                        upload: &pending,
                                                    },
                                                    &entries,
                                                    &outgoing_recs,
                                                )
                                                .await
                                            {
                                                Ok(()) => {
                                                    if self.is_live(vgen) {
                                                        self.uploads.insert_upload_file(
                                                            attempt_id,
                                                            peer,
                                                            file.clone(),
                                                        );
                                                        self.uploads.insert_preview_file(
                                                            (
                                                                peer,
                                                                conv_gen,
                                                                *upload.id(),
                                                                attachment_key_hash(upload.key()),
                                                            ),
                                                            file.clone(),
                                                        );
                                                        let server_now = inner.client.clock().now();
                                                        let view = inner.contact(&peer).map(|c| {
                                                            c.message_at(index, entry, server_now)
                                                        });
                                                        if let Some(view) = view {
                                                            self.show_new(inner, &peer, vec![view]);
                                                        }
                                                        self.refresh_contacts(inner);
                                                        self.ui.files_revision.update(|v| {
                                                            *v = v.wrapping_add(1);
                                                        });
                                                        self.show_upload_view(
                                                            peer,
                                                            &pending,
                                                            UploadState::Running,
                                                        );
                                                        Ok(pending)
                                                    } else {
                                                        Err(CommitNewUploadErr::Locked)
                                                    }
                                                }
                                                Err(e) => {
                                                    if let Some(contact) = inner.contact(&peer) {
                                                        contact.state.history_len =
                                                            saved_history_len;
                                                        contact.state.acked_ranges =
                                                            saved_acked_ranges;
                                                        contact.state.last_activity =
                                                            saved_last_activity;
                                                        contact.state.last_message =
                                                            saved_last_message;
                                                        contact.state.outbox = saved_outbox;
                                                    }
                                                    Err(CommitNewUploadErr::Storage(describe(&e)))
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else {
                    Err(CommitNewUploadErr::Locked)
                }
            };

            let pending = match commit_result {
                Ok(pending) => {
                    drop(alloc_slot);
                    pending
                }
                Err(CommitNewUploadErr::Locked) => return Err("locked".into()),
                Err(CommitNewUploadErr::Collided(e) | CommitNewUploadErr::Unresolved(e)) => {
                    // NEVER cancel a colliding or unverified relay ID!
                    return Err(e);
                }
                Err(CommitNewUploadErr::Cancelling) => return Ok(()),
                Err(CommitNewUploadErr::ContactGone) => {
                    self.cancel_allocated_upload_or_stage_peerless(vgen, &server, upload)
                        .await;
                    drop(alloc_slot);
                    return Err("no such chat".into());
                }
                Err(CommitNewUploadErr::Storage(e)) => {
                    if self.is_live(vgen) {
                        self.cancel_allocated_upload_or_stage_peerless(vgen, &server, upload)
                            .await;
                    }
                    drop(alloc_slot);
                    return Err(e);
                }
            };

            // Flush up through this attachment's own pointer so the peer receives it and chunks
            // begin uploading immediately without blocking on trailing messages behind it.
            let _ = self
                .flush_through_index(&peer, pending.history_index, false)
                .await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            if active_guard.is_aborted() {
                return Ok(());
            }

            self.run_upload_chunks_with_guard(
                vgen,
                peer,
                conv_gen,
                pending,
                upload,
                file,
                VerifiedResume::fresh(),
                &active_guard,
                false,
            )
            .await
        }
    }

    /// Park an attachment in `UPLOAD_PHASE_WAITING` atomically with its placeholder `HistoryEntry`
    /// and `Outgoing { awaits_upload: true }` (either awaiting sign-in when `hold_for_sign_in` is
    /// `true`, or awaiting immediate background `StartUpload` promotion on `wasm32`).
    pub(in crate::engine) async fn park_waiting_upload(
        &self,
        vgen: u64,
        peer: AccountId,
        conv_gen: u64,
        file: ChunkSource,
        hold_for_sign_in: bool,
        voice: Option<VoiceNoteMeta>,
    ) -> Result<[u8; 16], String> {
        let attempt_id = new_attempt_id()?;
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let inner = guard.as_mut().ok_or("locked")?;
        let valid_contact = inner.contacts.iter().any(|c| {
            c.peer == peer
                && c.state.conversation_gen == conv_gen
                && !c.state.request
                && !c.state.provisional
        });
        if !valid_contact {
            return Err("no such chat".into());
        }
        let size = file.size();
        let (voice_note, duration_ms, waveform) = match voice {
            Some(meta) => (true, meta.duration_ms, meta.waveform),
            None => (false, 0, Vec::new()),
        };
        let placeholder_ptr = AttachmentPointer {
            id: Vec::new(),
            key: Vec::new(),
            size,
            name: file.name(),
            mime: file.mime(),
            expires: 0,
            voice_note,
            duration_ms,
            waveform: waveform.clone(),
        };
        let kind = Kind::Attachment(placeholder_ptr);
        {
            let contact = inner.contact(&peer).expect("checked valid_contact");
            super::super::outbox::validate_inline_kind_size(
                &contact.session,
                &kind,
                super::super::outbox::ATTACHMENT_PLACEHOLDER_PROMOTE_OVERHEAD,
            )?;
        }
        let content_digest = content_kind_digest_of(&kind);
        let content_bytes = kind.to_bytes();
        let at = now();
        let entry = HistoryEntry {
            outgoing: true,
            at,
            content: Some(Content {
                clock: 0,
                kind: Some(kind),
                events: None,
                call_signal: None,
            }),
            delivery: Delivery::Pending.into(),
            place: 0,
            ..HistoryEntry::default()
        };
        let contact = inner.contact(&peer).expect("checked valid_contact");
        let saved_history_len = contact.state.history_len;
        let saved_acked_ranges = contact.state.acked_ranges.clone();
        let saved_last_activity = contact.state.last_activity;
        let saved_last_message = contact.state.last_message.clone();
        let saved_outbox = contact.state.outbox.clone();
        let index = contact.next_history_index().map_err(str::to_string)?;
        contact.mark_non_unread_index_acked(index);
        contact.state.last_activity = at;
        contact.record_last_message(&entry);
        contact.state.outbox.push(Outgoing {
            history_index: index,
            sealed: false,
            clock: 0,
            awaits_upload: true,
            content_digest,
            dispatched: false,
            attachment_id: Vec::new(),
            non_attachment: false,
            attachment_expires: None,
            upload_attempt_id: attempt_id.to_vec(),
            previously_announced: false,
            resend_after_delete: false,
            prior_place: 0,
            blob_may_be_announced: false,
        });
        let pending = PendingUpload {
            attempt_id: attempt_id.to_vec(),
            relay_id: Vec::new(),
            token: Vec::new(),
            key: Vec::new(),
            name: file.name(),
            mime: file.mime(),
            size,
            uploaded: 0,
            encrypted: 0,
            prefix_hash: Vec::new(),
            history_index: index,
            expires: 0,
            phase: UPLOAD_PHASE_WAITING,
            sealed_chunk_hash: Vec::new(),
            conversation_gen: conv_gen,
            voice_note,
            duration_ms,
            waveform,
        };
        let entries = [(peer, index, entry.clone())];
        let outgoing_recs = [(peer, index, Some(OutgoingRecord::unsealed(content_bytes)))];
        if let Err(e) = inner
            .commit_upload_tx(
                UploadMutation::Upsert {
                    peer,
                    upload: &pending,
                },
                &entries,
                &outgoing_recs,
            )
            .await
        {
            if let Some(contact) = inner.contact(&peer) {
                contact.state.history_len = saved_history_len;
                contact.state.acked_ranges = saved_acked_ranges;
                contact.state.last_activity = saved_last_activity;
                contact.state.last_message = saved_last_message;
                contact.state.outbox = saved_outbox;
            }
            return Err(describe(&e));
        }
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        self.uploads.insert_upload_file(attempt_id, peer, file);
        if hold_for_sign_in {
            self.uploads.set_waiting_uploads_wait_sign_in(true);
            self.uploads.mark_start_waiting_needed();
            self.ui.held.update(|held| {
                held.insert((peer, index));
            });
        }
        let server_now = inner.client.clock().now();
        let view = inner
            .contact(&peer)
            .map(|c| c.message_at(index, entry, server_now));
        if let Some(view) = view {
            self.show_new(inner, &peer, vec![view]);
        }
        self.refresh_contacts(inner);
        self.ui.files_revision.update(|v| {
            *v = v.wrapping_add(1);
        });
        let initial_state = if hold_for_sign_in {
            UploadState::Paused(WAITS_SIGN_IN.into())
        } else {
            UploadState::Running
        };
        self.show_upload_view(peer, &pending, initial_state);
        Ok(attempt_id)
    }

    /// Promote all `WaitingSignIn` uploads and resume all `paused_for_sign_in` uploads that still
    /// hold local file handles once same-origin sign-in succeeds.
    ///
    /// Returns `true` if any upload made synchronous progress (returns `false` on `wasm32` when
    /// only spawning background transfer tasks so sync polling backoff is preserved).
    pub(in crate::engine) async fn start_waiting_uploads(self: &Rc<Self>) -> bool {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) || !self.uploads.try_begin_start_waiting() {
            return false;
        }
        let _guard = scopeguard::guard((), |()| {
            self.uploads.end_start_waiting();
        });
        self.uploads.clear_start_waiting_needed();
        self.uploads.set_waiting_uploads_wait_sign_in(false);

        let candidates = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return false;
            }
            let Some(inner) = guard.as_ref() else {
                return false;
            };
            let mut skipped_active = false;
            match inner.vault.uploads(None).await {
                Ok(uploads) => {
                    let mut list = Vec::new();
                    for (peer, pending) in uploads {
                        let Some(attempt_id) = pending.attempt_id_array() else {
                            continue;
                        };
                        let live_gen = inner
                            .contacts
                            .iter()
                            .find(|c| c.peer == peer)
                            .map(|c| c.state.conversation_gen);
                        if live_gen != Some(pending.conversation_gen) {
                            continue;
                        }
                        if !self.uploads.has_upload_file(&attempt_id) {
                            continue;
                        }
                        if pending.is_waiting() || self.uploads.is_paused_for_sign_in(&attempt_id) {
                            if self.uploads.is_active(&attempt_id) {
                                skipped_active = true;
                                continue;
                            }
                            list.push((peer, attempt_id, pending.is_waiting()));
                        }
                    }
                    // Also check any attempt explicitly marked `paused_for_sign_in` that was not
                    // already collected from `uploads(None)` (reads individually by `(peer, aid)`).
                    for (aid, peer) in self.uploads.paused_for_sign_in_entries() {
                        if list.iter().any(|(_, id, _)| *id == aid) {
                            continue;
                        }
                        match inner.vault.upload(&peer, &aid).await {
                            Ok(Some(pending)) => {
                                let live_gen = inner
                                    .contacts
                                    .iter()
                                    .find(|c| c.peer == peer)
                                    .map(|c| c.state.conversation_gen);
                                if live_gen == Some(pending.conversation_gen)
                                    && self.uploads.has_upload_file(&aid)
                                {
                                    if self.uploads.is_active(&aid) {
                                        skipped_active = true;
                                        continue;
                                    }
                                    list.push((peer, aid, pending.is_waiting()));
                                }
                            }
                            Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {
                                self.uploads.clear_paused_for_sign_in(&aid);
                            }
                            Err(_) => {
                                // Re-arm without calling `wake()` so polling backoff is preserved.
                                self.uploads.mark_start_waiting_needed();
                                self.uploads.record_start_waiting_transient_failure(None);
                                return false;
                            }
                        }
                    }
                    if skipped_active {
                        self.uploads.mark_start_waiting_needed();
                    }
                    Ok(list)
                }
                Err(_) => {
                    // Transient IDB failure: re-arm without calling `wake()` to keep polling backoff.
                    self.uploads.mark_start_waiting_needed();
                    self.uploads.record_start_waiting_transient_failure(None);
                    Err(())
                }
            }
        };
        let Ok(candidates) = candidates else {
            return false;
        };
        if candidates.is_empty() {
            return false;
        }

        #[cfg(target_arch = "wasm32")]
        {
            for (peer, attempt_id, is_waiting) in candidates {
                let engine = Rc::clone(self);
                spawn_local(async move {
                    if !engine.is_live(vgen) || engine.uploads.waiting_uploads_wait_sign_in() {
                        return;
                    }
                    if monotonic_now_ms() < engine.uploads.start_waiting_retry_after_until_ms() {
                        engine.uploads.mark_start_waiting_needed();
                        return;
                    }
                    if is_waiting {
                        let _ = engine
                            .promote_and_run_waiting(vgen, peer, attempt_id, true)
                            .await;
                    } else {
                        let _ = engine
                            .resume_upload_attempt_inner(attempt_id, None, true)
                            .await;
                    }
                });
            }
            false
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let mut progressed = false;
            for (peer, attempt_id, is_waiting) in candidates {
                if !self.is_live(vgen) || self.uploads.waiting_uploads_wait_sign_in() {
                    break;
                }
                if monotonic_now_ms() < self.uploads.start_waiting_retry_after_until_ms() {
                    self.uploads.mark_start_waiting_needed();
                    break;
                }
                let ok = if is_waiting {
                    self.promote_and_run_waiting(vgen, peer, attempt_id, true)
                        .await
                        .is_ok()
                } else {
                    self.resume_upload_attempt_inner(attempt_id, None, true)
                        .await
                        .is_ok()
                };
                progressed |= ok;
            }
            progressed
        }
    }

    /// Resume a paused upload card identified by its immutable `attempt_id`, using either the
    /// already-cached browser `File` handle (`file == None`) or a freshly selected `web_sys::File`.
    pub async fn resume_upload_attempt(
        self: &Rc<Self>,
        attempt_id: [u8; 16],
        file: Option<web_sys::File>,
    ) -> Result<(), String> {
        self.resume_upload_attempt_inner(attempt_id, file.map(ChunkSource::File), false)
            .await
    }

    pub(in crate::engine) async fn resume_upload_attempt_inner(
        self: &Rc<Self>,
        attempt_id: [u8; 16],
        provided_file: Option<ChunkSource>,
        background: bool,
    ) -> Result<(), String> {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        if self.uploads.is_cancelling(&attempt_id) {
            return Ok(());
        }
        if !background {
            self.uploads.reset_start_waiting_backoff();
        }
        // Locate `(peer, pending)` under `Engine::inner`.
        let (peer, pending) = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            if self.uploads.is_cancelling(&attempt_id) {
                return Ok(());
            }
            let inner = guard.as_ref().ok_or("locked")?;
            let cp = inner
                .vault
                .tracked_upload_checkpoints(None)
                .into_iter()
                .find(|c| c.attempt_id.as_slice() == attempt_id.as_slice())
                .ok_or("upload is no longer active")?;
            let peer = AccountId::from_slice(cp.peer.as_slice()).map_err(|_| "corrupt peer key")?;
            let pending = match inner.vault.upload(&peer, &attempt_id).await {
                Ok(Some(pending)) => pending,
                Ok(None) => return Err("upload is no longer active".into()),
                Err(crate::vault::Error::Corrupt(reason)) => return Err(reason),
                Err(e) => {
                    if background && self.uploads.has_upload_file(&attempt_id) {
                        self.uploads.mark_start_waiting_needed();
                        self.uploads.record_start_waiting_transient_failure(None);
                    }
                    return Err(describe(&e));
                }
            };
            let live_contact = inner.contacts.iter().find(|c| c.peer == peer);
            if live_contact.map(|c| c.state.conversation_gen) != Some(pending.conversation_gen) {
                return Err("no such chat".into());
            }
            if !pending.is_waiting()
                && live_contact.is_some_and(|c| c.is_attachment_deleted(&pending.relay_id))
            {
                self.uploads.set_restore_needed(true);
                self.wake();
                return Err("upload is no longer available on the server".into());
            }
            (peer, pending)
        };

        if self.uploads.has_pending_termination(&attempt_id) {
            return Err("upload is no longer available on the server".into());
        }
        if self.uploads.is_active(&attempt_id) {
            return Err("upload already running".into());
        }
        let source = provided_file
            .or_else(|| self.uploads.get_upload_file(&attempt_id))
            .ok_or_else(|| RESUME_PICK_FILE.to_string())?;
        if source.size() != pending.size || source.name() != pending.name {
            if self
                .uploads
                .remove_upload_file_if_same(&attempt_id, &source)
            {
                self.uploads.clear_paused_for_sign_in(&attempt_id);
            }
            let msg = format!("that is not {}, or it changed", pending.name);
            self.show_upload_view(peer, &pending, UploadState::Paused(msg.clone()));
            return Err(msg);
        }

        if pending.is_waiting() {
            self.uploads.insert_upload_file(attempt_id, peer, source);
            return self
                .promote_and_run_waiting(vgen, peer, attempt_id, background)
                .await;
        }

        let conv_gen = pending.conversation_gen;
        let relay_id = pending
            .relay_id_array()
            .ok_or_else(|| format!("the upload of {} is corrupt", pending.name))?;
        let Some(active_guard) =
            self.uploads
                .try_begin_active(attempt_id, peer, conv_gen, Some(relay_id))
        else {
            return Err("upload already running".into());
        };

        // Cryptographic anti-nonce-reuse prefix & sealed-chunk verification outside `Engine::inner`.
        self.show_upload_view(peer, &pending, UploadState::Checking);
        let aborted = || !self.is_live(vgen) || active_guard.is_aborted();
        let verified = match verify_resume_source(&pending, &source, &aborted).await {
            Ok(Some(verified)) => verified,
            Ok(None) => return Ok(()),
            Err(e) => {
                if self.is_live(vgen) && !active_guard.is_aborted() {
                    self.uploads
                        .remove_upload_file_if_same(&attempt_id, &source);
                    self.uploads.clear_paused_for_sign_in(&attempt_id);
                    self.show_upload_view(peer, &pending, UploadState::Paused(e.clone()));
                }
                return Err(e);
            }
        };
        if !self.is_live(vgen) || active_guard.is_aborted() {
            return Ok(());
        }

        let upload = upload_of_with_digests(&pending, verified.digests.clone())?;
        self.uploads
            .insert_upload_file(attempt_id, peer, source.clone());
        self.uploads.insert_preview_file(
            (peer, conv_gen, relay_id, attachment_key_hash(upload.key())),
            source.clone(),
        );
        self.uploads.clear_paused_for_sign_in(&attempt_id);
        self.show_upload_view(peer, &pending, UploadState::Running);

        // Flush outbox strictly through this upload's pointer index in case a 0-chunk reload
        // paused at head awaiting resume — UNLESS an outstanding chunk (`encrypted > uploaded`)
        // still needs relay reconciliation first (`R7-4`).
        if pending.encrypted <= pending.uploaded {
            let _ = self
                .flush_through_index(&peer, pending.history_index, true)
                .await;
            if !self.is_live(vgen)
                || active_guard.is_aborted()
                || self.uploads.is_cancelling(&attempt_id)
            {
                return Ok(());
            }
        }

        self.run_upload_chunks_with_guard(
            vgen,
            peer,
            conv_gen,
            pending,
            upload,
            source,
            verified,
            &active_guard,
            background,
        )
        .await
    }

    /// Atomically settle an owned `UPLOAD_PHASE_WAITING` placeholder whose metadata permanently
    /// exceeds the active session's inline envelope limit (`DR2-P2-2`), unblocking trailing FIFO
    /// messages cleanly.
    async fn settle_oversized_waiting_placeholder(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: AccountId,
        attempt_id: &[u8; 16],
        pending: &PendingUpload,
    ) {
        let idx = pending.history_index;
        let conv_gen = pending.conversation_gen;
        let Some(row) = inner
            .contacts
            .iter()
            .find(|c| c.peer == peer && c.state.conversation_gen == conv_gen)
            .and_then(|c| {
                c.state.outbox.iter().find(|o| {
                    o.history_index == idx
                        && o.awaits_upload
                        && !o.dispatched
                        && (o.upload_attempt_id.is_empty()
                            || o.upload_attempt_id.as_slice() == attempt_id.as_slice())
                })
            })
            .cloned()
        else {
            return;
        };
        let mut entry_opt = match inner.vault.entry(&peer, idx).await {
            _ if !self.is_live(vgen) => return,
            Ok(e) => e.map(crate::vault::ZeroizingHistoryEntry::new),
            Err(crate::vault::Error::Corrupt(_)) => None,
            Err(_) => return,
        };
        let entry_matches = match entry_opt.as_ref().and_then(|g| g.as_ref()) {
            Some(entry) => inner
                .entry_matches_outbox_item(
                    &peer,
                    idx,
                    entry,
                    &row.attachment_id,
                    true,
                    false,
                    &row.content_digest,
                    false,
                )
                .await
                .unwrap_or(false),
            None => false,
        };
        if !self.is_live(vgen) {
            return;
        }
        let mut persisted = scopeguard::guard(Vec::<(u64, HistoryEntry)>::new(), |mut entries| {
            for (_, e) in &mut entries {
                e.zeroize_secrets();
            }
        });
        if entry_matches && let Some(mut entry) = entry_opt.as_mut().and_then(|g| g.take()) {
            if !matches!(
                entry.delivery(),
                Delivery::Sent | Delivery::Read | Delivery::Downloaded
            ) {
                entry.set_delivery(Delivery::Failed);
            }
            entry.gone = true;
            persisted.push((idx, entry));
        }
        let committed = inner
            .with_contact_tx(&peer, async |inner| {
                let contact = inner
                    .contact(&peer)
                    .ok_or_else(|| "no such chat".to_string())?;
                if contact.state.conversation_gen != conv_gen {
                    return Err("chat replaced".to_string());
                }
                if let Some(pos) = contact.state.outbox.iter().position(|o| {
                    o.history_index == idx
                        && o.awaits_upload
                        && !o.dispatched
                        && (o.upload_attempt_id.is_empty()
                            || o.upload_attempt_id.as_slice() == attempt_id.as_slice())
                }) {
                    contact.state.outbox.remove(pos);
                }
                let has_remaining_at_idx =
                    contact.state.outbox.iter().any(|o| o.history_index == idx);
                let outbox_deletes: Vec<(AccountId, u64, Option<OutgoingRecord>)> =
                    if has_remaining_at_idx {
                        Vec::new()
                    } else {
                        vec![(peer, idx, None)]
                    };
                let recs = scopeguard::guard(records(&peer, &persisted), |mut v| {
                    for (_, _, e) in &mut v {
                        e.zeroize_secrets();
                    }
                });
                inner
                    .commit_upload_tx(
                        UploadMutation::Delete {
                            peer,
                            attempt_id: *attempt_id,
                        },
                        &recs,
                        &outbox_deletes,
                    )
                    .await
                    .map_err(|e| describe(&e))
            })
            .await
            .is_ok();
        if !committed || !self.is_live(vgen) {
            return;
        }
        self.cleanup_aborted_upload_ram(inner, &peer, Some(*attempt_id), None);
        self.on_outbox_index_settled(inner, &peer, idx);
        if !persisted.is_empty() {
            self.ui.gone.update(|gone| {
                gone.insert((peer, idx));
            });
            self.ui.files_revision.update(|v| {
                *v = v.wrapping_add(1);
            });
            self.show_changes(inner, &peer, &persisted);
        }
    }

    /// Promote a `UPLOAD_PHASE_WAITING` upload in-place under its immutable `attempt_id` to
    /// `UPLOAD_PHASE_UPLOADING`, then flush & upload all chunks.
    pub(in crate::engine) async fn promote_and_run_waiting(
        self: &Rc<Self>,
        vgen: u64,
        peer: AccountId,
        attempt_id: [u8; 16],
        background: bool,
    ) -> Result<(), String> {
        self.promote_and_run_waiting_with_guard(vgen, peer, attempt_id, background, None)
            .await
    }

    async fn promote_and_run_waiting_with_guard(
        self: &Rc<Self>,
        vgen: u64,
        peer: AccountId,
        attempt_id: [u8; 16],
        background: bool,
        existing_guard: Option<ActiveAttemptGuard>,
    ) -> Result<(), String> {
        if self.uploads.is_cancelling(&attempt_id) {
            return Ok(());
        }
        // Warm the attachment-ID collision index in bounded lock-free pages before locking `inner`.
        if let Err(e) = self.warm_history_attachment_ids_index(vgen).await {
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            if self.uploads.has_upload_file(&attempt_id) {
                self.uploads.mark_start_waiting_needed();
                self.uploads.record_start_waiting_transient_failure(None);
            }
            return Err(describe(&e));
        }
        let (server, conv_gen, pending, file, staged_upload, alloc_slot) = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            if self.uploads.is_cancelling(&attempt_id) {
                return Ok(());
            }
            let inner = guard.as_mut().ok_or("locked")?;
            let Some(pending) = (match inner.vault.upload(&peer, &attempt_id).await {
                Ok(v) => v,
                Err(crate::vault::Error::Corrupt(reason)) => return Err(reason),
                Err(e) => {
                    if self.uploads.has_upload_file(&attempt_id) {
                        self.uploads.mark_start_waiting_needed();
                        self.uploads.record_start_waiting_transient_failure(None);
                    }
                    return Err(describe(&e));
                }
            }) else {
                return Ok(());
            };
            if !pending.is_waiting() {
                return Ok(());
            }
            let valid_contact = inner.contacts.iter().any(|c| {
                c.peer == peer
                    && c.state.conversation_gen == pending.conversation_gen
                    && !c.state.request
                    && !c.state.provisional
            });
            if !valid_contact {
                return Err("no such chat".into());
            }
            let preview_kind = Kind::Attachment(AttachmentPointer {
                id: Vec::new(),
                key: Vec::new(),
                size: pending.size,
                name: pending.name.clone(),
                mime: pending.mime.clone(),
                expires: 0,
                voice_note: pending.voice_note,
                duration_ms: pending.duration_ms,
                waveform: pending.waveform.clone(),
            });
            if let Some(err) = inner
                .contacts
                .iter()
                .find(|c| c.peer == peer && c.state.conversation_gen == pending.conversation_gen)
                .and_then(|c| {
                    super::super::outbox::validate_inline_kind_size(
                        &c.session,
                        &preview_kind,
                        super::super::outbox::ATTACHMENT_PLACEHOLDER_PROMOTE_OVERHEAD,
                    )
                    .err()
                })
            {
                self.settle_oversized_waiting_placeholder(vgen, inner, peer, &attempt_id, &pending)
                    .await;
                drop(guard);
                if self.is_live(vgen) {
                    #[cfg(target_arch = "wasm32")]
                    self.schedule_peer_flush(vgen, peer);
                    #[cfg(not(target_arch = "wasm32"))]
                    {
                        let _ = self.flush_background(&peer).await;
                    }
                }
                return Err(err);
            }
            let Some(file) = self.uploads.get_upload_file(&attempt_id) else {
                self.show_upload_view(peer, &pending, UploadState::Paused(RESUME_PICK_FILE.into()));
                return Err(RESUME_PICK_FILE.into());
            };
            let server_now = inner.client.clock().now();
            let staged_upload = self
                .uploads
                .take_staged_allocation(&attempt_id)
                .filter(|u| !expires_elapsed(u.expires().unwrap_or_default(), server_now));
            // Reserve durable cleanup capacity and warm the attachment-ID collision index BEFORE
            // calling `StartUpload` so a later cancel or transient read error never orphans a relay
            // allocation (`R7-9`, `R7-10`).
            let alloc_slot = match self
                .prepare_upload_allocation(inner, staged_upload.is_some())
                .await
            {
                Ok(slot) => {
                    if !self.is_live(vgen) {
                        return Err("locked".into());
                    }
                    slot
                }
                Err(UploadPrepError::DeleteQueueFull) => {
                    if self.is_live(vgen)
                        && let Some(u) = staged_upload
                    {
                        self.uploads.put_staged_allocation(attempt_id, peer, u);
                    }
                    let msg = "too many pending attachment deletions; reconnect to sync and retry."
                        .to_string();
                    self.ui.held.update(|held| {
                        held.insert((peer, pending.history_index));
                    });
                    self.show_upload_view(peer, &pending, UploadState::Paused(msg.clone()));
                    drop(guard);
                    drop(existing_guard);
                    self.uploads.mark_start_waiting_needed();
                    self.uploads.record_start_waiting_transient_failure(None);
                    self.kick_pending_deletes(true).await;
                    return Err(msg);
                }
                Err(UploadPrepError::Storage(msg)) => {
                    if self.is_live(vgen)
                        && let Some(u) = staged_upload
                    {
                        self.uploads.put_staged_allocation(attempt_id, peer, u);
                    }
                    let should_rearm = self.uploads.has_upload_file(&attempt_id);
                    self.ui.held.update(|held| {
                        held.insert((peer, pending.history_index));
                    });
                    self.show_upload_view(peer, &pending, UploadState::Paused(msg.clone()));
                    drop(guard);
                    drop(existing_guard);
                    if should_rearm {
                        self.uploads.mark_start_waiting_needed();
                        self.uploads.record_start_waiting_transient_failure(None);
                    }
                    return Err(msg);
                }
            };
            (
                inner.server.clone(),
                pending.conversation_gen,
                pending,
                file,
                staged_upload,
                alloc_slot,
            )
        };
        let active_guard = match existing_guard {
            Some(guard) => guard,
            None => {
                if self.uploads.is_active(&attempt_id) {
                    if self.is_live(vgen)
                        && let Some(u) = staged_upload
                    {
                        self.uploads.put_staged_allocation(attempt_id, peer, u);
                    }
                    return Ok(());
                }
                let Some(guard) = self
                    .uploads
                    .try_begin_active(attempt_id, peer, conv_gen, None)
                else {
                    if self.is_live(vgen)
                        && let Some(u) = staged_upload
                    {
                        self.uploads.put_staged_allocation(attempt_id, peer, u);
                    }
                    return Ok(());
                };
                guard
            }
        };
        if active_guard.is_aborted() || self.uploads.is_cancelling(&attempt_id) {
            if self.is_live(vgen)
                && let Some(u) = staged_upload
            {
                self.uploads.put_staged_allocation(attempt_id, peer, u);
            }
            return Ok(());
        }
        if file.size() != pending.size || file.name() != pending.name {
            if self.is_live(vgen)
                && let Some(u) = staged_upload
            {
                self.uploads.put_staged_allocation(attempt_id, peer, u);
            }
            self.uploads.remove_upload_file_if_same(&attempt_id, &file);
            let msg = format!("that is not {}, or it changed", pending.name);
            self.show_upload_view(peer, &pending, UploadState::Paused(msg.clone()));
            return Err(msg);
        }
        self.show_upload_view(peer, &pending, UploadState::Running);

        let signs_in_here = same_server(&server, &origin());
        let mut retried_after_auth = false;
        let upload = if let Some(upload) = staged_upload {
            upload
        } else {
            loop {
                if !self.is_live(vgen)
                    || active_guard.is_aborted()
                    || self.uploads.is_cancelling(&attempt_id)
                {
                    return Ok(());
                }
                let auth_epoch = self.startup.origin_auth_epoch();
                let sign_out_gen = self.startup.sign_out_gen();
                let started = session::start_upload_with(
                    &Fetch::client_without_refused_hook(&server),
                    pending.size,
                )
                .await;
                if !self.is_live(vgen) {
                    return Err("locked".into());
                }
                match started {
                    Ok(upload) => {
                        if signs_in_here {
                            self.on_origin_auth_proven_async(vgen, sign_out_gen).await;
                            if !self.is_live(vgen) {
                                return Err("locked".into());
                            }
                        }
                        break upload;
                    }
                    Err(e) if e.kind() == ErrorKind::SignInRequired && signs_in_here => {
                        if !retried_after_auth && self.startup.origin_auth_epoch() != auth_epoch {
                            retried_after_auth = true;
                            continue;
                        }
                        if active_guard.is_aborted() || self.uploads.is_cancelling(&attempt_id) {
                            return Ok(());
                        }
                        self.uploads.set_waiting_uploads_wait_sign_in(true);
                        self.uploads.reset_start_waiting_backoff();
                        self.uploads.mark_start_waiting_needed();
                        self.ui.held.update(|held| {
                            held.insert((peer, pending.history_index));
                        });
                        self.show_upload_view(
                            peer,
                            &pending,
                            UploadState::Paused(WAITS_SIGN_IN.into()),
                        );
                        if !background {
                            self.ask_sign_in();
                        }
                        return Err(WAITS_SIGN_IN.into());
                    }
                    Err(e) if e.kind() == ErrorKind::SignInRequired => {
                        // Cross-origin relay refusal (`!signs_in_here`): this page can never sign
                        // in to that relay, so retire the `WaitingSignIn` placeholder and
                        // `awaits_upload` outbox head immediately to unblock trailing FIFO rows
                        // (`R7-5`).
                        let msg =
                            format!("{} could not be sent: {NOT_SIGNED_IN_HERE}", pending.name);
                        let was_aborted =
                            active_guard.is_aborted() || self.uploads.is_cancelling(&attempt_id);
                        drop(active_guard);
                        if self.is_live(vgen)
                            && !was_aborted
                            && self
                                .apply_attempt_termination(
                                    vgen,
                                    peer,
                                    attempt_id,
                                    AttemptEvent::OutboxPermanentRefusal,
                                )
                                .await
                                .is_err()
                        {
                            self.uploads.record_pending_termination(
                                attempt_id,
                                peer,
                                conv_gen,
                                AttemptEvent::OutboxPermanentRefusal,
                            );
                            self.uploads.set_restore_needed(true);
                        }
                        return Err(msg);
                    }
                    Err(e) => {
                        if signs_in_here && e.is_server_refusal() {
                            self.on_origin_auth_proven_async(vgen, sign_out_gen).await;
                        }
                        let msg = describe(&e);
                        if e.is_server_refusal() {
                            // Terminal allocation refusal (including `LimitExceeded`, `Malformed`,
                            // and confirmed `Unimplemented` on relays without optional
                            // attachments): retire the `WaitingSignIn` placeholder and
                            // `awaits_upload` outbox head so trailing FIFO messages are never
                            // stranded behind an unallocatable file.
                            let was_aborted = active_guard.is_aborted()
                                || self.uploads.is_cancelling(&attempt_id);
                            drop(active_guard);
                            if self.is_live(vgen)
                                && !was_aborted
                                && self
                                    .apply_attempt_termination(
                                        vgen,
                                        peer,
                                        attempt_id,
                                        AttemptEvent::OutboxPermanentRefusal,
                                    )
                                    .await
                                    .is_err()
                            {
                                self.uploads.record_pending_termination(
                                    attempt_id,
                                    peer,
                                    conv_gen,
                                    AttemptEvent::OutboxPermanentRefusal,
                                );
                                self.uploads.set_restore_needed(true);
                            }
                            return Err(msg);
                        }
                        if !active_guard.is_aborted() && !self.uploads.is_cancelling(&attempt_id) {
                            let should_rearm =
                                !e.is_server_refusal() && self.uploads.has_upload_file(&attempt_id);
                            self.ui.held.update(|held| {
                                held.insert((peer, pending.history_index));
                            });
                            self.show_upload_view(peer, &pending, UploadState::Paused(msg.clone()));
                            drop(active_guard);
                            if should_rearm {
                                self.uploads.mark_start_waiting_needed();
                                self.uploads
                                    .record_start_waiting_transient_failure(e.retry_after_ms());
                            }
                        }
                        return Err(msg);
                    }
                }
            }
        };

        // Atomically promote `WaitingSignIn -> Uploading` under the EXACT SAME `attempt_id`!
        let promote_res: Result<PendingUpload, CommitNewUploadErr> = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                Err(CommitNewUploadErr::Locked)
            } else if let Some(inner) = guard.as_mut() {
                // ALWAYS check relay-ID collision BEFORE any branch (including `is_aborted()`)
                // that can issue a compensating `DeleteAttachment`!
                let relay_collides = if self.uploads.is_delete_in_flight(upload.id()) {
                    Ok(true)
                } else {
                    inner.has_relay_upload_id_collision(upload.id()).await
                };
                match relay_collides {
                    Ok(true) => Err(CommitNewUploadErr::Collided(
                        "the server returned a duplicate attachment ID".into(),
                    )),
                    Err(e) => Err(CommitNewUploadErr::Unresolved(e)),
                    Ok(false) => {
                        if active_guard.is_aborted() {
                            Err(CommitNewUploadErr::ContactGone)
                        } else if self.uploads.is_cancelling(&attempt_id) {
                            // Cancel is latched waiting on `peer_flush_lock` (`R8-4`): hand the
                            // fresh allocation to `staged_allocations` synchronously (zero `.await`
                            // before dropping `active_guard`) so cancel deletes it atomically or
                            // failed cancel leaves it resumable without freezing a Running card.
                            Err(CommitNewUploadErr::Cancelling)
                        } else if expires_elapsed(
                            upload.expires().unwrap_or_default(),
                            inner.client.clock().now(),
                        ) {
                            Err(CommitNewUploadErr::Storage(
                                "the server returned an already-expired upload".into(),
                            ))
                        } else {
                            // Re-verify `PendingUpload(peer, attempt_id)` is STILL in WaitingSignIn
                            // and contact still owns `conv_gen` and `Outgoing[idx].awaits_upload`!
                            let loaded_waiting = match inner.vault.upload(&peer, &attempt_id).await
                            {
                                Ok(v) => Ok(v),
                                Err(crate::vault::Error::Corrupt(_)) => Ok(None),
                                Err(e) => Err(describe(&e)),
                            };
                            match loaded_waiting {
                                Err(e) => Err(CommitNewUploadErr::Storage(e)),
                                Ok(opt) => {
                                    let still_waiting = opt.filter(|p| {
                                        p.is_waiting() && p.conversation_gen == conv_gen
                                    });
                                    let Some(current_pending) = still_waiting else {
                                        return {
                                            drop(guard);
                                            self.cancel_allocated_upload_or_stage_peerless(
                                                vgen, &server, upload,
                                            )
                                            .await;
                                            drop(alloc_slot);
                                            Ok(())
                                        };
                                    };
                                    let idx = current_pending.history_index;
                                    let outbox_pos = inner.contacts.iter().find_map(|c| {
                                        (c.peer == peer && c.state.conversation_gen == conv_gen)
                                            .then(|| {
                                                c.state.outbox.iter().position(|o| {
                                                    o.history_index == idx && o.awaits_upload
                                                })
                                            })?
                                    });
                                    let Some(pos) = outbox_pos else {
                                        return {
                                            drop(guard);
                                            self.cancel_allocated_upload_or_stage_peerless(
                                                vgen, &server, upload,
                                            )
                                            .await;
                                            Ok(())
                                        };
                                    };

                                    // Apply pure state-machine transition `PromotedToRelay`.
                                    let Some(state) = AttemptState::from_pending(
                                        &current_pending,
                                        OutboxLink::Undispatched,
                                    ) else {
                                        return {
                                            drop(guard);
                                            self.cancel_allocated_upload_or_stage_peerless(
                                                vgen, &server, upload,
                                            )
                                            .await;
                                            let msg = "corrupt waiting upload".to_string();
                                            if self.is_live(vgen) && !active_guard.is_aborted() {
                                                self.show_upload_view(
                                                    peer,
                                                    &pending,
                                                    UploadState::Paused(msg.clone()),
                                                );
                                            }
                                            Err(msg)
                                        };
                                    };
                                    let tr =
                                        transition_attempt(state, AttemptEvent::PromotedToRelay);
                                    debug_assert!(matches!(
                                        tr.next,
                                        AttemptState::Uploading { .. }
                                    ));

                                    let pointer = AttachmentPointer {
                                        id: upload.id().to_vec(),
                                        key: upload.key().to_vec(),
                                        size: current_pending.size,
                                        name: current_pending.name.clone(),
                                        mime: current_pending.mime.clone(),
                                        expires: upload.expires().unwrap_or_default(),
                                        voice_note: current_pending.voice_note,
                                        duration_ms: current_pending.duration_ms,
                                        waveform: current_pending.waveform.clone(),
                                    };
                                    let mut kind =
                                        crate::vault::ZeroizingKind::new(Kind::Attachment(pointer));
                                    if let Some(err) = inner
                                        .contacts
                                        .iter()
                                        .find(|c| {
                                            c.peer == peer && c.state.conversation_gen == conv_gen
                                        })
                                        .and_then(|c| {
                                            kind.as_ref().and_then(|k| {
                                                super::super::outbox::validate_inline_kind_size(
                                                    &c.session, k, 0,
                                                )
                                                .err()
                                            })
                                        })
                                    {
                                        // Zeroize temporary attachment key BEFORE any `.await`
                                        // compensation (`DR2-P3-1`), atomically settle the owned
                                        // waiting placeholder so the FIFO advances (`DR2-P2-2`),
                                        // then cancel the fresh relay allocation.
                                        drop(kind);
                                        self.settle_oversized_waiting_placeholder(
                                            vgen,
                                            inner,
                                            peer,
                                            &attempt_id,
                                            &current_pending,
                                        )
                                        .await;
                                        return {
                                            drop(guard);
                                            self.cancel_allocated_upload_or_stage_peerless(
                                                vgen, &server, upload,
                                            )
                                            .await;
                                            drop(alloc_slot);
                                            if self.is_live(vgen) {
                                                #[cfg(target_arch = "wasm32")]
                                                self.schedule_peer_flush(vgen, peer);
                                                #[cfg(not(target_arch = "wasm32"))]
                                                {
                                                    let _ = self.flush_background(&peer).await;
                                                }
                                            }
                                            Err(err)
                                        };
                                    }
                                    let kind = kind.take().expect("kind present");
                                    let content_digest = content_kind_digest_of(&kind);
                                    let content_bytes = kind.to_bytes();

                                    let existing_entry = match inner.vault.entry(&peer, idx).await {
                                        Ok(v) => Ok(v),
                                        Err(crate::vault::Error::Corrupt(_)) => Ok(None),
                                        Err(e) => Err(describe(&e)),
                                    };
                                    match existing_entry {
                                        Err(e) => Err(CommitNewUploadErr::Storage(e)),
                                        Ok(entry_opt) => {
                                            let mut entry =
                                                entry_opt.unwrap_or_else(|| HistoryEntry {
                                                    outgoing: true,
                                                    at: now(),
                                                    delivery: Delivery::Pending.into(),
                                                    ..HistoryEntry::default()
                                                });
                                            entry.content = Some(Content {
                                                clock: 0,
                                                kind: Some(kind),
                                                events: None,
                                                call_signal: None,
                                            });

                                            let promoted = PendingUpload {
                                                attempt_id: attempt_id.to_vec(),
                                                relay_id: upload.id().to_vec(),
                                                token: upload.token().to_vec(),
                                                key: upload.key().to_vec(),
                                                name: current_pending.name.clone(),
                                                mime: current_pending.mime.clone(),
                                                size: current_pending.size,
                                                uploaded: 0,
                                                encrypted: 0,
                                                prefix_hash: Sha256::digest([]).to_vec(),
                                                history_index: idx,
                                                expires: upload.expires().unwrap_or_default(),
                                                phase: UPLOAD_PHASE_UPLOADING,
                                                sealed_chunk_hash: Vec::new(),
                                                conversation_gen: conv_gen,
                                                voice_note: current_pending.voice_note,
                                                duration_ms: current_pending.duration_ms,
                                                waveform: current_pending.waveform.clone(),
                                            };

                                            let contact =
                                                inner.contact(&peer).expect("checked outbox_pos");
                                            let saved_outbox = contact.state.outbox.clone();
                                            let row = &mut contact.state.outbox[pos];
                                            row.awaits_upload = false;
                                            row.attachment_id = upload.id().to_vec();
                                            row.content_digest = content_digest;
                                            row.attachment_expires =
                                                Some(upload.expires().unwrap_or_default());
                                            row.upload_attempt_id = attempt_id.to_vec();

                                            let entries = [(peer, idx, entry.clone())];
                                            let outgoing_recs = [(
                                                peer,
                                                idx,
                                                Some(OutgoingRecord::unsealed(content_bytes)),
                                            )];
                                            match inner
                                                .commit_upload_tx(
                                                    UploadMutation::Upsert {
                                                        peer,
                                                        upload: &promoted,
                                                    },
                                                    &entries,
                                                    &outgoing_recs,
                                                )
                                                .await
                                            {
                                                Ok(()) => {
                                                    if self.is_live(vgen) {
                                                        active_guard.set_relay_id(*upload.id());
                                                        self.uploads.insert_preview_file(
                                                            (
                                                                peer,
                                                                conv_gen,
                                                                *upload.id(),
                                                                attachment_key_hash(upload.key()),
                                                            ),
                                                            file.clone(),
                                                        );
                                                        self.uploads.reset_start_waiting_backoff();
                                                        self.reconcile_waiting_sign_in_latch(inner);
                                                        self.ui.held.update(|held| {
                                                            held.remove(&(peer, idx));
                                                        });
                                                        self.show_changes(
                                                            inner,
                                                            &peer,
                                                            &[(idx, entry)],
                                                        );
                                                        self.ui.files_revision.update(|v| {
                                                            *v = v.wrapping_add(1);
                                                        });
                                                        self.show_upload_view(
                                                            peer,
                                                            &promoted,
                                                            UploadState::Running,
                                                        );
                                                        Ok(promoted)
                                                    } else {
                                                        Err(CommitNewUploadErr::Locked)
                                                    }
                                                }
                                                Err(e) => {
                                                    if let Some(contact) = inner.contact(&peer) {
                                                        contact.state.outbox = saved_outbox;
                                                    }
                                                    Err(CommitNewUploadErr::Storage(describe(&e)))
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            } else {
                Err(CommitNewUploadErr::Locked)
            }
        };

        let promoted = match promote_res {
            Ok(p) => {
                drop(alloc_slot);
                p
            }
            Err(CommitNewUploadErr::Locked) => return Err("locked".into()),
            Err(CommitNewUploadErr::Collided(e)) => {
                if !active_guard.is_aborted() {
                    self.ui.held.update(|held| {
                        held.insert((peer, pending.history_index));
                    });
                    self.show_upload_view(peer, &pending, UploadState::Paused(e.clone()));
                }
                return Err(e);
            }
            Err(CommitNewUploadErr::Unresolved(e)) => {
                // Retain the allocated `Upload` across transient collision rechecks so retry reuses
                // the same relay allocation without calling `StartUpload` again (`R7-9`). Never
                // re-insert after teardown (`R8-13`), and only retain while live or cancelling.
                if self.is_live(vgen)
                    && (!active_guard.is_aborted() || self.uploads.is_cancelling(&attempt_id))
                {
                    self.uploads.put_staged_allocation(attempt_id, peer, upload);
                }
                drop(alloc_slot);
                if !active_guard.is_aborted() && !self.uploads.is_cancelling(&attempt_id) {
                    let should_rearm = self.uploads.has_upload_file(&attempt_id);
                    self.ui.held.update(|held| {
                        held.insert((peer, pending.history_index));
                    });
                    self.show_upload_view(peer, &pending, UploadState::Paused(e.clone()));
                    drop(active_guard);
                    if should_rearm {
                        self.uploads.mark_start_waiting_needed();
                        self.uploads.record_start_waiting_transient_failure(None);
                    }
                }
                return Err(e);
            }
            Err(CommitNewUploadErr::Cancelling) => {
                if self.is_live(vgen) {
                    self.uploads.put_staged_allocation(attempt_id, peer, upload);
                }
                drop(alloc_slot);
                return Ok(());
            }
            Err(CommitNewUploadErr::ContactGone) => {
                self.cancel_allocated_upload_or_stage_peerless(vgen, &server, upload)
                    .await;
                drop(alloc_slot);
                return Ok(());
            }
            Err(CommitNewUploadErr::Storage(e)) => {
                if self.is_live(vgen) {
                    self.cancel_allocated_upload_or_stage_peerless(vgen, &server, upload)
                        .await;
                    drop(alloc_slot);
                    if self.is_live(vgen)
                        && !active_guard.is_aborted()
                        && !self.uploads.is_cancelling(&attempt_id)
                    {
                        let should_rearm = self.uploads.has_upload_file(&attempt_id);
                        self.ui.held.update(|held| {
                            held.insert((peer, pending.history_index));
                        });
                        self.show_upload_view(peer, &pending, UploadState::Paused(e.clone()));
                        drop(active_guard);
                        if should_rearm {
                            self.uploads.mark_start_waiting_needed();
                            self.uploads.record_start_waiting_transient_failure(None);
                        }
                    }
                }
                return Err(e);
            }
        };

        let _ = self
            .flush_through_index(&peer, promoted.history_index, background)
            .await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        if active_guard.is_aborted() || self.uploads.is_cancelling(&attempt_id) {
            return Ok(());
        }

        self.run_upload_chunks_with_guard(
            vgen,
            peer,
            conv_gen,
            promoted,
            upload,
            file,
            VerifiedResume::fresh(),
            &active_guard,
            background,
        )
        .await
    }

    /// Execute the chunk encryption & `PutChunk` loop for an `UPLOAD_PHASE_UPLOADING` attempt,
    /// strictly enforcing anti-nonce-reuse checkpoints before encryption and zero locks across RPCs.
    #[allow(clippy::too_many_arguments)]
    async fn run_upload_chunks_with_guard(
        &self,
        vgen: u64,
        peer: AccountId,
        conv_gen: u64,
        mut pending: PendingUpload,
        upload: Upload,
        file: ChunkSource,
        mut verified: VerifiedResume,
        active_guard: &ActiveAttemptGuard,
        background: bool,
    ) -> Result<(), String> {
        let Some(attempt_id) = pending.attempt_id_array() else {
            return Err("corrupt attempt_id".into());
        };
        let relay_id = *upload.id();
        let total_chunks = upload.chunks();
        let server = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            if active_guard.is_aborted() || self.uploads.is_cancelling(&attempt_id) {
                return Ok(());
            }
            guard.as_ref().ok_or("locked")?.server.clone()
        };
        let signs_in_here = same_server(&server, &origin());
        let mut pending_flush_after_reconcile = pending.encrypted > pending.uploaded;

        while pending.uploaded < total_chunks {
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            if active_guard.is_aborted() || self.uploads.is_cancelling(&attempt_id) {
                return Ok(());
            }
            let index = pending.uploaded;

            // 1. Obtain exact verified plaintext chunk outside `Engine::inner`.
            let plaintext = if let Some(verified_bytes) = verified.verified_chunks.remove(&index) {
                verified_bytes
            } else {
                let raw = match read_chunk(&file, index, pending.size).await {
                    Ok(bytes) => bytes,
                    Err(e) => {
                        if active_guard.is_aborted() || self.uploads.is_cancelling(&attempt_id) {
                            return Ok(());
                        }
                        self.uploads.remove_upload_file_if_same(&attempt_id, &file);
                        self.uploads.clear_paused_for_sign_in(&attempt_id);
                        if self.is_live(vgen)
                            && !active_guard.is_aborted()
                            && !self.uploads.is_cancelling(&attempt_id)
                        {
                            self.show_upload_view(peer, &pending, UploadState::Paused(e.clone()));
                        }
                        return Err(e);
                    }
                };
                if !self.is_live(vgen) {
                    return Err("locked".into());
                }
                if active_guard.is_aborted() || self.uploads.is_cancelling(&attempt_id) {
                    return Ok(());
                }
                let Some(expected_len) = expected_chunk_len(pending.size, index, total_chunks)
                else {
                    return Err(format!("the upload of {} is corrupt", pending.name));
                };
                if raw.len() != expected_len {
                    self.uploads.remove_upload_file_if_same(&attempt_id, &file);
                    self.uploads.clear_paused_for_sign_in(&attempt_id);
                    let msg = format!("that is not {}, or it changed", pending.name);
                    if self.is_live(vgen)
                        && !active_guard.is_aborted()
                        && !self.uploads.is_cancelling(&attempt_id)
                    {
                        self.show_upload_view(peer, &pending, UploadState::Paused(msg.clone()));
                    }
                    return Err(msg);
                }
                raw
            };
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            if active_guard.is_aborted() || self.uploads.is_cancelling(&attempt_id) {
                return Ok(());
            }

            // 2. Persist pre-encryption watermark (`PrepareEncrypt`) BEFORE encrypting chunk `index`!
            let state = AttemptState::Uploading {
                history_index: pending.history_index,
                total_chunks,
                uploaded: pending.uploaded,
                encrypted: pending.encrypted,
                outbox: OutboxLink::Undispatched,
            };
            let tr = transition_attempt(state, AttemptEvent::PrepareEncrypt { index });
            if tr.effects.contains(&AttemptEffect::PersistPendingUpload) {
                verified.hasher.update(plaintext.as_slice());
                pending.encrypted = index + 1;
                pending.prefix_hash = verified.hasher.clone().finalize().to_vec();
                pending.sealed_chunk_hash = Sha256::digest(plaintext.as_slice()).to_vec();
                let save_res = {
                    let guard = self.lock_inner().await;
                    if !self.is_live(vgen) {
                        return Err("locked".into());
                    }
                    if active_guard.is_aborted() || self.uploads.is_cancelling(&attempt_id) {
                        return Ok(());
                    }
                    let Some(inner) = guard.as_ref() else {
                        return Err("locked".into());
                    };
                    let still_exists = inner
                        .vault
                        .tracked_upload_checkpoints(Some(&peer))
                        .iter()
                        .any(|cp| {
                            cp.attempt_id.as_slice() == attempt_id.as_slice()
                                && cp.conversation_gen == conv_gen
                                && cp.is_uploading()
                        });
                    if !still_exists {
                        self.uploads.remove_upload_file(&attempt_id);
                        self.uploads.clear_paused_for_sign_in(&attempt_id);
                        self.remove_upload_view(&attempt_id);
                        return Ok(());
                    }
                    inner.vault.save_upload(&peer, &pending).await
                };
                if let Err(e) = save_res {
                    if active_guard.is_aborted() || self.uploads.is_cancelling(&attempt_id) {
                        return Ok(());
                    }
                    let msg = describe(&e);
                    if self.is_live(vgen)
                        && !active_guard.is_aborted()
                        && !self.uploads.is_cancelling(&attempt_id)
                    {
                        self.show_upload_view(peer, &pending, UploadState::Paused(msg.clone()));
                    }
                    return Err(msg);
                }
            }

            // 3. Encrypt chunk `index` (enforced by `session::attachment::Upload` nonce guard).
            let chunk_plain_len = plaintext.len() as u64;
            let ciphertext = upload
                .try_encrypt(index, plaintext.as_slice())
                .map_err(|e| describe(&e))?;
            drop(plaintext);

            // 4. Transmit `PutChunk(index)` strictly outside `Engine::inner` with backoff retries
            //    and smooth byte-level progress updates to `ui.uploads`.
            let base_done = u64::from(index) * session::attachment::CHUNK_SIZE as u64;
            let total_size = pending.size;
            let ui_uploads = self.ui.uploads;
            let shutting_down = self.shutting_down.clone();
            let progress: crate::transport::Progress = Rc::new(move |sent, of| {
                if shutting_down.get() || crate::glue::lock_released() {
                    return;
                }
                let part = chunk_plain_len
                    .saturating_mul(sent)
                    .checked_div(of)
                    .unwrap_or(0);
                let done = base_done.saturating_add(part).min(total_size);
                ui_uploads.update(|uploads| {
                    if let Some(view) = uploads.iter_mut().find(|u| u.attempt_id == attempt_id)
                        && matches!(view.state, UploadState::Running)
                    {
                        view.done = view.done.max(done);
                    }
                });
            });
            let client = Fetch::reporting_without_refused_hook(&server, progress);
            let mut wait = RETRY_MIN;
            let deadline_ms =
                monotonic_now_ms().saturating_add(u64::try_from(STALLED).unwrap_or(60_000));
            let mut retried_after_auth = false;
            loop {
                if !self.is_live(vgen) {
                    return Err("locked".into());
                }
                // R9-4: Honor a latched user cancellation immediately before EVERY `PutChunk`
                // attempt (both the first PUT after async file read / `PrepareEncrypt` and retries
                // after backoff sleep) so the worker cannot finish the final chunk while Cancel is
                // waiting on `peer_flush_lock` (R1).
                if active_guard.is_cancelled() {
                    return Ok(());
                }
                let auth_epoch = self.startup.origin_auth_epoch();
                let sign_out_gen = self.startup.sign_out_gen();
                // Poll cancellation FIRST so an already-cancelled attempt never starts an XHR,
                // while an in-flight XHR is dropped and aborted immediately on cancel or teardown.
                let put_res = match select(
                    Box::pin(active_guard.cancelled()),
                    Box::pin(upload.put(&client, index, &ciphertext)),
                )
                .await
                {
                    Either::Left(((), _)) => return Ok(()),
                    Either::Right((res, _)) => res,
                };
                match put_res {
                    Ok(()) => {
                        if signs_in_here {
                            self.on_origin_auth_proven_async(vgen, sign_out_gen).await;
                        }
                        break;
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => {
                        // Record synchronously BEFORE awaiting `peer_flush_lock` so a concurrent
                        // flush holding `peer_flush_lock` cannot first-dispatch the dead pointer.
                        self.uploads.record_pending_termination(
                            attempt_id,
                            peer,
                            conv_gen,
                            AttemptEvent::RelayNotFound,
                        );
                        if self
                            .apply_attempt_termination(
                                vgen,
                                peer,
                                attempt_id,
                                AttemptEvent::RelayNotFound,
                            )
                            .await
                            .is_err()
                        {
                            self.uploads.set_restore_needed(true);
                        }
                        return Ok(());
                    }
                    Err(e) if e.kind() == ErrorKind::SignInRequired && signs_in_here => {
                        if active_guard.is_cancelled() {
                            return Ok(());
                        }
                        if !retried_after_auth && self.startup.origin_auth_epoch() != auth_epoch {
                            retried_after_auth = true;
                            continue;
                        }
                        if self.is_live(vgen) && !active_guard.is_cancelled() {
                            self.uploads.mark_paused_for_sign_in(attempt_id, peer);
                            self.uploads.set_waiting_uploads_wait_sign_in(true);
                            self.uploads.mark_start_waiting_needed();
                            self.show_upload_view(
                                peer,
                                &pending,
                                UploadState::Paused(WAITS_SIGN_IN.into()),
                            );
                            if !background {
                                self.ask_sign_in();
                            }
                        }
                        return Err(WAITS_SIGN_IN.into());
                    }
                    Err(e) if e.kind() == ErrorKind::SignInRequired => {
                        if active_guard.is_cancelled() {
                            return Ok(());
                        }
                        let msg = NOT_SIGNED_IN_HERE.to_string();
                        if self.is_live(vgen) && !active_guard.is_cancelled() {
                            self.show_upload_view(peer, &pending, UploadState::Paused(msg.clone()));
                        }
                        return Err(msg);
                    }
                    Err(e) if e.is_server_refusal() => {
                        // Record synchronously BEFORE awaiting auth bookkeeping or `peer_flush_lock`.
                        self.uploads.record_pending_termination(
                            attempt_id,
                            peer,
                            conv_gen,
                            AttemptEvent::RelayPermanentError,
                        );
                        if signs_in_here {
                            self.on_origin_auth_proven_async(vgen, sign_out_gen).await;
                        }
                        let msg = describe(&e);
                        if self
                            .apply_attempt_termination(
                                vgen,
                                peer,
                                attempt_id,
                                AttemptEvent::RelayPermanentError,
                            )
                            .await
                            .is_err()
                        {
                            self.uploads.set_restore_needed(true);
                        }
                        return Err(msg);
                    }
                    Err(e) => {
                        if active_guard.is_cancelled() {
                            return Ok(());
                        }
                        let server_delay = e
                            .retry_after_ms()
                            .map_or(0, |ms| ms.min(MAX_RETRY_AFTER_MS));
                        if let Some(ms) = e.retry_after_ms() {
                            self.uploads.record_start_waiting_retry_after(ms);
                        }
                        let remaining_budget = deadline_ms.saturating_sub(monotonic_now_ms());
                        let Some(sleep_ms) = chunk_retry_sleep_ms(
                            u64::try_from(wait).unwrap_or(RETRY_MIN as u64),
                            server_delay,
                            remaining_budget,
                        ) else {
                            let msg = describe(&e);
                            if self.is_live(vgen) && !active_guard.is_cancelled() {
                                self.show_upload_view(
                                    peer,
                                    &pending,
                                    UploadState::Paused(msg.clone()),
                                );
                            }
                            return Err(msg);
                        };
                        if self.is_live(vgen) && !active_guard.is_cancelled() {
                            self.show_upload_view(peer, &pending, UploadState::Retrying);
                        }
                        let sleep_i32 = i32::try_from(sleep_ms).unwrap_or(RETRY_MAX);
                        match select(
                            Box::pin(active_guard.cancelled()),
                            Box::pin(sleep(sleep_i32)),
                        )
                        .await
                        {
                            Either::Left(((), _)) => return Ok(()),
                            Either::Right(((), _)) => {}
                        }
                        if monotonic_now_ms() >= deadline_ms {
                            let msg = describe(&e);
                            if self.is_live(vgen) && !active_guard.is_cancelled() {
                                self.show_upload_view(
                                    peer,
                                    &pending,
                                    UploadState::Paused(msg.clone()),
                                );
                            }
                            return Err(msg);
                        }
                        wait = (wait * 2).min(RETRY_MAX);
                    }
                }
            }

            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            if active_guard.is_aborted() || self.uploads.is_cancelling(&attempt_id) {
                return Ok(());
            }

            // 5. Cache encrypted chunk locally so sender previews work offline too.
            let _ = self
                .keep_chunk_for_gen(&peer, &relay_id, index, &ciphertext, Some(conv_gen))
                .await;

            // 6. Commit `ChunkUploaded(index)` under `Engine::inner` ONLY if attempt still exists.
            let state_after_put = AttemptState::Uploading {
                history_index: pending.history_index,
                total_chunks,
                uploaded: pending.uploaded,
                encrypted: pending.encrypted,
                outbox: OutboxLink::Undispatched,
            };
            let tr = transition_attempt(state_after_put, AttemptEvent::ChunkUploaded { index });
            let finished = matches!(tr.next, AttemptState::Completed);

            let (commit_ok, has_undispatched_outbox) = {
                let guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    return Err("locked".into());
                }
                if active_guard.is_aborted() || self.uploads.is_cancelling(&attempt_id) {
                    // Preserve `PendingUpload` + `UploadCheckpoint` (and relay credentials) while
                    // cancellation is waiting on `peer_flush_lock` (`R7-2`).
                    return Ok(());
                }
                let Some(inner) = guard.as_ref() else {
                    return Err("locked".into());
                };
                let still_exists = inner
                    .vault
                    .tracked_upload_checkpoints(Some(&peer))
                    .iter()
                    .any(|cp| {
                        cp.attempt_id.as_slice() == attempt_id.as_slice()
                            && cp.conversation_gen == conv_gen
                            && cp.is_uploading()
                    });
                if !still_exists {
                    // Cancelled or chat deleted while `PutChunk` was in flight: exit cleanly
                    // without resurrecting `PendingUpload` or UI card!
                    self.uploads.remove_upload_file(&attempt_id);
                    self.uploads.clear_paused_for_sign_in(&attempt_id);
                    self.remove_upload_view(&attempt_id);
                    return Ok(());
                }
                let has_undispatched = inner.contacts.iter().any(|c| {
                    c.peer == peer
                        && c.state.conversation_gen == conv_gen
                        && c.state
                            .outbox
                            .iter()
                            .any(|o| o.history_index == pending.history_index && !o.dispatched)
                });
                let res = if finished {
                    inner.vault.forget_upload(&peer, &attempt_id).await
                } else {
                    pending.uploaded = index + 1;
                    pending.sealed_chunk_hash.clear();
                    inner.vault.save_upload(&peer, &pending).await
                };
                (res, has_undispatched)
            };
            if let Err(e) = commit_ok {
                let msg = describe(&e);
                if self.is_live(vgen) && !active_guard.is_aborted() {
                    self.show_upload_view(peer, &pending, UploadState::Paused(msg.clone()));
                }
                return Err(msg);
            }
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            if active_guard.is_aborted() || self.uploads.is_cancelling(&attempt_id) {
                return Ok(());
            }
            if finished {
                self.uploads.remove_upload_file(&attempt_id);
                self.uploads.clear_paused_for_sign_in(&attempt_id);
                self.remove_upload_view(&attempt_id);
                if has_undispatched_outbox {
                    let _ = self.flush_background(&peer).await;
                }
                return Ok(());
            }
            self.show_upload_view(peer, &pending, UploadState::Running);
            if pending_flush_after_reconcile {
                pending_flush_after_reconcile = false;
                if has_undispatched_outbox {
                    let _ = self
                        .flush_through_index(&peer, pending.history_index, true)
                        .await;
                }
            }
        }
        Ok(())
    }

    /// Reconcile `waiting_uploads_wait_sign_in` and `start_waiting_needed` after retiring or
    /// deleting an upload/peer: keep the latch set ONLY while at least one sign-in-paused upload
    /// or live-contact `WaitingSignIn` upload with a local file handle still exists.
    pub(in crate::engine) fn reconcile_waiting_sign_in_latch(
        &self,
        inner: &Inner<impl VaultStore>,
    ) {
        let has_waiting_with_file = inner
            .vault
            .tracked_upload_checkpoints(None)
            .into_iter()
            .any(|cp| {
                cp.is_waiting()
                    && <[u8; 16]>::try_from(cp.attempt_id.as_slice())
                        .ok()
                        .is_some_and(|aid| self.uploads.has_upload_file(&aid))
                    && inner.contacts.iter().any(|c| {
                        c.peer.as_bytes().as_slice() == cp.peer.as_slice()
                            && c.state.conversation_gen == cp.conversation_gen
                    })
            });
        if !self.uploads.has_any_paused_for_sign_in() && !has_waiting_with_file {
            self.uploads.set_waiting_uploads_wait_sign_in(false);
            self.uploads.clear_start_waiting_needed();
        }
    }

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
            self.uploads.abort_attempt(&attempt_id);
            self.uploads.remove_upload_file(&attempt_id);
            self.uploads.clear_paused_for_sign_in(&attempt_id);
            self.remove_upload_view(&attempt_id);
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
            if !self.shutting_down.get() && !crate::glue::lock_released() {
                self.ui.uploads.update(|uploads| {
                    if let Some(view) = uploads.iter_mut().find(|u| u.attempt_id == attempt_id) {
                        if !matches!(view.state, UploadState::Paused(_)) {
                            view.state = UploadState::Paused(msg.clone());
                        }
                        if view.waiting_sign_in {
                            rearm_waiting = true;
                        }
                    }
                });
            }
            if rearm_waiting && self.uploads.has_upload_file(&attempt_id) {
                self.uploads.mark_start_waiting_needed();
                self.uploads.record_start_waiting_transient_failure(None);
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
            self.apply_attempt_termination_locked(vgen, inner, peer, attempt_id, event)
                .await?
        };

        if needs_delete_drain {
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
    async fn apply_attempt_termination_locked(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: AccountId,
        attempt_id: [u8; 16],
        event: AttemptEvent,
    ) -> Result<(bool, bool), String> {
        // R9-5: While explicit `UserCancel` is latched (waiting on R1), never allow a racing
        // automatic termination (`RelayPermanentError`, `RelayNotFound`, `OutboxPermanentRefusal`)
        // to consume the checkpoint first (e.g. staging a conditional delete that preserves a
        // completed blob); keep the checkpoint and pending termination intact so `UserCancel`
        // commits its unconditional delete (or restore retries automatic termination if cancel fails).
        if event != AttemptEvent::UserCancel && self.uploads.is_cancelling(&attempt_id) {
            return Err("cancellation in progress".into());
        }
        let Some(cp) = inner
            .vault
            .tracked_upload_checkpoints(Some(&peer))
            .into_iter()
            .find(|c| c.attempt_id.as_slice() == attempt_id.as_slice())
        else {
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
            self.reconcile_waiting_sign_in_latch(inner);
            self.remove_upload_view(&attempt_id);
            return Ok((staged_enqueued, false));
        };
        let outbox_link = outbox_link_for(inner, &peer, cp.history_index);
        let loaded = match inner.vault.upload(&peer, &attempt_id).await {
            Ok(v) => v,
            Err(crate::vault::Error::Corrupt(_)) => None,
            Err(e) => return Err(describe(&e)),
        };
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
            self.uploads.clear_pending_termination(&attempt_id);
            return Ok((false, false));
        }

        let relay_id_bytes = loaded
            .as_ref()
            .map(|p| p.relay_id.clone())
            .unwrap_or_else(|| cp.relay_id.clone());
        let relay_id_arr = <[u8; 16]>::try_from(relay_id_bytes.as_slice()).ok();
        let mut key_bytes = loaded.as_ref().map(|p| p.key.clone()).unwrap_or_default();
        let upload_token_bytes = loaded.as_ref().map(|p| p.token.clone()).unwrap_or_default();
        let mut expires = loaded.as_ref().map_or(0, |p| p.expires);

        let live_same_gen = inner
            .contacts
            .iter()
            .any(|c| c.peer == peer && c.state.conversation_gen == cp.conversation_gen);

        let fail_outbox = tr.effects.contains(&AttemptEffect::FailUndispatchedOutbox);
        let mark_gone = tr.effects.contains(&AttemptEffect::MarkHistoryGone);
        let needs_key_for_delete = key_bytes.is_empty()
            && tr
                .effects
                .iter()
                .any(|e| matches!(e, AttemptEffect::EnqueueRelayDelete { .. }));
        let loaded_entry = if live_same_gen && (fail_outbox || mark_gone || needs_key_for_delete) {
            match inner.vault.entry(&peer, cp.history_index).await {
                Ok(v) => v,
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

        let mut history_updates: Vec<(AccountId, u64, HistoryEntry)> = Vec::new();
        let mut outbox_updates: Vec<(AccountId, u64, Option<OutgoingRecord>)> = Vec::new();
        let mut removed_outgoing: Option<crate::vault::Outgoing> = None;
        let mut removed_outbox = false;
        let mut removed_previously_announced = false;
        let mut removed_prior_place = 0u64;

        if live_same_gen {
            let relayed_in_flight = inner
                .in_flight_push
                .get(&peer)
                .is_some_and(|f| f.history_index == cp.history_index && f.relayed);
            // Retire any undispatched outbox row owned by this attempt (including a
            // `previously_announced` resend when `mark_gone` confirms the relay blob is dead or
            // unconditionally cancelled) so trailing FIFO messages never wedge behind a dead head.
            if (fail_outbox || mark_gone)
                && !relayed_in_flight
                && let Some(contact) = inner.contact(&peer)
                && let Some(pos) = contact.state.outbox.iter().position(|o| {
                    o.history_index == cp.history_index
                        && !o.dispatched
                        && !o.non_attachment
                        && (o.upload_attempt_id.as_slice() == attempt_id.as_slice()
                            || (cp.is_waiting()
                                && o.awaits_upload
                                && o.upload_attempt_id.is_empty())
                            || (!cp.is_waiting()
                                && relay_id_bytes.len() == 16
                                && o.attachment_id == relay_id_bytes))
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
                    .any(|o| o.history_index == cp.history_index);
                if !has_remaining {
                    outbox_updates.push((peer, cp.history_index, None));
                }
                removed_outbox = true;
            }

            if let Some(mut entry) = loaded_entry {
                if let Some(Kind::Attachment(ptr)) =
                    entry.content.as_ref().and_then(|c| c.kind.as_ref())
                {
                    if key_bytes.is_empty() && ptr.id == relay_id_bytes {
                        key_bytes = ptr.key.clone();
                    }
                    if expires == 0 {
                        expires = ptr.expires;
                    }
                }
                if fail_outbox || removed_outbox || mark_gone {
                    if (fail_outbox || removed_outbox) && entry.delivery() == Delivery::Pending {
                        if removed_previously_announced {
                            entry.set_delivery(Delivery::Sent);
                            if entry.place == 0 && removed_prior_place > 0 {
                                entry.place = removed_prior_place;
                            }
                        } else {
                            entry.set_delivery(Delivery::Failed);
                        }
                    }
                    entry.gone = true;
                    history_updates.push((peer, cp.history_index, entry));
                }
            } else if let Some(ref rem) = removed_outgoing {
                // R9-11: When `HistoryEntry` is corrupt/missing and we are deleting the
                // `OutgoingRecord` and `PendingUpload`, reconstruct a digest-verified tombstone
                // (falling back to authenticated `PendingUpload` metadata for the placeholder if
                // `OutgoingRecord` is sealed/corrupt/unverified) BEFORE committing deletions so
                // cancellation/termination never erases the last recoverable history content.
                let mut tombstone = match inner
                    .build_failed_tombstone_entry(
                        &peer,
                        cp.history_index,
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
                    Ok(t) => t,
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
                if let Some(ref p) = loaded
                    && let Some(Kind::Attachment(ptr)) =
                        tombstone.content.as_mut().and_then(|c| c.kind.as_mut())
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
                tombstone.gone = true;
                if tombstone.content.is_some() || rem.previously_announced {
                    if let Some(c) = inner.contact(&peer) {
                        c.state.history_len =
                            c.state.history_len.max(cp.history_index.saturating_add(1));
                    }
                    history_updates.push((peer, cp.history_index, tombstone));
                }
            }
            let server_now = inner.client.clock().now();
            if mark_gone
                && let Some(rid) = relay_id_arr
                && let Some(contact) = inner.contact(&peer)
            {
                contact.record_deleted_attachment(&rid, expires, server_now);
            }
        }

        let mut enqueued_delete = false;
        for eff in &tr.effects {
            if let AttemptEffect::EnqueueRelayDelete {
                only_if_incomplete,
                peerless,
            } = *eff
                && relay_id_bytes.len() == 16
                && (key_bytes.len() == 32 || upload_token_bytes.len() == 16)
            {
                let server_now = inner.client.clock().now();
                if !(expires > 0 && expires <= server_now) {
                    let row = PendingAttachmentDelete {
                        id: relay_id_bytes.clone(),
                        key: key_bytes.clone(),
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
                        history_index: (!peerless && live_same_gen).then_some(cp.history_index),
                        upload_token: upload_token_bytes.clone(),
                        only_if_incomplete,
                        expires,
                    };
                    if !enqueue_pending_delete(
                        &mut inner.state.pending_attachment_deletes,
                        row,
                        server_now,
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

        // Signal abort INSIDE `Engine::inner` strictly AFTER commit succeeds so every racing
        // task (resume/promote/PutChunk) observes `is_aborted() == true` and cannot resurrect
        // the card or re-insert file handles, while a failed commit never freezes a Running card.
        self.uploads.abort_attempt(&attempt_id);
        self.uploads.clear_pending_termination(&attempt_id);
        self.uploads.remove_upload_file(&attempt_id);
        self.uploads.clear_paused_for_sign_in(&attempt_id);
        self.reconcile_waiting_sign_in_latch(inner);
        self.remove_upload_view(&attempt_id);
        if let Some(rid) = relay_id_arr {
            self.uploads.remove_preview_files_for_relay_id(&peer, &rid);
            self.media.remove_attachment_chunks(&peer, &rid);
        }
        self.ui.held.update(|held| {
            held.remove(&(peer, cp.history_index));
        });
        if removed_outbox {
            self.queue.clear_peer_sign_in_wait(&peer);
            for (p, idx, rec) in &outbox_updates {
                if rec.is_none() {
                    self.queue.notify_outbox_index_settled(p, *idx);
                }
            }
        }
        if live_same_gen {
            if mark_gone || history_updates.iter().any(|(_, _, e)| e.gone) {
                self.ui.gone.update(|gone| {
                    gone.insert((peer, cp.history_index));
                });
            }
            if !history_updates.is_empty() {
                let ui_changes: Vec<(u64, HistoryEntry)> = history_updates
                    .iter()
                    .map(|(_, idx, e)| (*idx, e.clone()))
                    .collect();
                self.show_changes(inner, &peer, &ui_changes);
            }
            self.ui.files_revision.update(|v| {
                *v = v.wrapping_add(1);
            });
        }
        let has_relayed_in_flight = inner.in_flight_push.get(&peer).is_some_and(|f| f.relayed);
        Ok((enqueued_delete, removed_outbox || has_relayed_in_flight))
    }

    /// Cancel a held outgoing message at `(peer, index, expected_gen)` so trailing messages go.
    ///
    /// Makes the upload-cancellation vs outbox-settlement decision atomically under
    /// `peer_flush_lock` (R1) + `Engine::inner` (R5) so a concurrent flush cannot dispatch a
    /// promoted pointer between inspection and cancellation.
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

        // R9-2: Latch cancellation on any generation-matched, undispatched, tracked upload attempt
        // under R5 BEFORE waiting on `peer_flush_lock` (R1) — mirroring `cancel_upload_attempt` —
        // so an in-flight `StartUpload` promotion + existing flusher holding R1 cannot promote,
        // dispatch, and settle the attachment pointer before `cancel_held` acquires R1.
        let pre_latched_attempt: Option<[u8; 16]> = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let Some(inner) = guard.as_ref() else {
                return Err("locked".into());
            };
            match inner.contacts.iter().find(|c| c.peer == peer) {
                Some(contact) => {
                    let conv_gen = contact.state.conversation_gen;
                    if expected_gen != 0 && conv_gen != expected_gen {
                        return Err("chat changed".into());
                    }
                    let relayed_in_flight = inner
                        .in_flight_push
                        .get(&peer)
                        .is_some_and(|f| f.history_index == index && f.relayed);
                    if relayed_in_flight {
                        None
                    } else {
                        let tracked = contact
                            .state
                            .outbox
                            .iter()
                            .find(|o| {
                                o.history_index == index
                                    && !o.dispatched
                                    && !o.protects_completed_blob()
                            })
                            .and_then(|target_outgoing| {
                                <[u8; 16]>::try_from(target_outgoing.upload_attempt_id.as_slice())
                                    .ok()
                                    .or_else(|| {
                                        if !target_outgoing.non_attachment {
                                            inner
                                                .vault
                                                .tracked_upload_checkpoints(Some(&peer))
                                                .into_iter()
                                                .find(|cp| {
                                                    cp.conversation_gen == conv_gen
                                                        && cp.history_index == index
                                                        && (target_outgoing
                                                            .attachment_id
                                                            .is_empty()
                                                            || cp.relay_id
                                                                == target_outgoing.attachment_id)
                                                })
                                                .and_then(|cp| {
                                                    <[u8; 16]>::try_from(cp.attempt_id.as_slice())
                                                        .ok()
                                                })
                                        } else {
                                            None
                                        }
                                    })
                                    .filter(|aid| {
                                        inner
                                            .vault
                                            .tracked_upload_checkpoints(Some(&peer))
                                            .iter()
                                            .any(|cp| {
                                                cp.attempt_id.as_slice() == aid.as_slice()
                                                    && cp.conversation_gen == conv_gen
                                            })
                                    })
                            });
                        if let Some(aid) = tracked {
                            self.uploads.latch_cancel(aid);
                        }
                        tracked
                    }
                }
                None => {
                    if expected_gen != 0 {
                        return Err("chat changed".into());
                    }
                    None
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

        let res: Result<(bool, bool), String> = async {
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
                return Ok((false, false));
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
                    c.state
                        .outbox
                        .iter()
                        .position(|o| o.history_index == index && !o.dispatched)
                        .or_else(|| {
                            c.state
                                .outbox
                                .iter()
                                .position(|o| o.history_index == index && o.dispatched)
                        })
                })
            };
            let Some(pos) = pos else {
                self.ui.held.update(|held| {
                    held.remove(&(peer, index));
                });
                return Ok((false, false));
            };

            let target_outgoing = inner.contact(&peer).unwrap().state.outbox[pos].clone();
            let tracked_attempt = if !target_outgoing.dispatched
                && !target_outgoing.protects_completed_blob()
            {
                let candidate = <[u8; 16]>::try_from(target_outgoing.upload_attempt_id.as_slice())
                    .ok()
                    .or_else(|| {
                        if !target_outgoing.non_attachment {
                            inner
                                .vault
                                .tracked_upload_checkpoints(Some(&peer))
                                .into_iter()
                                .find(|cp| {
                                    cp.conversation_gen == conv_gen
                                        && cp.history_index == index
                                        && (target_outgoing.attachment_id.is_empty()
                                            || cp.relay_id == target_outgoing.attachment_id)
                                })
                                .and_then(|cp| <[u8; 16]>::try_from(cp.attempt_id.as_slice()).ok())
                        } else {
                            None
                        }
                    });
                candidate.filter(|aid| {
                    inner
                        .vault
                        .tracked_upload_checkpoints(Some(&peer))
                        .iter()
                        .any(|cp| {
                            cp.attempt_id.as_slice() == aid.as_slice()
                                && cp.conversation_gen == conv_gen
                        })
                })
            } else {
                None
            };

            if let Some(attempt_id) = tracked_attempt {
                self.apply_attempt_termination_locked(
                    vgen,
                    inner,
                    peer,
                    attempt_id,
                    AttemptEvent::UserCancel,
                )
                .await
            } else if target_outgoing.dispatched {
                // Already dispatched once before retry hit `SignInRequired`: settle via
                // `Step::Unknown` semantics with `allow_resend_after_delete = false` (`R7-3`) so
                // explicit cancellation consumes any `resend_after_delete` intent instead of
                // resurrecting the message onto the replacement chat, while preserving any
                // possibly-announced relay blob and advancing trailing FIFO messages.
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
                self.queue.clear_peer_sign_in_wait(&peer);
                self.ui.held.update(|held| {
                    held.remove(&(peer, index));
                });
                Ok((false, true))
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

                let loaded_entry = match inner.vault.entry(&peer, index).await {
                    Ok(v) => v,
                    Err(crate::vault::Error::Corrupt(_)) => None,
                    Err(e) => return Err(describe(&e)),
                };
                // R9-3: Verify direction, content digest, and attachment identity before reading
                // `already_sent`, mutating `HistoryEntry`, or extracting relay-delete credentials
                // from `loaded_entry` so cancelling a colliding held text can never mark an
                // unrelated incoming/sibling attachment gone or delete it from the relay.
                let entry_matches = match loaded_entry.as_ref() {
                    Some(entry) => inner
                        .entry_matches_outbox_item(
                            &peer,
                            index,
                            entry,
                            &target_outgoing.attachment_id,
                            target_outgoing.awaits_upload,
                            target_outgoing.non_attachment,
                            &target_outgoing.content_digest,
                            false,
                        )
                        .await
                        .map_err(|e| describe(&e))?,
                    None => false,
                };
                let already_sent = target_outgoing.previously_announced
                    || (entry_matches
                        && loaded_entry.as_ref().is_some_and(|e| {
                            e.outgoing
                                && !e.gone
                                && matches!(
                                    e.delivery(),
                                    Delivery::Sent | Delivery::Read | Delivery::Downloaded
                                )
                        }));
                let protect_blob = already_sent || target_outgoing.blob_may_be_announced;
                // R8-10: When `HistoryEntry` is corrupt/missing and an intact unsealed
                // `OutgoingRecord` exists, reconstruct digest-verified content (including sent
                // text resends, preserving `Delivery::Sent` + `prior_place`) BEFORE deleting
                // `OutgoingRecord(peer, index)` so cancellation never erases the last copy.
                let recovered_tombstone = if loaded_entry.is_none() && !target_outgoing.sealed {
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
                        .map_err(|e| describe(&e))?;
                    Some(tombstone)
                } else {
                    None
                };

                inner.contact(&peer).unwrap().state.outbox.remove(pos);
                let has_remaining_outbox = inner
                    .contact(&peer)
                    .unwrap()
                    .state
                    .outbox
                    .iter()
                    .any(|o| o.history_index == index);
                let mut history_updates = Vec::new();
                let mut enqueued_delete = false;
                let mut cleared_relay_id: Option<[u8; 16]> = None;
                let mut stage_ptr: Option<(Vec<u8>, Vec<u8>, u64)> = None;

                if let Some(mut entry) = loaded_entry {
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
                            }
                        } else {
                            if entry.delivery() == Delivery::Pending {
                                entry.set_delivery(Delivery::Failed);
                            }
                            if !target_outgoing.non_attachment
                                && !protect_blob
                                && let Some(kind @ Kind::Attachment(ptr)) =
                                    entry.content.as_ref().and_then(|c| c.kind.as_ref())
                                && (target_outgoing.attachment_id.len() != 16
                                    || ptr.id == target_outgoing.attachment_id)
                                && (target_outgoing.content_digest.len() != 32
                                    || crate::vault::content_kind_digest_of(kind)
                                        == target_outgoing.content_digest)
                            {
                                entry.gone = true;
                                stage_ptr = Some((ptr.id.clone(), ptr.key.clone(), ptr.expires));
                            }
                            history_updates.push((peer, index, entry));
                        }
                    }
                } else if let Some(mut tombstone) = recovered_tombstone {
                    if !target_outgoing.non_attachment
                        && !protect_blob
                        && let Some(Kind::Attachment(ptr)) =
                            tombstone.content.as_ref().and_then(|c| c.kind.as_ref())
                        && (target_outgoing.attachment_id.len() != 16
                            || ptr.id == target_outgoing.attachment_id)
                    {
                        tombstone.gone = true;
                        stage_ptr = Some((ptr.id.clone(), ptr.key.clone(), ptr.expires));
                    }
                    if tombstone.content.is_some() || already_sent {
                        if let Some(c) = inner.contact(&peer) {
                            c.state.history_len = c.state.history_len.max(index.saturating_add(1));
                        }
                        history_updates.push((peer, index, tombstone));
                    }
                }

                if let Some((ptr_id, ptr_key, ptr_expires)) = stage_ptr
                    && let Ok(rid) = <[u8; 16]>::try_from(ptr_id.as_slice())
                {
                    cleared_relay_id = Some(rid);
                    let server_now = inner.client.clock().now();
                    inner.contact(&peer).unwrap().record_deleted_attachment(
                        &rid,
                        ptr_expires,
                        server_now,
                    );
                    if ptr_key.len() == 32 && !(ptr_expires > 0 && ptr_expires <= server_now) {
                        if !enqueue_pending_delete(
                            &mut inner.state.pending_attachment_deletes,
                            PendingAttachmentDelete {
                                id: ptr_id,
                                key: ptr_key,
                                peer: peer.as_bytes().to_vec(),
                                conversation_gen: conv_gen,
                                history_index: Some(index),
                                upload_token: Vec::new(),
                                only_if_incomplete: false,
                                expires: ptr_expires,
                            },
                            server_now,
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
                self.queue.clear_peer_sign_in_wait(&peer);
                if !has_remaining_outbox {
                    self.queue.notify_outbox_index_settled(&peer, index);
                }
                self.ui.held.update(|held| {
                    held.remove(&(peer, index));
                });
                if !history_updates.is_empty() {
                    let ui_changes: Vec<(u64, HistoryEntry)> = history_updates
                        .iter()
                        .map(|(_, idx, e)| (*idx, e.clone()))
                        .collect();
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
                Ok((enqueued_delete, true))
            }
        }
        .await;
        drop(cancel_guard);
        let (needs_delete_drain, should_flush) = match res {
            Ok(v) => v,
            Err(msg) => {
                if let Some(aid) = pre_latched_attempt
                    && self.is_live(vgen)
                    && !self.uploads.is_cancelling(&aid)
                    && !self.uploads.is_active(&aid)
                {
                    let mut rearm_waiting = false;
                    if !self.shutting_down.get() && !crate::glue::lock_released() {
                        self.ui.uploads.update(|uploads| {
                            if let Some(view) = uploads.iter_mut().find(|u| u.attempt_id == aid) {
                                if !matches!(view.state, UploadState::Paused(_)) {
                                    view.state = UploadState::Paused(msg.clone());
                                }
                                if view.waiting_sign_in {
                                    rearm_waiting = true;
                                }
                            }
                        });
                    }
                    if rearm_waiting && self.uploads.has_upload_file(&aid) {
                        self.uploads.mark_start_waiting_needed();
                        self.uploads.record_start_waiting_transient_failure(None);
                    }
                }
                return Err(msg);
            }
        };

        if needs_delete_drain {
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

    /// Reconcile persisted `UploadCheckpoint` / `PendingUpload` records on unlock (or retry on
    /// sync after a transient IDB error):
    /// - Preserves isolated-contact uploads untouched.
    /// - Cleans up completed, expired, deleted, orphan, stale-gen, and corrupt upload records
    ///   atomically (staging durable `PendingAttachmentDelete` when needed).
    /// - Populates `ui.uploads` and `ui.held` for intact resumable uploads.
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
                        .tracked_upload_checkpoints(Some(&peer))
                        .iter()
                        .any(|cp| {
                            cp.attempt_id.as_slice() == attempt_id.as_slice()
                                && cp.conversation_gen == expected_gen
                        })
                })
            };
            if !matches_gen {
                self.uploads.clear_pending_termination(&attempt_id);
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
                Ok(list) => list,
                Err(_) => {
                    had_transient_err = true;
                    Vec::new()
                }
            };
            let server_now = inner.client.clock().now();

            for (peer, cp, outcome) in loaded_uploads {
                if !self.is_live(vgen) {
                    return;
                }
                let Ok(attempt_id) = <[u8; 16]>::try_from(cp.attempt_id.as_slice()) else {
                    continue;
                };
                // R8-3: Never advance, retire, or call `forget_upload` on an attempt whose user
                // cancellation is latched waiting on `peer_flush_lock`; retry restore later if
                // cancellation ends up failing transiently.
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
                    if staged_enqueued {
                        needs_delete_drain = true;
                    }
                    if let Some(pending) = loaded.as_ref()
                        && pending.is_uploading()
                        && pending.relay_id.len() == 16
                        && (pending.key.len() == 32 || pending.token.len() == 16)
                        && !(pending.expires > 0 && pending.expires <= server_now)
                    {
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
                            server_now,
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
                        self.uploads.abort_attempt(&attempt_id);
                        self.uploads.remove_upload_file(&attempt_id);
                        self.uploads.clear_paused_for_sign_in(&attempt_id);
                        self.reconcile_waiting_sign_in_latch(inner);
                        self.remove_upload_view(&attempt_id);
                        if let Ok(rid) = <[u8; 16]>::try_from(cp.relay_id.as_slice()) {
                            self.uploads.remove_preview_files_for_relay_id(&peer, &rid);
                            self.media.remove_attachment_chunks(&peer, &rid);
                        }
                    }
                    continue;
                }

                // Missing or corrupt `PendingUpload` for a live contact: settle undispatched outbox
                // and remove corrupt checkpoint.
                let Some(pending) = loaded else {
                    let entry_opt = match inner.vault.entry(&peer, cp.history_index).await {
                        Ok(v) => v,
                        Err(crate::vault::Error::Corrupt(_)) => None,
                        Err(_) => {
                            had_transient_err = true;
                            continue;
                        }
                    };
                    let saved_outbox = inner.contact(&peer).map(|c| c.state.outbox.clone());
                    let saved_pending = inner.state.pending_attachment_deletes.clone();
                    let mut history_updates = Vec::new();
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
                    let (ptr_is_expired, can_stage_conditional) = entry_opt
                        .as_ref()
                        .and_then(|entry| {
                            if !cp.is_uploading() {
                                return None;
                            }
                            match entry.content.as_ref().and_then(|c| c.kind.as_ref()) {
                                Some(Kind::Attachment(ptr)) if ptr.id == cp.relay_id => {
                                    let exp = ptr.expires > 0 && ptr.expires <= server_now;
                                    Some((exp, ptr.key.len() == 32 && !exp && !cp_is_deleted))
                                }
                                _ => None,
                            }
                        })
                        .unwrap_or((false, false));
                    // R9-14: Require matching attempt ID or verified attachment ownership before
                    // removing an outbox row or mutating `HistoryEntry`/`ui.held` so cleaning up a
                    // corrupt checkpoint can never delete an unrelated surviving text message.
                    let entry_matches_cp = entry_opt.as_ref().is_some_and(|entry| {
                        entry.outgoing
                            && match entry.content.as_ref().and_then(|c| c.kind.as_ref()) {
                                Some(Kind::Attachment(ptr)) => {
                                    if cp.is_waiting() {
                                        ptr.id.is_empty()
                                    } else {
                                        !cp.relay_id.is_empty() && ptr.id == cp.relay_id
                                    }
                                }
                                None => true,
                                Some(_) => false,
                            }
                    });
                    if !relayed_in_flight
                        && let Some(contact) = inner.contact(&peer)
                        && let Some(pos) = contact.state.outbox.iter().position(|o| {
                            o.history_index == cp.history_index
                                && !o.dispatched
                                && !o.non_attachment
                                && (o.upload_attempt_id.as_slice() == attempt_id.as_slice()
                                    || (cp.is_waiting()
                                        && o.awaits_upload
                                        && o.upload_attempt_id.is_empty())
                                    || (cp.is_uploading()
                                        && cp.relay_id.len() == 16
                                        && o.attachment_id == cp.relay_id))
                        })
                    {
                        // If this is an intact `previously_announced` resend and we are staging
                        // conditional relay cleanup (`only_if_incomplete: true`), KEEP the resend
                        // in `outbox` (blocked by `has_blocking_delete` in `flush`) until the relay
                        // answers `PreservedComplete` (unblocking delivery!) or `Deleted` (retiring
                        // the outbox row cleanly in `settle_deleted_targets_locked`).
                        let keep_resend_for_conditional = contact.state.outbox[pos]
                            .protects_completed_blob()
                            && can_stage_conditional;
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
                    if let Some(mut entry) = entry_opt
                        && entry_matches_cp
                    {
                        if cp.is_uploading()
                            && let Some(Kind::Attachment(ptr)) =
                                entry.content.as_ref().and_then(|c| c.kind.as_ref())
                            && ptr.id == cp.relay_id
                            && can_stage_conditional
                        {
                            if !enqueue_pending_delete(
                                &mut inner.state.pending_attachment_deletes,
                                PendingAttachmentDelete {
                                    id: ptr.id.clone(),
                                    key: ptr.key.clone(),
                                    peer: peer.as_bytes().to_vec(),
                                    conversation_gen: cp.conversation_gen,
                                    history_index: Some(cp.history_index),
                                    upload_token: Vec::new(),
                                    only_if_incomplete: !removed_undispatched_fresh,
                                    expires: ptr.expires,
                                },
                                server_now,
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
                        let mark_gone =
                            removed_undispatched_fresh || ptr_is_expired || cp_is_deleted;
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
                            }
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
                        self.uploads.abort_attempt(&attempt_id);
                        self.uploads.remove_upload_file(&attempt_id);
                        self.uploads.clear_paused_for_sign_in(&attempt_id);
                        self.reconcile_waiting_sign_in_latch(inner);
                        self.remove_upload_view(&attempt_id);
                        if let Ok(rid) = <[u8; 16]>::try_from(cp.relay_id.as_slice()) {
                            self.uploads.remove_preview_files_for_relay_id(&peer, &rid);
                            self.media.remove_attachment_chunks(&peer, &rid);
                        }
                        if removed_any_outbox {
                            self.queue.clear_peer_sign_in_wait(&peer);
                            for (p, idx, rec) in &outbox_updates {
                                if rec.is_none() {
                                    self.queue.notify_outbox_index_settled(p, *idx);
                                }
                            }
                        }
                        if removed_any_outbox || entry_matches_cp {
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
                            let ui_changes: Vec<(u64, HistoryEntry)> = history_updates
                                .iter()
                                .map(|(_, idx, e)| (*idx, e.clone()))
                                .collect();
                            self.show_changes(inner, &peer, &ui_changes);
                            self.ui.files_revision.update(|v| {
                                *v = v.wrapping_add(1);
                            });
                        }
                    }
                    continue;
                };

                // Live intact `PendingUpload`: check completion, staleness, expiry, or deletion.
                let mut pending = pending;
                let total_chunks =
                    u32::try_from(attachment::chunk_count(pending.size)).unwrap_or(1);
                // Recover from a crash between `keep_chunk_for_gen` (which runs strictly AFTER
                // `PutChunk(idx)` succeeds on the relay) and `save_upload` / `forget_upload`:
                // ONLY recover the single already-encrypted chunk (`idx == pending.uploaded`,
                // strictly bounded by `pending.encrypted > pending.uploaded`) AND verify its
                // decrypted plaintext matches the authenticated `sealed_chunk_hash` committed by
                // `PrepareEncrypt` — never advancing `pending.encrypted` past `pending.prefix_hash`
                // and never accepting relay/peer-poisoned chunks!
                if pending.is_uploading()
                    && pending.encrypted > pending.uploaded
                    && pending.uploaded < total_chunks
                    && !self.uploads.is_active(&attempt_id)
                    && pending.sealed_chunk_hash.len() == 32
                    && let Ok(rid) = <[u8; 16]>::try_from(pending.relay_id.as_slice())
                    && let Some(key) =
                        super::copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(&pending.key)
                    && let Some(expected_len) =
                        expected_chunk_len(pending.size, pending.uploaded, total_chunks)
                {
                    let idx = pending.uploaded;
                    match inner.vault.chunk(&peer, &rid, idx).await {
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
                                    pending.sealed_chunk_hash.clear();
                                    if pending.uploaded < total_chunks
                                        && inner.vault.save_upload(&peer, &pending).await.is_err()
                                    {
                                        had_transient_err = true;
                                        continue;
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
                if pending.is_uploading() && pending.uploaded >= total_chunks {
                    if inner.vault.forget_upload(&peer, &attempt_id).await.is_err() {
                        had_transient_err = true;
                    } else if self.is_live(vgen) {
                        self.uploads.abort_attempt(&attempt_id);
                        self.uploads.remove_upload_file(&attempt_id);
                        self.uploads.clear_paused_for_sign_in(&attempt_id);
                        self.reconcile_waiting_sign_in_latch(inner);
                        self.remove_upload_view(&attempt_id);
                    }
                    continue;
                }
                if pending.is_waiting() {
                    let has_waiting_outbox = inner.contacts.iter().any(|c| {
                        c.peer == peer
                            && c.state.outbox.iter().any(|o| {
                                o.history_index == pending.history_index && o.awaits_upload
                            })
                    });
                    if !has_waiting_outbox {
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
                            self.uploads.abort_attempt(&attempt_id);
                            self.uploads.remove_upload_file(&attempt_id);
                            self.uploads.clear_paused_for_sign_in(&attempt_id);
                            self.reconcile_waiting_sign_in_latch(inner);
                            self.remove_upload_view(&attempt_id);
                            self.ui.held.update(|held| {
                                held.remove(&(peer, pending.history_index));
                            });
                        }
                        continue;
                    }
                    if !self.uploads.is_active(&attempt_id) {
                        self.ui.held.update(|held| {
                            held.insert((peer, pending.history_index));
                        });
                        let reason = if self.uploads.has_upload_file(&attempt_id) {
                            WAITS_SIGN_IN
                        } else {
                            RESUME_PICK_FILE
                        };
                        self.show_upload_view(peer, &pending, UploadState::Paused(reason.into()));
                    }
                    continue;
                }

                // Uploading phase: check if expired or already marked deleted/failed.
                let is_expired = expires_elapsed(pending.expires, server_now);
                let is_deleted = inner
                    .contacts
                    .iter()
                    .find(|c| c.peer == peer)
                    .is_some_and(|c| c.is_attachment_deleted(&pending.relay_id));
                let loaded_entry = match inner.vault.entry(&peer, pending.history_index).await {
                    Ok(v) => v,
                    Err(crate::vault::Error::Corrupt(_)) => None,
                    Err(_) => {
                        had_transient_err = true;
                        continue;
                    }
                };
                let entry_matches_pending = loaded_entry.as_ref().is_some_and(|e| {
                    e.outgoing
                        && match e.content.as_ref().and_then(|c| c.kind.as_ref()) {
                            Some(Kind::Attachment(ptr)) => {
                                !pending.relay_id.is_empty() && ptr.id == pending.relay_id
                            }
                            None => true,
                            Some(_) => false,
                        }
                });
                let entry_failed_or_gone = entry_matches_pending
                    && loaded_entry
                        .as_ref()
                        .is_some_and(|e| e.gone || e.delivery() == Delivery::Failed);
                if is_expired || is_deleted || entry_failed_or_gone {
                    let saved_outbox = inner.contact(&peer).map(|c| c.state.outbox.clone());
                    let saved_pending = inner.state.pending_attachment_deletes.clone();
                    let mut history_updates = Vec::new();
                    let mut outbox_updates = Vec::new();
                    let relayed_in_flight = inner
                        .in_flight_push
                        .get(&peer)
                        .is_some_and(|f| f.history_index == pending.history_index && f.relayed);
                    let entry_is_gone =
                        entry_matches_pending && loaded_entry.as_ref().is_some_and(|e| e.gone);
                    let mut removed_any_outbox = false;
                    let mut removed_undispatched_fresh = false;
                    let mut removed_previously_announced = false;
                    let mut removed_prior_place = 0u64;
                    if !relayed_in_flight
                        && let Some(contact) = inner.contact(&peer)
                        && let Some(pos) = contact.state.outbox.iter().position(|o| {
                            o.history_index == pending.history_index
                                && !o.dispatched
                                && !o.non_attachment
                                && (o.upload_attempt_id.as_slice() == attempt_id.as_slice()
                                    || (pending.relay_id.len() == 16
                                        && o.attachment_id == pending.relay_id))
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
                    let mark_gone = removed_undispatched_fresh || is_expired || is_deleted;
                    if let Some(mut entry) = loaded_entry
                        && entry_matches_pending
                        && (mark_gone || removed_any_outbox)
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
                        }
                    }
                    if !is_expired
                        && !is_deleted
                        && pending.relay_id.len() == 16
                        && (pending.key.len() == 32 || pending.token.len() == 16)
                    {
                        if !enqueue_pending_delete(
                            &mut inner.state.pending_attachment_deletes,
                            PendingAttachmentDelete {
                                id: pending.relay_id.clone(),
                                key: pending.key.clone(),
                                peer: peer.as_bytes().to_vec(),
                                conversation_gen: pending.conversation_gen,
                                history_index: Some(pending.history_index),
                                upload_token: pending.token.clone(),
                                only_if_incomplete: !entry_is_gone && !removed_undispatched_fresh,
                                expires: pending.expires,
                            },
                            server_now,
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
                        self.uploads.abort_attempt(&attempt_id);
                        self.uploads.remove_upload_file(&attempt_id);
                        self.uploads.clear_paused_for_sign_in(&attempt_id);
                        self.reconcile_waiting_sign_in_latch(inner);
                        self.remove_upload_view(&attempt_id);
                        if let Ok(rid) = <[u8; 16]>::try_from(pending.relay_id.as_slice()) {
                            self.uploads.remove_preview_files_for_relay_id(&peer, &rid);
                            self.media.remove_attachment_chunks(&peer, &rid);
                        }
                        if removed_any_outbox {
                            self.queue.clear_peer_sign_in_wait(&peer);
                            for (p, idx, rec) in &outbox_updates {
                                if rec.is_none() {
                                    self.queue.notify_outbox_index_settled(p, *idx);
                                }
                            }
                        }
                        if removed_any_outbox || entry_matches_pending {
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
                            let ui_changes: Vec<(u64, HistoryEntry)> = history_updates
                                .iter()
                                .map(|(_, idx, e)| (*idx, e.clone()))
                                .collect();
                            self.show_changes(inner, &peer, &ui_changes);
                            self.ui.files_revision.update(|v| {
                                *v = v.wrapping_add(1);
                            });
                        }
                    }
                    continue;
                }

                // Intact resumable upload: show paused card (unless already actively running).
                if !self.uploads.is_active(&attempt_id) {
                    let reason = if self.uploads.has_upload_file(&attempt_id)
                        && self.uploads.is_paused_for_sign_in(&attempt_id)
                    {
                        WAITS_SIGN_IN
                    } else {
                        RESUME_PICK_FILE
                    };
                    self.show_upload_view(peer, &pending, UploadState::Paused(reason.into()));
                }
            }

            // R9-9: Sweep any orphaned `staged_allocations` whose `UploadCheckpoint` was already
            // retired (e.g. after a transient staging or `save_state()` error in corrupt-outbox
            // drop or rekey/requeue rollback) so relay credentials are never leaked in RAM or left
            // uncleaned on the relay.
            for (aid, staged_peer) in self.uploads.staged_allocation_keys() {
                if !self.is_live(vgen) {
                    return;
                }
                if self.uploads.is_cancelling(&aid) {
                    had_transient_err = true;
                    continue;
                }
                if self.uploads.is_active(&aid) {
                    continue;
                }
                let has_checkpoint = inner
                    .vault
                    .tracked_upload_checkpoints(None)
                    .iter()
                    .any(|cp| cp.attempt_id.as_slice() == aid.as_slice());
                if has_checkpoint {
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
        if self.is_live(vgen) && (had_transient_err || self.uploads.has_any_pending_terminations())
        {
            self.uploads.set_restore_needed(true);
        }
        if needs_delete_drain && self.is_live(vgen) {
            self.kick_pending_deletes(true).await;
        }
    }
}

enum CommitNewUploadErr {
    Locked,
    Collided(String),
    Unresolved(String),
    Cancelling,
    ContactGone,
    Storage(String),
}

#[cfg(all(test, target_arch = "wasm32"))]
mod wasm_tests {
    use super::*;
    use crate::state::Ui;
    use crate::vault::{AppState, DeferredRecord, HistoryEntry};
    use wasm_bindgen_test::*;

    struct FailingUploadVault;

    impl VaultStore for FailingUploadVault {
        async fn entry(&self, _: &AccountId, _: u64) -> crate::vault::Result<Option<HistoryEntry>> {
            Ok(None)
        }
        async fn content(
            &self,
            _: &AccountId,
            _: u64,
            _: &HistoryEntry,
        ) -> crate::vault::Result<Option<Kind>> {
            Ok(None)
        }
        async fn save<'a>(
            &self,
            _: &AppState,
            _: &DeferredRecord,
            _: impl IntoIterator<Item = &'a (AccountId, u64, HistoryEntry)>,
            _: impl IntoIterator<Item = &'a (AccountId, u64, Option<OutgoingRecord>)>,
        ) -> crate::vault::Result<()> {
            Ok(())
        }
        async fn history(
            &self,
            _: &AccountId,
            _: u64,
            _: u64,
        ) -> crate::vault::Result<Vec<(u64, HistoryEntry)>> {
            Ok(Vec::new())
        }
        async fn file(&self, _: &AccountId, _: u64) -> crate::vault::Result<Vec<u8>> {
            Err(crate::vault::Error::Storage("unused".into()))
        }
        async fn outgoing(&self, _: &AccountId, _: u64) -> crate::vault::Result<OutgoingRecord> {
            Err(crate::vault::Error::Storage("unused".into()))
        }
        async fn put_chunk(
            &self,
            _: &AccountId,
            _: &[u8],
            _: u32,
            _: &[u8],
        ) -> crate::vault::Result<()> {
            Ok(())
        }
        async fn chunk(
            &self,
            _: &AccountId,
            _: &[u8],
            _: u32,
        ) -> crate::vault::Result<Option<Vec<u8>>> {
            Ok(None)
        }
        async fn chunks_kept(&self, _: &AccountId, _: &[u8]) -> crate::vault::Result<u32> {
            Ok(0)
        }
        fn has_kept_chunks_for_id(&self, _: &[u8; 16]) -> bool {
            false
        }
        async fn save_upload(&self, _: &AccountId, _: &PendingUpload) -> crate::vault::Result<()> {
            Ok(())
        }
        async fn commit_upload_tx<'a>(
            &self,
            _: &AppState,
            _: &DeferredRecord,
            _: UploadMutation<'_>,
            _: impl IntoIterator<Item = &'a (AccountId, u64, HistoryEntry)>,
            _: impl IntoIterator<Item = &'a (AccountId, u64, Option<OutgoingRecord>)>,
        ) -> crate::vault::Result<()> {
            Ok(())
        }
        async fn forget_upload(&self, _: &AccountId, _: &[u8]) -> crate::vault::Result<()> {
            Ok(())
        }
        async fn upload(
            &self,
            _: &AccountId,
            _: &[u8],
        ) -> crate::vault::Result<Option<PendingUpload>> {
            Err(crate::vault::Error::Storage(
                "injected pre-transfer vault.upload failure".into(),
            ))
        }
        async fn uploads(
            &self,
            _: Option<&AccountId>,
        ) -> crate::vault::Result<Vec<(AccountId, PendingUpload)>> {
            Ok(Vec::new())
        }
        fn tracked_upload_checkpoints(
            &self,
            _: Option<&AccountId>,
        ) -> Vec<crate::vault::UploadCheckpoint> {
            Vec::new()
        }
        async fn forget<'a>(
            &self,
            _: &AppState,
            _: &DeferredRecord,
            _: &AccountId,
            _: impl IntoIterator<Item = &'a (AccountId, u64, HistoryEntry)>,
            _: impl IntoIterator<Item = &'a (AccountId, u64, Option<OutgoingRecord>)>,
        ) -> crate::vault::Result<()> {
            Ok(())
        }
    }

    #[wasm_bindgen_test]
    async fn wasm_start_waiting_uploads_preserves_polling_backoff_on_vault_failure() {
        leptos::mount::mount_to_body(|| ());
        let server = "http://localhost".to_string();
        let root_sk = pq_identity::RootSecretKey::from_seeds(&[0x11; 32], &[0x22; 32], &[0x33; 32]);
        let client = session::Client::from_root_key(
            Fetch::client(&server),
            &root_sk,
            session::ServerClock::default(),
        )
        .expect("construct session client");
        let inner = Inner::new(
            std::rc::Rc::new(FailingUploadVault),
            server,
            "localhost".into(),
            AppState::default(),
            client,
            Vec::new(),
            DeferredRecord::default(),
        );
        let eng = Engine::with_inner(Ui::new(), inner, &root_sk);
        let peer = AccountId::from_bytes([0x42u8; 32]);
        let attempt_id = [0x43u8; 16];
        let parts = js_sys::Array::new();
        parts.push(&js_sys::Uint8Array::from(&[1u8, 2, 3, 4][..]).into());
        let file = web_sys::File::new_with_u8_array_sequence(&parts, "r39_wasm.bin")
            .expect("construct browser File");
        eng.uploads
            .insert_upload_file(attempt_id, peer, ChunkSource::File(file));
        eng.uploads.mark_paused_for_sign_in(attempt_id, peer);
        let _ = eng.queue.take_wake();

        let started_any = eng.start_waiting_uploads().await;
        assert!(
            !started_any,
            "wasm32 start_waiting_uploads must NOT report started_any = true on vault failure"
        );
        sleep(25).await;
        assert!(
            eng.uploads.start_waiting_needed() && !eng.queue.take_wake(),
            "failed wasm32 start_waiting_uploads must re-arm start_waiting_needed without calling wake()"
        );
    }
}
