use super::*;
use crate::content::{AttachmentPointer, Content, Kind};
use crate::engine::attachments::VerifiedResume;
use crate::engine::attachments::machine::{
    AttemptEvent, AttemptState, OutboxLink, transition_attempt,
};
use crate::engine::runtime::ActiveAttemptGuard;
use crate::engine::{
    Engine, Inner, NOT_SIGNED_IN_HERE, TrustedExpiry, VaultStore, WAITS_SIGN_IN,
    attachment_key_hash, origin, records, same_server,
};
use crate::state::{Delivery, UploadPauseReason, UploadState};
use crate::transport::Fetch;
use crate::util::{describe, monotonic_now_ms, now, sanitize_filename};
use crate::vault::{
    HistoryEntry, OutgoingRecord, PendingUpload, UPLOAD_PHASE_UPLOADING, UploadMutation,
    ZeroizingHistoryEntry, ZeroizingKind, content_kind_digest,
};
use leptos::prelude::*;
use pq_identity::AccountId;
use session::ErrorKind;
use sha2::{Digest, Sha256};
use std::rc::Rc;

impl<V: VaultStore> Engine<V> {
    /// Atomically settle an owned `UPLOAD_PHASE_WAITING` placeholder whose metadata permanently
    /// exceeds the active session's inline envelope limit (`DR2-P2-2`, `P2-3`), returning whether
    /// settlement committed cleanly or propagating storage failures.
    async fn settle_oversized_waiting_placeholder(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: AccountId,
        attempt_id: &[u8; 16],
        pending: &PendingUpload,
    ) -> Result<bool, String> {
        let idx = pending.history_index;
        let conv_gen = pending.conversation_gen;
        let placeholder_digest = waiting_placeholder_digest(pending);
        let Some(row) = inner
            .contacts
            .iter()
            .find(|c| c.peer == peer && c.state.conversation_gen == conv_gen)
            .and_then(|c| {
                c.state
                    .outbox
                    .iter()
                    .find(|o| {
                        outbox_row_matches_waiting_attempt(o, idx, attempt_id, &placeholder_digest)
                    })
                    .cloned()
            })
        else {
            return Ok(false);
        };
        let mut entry_opt = match inner.vault.entry(&peer, idx).await {
            _ if !self.is_live(vgen) => return Err("locked".into()),
            Ok(e) => e.map(ZeroizingHistoryEntry::new),
            Err(crate::vault::Error::Corrupt(_)) => None,
            Err(e) => return Err(describe(&e)),
        };
        let entry_matches = match entry_opt.as_ref().and_then(|g| g.as_ref()) {
            Some(entry) => {
                history_entry_matches_waiting_upload(entry, pending, &row.content_digest)
            }
            None => false,
        };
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
        inner
            .with_contact_tx(&peer, async |inner| {
                let contact = inner
                    .contact(&peer)
                    .ok_or_else(|| "no such chat".to_string())?;
                if contact.state.conversation_gen != conv_gen {
                    return Err("chat replaced".to_string());
                }
                if let Some(pos) = contact.state.outbox.iter().position(|o| {
                    outbox_row_matches_waiting_attempt(o, idx, attempt_id, &placeholder_digest)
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
            .await?;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        self.uploads.clear_quarantined(attempt_id);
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
        Ok(true)
    }

    /// Reconcile UI and restore flags when a waiting promotion exits early after entering
    /// `Running` (`#15`) so no `Running` card is ever stranded without an active worker.
    fn reconcile_early_promotion_exit(
        &self,
        vgen: u64,
        inner: &Inner<V>,
        peer: &AccountId,
        attempt_id: &[u8; 16],
    ) {
        if !self.is_live(vgen) {
            return;
        }
        if inner
            .vault
            .tracked_upload_checkpoint(peer, attempt_id)
            .is_some()
        {
            self.uploads.set_restore_needed(true);
            self.pause_existing_upload_view(
                attempt_id,
                WAITS_RETRY.into(),
                UploadPauseReason::Error,
            );
        } else {
            self.uploads.remove_upload_file(attempt_id);
            self.uploads.clear_paused_for_sign_in(attempt_id);
            self.uploads.clear_deferred_retry(attempt_id);
            self.uploads.clear_quarantined(attempt_id);
            self.remove_upload_view(attempt_id);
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

    pub(super) async fn promote_and_run_waiting_with_guard(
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
        if self.uploads.has_pending_termination(&attempt_id) {
            self.pause_existing_upload_view(
                &attempt_id,
                "upload is no longer available on the server".into(),
                UploadPauseReason::Error,
            );
            return Err("upload is no longer available on the server".into());
        }
        if background && self.uploads.is_quarantined(&attempt_id) {
            return Err("upload conflicts with an existing message".into());
        }
        // Warm the attachment-ID collision index in bounded lock-free pages before locking `inner`.
        if let Err(e) = self.warm_history_attachment_ids_index(vgen).await {
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let msg = describe(&e);
            self.pause_existing_upload_view(&attempt_id, msg.clone(), UploadPauseReason::Error);
            if self.uploads.has_upload_file(&attempt_id) {
                self.uploads.mark_start_waiting_needed();
                self.uploads.record_start_waiting_transient_failure(None);
            }
            return Err(msg);
        }
        // Phase 1: Validate waiting ownership & preflight conflicts BEFORE acquiring a transfer
        // permit or taking any staged allocation (`#11`, `#16`).
        let (server, conv_gen, pending, file) = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            if self.uploads.is_cancelling(&attempt_id) {
                return Ok(());
            }
            if self.uploads.has_pending_termination(&attempt_id) {
                self.pause_existing_upload_view(
                    &attempt_id,
                    "upload is no longer available on the server".into(),
                    UploadPauseReason::Error,
                );
                return Err("upload is no longer available on the server".into());
            }
            let inner = guard.as_mut().ok_or("locked")?;
            let Some(pending) = (match inner.vault.upload(&peer, &attempt_id).await {
                _ if !self.is_live(vgen) => return Err("locked".into()),
                Ok(v) => v,
                Err(crate::vault::Error::Corrupt(reason)) => {
                    self.pause_existing_upload_view(
                        &attempt_id,
                        reason.clone(),
                        UploadPauseReason::Error,
                    );
                    self.uploads.set_restore_needed(true);
                    return Err(reason);
                }
                Err(e) => {
                    let msg = describe(&e);
                    self.pause_existing_upload_view(
                        &attempt_id,
                        msg.clone(),
                        UploadPauseReason::Error,
                    );
                    if self.uploads.has_upload_file(&attempt_id) {
                        self.uploads.mark_start_waiting_needed();
                        self.uploads.record_start_waiting_transient_failure(None);
                    }
                    return Err(msg);
                }
            }) else {
                self.remove_upload_view(&attempt_id);
                return Ok(());
            };
            if !pending.is_waiting() {
                return Ok(());
            }
            let safe_name = sanitize_filename(&pending.name);
            if pending.validate().is_err() {
                let msg = format!("the upload of {safe_name} is corrupt");
                self.show_upload_view_with_reason(
                    peer,
                    &pending,
                    UploadState::Paused(msg.clone()),
                    Some(UploadPauseReason::Error),
                );
                self.uploads.set_restore_needed(true);
                return Err(msg);
            }
            let valid_contact = inner.contacts.iter().any(|c| {
                c.peer == peer
                    && c.state.conversation_gen == pending.conversation_gen
                    && !c.state.request
                    && !c.state.provisional
            });
            if !valid_contact {
                self.pause_existing_upload_view(
                    &attempt_id,
                    "no such chat".into(),
                    UploadPauseReason::Error,
                );
                return Err("no such chat".into());
            }
            // `#16`: Preflight waiting outbox & readable history ownership BEFORE calling
            // `StartUpload` so a permanent ownership conflict never loops allocating and
            // compensating on every sync pass!
            let placeholder_digest = waiting_placeholder_digest(&pending);
            let row_digest = inner.contacts.iter().find_map(|c| {
                (c.peer == peer && c.state.conversation_gen == pending.conversation_gen).then(
                    || {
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
                    },
                )?
            });
            let Some(row_digest) = row_digest else {
                self.uploads.set_restore_needed(true);
                self.show_upload_view_with_reason(
                    peer,
                    &pending,
                    UploadState::Paused("upload is no longer queued".into()),
                    Some(UploadPauseReason::Error),
                );
                return Err("upload is no longer queued".into());
            };
            let preflight_conflict = match inner.vault.entry(&peer, pending.history_index).await {
                _ if !self.is_live(vgen) => return Err("locked".into()),
                Ok(Some(entry)) => {
                    let entry_guard = ZeroizingHistoryEntry::new(entry);
                    entry_guard.as_ref().is_some_and(|e| {
                        !history_entry_matches_waiting_upload(e, &pending, &row_digest)
                    })
                }
                Ok(None) | Err(crate::vault::Error::Corrupt(_)) => false,
                Err(e) => {
                    let msg = describe(&e);
                    self.show_upload_view_with_reason(
                        peer,
                        &pending,
                        UploadState::Paused(msg.clone()),
                        Some(UploadPauseReason::Error),
                    );
                    if self.uploads.has_upload_file(&attempt_id) {
                        self.uploads.mark_start_waiting_needed();
                        self.uploads.record_start_waiting_transient_failure(None);
                    }
                    return Err(msg);
                }
            };
            if preflight_conflict {
                let msg = format!("the upload of {safe_name} no longer matches its message");
                self.uploads.mark_quarantined(attempt_id);
                self.show_upload_view_with_reason(
                    peer,
                    &pending,
                    UploadState::Paused(msg.clone()),
                    Some(UploadPauseReason::Error),
                );
                return Err(msg);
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
                    crate::engine::outbox::validate_inline_kind_size(
                        &c.session,
                        &preview_kind,
                        crate::engine::outbox::ATTACHMENT_PLACEHOLDER_PROMOTE_OVERHEAD,
                    )
                    .err()
                })
            {
                match self
                    .settle_oversized_waiting_placeholder(vgen, inner, peer, &attempt_id, &pending)
                    .await
                {
                    Ok(true) => {
                        drop(guard);
                        if self.is_live(vgen) {
                            #[cfg(target_arch = "wasm32")]
                            self.schedule_peer_flush(vgen, peer);
                            #[cfg(not(target_arch = "wasm32"))]
                            {
                                let _ = self.flush_background(&peer).await;
                            }
                        }
                    }
                    Ok(false) => {
                        // `#15`: Matching waiting row vanished; reconcile UI & mark restore.
                        self.reconcile_early_promotion_exit(vgen, inner, &peer, &attempt_id);
                    }
                    Err(storage_err) => {
                        if self.is_live(vgen) {
                            self.show_upload_view_with_reason(
                                peer,
                                &pending,
                                UploadState::Paused(storage_err),
                                Some(UploadPauseReason::Error),
                            );
                        }
                    }
                }
                return Err(err);
            }
            let file_opt = self.uploads.get_upload_file(&attempt_id);
            if file_opt.is_none() {
                let has_persisted = pending.voice_note
                    && (self.uploads.has_persisted_voice_source(&attempt_id)
                        || match inner.vault.has_upload_source(&peer, &attempt_id).await {
                            _ if !self.is_live(vgen) => return Err("locked".into()),
                            Ok(true) => {
                                self.uploads.mark_persisted_voice_source(attempt_id, peer);
                                true
                            }
                            Ok(false) | Err(crate::vault::Error::Corrupt(_)) => false,
                            Err(e) => {
                                let msg = describe(&e);
                                self.show_upload_view_with_reason(
                                    peer,
                                    &pending,
                                    UploadState::Paused(msg.clone()),
                                    Some(UploadPauseReason::Error),
                                );
                                return Err(msg);
                            }
                        });
                if !has_persisted {
                    self.show_upload_view_with_reason(
                        peer,
                        &pending,
                        UploadState::Paused(RESUME_PICK_FILE.into()),
                        Some(UploadPauseReason::PickFile),
                    );
                    return Err(RESUME_PICK_FILE.into());
                }
            }
            (
                inner.server.clone(),
                pending.conversation_gen,
                pending,
                file_opt,
            )
        };

        let active_guard = match existing_guard {
            Some(guard) => guard,
            None => {
                if self.uploads.is_active(&attempt_id) {
                    return Ok(());
                }
                let Some(guard) = self
                    .uploads
                    .try_begin_active(attempt_id, peer, conv_gen, None)
                else {
                    return Ok(());
                };
                guard
            }
        };
        if active_guard.is_aborted()
            || self.uploads.is_cancelling(&attempt_id)
            || self.uploads.has_pending_termination(&attempt_id)
        {
            return Ok(());
        }
        let safe_name = sanitize_filename(&pending.name);
        if let Some(ref file) = file
            && (file.size() != pending.size || file.name() != pending.name)
        {
            self.uploads.remove_upload_file_if_same(&attempt_id, file);
            let msg = format!("that is not {safe_name}, or it changed");
            self.show_upload_view_with_reason(
                peer,
                &pending,
                UploadState::Paused(msg.clone()),
                Some(UploadPauseReason::PickFile),
            );
            return Err(msg);
        }

        // `#11` & `P2-23`: Acquire transfer permit BEFORE taking `staged_upload` from
        // `self.uploads`, so peer deletion or cancellation while queued sees and cleans up any
        // staged allocation without the waiter ever resurrecting it!
        let Some(_transfer_permit) = self.uploads.acquire_transfer_permit(&active_guard).await
        else {
            return Ok(());
        };
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        if active_guard.is_aborted()
            || self.uploads.is_cancelling(&attempt_id)
            || self.uploads.has_pending_termination(&attempt_id)
        {
            return Ok(());
        }
        // `#25`: Recheck background sign-in hold after waking from the transfer permit queue so
        // queued workers never issue wasted `StartUpload` requests after a sibling hit sign-in!
        if background && self.uploads.waiting_uploads_wait_sign_in() {
            self.uploads.mark_start_waiting_needed();
            self.show_upload_view_with_reason(
                peer,
                &pending,
                UploadState::Paused(WAITS_SIGN_IN.into()),
                Some(UploadPauseReason::SignIn),
            );
            return Err(WAITS_SIGN_IN.into());
        }

        // Phase 2: Now that we hold `_transfer_permit`, lazily decrypt any persisted encrypted
        // voice source (bounded by transfer concurrency, `Round 8e DR #10`), take any live staged
        // allocation, and reserve a cleanup slot under `Engine::inner` (`#11`, `R7-9`, `R7-10`).
        let (file, restored_from_vault, staged_upload, alloc_slot) = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            if active_guard.is_aborted()
                || self.uploads.is_cancelling(&attempt_id)
                || self.uploads.has_pending_termination(&attempt_id)
            {
                return Ok(());
            }
            let inner = guard.as_mut().ok_or("locked")?;
            let still_tracked = inner
                .vault
                .tracked_upload_checkpoint(&peer, &attempt_id)
                .is_some_and(|cp| cp.conversation_gen == conv_gen && cp.is_waiting());
            if !still_tracked {
                self.reconcile_early_promotion_exit(vgen, inner, &peer, &attempt_id);
                return Ok(());
            }
            let (resolved_file, restored_from_vault) = match file {
                Some(f) => (f, false),
                None => {
                    match inner
                        .vault
                        .upload_source(&peer, &attempt_id, conv_gen)
                        .await
                    {
                        _ if !self.is_live(vgen) => return Err("locked".into()),
                        Ok(Some(bytes)) if bytes.len() as u64 == pending.size => (
                            crate::engine::attachments::ChunkSource::from_zeroizing_bytes(
                                pending.name.clone(),
                                pending.mime.clone(),
                                bytes,
                            ),
                            true,
                        ),
                        Ok(_) | Err(crate::vault::Error::Corrupt(_)) => {
                            self.uploads.clear_persisted_voice_source(&attempt_id);
                            self.show_upload_view_with_reason(
                                peer,
                                &pending,
                                UploadState::Paused(RESUME_PICK_FILE.into()),
                                Some(UploadPauseReason::PickFile),
                            );
                            return Err(RESUME_PICK_FILE.into());
                        }
                        Err(e) => {
                            let msg = describe(&e);
                            if background {
                                // Round 8h P2-4: Re-arm background scheduler backoff on transient
                                // IndexedDB voice-source read errors so restored voice notes retry
                                // automatically rather than remaining stuck paused forever.
                                self.uploads.mark_start_waiting_needed();
                                self.uploads.record_start_waiting_transient_failure(None);
                            }
                            self.show_upload_view_with_reason(
                                peer,
                                &pending,
                                UploadState::Paused(msg.clone()),
                                Some(UploadPauseReason::Error),
                            );
                            return Err(msg);
                        }
                    }
                }
            };
            let staged_upload = self
                .uploads
                .take_staged_allocation(&attempt_id)
                .filter(|u| {
                    inner.trusted_expiry(u.expires().unwrap_or_default()) != TrustedExpiry::Expired
                });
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
                        && !active_guard.is_aborted()
                        && let Some(u) = staged_upload
                    {
                        self.uploads.put_staged_allocation(attempt_id, peer, u);
                    }
                    let msg = "too many pending attachment deletions; reconnect to sync and retry."
                        .to_string();
                    self.ui.held.update(|held| {
                        held.insert((peer, pending.history_index));
                    });
                    self.show_upload_view_with_reason(
                        peer,
                        &pending,
                        UploadState::Paused(msg.clone()),
                        Some(UploadPauseReason::Error),
                    );
                    drop(guard);
                    drop(active_guard);
                    if self.is_live(vgen) {
                        self.uploads.mark_start_waiting_needed();
                        self.uploads.record_start_waiting_transient_failure(None);
                        self.kick_pending_deletes(true).await;
                    }
                    return Err(msg);
                }
                Err(UploadPrepError::Storage(msg)) => {
                    if self.is_live(vgen)
                        && !active_guard.is_aborted()
                        && let Some(u) = staged_upload
                    {
                        self.uploads.put_staged_allocation(attempt_id, peer, u);
                    }
                    let should_rearm =
                        self.is_live(vgen) && self.uploads.has_upload_file(&attempt_id);
                    self.ui.held.update(|held| {
                        held.insert((peer, pending.history_index));
                    });
                    self.show_upload_view_with_reason(
                        peer,
                        &pending,
                        UploadState::Paused(msg.clone()),
                        Some(UploadPauseReason::Error),
                    );
                    drop(guard);
                    drop(active_guard);
                    if should_rearm {
                        self.uploads.mark_start_waiting_needed();
                        self.uploads.record_start_waiting_transient_failure(None);
                    }
                    return Err(msg);
                }
            };
            (
                resolved_file,
                restored_from_vault,
                staged_upload,
                alloc_slot,
            )
        };

        self.show_upload_view(peer, &pending, UploadState::Running);

        let signs_in_here = same_server(&server, &origin());
        let mut stale_auth_retries = 0u8;
        let upload = if let Some(upload) = staged_upload {
            upload
        } else {
            loop {
                if !self.is_live(vgen)
                    || active_guard.is_aborted()
                    || self.uploads.is_cancelling(&attempt_id)
                    || self.uploads.has_pending_termination(&attempt_id)
                {
                    return Ok(());
                }
                // `#25`: Recheck background sign-in hold before every `StartUpload` attempt.
                if background && self.uploads.waiting_uploads_wait_sign_in() {
                    self.uploads.mark_start_waiting_needed();
                    self.show_upload_view_with_reason(
                        peer,
                        &pending,
                        UploadState::Paused(WAITS_SIGN_IN.into()),
                        Some(UploadPauseReason::SignIn),
                    );
                    return Err(WAITS_SIGN_IN.into());
                }
                // P2-4: Enforce server-imposed `Retry-After` right before `StartUpload` admission.
                if monotonic_now_ms() < self.uploads.start_waiting_retry_after_until_ms() {
                    let msg = WAITS_RETRY.to_string();
                    self.ui.held.update(|held| {
                        held.insert((peer, pending.history_index));
                    });
                    self.show_upload_view_with_reason(
                        peer,
                        &pending,
                        UploadState::Paused(msg.clone()),
                        Some(UploadPauseReason::Error),
                    );
                    drop(active_guard);
                    if self.is_live(vgen) && self.uploads.has_upload_file(&attempt_id) {
                        self.uploads.mark_start_waiting_needed();
                    }
                    return Err(msg);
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
                        if self.startup.origin_auth_epoch() != auth_epoch {
                            if stale_auth_retries < MAX_STALE_AUTH_RETRIES {
                                stale_auth_retries += 1;
                                continue;
                            }
                            if !active_guard.is_aborted()
                                && !self.uploads.is_cancelling(&attempt_id)
                            {
                                let msg = WAITS_RETRY.to_string();
                                self.show_upload_view_with_reason(
                                    peer,
                                    &pending,
                                    UploadState::Paused(msg.clone()),
                                    Some(UploadPauseReason::Error),
                                );
                                drop(active_guard);
                                if self.is_live(vgen) && self.uploads.has_upload_file(&attempt_id) {
                                    self.uploads.mark_start_waiting_needed();
                                }
                                return Err(msg);
                            }
                            return Ok(());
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
                        self.show_upload_view_with_reason(
                            peer,
                            &pending,
                            UploadState::Paused(WAITS_SIGN_IN.into()),
                            Some(UploadPauseReason::SignIn),
                        );
                        if !background {
                            self.ask_sign_in();
                        }
                        return Err(WAITS_SIGN_IN.into());
                    }
                    Err(e) if e.kind() == ErrorKind::SignInRequired => {
                        // `#13` & `P2-1`: Record authoritative terminal refusal whenever live and
                        // not permanently aborted — EVEN WHILE cancellation is provisionally
                        // latched — so a failed cancellation can never re-allocate this attempt!
                        let msg = format!("{safe_name} could not be sent: {NOT_SIGNED_IN_HERE}");
                        let perm_aborted = active_guard.is_aborted();
                        let cancelling = self.uploads.is_cancelling(&attempt_id);
                        if self.is_live(vgen) && !perm_aborted {
                            self.uploads.record_pending_termination(
                                attempt_id,
                                peer,
                                conv_gen,
                                AttemptEvent::OutboxPermanentRefusal,
                            );
                        }
                        drop(active_guard);
                        if self.is_live(vgen) && !perm_aborted {
                            if cancelling {
                                self.uploads.set_restore_needed(true);
                            } else if self
                                .apply_attempt_termination(
                                    vgen,
                                    peer,
                                    attempt_id,
                                    AttemptEvent::OutboxPermanentRefusal,
                                )
                                .await
                                .is_err()
                                && self.is_live(vgen)
                            {
                                self.uploads.set_restore_needed(true);
                                self.show_upload_view_with_reason(
                                    peer,
                                    &pending,
                                    UploadState::Paused(msg.clone()),
                                    Some(UploadPauseReason::Error),
                                );
                            }
                        }
                        return Err(msg);
                    }
                    Err(e) => {
                        // `#14`: Record server-imposed `Retry-After` IMMEDIATELY after `vgen`,
                        // independently of whether this attempt was cancelled or keeps its file!
                        if let Some(ms) = e.retry_after_ms() {
                            self.uploads.record_start_waiting_retry_after(ms);
                        }
                        if signs_in_here && e.is_server_refusal() {
                            self.on_origin_auth_proven_async(vgen, sign_out_gen).await;
                            if !self.is_live(vgen) {
                                return Err("locked".into());
                            }
                        }
                        let msg = describe(&e);
                        if e.is_server_refusal() {
                            // `#13` & `P2-1`: Record terminal refusal even while cancel is latched!
                            let perm_aborted = active_guard.is_aborted();
                            let cancelling = self.uploads.is_cancelling(&attempt_id);
                            if self.is_live(vgen) && !perm_aborted {
                                self.uploads.record_pending_termination(
                                    attempt_id,
                                    peer,
                                    conv_gen,
                                    AttemptEvent::OutboxPermanentRefusal,
                                );
                            }
                            drop(active_guard);
                            if self.is_live(vgen) && !perm_aborted {
                                if cancelling {
                                    self.uploads.set_restore_needed(true);
                                } else if self
                                    .apply_attempt_termination(
                                        vgen,
                                        peer,
                                        attempt_id,
                                        AttemptEvent::OutboxPermanentRefusal,
                                    )
                                    .await
                                    .is_err()
                                    && self.is_live(vgen)
                                {
                                    self.uploads.set_restore_needed(true);
                                    self.show_upload_view_with_reason(
                                        peer,
                                        &pending,
                                        UploadState::Paused(msg.clone()),
                                        Some(UploadPauseReason::Error),
                                    );
                                }
                            }
                            return Err(msg);
                        }
                        if !active_guard.is_aborted() && !self.uploads.is_cancelling(&attempt_id) {
                            let should_rearm = self.uploads.has_upload_file(&attempt_id);
                            self.ui.held.update(|held| {
                                held.insert((peer, pending.history_index));
                            });
                            self.show_upload_view_with_reason(
                                peer,
                                &pending,
                                UploadState::Paused(msg.clone()),
                                Some(UploadPauseReason::Error),
                            );
                            drop(active_guard);
                            if self.is_live(vgen) && should_rearm {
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
                if !self.is_live(vgen) {
                    Err(CommitNewUploadErr::Locked)
                } else {
                    match relay_collides {
                        Ok(true) => Err(CommitNewUploadErr::Collided(
                            "the server returned a duplicate attachment ID".into(),
                        )),
                        Err(e) => Err(CommitNewUploadErr::Unresolved(e)),
                        Ok(false) => {
                            if active_guard.is_aborted()
                                || self.uploads.has_pending_termination(&attempt_id)
                            {
                                Err(CommitNewUploadErr::ContactGone)
                            } else if self.uploads.is_cancelling(&attempt_id) {
                                Err(CommitNewUploadErr::Cancelling)
                            } else if inner.trusted_expiry(upload.expires().unwrap_or_default())
                                == TrustedExpiry::Expired
                            {
                                Err(CommitNewUploadErr::Expired(
                                    "the server returned an already-expired upload".into(),
                                ))
                            } else {
                                let loaded_waiting =
                                    match inner.vault.upload(&peer, &attempt_id).await {
                                        _ if !self.is_live(vgen) => Err(None),
                                        Ok(v) => Ok(v),
                                        Err(crate::vault::Error::Corrupt(_)) => Ok(None),
                                        Err(e) => Err(Some(describe(&e))),
                                    };
                                match loaded_waiting {
                                    Err(None) => Err(CommitNewUploadErr::Locked),
                                    Err(Some(e)) => Err(CommitNewUploadErr::Storage(e)),
                                    Ok(opt) => {
                                        let still_waiting = opt.filter(|p| {
                                            p.is_waiting() && p.conversation_gen == conv_gen
                                        });
                                        let Some(current_pending) = still_waiting else {
                                            // `#15`: Reconcile UI & restore before exiting cleanly!
                                            self.reconcile_early_promotion_exit(
                                                vgen,
                                                inner,
                                                &peer,
                                                &attempt_id,
                                            );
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
                                        let placeholder_digest =
                                            waiting_placeholder_digest(&current_pending);
                                        let outbox_match = inner.contacts.iter().find_map(|c| {
                                            (c.peer == peer && c.state.conversation_gen == conv_gen)
                                                .then(|| {
                                                    c.state
                                                        .outbox
                                                        .iter()
                                                        .enumerate()
                                                        .find(|(_, o)| {
                                                            outbox_row_matches_waiting_attempt(
                                                                o,
                                                                idx,
                                                                &attempt_id,
                                                                &placeholder_digest,
                                                            )
                                                        })
                                                        .map(|(p, o)| (p, o.content_digest.clone()))
                                                })?
                                        });
                                        let Some((pos, row_digest)) = outbox_match else {
                                            // `#15`: Reconcile UI & restore before exiting cleanly!
                                            self.reconcile_early_promotion_exit(
                                                vgen,
                                                inner,
                                                &peer,
                                                &attempt_id,
                                            );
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
                                                drop(alloc_slot);
                                                let msg = "corrupt waiting upload".to_string();
                                                if self.is_live(vgen) && !active_guard.is_aborted()
                                                {
                                                    self.uploads.set_restore_needed(true);
                                                    self.show_upload_view_with_reason(
                                                        peer,
                                                        &pending,
                                                        UploadState::Paused(msg.clone()),
                                                        Some(UploadPauseReason::Error),
                                                    );
                                                }
                                                Err(msg)
                                            };
                                        };
                                        let tr = transition_attempt(
                                            state,
                                            AttemptEvent::PromotedToRelay,
                                        );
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
                                            ZeroizingKind::new(Kind::Attachment(pointer));
                                        if let Some(err) = inner
                                            .contacts
                                            .iter()
                                            .find(|c| {
                                                c.peer == peer
                                                    && c.state.conversation_gen == conv_gen
                                            })
                                            .and_then(|c| {
                                                kind.as_ref().and_then(|k| {
                                                    crate::engine::outbox::validate_inline_kind_size(
                                                        &c.session, k, 0,
                                                    )
                                                    .err()
                                                })
                                            })
                                        {
                                            drop(kind);
                                            let settle_res = self
                                                .settle_oversized_waiting_placeholder(
                                                    vgen,
                                                    inner,
                                                    peer,
                                                    &attempt_id,
                                                    &current_pending,
                                                )
                                                .await;
                                            if matches!(settle_res, Ok(false)) {
                                                self.reconcile_early_promotion_exit(
                                                    vgen,
                                                    inner,
                                                    &peer,
                                                    &attempt_id,
                                                );
                                            }
                                            return {
                                                drop(guard);
                                                self.cancel_allocated_upload_or_stage_peerless(
                                                    vgen, &server, upload,
                                                )
                                                .await;
                                                drop(alloc_slot);
                                                match settle_res {
                                                    Ok(true) => {
                                                        if self.is_live(vgen) {
                                                            #[cfg(target_arch = "wasm32")]
                                                            self.schedule_peer_flush(vgen, peer);
                                                            #[cfg(not(target_arch = "wasm32"))]
                                                            {
                                                                let _ = self
                                                                    .flush_background(&peer)
                                                                    .await;
                                                            }
                                                        }
                                                    }
                                                    Ok(false) => {}
                                                    Err(storage_err) => {
                                                        if self.is_live(vgen) {
                                                            self.show_upload_view_with_reason(
                                                                peer,
                                                                &current_pending,
                                                                UploadState::Paused(storage_err),
                                                                Some(UploadPauseReason::Error),
                                                            );
                                                        }
                                                    }
                                                }
                                                Err(err)
                                            };
                                        }
                                        // P2-21: Serialize ONCE immediately into a zeroizing
                                        // `OutgoingRecord::unsealed` and derive `content_digest`.
                                        let outgoing_rec = OutgoingRecord::unsealed(
                                            kind.as_ref().expect("kind present").to_bytes(),
                                        );
                                        let content_digest =
                                            content_kind_digest(&outgoing_rec.content);

                                        let existing_entry =
                                            match inner.vault.entry(&peer, idx).await {
                                                _ if !self.is_live(vgen) => Err(None),
                                                Ok(v) => Ok(v.map(ZeroizingHistoryEntry::new)),
                                                Err(crate::vault::Error::Corrupt(_)) => Ok(None),
                                                Err(e) => Err(Some(describe(&e))),
                                            };
                                        // `#3`: When `HistoryEntry[idx]` is missing/corrupt, also
                                        // verify any existing `OutgoingRecord[idx]` belongs to this
                                        // waiting placeholder before overwriting it!
                                        let existing_outbox_conflict =
                                            if matches!(existing_entry, Ok(None)) {
                                                match inner.vault.outgoing(&peer, idx).await {
                                                    _ if !self.is_live(vgen) => {
                                                        Err(CommitNewUploadErr::Locked)
                                                    }
                                                    Ok(rec) => {
                                                        let rec_conflict = rec.message.is_some()
                                                            || (!rec.content.is_empty()
                                                                && content_kind_digest(
                                                                    &rec.content,
                                                                )
                                                                .as_slice()
                                                                    != placeholder_digest
                                                                        .as_slice());
                                                        Ok(rec_conflict)
                                                    }
                                                    Err(crate::vault::Error::Corrupt(_)) => {
                                                        Ok(false)
                                                    }
                                                    Err(e) => Err(CommitNewUploadErr::Storage(
                                                        describe(&e),
                                                    )),
                                                }
                                            } else {
                                                Ok(false)
                                            };

                                        match (existing_entry, existing_outbox_conflict) {
                                            (Err(None), _)
                                            | (_, Err(CommitNewUploadErr::Locked)) => {
                                                Err(CommitNewUploadErr::Locked)
                                            }
                                            (Err(Some(e)), _) => {
                                                Err(CommitNewUploadErr::Storage(e))
                                            }
                                            (_, Err(e)) => Err(e),
                                            (_, Ok(true)) => {
                                                Err(CommitNewUploadErr::OwnershipConflict(format!(
                                                    "the upload of {safe_name} no longer matches its queued record"
                                                )))
                                            }
                                            (Ok(mut entry_guard_opt), Ok(false)) => {
                                                // P2-2 + Round 8e DR #2: Recheck relay expiry
                                                // strictly via trustworthy server time before commit.
                                                if inner.trusted_expiry(
                                                    upload.expires().unwrap_or_default(),
                                                ) == TrustedExpiry::Expired
                                                {
                                                    Err(CommitNewUploadErr::Expired(
                                                        "the server returned an already-expired upload"
                                                            .into(),
                                                    ))
                                                } else if let Some(existing) = entry_guard_opt
                                                    .as_ref()
                                                    .and_then(|g| g.as_ref())
                                                    && !history_entry_matches_waiting_upload(
                                                        existing,
                                                        &current_pending,
                                                        &row_digest,
                                                    )
                                                {
                                                    Err(CommitNewUploadErr::OwnershipConflict(
                                                        format!(
                                                            "the upload of {safe_name} no longer matches its message"
                                                        ),
                                                    ))
                                                } else {
                                                    let kind = kind.take().expect("kind present");
                                                    let mut entry = entry_guard_opt
                                                        .as_mut()
                                                        .and_then(|g| g.take())
                                                        .unwrap_or_else(|| HistoryEntry {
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
                                                        expires: upload
                                                            .expires()
                                                            .unwrap_or_default(),
                                                        phase: UPLOAD_PHASE_UPLOADING,
                                                        sealed_chunk_hash: Vec::new(),
                                                        conversation_gen: conv_gen,
                                                        voice_note: current_pending.voice_note,
                                                        duration_ms: current_pending.duration_ms,
                                                        waveform: current_pending.waveform.clone(),
                                                    };

                                                    let contact = inner
                                                        .contact(&peer)
                                                        .expect("checked outbox_match");
                                                    let saved_outbox = contact.state.outbox.clone();
                                                    let row = &mut contact.state.outbox[pos];
                                                    row.awaits_upload = false;
                                                    row.attachment_id = upload.id().to_vec();
                                                    row.content_digest = content_digest;
                                                    row.attachment_expires =
                                                        Some(upload.expires().unwrap_or_default());
                                                    row.upload_attempt_id = attempt_id.to_vec();

                                                    let entries = scopeguard::guard(
                                                        [(peer, idx, entry.clone())],
                                                        |mut arr| {
                                                            for (_, _, e) in &mut arr {
                                                                e.zeroize_secrets();
                                                            }
                                                        },
                                                    );
                                                    let outgoing_recs =
                                                        [(peer, idx, Some(outgoing_rec))];
                                                    let commit_res = inner
                                                        .commit_upload_tx(
                                                            UploadMutation::Upsert {
                                                                peer,
                                                                upload: &promoted,
                                                            },
                                                            &*entries,
                                                            &outgoing_recs,
                                                        )
                                                        .await;
                                                    drop(entries);
                                                    match commit_res {
                                                        Ok(()) => {
                                                            if self.is_live(vgen) {
                                                                active_guard
                                                                    .set_relay_id(*upload.id());
                                                                self.uploads
                                                                    .clear_quarantined(&attempt_id);
                                                                if !restored_from_vault {
                                                                    self.uploads
                                                                        .insert_preview_file(
                                                                            (
                                                                                peer,
                                                                                conv_gen,
                                                                                *upload.id(),
                                                                                attachment_key_hash(
                                                                                    upload.key(),
                                                                                ),
                                                                            ),
                                                                            file.clone(),
                                                                        );
                                                                }
                                                                self.uploads
                                                                    .reset_start_waiting_backoff();
                                                                self.reconcile_waiting_sign_in_latch(
                                                                    inner,
                                                                );
                                                                self.ui.held.update(|held| {
                                                                    held.remove(&(peer, idx));
                                                                });
                                                                self.show_changes(
                                                                    inner,
                                                                    &peer,
                                                                    &[(idx, entry)],
                                                                );
                                                                self.ui.files_revision.update(
                                                                    |v| {
                                                                        *v = v.wrapping_add(1);
                                                                    },
                                                                );
                                                                self.show_upload_view(
                                                                    peer,
                                                                    &promoted,
                                                                    UploadState::Running,
                                                                );
                                                                Ok(promoted)
                                                            } else {
                                                                entry.zeroize_secrets();
                                                                Err(CommitNewUploadErr::Locked)
                                                            }
                                                        }
                                                        Err(e) => {
                                                            entry.zeroize_secrets();
                                                            if let Some(contact) =
                                                                inner.contact(&peer)
                                                            {
                                                                contact.state.outbox = saved_outbox;
                                                            }
                                                            Err(CommitNewUploadErr::Storage(
                                                                describe(&e),
                                                            ))
                                                        }
                                                    }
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
                if self.is_live(vgen) && !active_guard.is_aborted() {
                    self.ui.held.update(|held| {
                        held.insert((peer, pending.history_index));
                    });
                    self.show_upload_view_with_reason(
                        peer,
                        &pending,
                        UploadState::Paused(e.clone()),
                        Some(UploadPauseReason::Error),
                    );
                }
                return Err(e);
            }
            Err(CommitNewUploadErr::Expired(e)) => {
                drop(alloc_slot);
                if self.is_live(vgen)
                    && !active_guard.is_aborted()
                    && !self.uploads.is_cancelling(&attempt_id)
                {
                    let should_rearm = self.uploads.has_upload_file(&attempt_id);
                    self.ui.held.update(|held| {
                        held.insert((peer, pending.history_index));
                    });
                    self.show_upload_view_with_reason(
                        peer,
                        &pending,
                        UploadState::Paused(e.clone()),
                        Some(UploadPauseReason::Error),
                    );
                    drop(active_guard);
                    if should_rearm {
                        self.uploads.mark_start_waiting_needed();
                        self.uploads.record_start_waiting_transient_failure(None);
                    }
                }
                return Err(e);
            }
            Err(CommitNewUploadErr::OwnershipConflict(e)) => {
                if self.is_live(vgen) {
                    self.cancel_allocated_upload_or_stage_peerless(vgen, &server, upload)
                        .await;
                }
                drop(alloc_slot);
                if self.is_live(vgen)
                    && !active_guard.is_aborted()
                    && !self.uploads.is_cancelling(&attempt_id)
                {
                    // `#16`: Quarantine conflict so sync never loops allocating & compensating!
                    self.uploads.mark_quarantined(attempt_id);
                    self.show_upload_view_with_reason(
                        peer,
                        &pending,
                        UploadState::Paused(e.clone()),
                        Some(UploadPauseReason::Error),
                    );
                }
                return Err(e);
            }
            Err(CommitNewUploadErr::Unresolved(e)) => {
                if self.is_live(vgen)
                    && (!active_guard.is_aborted() || self.uploads.is_cancelling(&attempt_id))
                {
                    self.uploads.put_staged_allocation(attempt_id, peer, upload);
                }
                drop(alloc_slot);
                if self.is_live(vgen)
                    && !active_guard.is_aborted()
                    && !self.uploads.is_cancelling(&attempt_id)
                {
                    let should_rearm = self.uploads.has_upload_file(&attempt_id);
                    self.ui.held.update(|held| {
                        held.insert((peer, pending.history_index));
                    });
                    self.show_upload_view_with_reason(
                        peer,
                        &pending,
                        UploadState::Paused(e.clone()),
                        Some(UploadPauseReason::Error),
                    );
                    drop(active_guard);
                    if should_rearm {
                        self.uploads.mark_start_waiting_needed();
                        self.uploads.record_start_waiting_transient_failure(None);
                    }
                }
                return Err(e);
            }
            Err(CommitNewUploadErr::Cancelling) => {
                if self.is_live(vgen) && !active_guard.is_aborted() {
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
                        self.show_upload_view_with_reason(
                            peer,
                            &pending,
                            UploadState::Paused(e.clone()),
                            Some(UploadPauseReason::Error),
                        );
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
}
