use super::*;
use crate::engine::TrustedExpiry;
use crate::engine::attachments::machine::AttemptEvent;
use crate::engine::attachments::{ChunkSource, upload_of_with_digests, verify_resume_source};
use crate::engine::{Engine, VaultStore, attachment_key_hash};
use crate::state::{UploadPauseReason, UploadState};
use crate::util::{describe, monotonic_now_ms, sanitize_filename};
use pq_identity::AccountId;
use std::rc::Rc;

impl<V: VaultStore> Engine<V> {
    /// Resume a paused upload card identified by its immutable `attempt_id`, using either the
    /// already-cached browser `File` handle (`file == None`) or a freshly selected `web_sys::File`.
    pub async fn resume_upload_attempt(
        self: &Rc<Self>,
        attempt_id: [u8; 16],
        file: Option<web_sys::File>,
    ) -> Result<(), String> {
        self.resume_upload_attempt_for_peer(None, attempt_id, file.map(ChunkSource::File), false)
            .await
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(in crate::engine) async fn resume_upload_attempt_inner(
        self: &Rc<Self>,
        attempt_id: [u8; 16],
        provided_file: Option<ChunkSource>,
        background: bool,
    ) -> Result<(), String> {
        self.resume_upload_attempt_for_peer(None, attempt_id, provided_file, background)
            .await
    }

    /// Resume `attempt_id`, using O(log N) `tracked_upload_checkpoint` when `known_peer` is
    /// supplied by the scheduler (`#28`).
    pub(super) async fn resume_upload_attempt_for_peer(
        self: &Rc<Self>,
        known_peer: Option<AccountId>,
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
            // Reset only local exponential backoff; server-imposed `Retry-After` remains enforced
            // immediately before RPC admission (`P2-4`).
            self.uploads.reset_start_waiting_backoff();
        }
        // Locate `(peer, pending)` and validate expiry/integrity under `Engine::inner`.
        enum ResumeLookup {
            Ready(AccountId, crate::vault::PendingUpload),
            Expired(AccountId, crate::vault::PendingUpload),
            Completed(AccountId, bool),
        }
        let lookup = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            if self.uploads.is_cancelling(&attempt_id) {
                return Ok(());
            }
            let inner = guard.as_ref().ok_or("locked")?;
            let (peer, _cp) = if let Some(p) = known_peer {
                let cp = inner
                    .vault
                    .tracked_upload_checkpoint(&p, &attempt_id)
                    .ok_or("upload is no longer active")?;
                (p, cp)
            } else {
                let cp = inner
                    .vault
                    .tracked_upload_checkpoints(None)
                    .into_iter()
                    .find(|c| c.attempt_id.as_slice() == attempt_id.as_slice())
                    .ok_or("upload is no longer active")?;
                let peer =
                    AccountId::from_slice(cp.peer.as_slice()).map_err(|_| "corrupt peer key")?;
                (peer, cp)
            };
            let pending = match inner.vault.upload(&peer, &attempt_id).await {
                _ if !self.is_live(vgen) => return Err("locked".into()),
                Ok(Some(pending)) => pending,
                Ok(None) => return Err("upload is no longer active".into()),
                Err(crate::vault::Error::Corrupt(reason)) => {
                    self.uploads.set_restore_needed(true);
                    self.pause_existing_upload_view(
                        &attempt_id,
                        reason.clone(),
                        UploadPauseReason::Error,
                    );
                    return Err(reason);
                }
                Err(e) => {
                    let msg = describe(&e);
                    if background && self.uploads.has_upload_file(&attempt_id) {
                        self.uploads.mark_start_waiting_needed();
                        self.uploads.record_start_waiting_transient_failure(None);
                    }
                    self.pause_existing_upload_view(
                        &attempt_id,
                        msg.clone(),
                        UploadPauseReason::Error,
                    );
                    return Err(msg);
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
            // `#20`: If a validated uploading checkpoint is ALREADY complete (`uploaded ==
            // total_chunks`), retire it cleanly instead of entering `Running` and exiting idle!
            if pending.is_uploading()
                && let Ok(total_chunks) = pending.validate()
                && pending.uploaded == total_chunks
            {
                let has_undispatched = live_contact.is_some_and(|c| {
                    c.state.outbox.iter().any(|o| {
                        !o.dispatched
                            && outbox_row_matches_attempt_any_index(
                                o,
                                &attempt_id,
                                &pending.relay_id,
                                false,
                            )
                    })
                });
                inner
                    .vault
                    .forget_upload(&peer, &attempt_id)
                    .await
                    .map_err(|e| describe(&e))?;
                if !self.is_live(vgen) {
                    return Err("locked".into());
                }
                self.uploads.abort_attempt(&attempt_id);
                self.uploads.remove_upload_file(&attempt_id);
                self.uploads.clear_paused_for_sign_in(&attempt_id);
                self.uploads.clear_deferred_retry(&attempt_id);
                self.uploads.clear_quarantined(&attempt_id);
                self.reconcile_waiting_sign_in_latch(inner);
                self.remove_upload_view(&attempt_id);
                ResumeLookup::Completed(peer, has_undispatched)
            } else if !pending.is_waiting()
                && inner.trusted_expiry(pending.expires) == TrustedExpiry::Expired
            {
                // P2-2: Reject and settle already-expired uploads BEFORE reading/verifying file.
                ResumeLookup::Expired(peer, pending)
            } else {
                // Round 8e H2 + DR #10: Record lightweight metadata-only voice-source availability
                // (`get_key`) before permit acquisition; decrypt bytes lazily only after acquiring
                // a bounded transfer permit.
                if pending.voice_note
                    && provided_file.is_none()
                    && !self.uploads.has_upload_file(&attempt_id)
                    && let Ok(true) = inner.vault.has_upload_source(&peer, &attempt_id).await
                    && self.is_live(vgen)
                {
                    self.uploads.mark_persisted_voice_source(attempt_id, peer);
                }
                if !self.is_live(vgen) {
                    return Err("locked".into());
                }
                ResumeLookup::Ready(peer, pending)
            }
        };

        let (peer, pending) = match lookup {
            ResumeLookup::Completed(peer, has_undispatched) => {
                if has_undispatched && self.is_live(vgen) {
                    let _ = self.flush_background(&peer).await;
                }
                return Ok(());
            }
            ResumeLookup::Expired(peer, pending) => {
                self.uploads.record_pending_termination(
                    attempt_id,
                    peer,
                    pending.conversation_gen,
                    AttemptEvent::RelayNotFound,
                );
                if self
                    .apply_attempt_termination(vgen, peer, attempt_id, AttemptEvent::RelayNotFound)
                    .await
                    .is_err()
                    && self.is_live(vgen)
                {
                    self.uploads.set_restore_needed(true);
                    self.show_upload_view_with_reason(
                        peer,
                        &pending,
                        UploadState::Paused("upload expired on the server".into()),
                        Some(UploadPauseReason::Error),
                    );
                }
                return Err("upload expired on the server".into());
            }
            ResumeLookup::Ready(peer, pending) => (peer, pending),
        };

        let safe_name = sanitize_filename(&pending.name);
        if self.uploads.has_pending_termination(&attempt_id) {
            return Err("upload is no longer available on the server".into());
        }
        if self.uploads.is_active(&attempt_id) {
            return Err("upload already running".into());
        }
        // P2-8 / P2-3: Validate persisted upload invariants BEFORE entering `Checking`.
        if pending.validate().is_err() {
            let msg = format!("the upload of {safe_name} is corrupt");
            self.uploads.set_restore_needed(true);
            self.wake();
            self.show_upload_view_with_reason(
                peer,
                &pending,
                UploadState::Paused(msg.clone()),
                Some(UploadPauseReason::Error),
            );
            return Err(msg);
        }
        let source_opt = provided_file.or_else(|| self.uploads.get_upload_file(&attempt_id));
        if source_opt.is_none() && !self.uploads.has_persisted_voice_source(&attempt_id) {
            return Err(RESUME_PICK_FILE.to_string());
        }
        if let Some(ref source) = source_opt
            && (source.size() != pending.size || source.name() != pending.name)
        {
            if self.uploads.remove_upload_file_if_same(&attempt_id, source) {
                self.uploads.clear_paused_for_sign_in(&attempt_id);
                self.uploads.clear_deferred_retry(&attempt_id);
            }
            let msg = format!("that is not {safe_name}, or it changed");
            self.show_upload_view_with_reason(
                peer,
                &pending,
                UploadState::Paused(msg.clone()),
                Some(UploadPauseReason::PickFile),
            );
            return Err(msg);
        }

        if pending.is_waiting() {
            if let Some(source) = source_opt {
                self.uploads.insert_upload_file(attempt_id, peer, source);
            }
            return self
                .promote_and_run_waiting(vgen, peer, attempt_id, background)
                .await;
        }

        // P2-4 & `#12`: Respect an active server-imposed `Retry-After` deadline even on manual
        // resume, and register `deferred_retry` so `start_waiting_uploads` resumes it automatically
        // once the deadline expires!
        if monotonic_now_ms() < self.uploads.start_waiting_retry_after_until_ms() {
            let msg = WAITS_RETRY.to_string();
            if let Some(source) = source_opt {
                self.uploads.insert_upload_file(attempt_id, peer, source);
            }
            self.uploads.mark_deferred_retry(attempt_id, peer);
            self.uploads.mark_start_waiting_needed();
            self.show_upload_view_with_reason(
                peer,
                &pending,
                UploadState::Paused(msg.clone()),
                Some(UploadPauseReason::Error),
            );
            return Err(msg);
        }

        let conv_gen = pending.conversation_gen;
        let Some(relay_id) = pending.relay_id_array() else {
            let msg = format!("the upload of {safe_name} is corrupt");
            self.show_upload_view_with_reason(
                peer,
                &pending,
                UploadState::Paused(msg.clone()),
                Some(UploadPauseReason::Error),
            );
            return Err(msg);
        };
        let Some(active_guard) =
            self.uploads
                .try_begin_active(attempt_id, peer, conv_gen, Some(relay_id))
        else {
            return Err("upload already running".into());
        };
        // P2-23: Acquire a bounded transfer permit before decrypting persisted voice bytes or
        // verifying/buffering chunks (`Round 8e DR #10`).
        let Some(_transfer_permit) = self.uploads.acquire_transfer_permit(&active_guard).await
        else {
            return Ok(());
        };
        if !self.is_live(vgen) || active_guard.is_aborted() {
            return Ok(());
        }
        let (source, restored_from_vault) = match source_opt {
            Some(s) => (s, false),
            None => {
                let guard = self.lock_inner().await;
                if !self.is_live(vgen) || active_guard.is_aborted() {
                    return Ok(());
                }
                let inner = guard.as_ref().ok_or("locked")?;
                let still_tracked = inner
                    .vault
                    .tracked_upload_checkpoint(&peer, &attempt_id)
                    .is_some_and(|cp| cp.conversation_gen == conv_gen && cp.is_uploading());
                if !still_tracked {
                    return Ok(());
                }
                match inner
                    .vault
                    .upload_source(&peer, &attempt_id, conv_gen)
                    .await
                {
                    _ if !self.is_live(vgen) || active_guard.is_aborted() => return Ok(()),
                    Ok(Some(bytes)) if bytes.len() as u64 == pending.size => (
                        ChunkSource::from_zeroizing_bytes(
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
                            // automatically rather than staying stuck paused indefinitely.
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

        // Cryptographic anti-nonce-reuse prefix & sealed-chunk verification outside `Engine::inner`.
        self.show_upload_view(peer, &pending, UploadState::Checking);
        let aborted = || !self.is_live(vgen) || active_guard.is_aborted();
        let mut verified = match verify_resume_source(&pending, &source, &aborted).await {
            Ok(Some(verified)) => verified,
            Ok(None) => return Ok(()),
            Err(e) => {
                if self.is_live(vgen) && !active_guard.is_aborted() {
                    self.uploads
                        .remove_upload_file_if_same(&attempt_id, &source);
                    self.uploads.clear_paused_for_sign_in(&attempt_id);
                    self.uploads.clear_deferred_retry(&attempt_id);
                    self.show_upload_view_with_reason(
                        peer,
                        &pending,
                        UploadState::Paused(e.clone()),
                        Some(UploadPauseReason::PickFile),
                    );
                }
                return Err(e);
            }
        };
        if !self.is_live(vgen) || active_guard.is_aborted() {
            return Ok(());
        }

        // `#23` & P2-3: Move `verified.digests` without cloning into `upload_of_with_digests`,
        // and never leave the card stuck in `Checking` on error.
        let upload = match upload_of_with_digests(&pending, std::mem::take(&mut verified.digests)) {
            Ok(u) => u,
            Err(e) => {
                if self.is_live(vgen) && !active_guard.is_aborted() {
                    self.uploads.set_restore_needed(true);
                    self.show_upload_view_with_reason(
                        peer,
                        &pending,
                        UploadState::Paused(e.clone()),
                        Some(UploadPauseReason::Error),
                    );
                }
                return Err(e);
            }
        };
        let key_hash = attachment_key_hash(upload.key());
        if !restored_from_vault {
            self.uploads
                .insert_upload_file(attempt_id, peer, source.clone());
            let _ = self
                .uploads
                .insert_preview_file((peer, conv_gen, relay_id, key_hash), source.clone());
        }
        // P2-17: Replacing the resume source file bumps its preview revision AND invalidates any
        // previously cached outgoing local preview chunks so stale unsealed suffix bytes from the
        // old file can never be served.
        self.media
            .invalidate_outgoing_preview_chunks(&peer, conv_gen, &relay_id, &key_hash);
        self.uploads.clear_paused_for_sign_in(&attempt_id);
        self.uploads.clear_deferred_retry(&attempt_id);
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
}
