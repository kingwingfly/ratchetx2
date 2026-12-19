use super::*;
use crate::engine::attachments::machine::{
    AttemptEffect, AttemptEvent, AttemptState, OutboxLink, transition_attempt,
};
use crate::engine::attachments::{ChunkSource, VerifiedResume, expected_chunk_len, read_chunk};
use crate::engine::runtime::ActiveAttemptGuard;
use crate::engine::{
    Engine, NOT_SIGNED_IN_HERE, RETRY_MAX, RETRY_MIN, STALLED, TrustedExpiry, VaultStore,
    WAITS_SIGN_IN, origin, same_server, trusted_expiry_for_server,
};
use crate::state::{UploadPauseReason, UploadState};
use crate::transport::{Fetch, MAX_RETRY_AFTER_MS};
use crate::util::{describe, monotonic_now_ms, sanitize_filename, sleep};
use crate::vault::PendingUpload;
use futures_util::future::{Either, select};
use pq_identity::AccountId;
use session::ErrorKind;
use session::attachment::Upload;
use sha2::{Digest, Sha256};
use std::rc::Rc;
use zeroize::Zeroizing;

impl<V: VaultStore> Engine<V> {
    /// Settle an uploading attempt whose relay allocation expired according to live server time
    /// (`P2-2`), routing through `AttemptEvent::RelayNotFound` without issuing further PUTs.
    async fn settle_expired_uploading_attempt(
        &self,
        vgen: u64,
        peer: AccountId,
        conv_gen: u64,
        attempt_id: [u8; 16],
        pending: &PendingUpload,
    ) {
        self.uploads.record_pending_termination(
            attempt_id,
            peer,
            conv_gen,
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
                pending,
                UploadState::Paused("upload expired on the server".into()),
                Some(UploadPauseReason::Error),
            );
        }
    }

    /// Execute the chunk encryption & `PutChunk` loop for an `UPLOAD_PHASE_UPLOADING` attempt,
    /// strictly enforcing anti-nonce-reuse checkpoints before encryption, live server-clock expiry
    /// checks (`P2-2`), server `Retry-After` admission (`P2-4`), unified stall deadline (`#24`),
    /// and zero locks across RPCs.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn run_upload_chunks_with_guard(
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
        let safe_name = sanitize_filename(&pending.name);
        let Some(attempt_id) = pending.attempt_id_array() else {
            return Err("corrupt attempt_id".into());
        };
        let relay_id = *upload.id();
        let total_chunks = upload.chunks();
        let (server, clock) = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            if active_guard.is_aborted() || self.uploads.is_cancelling(&attempt_id) {
                return Ok(());
            }
            let inner = guard.as_ref().ok_or("locked")?;
            (inner.server.clone(), inner.client.clock().clone())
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
            if trusted_expiry_for_server(&server, &clock, pending.expires) == TrustedExpiry::Expired
            {
                self.settle_expired_uploading_attempt(vgen, peer, conv_gen, attempt_id, &pending)
                    .await;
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
                        if !self.is_live(vgen)
                            || active_guard.is_aborted()
                            || self.uploads.is_cancelling(&attempt_id)
                        {
                            return Ok(());
                        }
                        self.uploads.remove_upload_file_if_same(&attempt_id, &file);
                        self.uploads.clear_paused_for_sign_in(&attempt_id);
                        self.uploads.clear_deferred_retry(&attempt_id);
                        self.show_upload_view_with_reason(
                            peer,
                            &pending,
                            UploadState::Paused(e.clone()),
                            Some(UploadPauseReason::PickFile),
                        );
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
                    let msg = format!("the upload of {safe_name} is corrupt");
                    self.show_upload_view_with_reason(
                        peer,
                        &pending,
                        UploadState::Paused(msg.clone()),
                        Some(UploadPauseReason::Error),
                    );
                    return Err(msg);
                };
                if raw.len() != expected_len {
                    self.uploads.remove_upload_file_if_same(&attempt_id, &file);
                    self.uploads.clear_paused_for_sign_in(&attempt_id);
                    self.uploads.clear_deferred_retry(&attempt_id);
                    let msg = format!("that is not {safe_name}, or it changed");
                    if self.is_live(vgen)
                        && !active_guard.is_aborted()
                        && !self.uploads.is_cancelling(&attempt_id)
                    {
                        self.show_upload_view_with_reason(
                            peer,
                            &pending,
                            UploadState::Paused(msg.clone()),
                            Some(UploadPauseReason::PickFile),
                        );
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
            if trusted_expiry_for_server(&server, &clock, pending.expires) == TrustedExpiry::Expired
            {
                drop(plaintext);
                self.settle_expired_uploading_attempt(vgen, peer, conv_gen, attempt_id, &pending)
                    .await;
                return Ok(());
            }

            // 2. Persist pre-encryption watermark (`PrepareEncrypt`) BEFORE encrypting chunk
            //    `index`! Guard temporary hashes in `Zeroizing` across `lock_inner().await` (`#23`),
            //    and skip redundant outbox classification (`#28`: `PrepareEncrypt` is link-agnostic).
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
                let mut next_prefix = Zeroizing::new(verified.hasher.clone().finalize().to_vec());
                let mut next_sealed = Zeroizing::new(Sha256::digest(plaintext.as_slice()).to_vec());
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
                    if inner.trusted_expiry(pending.expires) == TrustedExpiry::Expired {
                        drop(guard);
                        drop(plaintext);
                        self.settle_expired_uploading_attempt(
                            vgen, peer, conv_gen, attempt_id, &pending,
                        )
                        .await;
                        return Ok(());
                    }
                    let still_exists = inner
                        .vault
                        .tracked_upload_checkpoint(&peer, &attempt_id)
                        .is_some_and(|cp| cp.conversation_gen == conv_gen && cp.is_uploading());
                    if !still_exists {
                        self.uploads.remove_upload_file(&attempt_id);
                        self.uploads.clear_paused_for_sign_in(&attempt_id);
                        self.uploads.clear_deferred_retry(&attempt_id);
                        self.remove_upload_view(&attempt_id);
                        return Ok(());
                    }
                    pending.encrypted = index + 1;
                    pending.replace_prefix_hash(std::mem::take(&mut *next_prefix));
                    pending.replace_sealed_chunk_hash(std::mem::take(&mut *next_sealed));
                    inner.vault.save_upload(&peer, &pending).await
                };
                if let Err(e) = save_res {
                    if !self.is_live(vgen)
                        || active_guard.is_aborted()
                        || self.uploads.is_cancelling(&attempt_id)
                    {
                        return Ok(());
                    }
                    let msg = describe(&e);
                    self.show_upload_view_with_reason(
                        peer,
                        &pending,
                        UploadState::Paused(msg.clone()),
                        Some(UploadPauseReason::Error),
                    );
                    return Err(msg);
                }
            }

            // 3. Encrypt chunk `index` (enforced by `session::attachment::Upload` nonce guard).
            let chunk_plain_len = plaintext.len() as u64;
            let ciphertext = match upload.try_encrypt(index, plaintext.as_slice()) {
                Ok(ct) => ct,
                Err(e) => {
                    drop(plaintext);
                    let msg = describe(&e);
                    if self.is_live(vgen)
                        && !active_guard.is_aborted()
                        && !self.uploads.is_cancelling(&attempt_id)
                    {
                        self.show_upload_view_with_reason(
                            peer,
                            &pending,
                            UploadState::Paused(msg.clone()),
                            Some(UploadPauseReason::Error),
                        );
                    }
                    return Err(msg);
                }
            };
            drop(plaintext);

            // 4. Transmit `PutChunk(index)` strictly outside `Engine::inner` with unified stall
            //    deadline (`#24`), live server-clock expiry checks (`P2-2`), server `Retry-After`
            //    admission (`P2-4`), and smooth byte-level progress updates to `ui.uploads`.
            let base_done = u64::from(index) * session::attachment::CHUNK_SIZE as u64;
            let total_size = pending.size;
            let ui = self.ui;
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
                ui.update_upload_done(&attempt_id, done);
            });
            let client = Fetch::reporting_without_refused_hook(&server, progress);
            let mut wait = RETRY_MIN;
            let deadline_ms =
                monotonic_now_ms().saturating_add(u64::try_from(STALLED).unwrap_or(60_000));
            let mut stale_auth_retries = 0u8;
            let mut retry_iterations = 0u32;
            let mut last_transient_err: Option<String> = None;
            loop {
                if !self.is_live(vgen) {
                    return Err("locked".into());
                }
                if active_guard.is_cancelled() {
                    return Ok(());
                }
                // P2-2 + Round 8e DR #2: Never issue a PUT or retry after trustworthy server time
                // confirms the relay allocation expired; preserve when server time is unknown.
                if trusted_expiry_for_server(&server, &clock, pending.expires)
                    == TrustedExpiry::Expired
                {
                    self.settle_expired_uploading_attempt(
                        vgen, peer, conv_gen, attempt_id, &pending,
                    )
                    .await;
                    return Ok(());
                }
                // `#24`: Enforce the common absolute stall budget before EVERY subsequent PUT
                // attempt (after Retry-After sleeps, tab suspension, or stale-auth retries).
                let now_ms = monotonic_now_ms();
                if retry_iterations > 0 && now_ms >= deadline_ms {
                    let msg = last_transient_err
                        .clone()
                        .unwrap_or_else(|| WAITS_RETRY.to_string());
                    if self.is_live(vgen) && !active_guard.is_cancelled() {
                        self.uploads.mark_deferred_retry(attempt_id, peer);
                        self.uploads.mark_start_waiting_needed();
                        self.show_upload_view_with_reason(
                            peer,
                            &pending,
                            UploadState::Paused(msg.clone()),
                            Some(UploadPauseReason::Error),
                        );
                    }
                    return Err(msg);
                }
                // P2-4: Enforce server-imposed `Retry-After` immediately before EVERY `PutChunk`.
                let retry_until = self.uploads.start_waiting_retry_after_until_ms();
                if now_ms < retry_until {
                    let needed = retry_until.saturating_sub(now_ms);
                    let remaining_budget = deadline_ms.saturating_sub(now_ms);
                    if remaining_budget == 0 || needed >= remaining_budget {
                        let msg = WAITS_RETRY.to_string();
                        if self.is_live(vgen) && !active_guard.is_cancelled() {
                            // `#12`: Register deferred retry so the scheduler actually resumes it.
                            self.uploads.mark_deferred_retry(attempt_id, peer);
                            self.uploads.mark_start_waiting_needed();
                            self.show_upload_view_with_reason(
                                peer,
                                &pending,
                                UploadState::Paused(msg.clone()),
                                Some(UploadPauseReason::Error),
                            );
                        }
                        return Err(msg);
                    }
                    if self.is_live(vgen) && !active_guard.is_cancelled() {
                        self.show_upload_view(peer, &pending, UploadState::Retrying);
                    }
                    let sleep_i32 = i32::try_from(needed).unwrap_or(RETRY_MAX);
                    match select(
                        Box::pin(active_guard.cancelled()),
                        Box::pin(sleep(sleep_i32)),
                    )
                    .await
                    {
                        Either::Left(((), _)) => return Ok(()),
                        Either::Right(((), _)) => {
                            retry_iterations = retry_iterations.saturating_add(1);
                            continue;
                        }
                    }
                }
                let auth_epoch = self.startup.origin_auth_epoch();
                let sign_out_gen = self.startup.sign_out_gen();
                let put_res = match select(
                    Box::pin(active_guard.cancelled()),
                    Box::pin(upload.put(&client, index, &ciphertext)),
                )
                .await
                {
                    Either::Left(((), _)) => return Ok(()),
                    Either::Right((res, _)) => res,
                };
                if !self.is_live(vgen) {
                    return Err("locked".into());
                }
                match put_res {
                    Ok(()) => {
                        if signs_in_here {
                            self.on_origin_auth_proven_async(vgen, sign_out_gen).await;
                            if !self.is_live(vgen) {
                                return Err("locked".into());
                            }
                        }
                        break;
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => {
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
                            && self.is_live(vgen)
                        {
                            self.uploads.set_restore_needed(true);
                            self.show_upload_view_with_reason(
                                peer,
                                &pending,
                                UploadState::Paused(
                                    "upload is no longer available on the server".into(),
                                ),
                                Some(UploadPauseReason::Error),
                            );
                        }
                        return Ok(());
                    }
                    Err(e) if e.kind() == ErrorKind::SignInRequired && signs_in_here => {
                        if active_guard.is_cancelled() {
                            return Ok(());
                        }
                        if self.startup.origin_auth_epoch() != auth_epoch {
                            if stale_auth_retries < MAX_STALE_AUTH_RETRIES {
                                stale_auth_retries += 1;
                                retry_iterations = retry_iterations.saturating_add(1);
                                continue;
                            }
                            // P3-1 & `#12`: Register deferred retry so the scheduler resumes it
                            // without reinstating sign-in holds or popping sign-in UI.
                            let msg = WAITS_RETRY.to_string();
                            if self.is_live(vgen) && !active_guard.is_cancelled() {
                                self.uploads.mark_deferred_retry(attempt_id, peer);
                                self.uploads.mark_start_waiting_needed();
                                self.show_upload_view_with_reason(
                                    peer,
                                    &pending,
                                    UploadState::Paused(msg.clone()),
                                    Some(UploadPauseReason::Error),
                                );
                            }
                            return Err(msg);
                        }
                        if self.is_live(vgen) && !active_guard.is_cancelled() {
                            self.uploads.mark_paused_for_sign_in(attempt_id, peer);
                            self.uploads.set_waiting_uploads_wait_sign_in(true);
                            self.uploads.mark_start_waiting_needed();
                            self.show_upload_view_with_reason(
                                peer,
                                &pending,
                                UploadState::Paused(WAITS_SIGN_IN.into()),
                                Some(UploadPauseReason::SignIn),
                            );
                            if !background {
                                self.ask_sign_in();
                            }
                        }
                        return Err(WAITS_SIGN_IN.into());
                    }
                    Err(e) if e.kind() == ErrorKind::SignInRequired => {
                        // P2-5: Cross-origin PUT `SignInRequired` cannot be recovered from this
                        // page; settle permanently (preserving conditional delete protection if
                        // the last chunk may have completed or pointer was announced).
                        if active_guard.is_cancelled() {
                            return Ok(());
                        }
                        let msg = NOT_SIGNED_IN_HERE.to_string();
                        self.uploads.record_pending_termination(
                            attempt_id,
                            peer,
                            conv_gen,
                            AttemptEvent::RelayPermanentError,
                        );
                        if self
                            .apply_attempt_termination(
                                vgen,
                                peer,
                                attempt_id,
                                AttemptEvent::RelayPermanentError,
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
                        return Err(msg);
                    }
                    Err(e) if e.is_server_refusal() => {
                        self.uploads.record_pending_termination(
                            attempt_id,
                            peer,
                            conv_gen,
                            AttemptEvent::RelayPermanentError,
                        );
                        if signs_in_here {
                            self.on_origin_auth_proven_async(vgen, sign_out_gen).await;
                            if !self.is_live(vgen) {
                                return Err("locked".into());
                            }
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
                        return Err(msg);
                    }
                    Err(e) => {
                        if let Some(ms) = e.retry_after_ms() {
                            self.uploads.record_start_waiting_retry_after(ms);
                        }
                        if active_guard.is_cancelled() {
                            return Ok(());
                        }
                        let msg = describe(&e);
                        last_transient_err = Some(msg.clone());
                        let server_delay = e
                            .retry_after_ms()
                            .map_or(0, |ms| ms.min(MAX_RETRY_AFTER_MS));
                        let remaining_budget = deadline_ms.saturating_sub(monotonic_now_ms());
                        let Some(sleep_ms) = chunk_retry_sleep_ms(
                            u64::try_from(wait).unwrap_or(RETRY_MIN as u64),
                            server_delay,
                            remaining_budget,
                        ) else {
                            if self.is_live(vgen) && !active_guard.is_cancelled() {
                                self.uploads.mark_deferred_retry(attempt_id, peer);
                                self.uploads.mark_start_waiting_needed();
                                self.show_upload_view_with_reason(
                                    peer,
                                    &pending,
                                    UploadState::Paused(msg.clone()),
                                    Some(UploadPauseReason::Error),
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
                        retry_iterations = retry_iterations.saturating_add(1);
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
            if trusted_expiry_for_server(&server, &clock, pending.expires) == TrustedExpiry::Expired
            {
                self.settle_expired_uploading_attempt(vgen, peer, conv_gen, attempt_id, &pending)
                    .await;
                return Ok(());
            }

            // 5 + 6. Combine local encrypted chunk caching and `ChunkUploaded(index)` checkpoint
            //    advancement/removal into ONE checked Vault v4 transaction under `Engine::inner`
            //    (`Round 8e L4`, `P2-2`, `#18`, `#28`), falling back to checkpoint-only persistence
            //    on recoverable local cache quota errors.
            let state_after_put = AttemptState::Uploading {
                history_index: pending.history_index,
                total_chunks,
                uploaded: pending.uploaded,
                encrypted: pending.encrypted,
                outbox: OutboxLink::Undispatched,
            };
            let tr = transition_attempt(state_after_put, AttemptEvent::ChunkUploaded { index });
            let finished = matches!(tr.next, AttemptState::Completed);

            enum PostPutOutcome {
                Committed { undispatched_index: Option<u64> },
                Expired,
                Gone,
                Failed(String),
            }
            let outcome = {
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
                if inner.trusted_expiry(pending.expires) == TrustedExpiry::Expired {
                    PostPutOutcome::Expired
                } else {
                    let still_exists = inner
                        .vault
                        .tracked_upload_checkpoint(&peer, &attempt_id)
                        .is_some_and(|cp| cp.conversation_gen == conv_gen && cp.is_uploading());
                    if !still_exists {
                        self.uploads.remove_upload_file(&attempt_id);
                        self.uploads.clear_paused_for_sign_in(&attempt_id);
                        self.uploads.clear_deferred_retry(&attempt_id);
                        self.remove_upload_view(&attempt_id);
                        PostPutOutcome::Gone
                    } else {
                        // `#18` & `#28`: Only scan outbox when we will actually flush
                        // (`finished || pending_flush_after_reconcile`), and support relocated
                        // outbox rows at fresh indices!
                        let matching_contact = inner
                            .contacts
                            .iter()
                            .find(|c| c.peer == peer && c.state.conversation_gen == conv_gen);
                        let cache_allowed = matching_contact.is_some_and(|c| {
                            !c.is_attachment_deleted(&relay_id)
                                && !inner.state.pending_attachment_deletes.iter().any(|d| {
                                    d.id.as_slice() == relay_id.as_slice() && !d.only_if_incomplete
                                })
                        });
                        let undispatched_index = if finished || pending_flush_after_reconcile {
                            matching_contact.and_then(|c| {
                                c.state
                                    .outbox
                                    .iter()
                                    .find(|o| {
                                        !o.dispatched
                                            && outbox_row_matches_attempt(
                                                o,
                                                pending.history_index,
                                                &attempt_id,
                                                &pending.relay_id,
                                                false,
                                            )
                                    })
                                    .or_else(|| {
                                        c.state.outbox.iter().find(|o| {
                                            !o.dispatched
                                                && outbox_row_matches_attempt_any_index(
                                                    o,
                                                    &attempt_id,
                                                    &pending.relay_id,
                                                    false,
                                                )
                                        })
                                    })
                                    .map(|o| o.history_index)
                            })
                        } else {
                            None
                        };
                        if !finished {
                            pending.uploaded = index + 1;
                            pending.clear_sealed_chunk_hash();
                        }
                        let upload_opt = (!finished).then_some(&pending);
                        let res = if cache_allowed {
                            match inner
                                .vault
                                .put_chunk_and_write_upload(
                                    &peer,
                                    &relay_id,
                                    index,
                                    &ciphertext,
                                    &attempt_id,
                                    upload_opt,
                                )
                                .await
                            {
                                Ok(()) => Ok(()),
                                Err(e)
                                    if self.is_live(vgen)
                                        && inner.is_recoverable_cache_error(&e) =>
                                {
                                    // Recoverable local cache quota failure: retry checkpoint-only
                                    // write so upload progress never fails due to cache exhaustion.
                                    if let Some(pending_ref) = upload_opt {
                                        inner.vault.save_upload(&peer, pending_ref).await
                                    } else {
                                        inner.vault.forget_upload(&peer, &attempt_id).await
                                    }
                                }
                                Err(e) => Err(e),
                            }
                        } else if let Some(pending_ref) = upload_opt {
                            inner.vault.save_upload(&peer, pending_ref).await
                        } else {
                            inner.vault.forget_upload(&peer, &attempt_id).await
                        };
                        match res {
                            Ok(()) => PostPutOutcome::Committed { undispatched_index },
                            Err(e) => PostPutOutcome::Failed(describe(&e)),
                        }
                    }
                }
            };
            let undispatched_index = match outcome {
                PostPutOutcome::Expired => {
                    self.settle_expired_uploading_attempt(
                        vgen, peer, conv_gen, attempt_id, &pending,
                    )
                    .await;
                    return Ok(());
                }
                PostPutOutcome::Gone => return Ok(()),
                PostPutOutcome::Failed(msg) => {
                    if self.is_live(vgen) && !active_guard.is_aborted() {
                        self.show_upload_view_with_reason(
                            peer,
                            &pending,
                            UploadState::Paused(msg.clone()),
                            Some(UploadPauseReason::Error),
                        );
                    }
                    return Err(msg);
                }
                PostPutOutcome::Committed { undispatched_index } => undispatched_index,
            };
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            if active_guard.is_aborted() || self.uploads.is_cancelling(&attempt_id) {
                return Ok(());
            }
            if finished {
                self.uploads.remove_upload_file(&attempt_id);
                self.uploads.clear_paused_for_sign_in(&attempt_id);
                self.uploads.clear_deferred_retry(&attempt_id);
                self.remove_upload_view(&attempt_id);
                if undispatched_index.is_some() {
                    let _ = self.flush_background(&peer).await;
                }
                return Ok(());
            }
            self.show_upload_view(peer, &pending, UploadState::Running);
            if pending_flush_after_reconcile {
                pending_flush_after_reconcile = false;
                if let Some(target_idx) = undispatched_index {
                    let _ = self.flush_through_index(&peer, target_idx, true).await;
                }
            }
        }
        Ok(())
    }
}
