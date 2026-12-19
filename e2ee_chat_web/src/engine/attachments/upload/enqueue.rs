use super::*;
use crate::content::{AttachmentPointer, Content, Kind};
use crate::engine::attachments::ChunkSource;
#[cfg(not(target_arch = "wasm32"))]
use crate::engine::attachments::VerifiedResume;
use crate::engine::{Engine, VaultStore, WAITS_SIGN_IN};
#[cfg(not(target_arch = "wasm32"))]
use crate::engine::{NOT_SIGNED_IN_HERE, TrustedExpiry, attachment_key_hash, origin, same_server};
use crate::state::{Delivery, UploadPauseReason, UploadState};
#[cfg(not(target_arch = "wasm32"))]
use crate::transport::Fetch;
use crate::util::{describe, now};
#[cfg(not(target_arch = "wasm32"))]
use crate::util::{monotonic_now_ms, sanitize_filename};
use crate::vault::{
    HistoryEntry, Outgoing, OutgoingRecord, PendingUpload, UPLOAD_PHASE_WAITING, UploadMutation,
    content_kind_digest,
};
#[cfg(not(target_arch = "wasm32"))]
use crate::vault::{UPLOAD_PHASE_UPLOADING, ZeroizingKind};
use leptos::prelude::*;
#[cfg(target_arch = "wasm32")]
use leptos::task::spawn_local;
use pq_identity::AccountId;
#[cfg(not(target_arch = "wasm32"))]
use session::ErrorKind;
#[cfg(not(target_arch = "wasm32"))]
use sha2::{Digest, Sha256};
use std::rc::Rc;

impl<V: VaultStore> Engine<V> {
    /// Send `file` to `peer` through the encrypted chunked attachment pipeline, attaching optional
    /// encrypted voice-note metadata (`voice_note`, `duration_ms`, `waveform`).
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(in crate::engine) async fn send_attachment_with_voice(
        self: &Rc<Self>,
        peer: AccountId,
        file: ChunkSource,
        voice: Option<VoiceNoteMeta>,
    ) -> Result<(), String> {
        self.send_attachment_with_voice_for_gen(peer, None, file, voice)
            .await
    }

    /// Send `file` to `peer` through the encrypted chunked attachment pipeline, verifying optional
    /// `expected_conversation_gen` before staging so mid-gesture conversation changes cannot
    /// misdirect attachments.
    pub(in crate::engine) async fn send_attachment_with_voice_for_gen(
        self: &Rc<Self>,
        peer: AccountId,
        expected_conversation_gen: Option<u64>,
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
            if expected_conversation_gen.is_some_and(|g| contact.state.conversation_gen != g) {
                return Err("That chat changed before the file could be attached.".into());
            }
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
            crate::engine::outbox::validate_inline_kind_size(
                &contact.session,
                &preview_kind,
                crate::engine::outbox::ATTACHMENT_PLACEHOLDER_PROMOTE_OVERHEAD,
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
                    Err(e) if e == WAITS_SIGN_IN || e == WAITS_RETRY => {}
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
            let voice_source_bytes = if voice.is_some() {
                Some(read_voice_source_bytes(&file).await?)
            } else {
                None
            };
            // `#21`: Generate `attempt_id`, claim `active_guard`, and acquire `_transfer_permit`
            // BEFORE allocating on the relay so cancellation while waiting on permits NEVER
            // leaves an unchecked relay allocation!
            let attempt_id = new_attempt_id()?;
            let Some(active_guard) = self
                .uploads
                .try_begin_active(attempt_id, peer, conv_gen, None)
            else {
                return Err("upload already running".into());
            };
            let Some(_transfer_permit) = self.uploads.acquire_transfer_permit(&active_guard).await
            else {
                return Ok(());
            };
            if !self.is_live(vgen) {
                return Err("locked".into());
            }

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
            let safe_name = sanitize_filename(&file.name());
            let signs_in_here = same_server(&server, &origin());
            let mut stale_auth_retries = 0u8;
            let upload = loop {
                if active_guard.is_cancelled() {
                    return Ok(());
                }
                if monotonic_now_ms() < self.uploads.start_waiting_retry_after_until_ms() {
                    return Err(WAITS_RETRY.into());
                }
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
                        if self.startup.origin_auth_epoch() != auth_epoch {
                            if stale_auth_retries < MAX_STALE_AUTH_RETRIES {
                                stale_auth_retries += 1;
                                continue;
                            }
                            self.park_waiting_upload(vgen, peer, conv_gen, file, false, voice)
                                .await?;
                            if self.is_live(vgen) {
                                self.uploads.mark_start_waiting_needed();
                                self.wake();
                            }
                            return Ok(());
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
                            "{safe_name} could not be sent: {NOT_SIGNED_IN_HERE}"
                        ));
                    }
                    Err(e) => {
                        if let Some(ms) = e.retry_after_ms() {
                            self.uploads.record_start_waiting_retry_after(ms);
                        }
                        if signs_in_here && e.is_server_refusal() {
                            self.on_origin_auth_proven_async(vgen, sign_out_gen).await;
                        }
                        return Err(describe(&e));
                    }
                }
            };
            active_guard.set_relay_id(*upload.id());

            // Atomically commit `PendingUpload(Uploading) + HistoryEntry + Outgoing + OutgoingRecord`.
            let commit_result: Result<PendingUpload, CommitNewUploadErr> = {
                let mut guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    Err(CommitNewUploadErr::Locked)
                } else if let Some(inner) = guard.as_mut() {
                    // ALWAYS verify relay-ID collision BEFORE any compensating delete (`#21`)!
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
                                let valid_contact = inner.contacts.iter().any(|c| {
                                    c.peer == peer
                                        && c.state.conversation_gen == conv_gen
                                        && !c.state.request
                                        && !c.state.provisional
                                });
                                if !valid_contact || active_guard.is_cancelled() {
                                    Err(CommitNewUploadErr::ContactGone)
                                } else if inner.trusted_expiry(upload.expires().unwrap_or_default())
                                    == TrustedExpiry::Expired
                                {
                                    Err(CommitNewUploadErr::Expired(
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
                                    let mut kind = ZeroizingKind::new(Kind::Attachment(pointer));
                                    if let Some(err) = inner.contact(&peer).and_then(|c| {
                                        kind.as_ref().and_then(|k| {
                                            crate::engine::outbox::validate_inline_kind_size(
                                                &c.session, k, 0,
                                            )
                                            .err()
                                        })
                                    }) {
                                        drop(kind);
                                        Err(CommitNewUploadErr::Storage(err))
                                    } else {
                                        let outgoing_rec = OutgoingRecord::unsealed(
                                            kind.as_ref().expect("kind present").to_bytes(),
                                        );
                                        let content_digest =
                                            content_kind_digest(&outgoing_rec.content);
                                        let kind = kind.take().expect("kind present");
                                        let at = now();
                                        let mut entry = HistoryEntry {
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
                                            Err(e) => {
                                                entry.zeroize_secrets();
                                                Err(CommitNewUploadErr::Storage(e.to_string()))
                                            }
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
                                                let entries = scopeguard::guard(
                                                    [(peer, index, entry.clone())],
                                                    |mut arr| {
                                                        for (_, _, e) in &mut arr {
                                                            e.zeroize_secrets();
                                                        }
                                                    },
                                                );
                                                let outgoing_recs =
                                                    [(peer, index, Some(outgoing_rec))];
                                                let upload_mutation =
                                                    match voice_source_bytes.as_deref() {
                                                        Some(source_bytes) => {
                                                            UploadMutation::UpsertWithSource {
                                                                peer,
                                                                upload: &pending,
                                                                source_bytes,
                                                            }
                                                        }
                                                        None => UploadMutation::Upsert {
                                                            peer,
                                                            upload: &pending,
                                                        },
                                                    };
                                                let tx_res = inner
                                                    .commit_upload_tx(
                                                        upload_mutation,
                                                        &*entries,
                                                        &outgoing_recs,
                                                    )
                                                    .await;
                                                drop(entries);
                                                match tx_res {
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
                                                                    attachment_key_hash(
                                                                        upload.key(),
                                                                    ),
                                                                ),
                                                                file.clone(),
                                                            );
                                                            let server_now =
                                                                inner.client.clock().now();
                                                            let view =
                                                                inner.contact(&peer).map(|c| {
                                                                    c.message_at(
                                                                        index, entry, server_now,
                                                                    )
                                                                });
                                                            if let Some(view) = view {
                                                                self.show_new(
                                                                    inner,
                                                                    &peer,
                                                                    vec![view],
                                                                );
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
                                                            entry.zeroize_secrets();
                                                            Err(CommitNewUploadErr::Locked)
                                                        }
                                                    }
                                                    Err(e) => {
                                                        entry.zeroize_secrets();
                                                        if let Some(contact) = inner.contact(&peer)
                                                        {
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
                                                        Err(CommitNewUploadErr::Storage(describe(
                                                            &e,
                                                        )))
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

            let pending = match commit_result {
                Ok(pending) => {
                    drop(alloc_slot);
                    pending
                }
                Err(CommitNewUploadErr::Locked) => return Err("locked".into()),
                Err(CommitNewUploadErr::Collided(e)) => {
                    // NEVER cancel a colliding relay ID!
                    return Err(e);
                }
                Err(CommitNewUploadErr::Unresolved(e)) => {
                    // `#21`: Retain unresolved allocation in `staged_allocations` so restore can
                    // re-verify collision and clean it up safely instead of discarding credentials.
                    if self.is_live(vgen) {
                        self.uploads.put_staged_allocation(attempt_id, peer, upload);
                        self.uploads.set_restore_needed(true);
                    }
                    drop(alloc_slot);
                    return Err(e);
                }
                Err(CommitNewUploadErr::Expired(e)) => {
                    drop(alloc_slot);
                    return Err(e);
                }
                Err(CommitNewUploadErr::Cancelling) => return Ok(()),
                Err(CommitNewUploadErr::ContactGone) => {
                    self.cancel_allocated_upload_or_stage_peerless(vgen, &server, upload)
                        .await;
                    drop(alloc_slot);
                    return Err("no such chat".into());
                }
                Err(CommitNewUploadErr::Storage(e) | CommitNewUploadErr::OwnershipConflict(e)) => {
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
        let voice_source_bytes = if voice.is_some() {
            Some(read_voice_source_bytes(&file).await?)
        } else {
            None
        };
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
            crate::engine::outbox::validate_inline_kind_size(
                &contact.session,
                &kind,
                crate::engine::outbox::ATTACHMENT_PLACEHOLDER_PROMOTE_OVERHEAD,
            )?;
        }
        let outgoing_rec = OutgoingRecord::unsealed(kind.to_bytes());
        let content_digest = content_kind_digest(&outgoing_rec.content);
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
        let entries = scopeguard::guard([(peer, index, entry.clone())], |mut arr| {
            for (_, _, e) in &mut arr {
                e.zeroize_secrets();
            }
        });
        let outgoing_recs = [(peer, index, Some(outgoing_rec))];
        let upload_mutation = match voice_source_bytes.as_deref() {
            Some(source_bytes) => UploadMutation::UpsertWithSource {
                peer,
                upload: &pending,
                source_bytes,
            },
            None => UploadMutation::Upsert {
                peer,
                upload: &pending,
            },
        };
        let tx_res = inner
            .commit_upload_tx(upload_mutation, &*entries, &outgoing_recs)
            .await;
        drop(entries);
        if let Err(e) = tx_res {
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
        if voice_note {
            self.uploads.mark_persisted_voice_source(attempt_id, peer);
            // Round 8e DR #10: When parked waiting for sign-in, rely on the encrypted Vault v4
            // upload-source record instead of pinning decrypted audio plaintext in RAM.
            if !hold_for_sign_in {
                self.uploads.insert_upload_file(attempt_id, peer, file);
            }
        } else {
            self.uploads.insert_upload_file(attempt_id, peer, file);
        }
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
        if hold_for_sign_in {
            self.show_upload_view_with_reason(
                peer,
                &pending,
                UploadState::Paused(WAITS_SIGN_IN.into()),
                Some(UploadPauseReason::SignIn),
            );
        } else {
            self.show_upload_view(peer, &pending, UploadState::Running);
        }
        Ok(attempt_id)
    }
}

async fn read_voice_source_bytes(
    file: &ChunkSource,
) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    let bytes = file.read_all().await.map_err(|e| match e {
        crate::engine::attachments::ReadAllError::TooLarge(msg) => msg,
        crate::engine::attachments::ReadAllError::Unreadable => {
            "Could not read voice recording for local storage.".into()
        }
    })?;
    if bytes.len() as u64 != file.size() {
        return Err("Voice recording changed while saving locally.".into());
    }
    Ok(bytes)
}
