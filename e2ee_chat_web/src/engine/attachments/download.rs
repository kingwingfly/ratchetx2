//! Attachment download, decryption, streaming support, download receipts, and chat file listing.

use super::{ReadAllError, copy_zeroizing_array, expected_chunk_len, expired, uploaded};
use crate::content::AttachmentPointer;
use crate::engine::{
    Engine, HISTORY_SHOWN, MAX_FILE_SIZE, POLL_CHUNK_MAX, POLL_CHUNK_MIN, STALLED, VaultStore,
    attachment_key_hash, records,
};
use crate::preview::{self, Sort};
use crate::state::{Attachment, Body, Delivery, FileView, Link, Opening, UploadState};
use crate::transport::{Connect, Fetch};
use crate::util::{describe, size_u64, sleep};
use leptos::prelude::*;
use pq_identity::AccountId;
use session::ErrorKind;
use session::attachment;
use std::sync::Arc;
use zeroize::Zeroizing;

/// Outcome of persisting an encrypted attachment chunk into the local IndexedDB cache.
#[derive(Debug)]
pub(in crate::engine) enum KeepChunkOutcome {
    /// Chunk was written into IndexedDB.
    Kept,
    /// Contact generation changed or attachment was deleted; caller should abort the fetch.
    SkippedStaleOrDeleted,
    /// Local storage quota was exhausted; caller may still use the already-decrypted chunk.
    QuotaExceeded(String),
}

/// Error fetching an attachment chunk, preserving HTTP 404 (`NotFound`) and the pinned
/// conversation generation so callers only mark the attachment gone in the same conversation.
#[derive(Debug)]
pub(in crate::engine) enum FetchError {
    NotFound {
        message: String,
        conversation_gen: Option<u64>,
    },
    Other(String),
}

impl FetchError {
    fn into_message(self) -> String {
        match self {
            Self::NotFound { message, .. } | Self::Other(message) => message,
        }
    }
}

/// What fetching an attachment's chunks takes, see [`Engine::chunk`].
pub(in crate::engine) struct Fetching {
    pub(in crate::engine) peer: AccountId,
    pub(in crate::engine) conversation_gen: u64,
    pub(in crate::engine) index: u64,
    pub(in crate::engine) id: [u8; 16],
    pub(in crate::engine) key: Zeroizing<[u8; attachment::KEY_LENGTH]>,
    pub(in crate::engine) key_hash: [u8; 32],
    pub(in crate::engine) name: String,
    pub(in crate::engine) size: u64,
    pub(in crate::engine) chunks: u32,
    /// Chunks uploaded so far if this client has an active unfinished upload for `(peer, id)`.
    pub(in crate::engine) unfinished: Option<u32>,
    /// Whether this attachment is already known deleted/missing on the server.
    pub(in crate::engine) known_gone: bool,
    /// Whether this attachment belongs to our own outgoing message.
    pub(in crate::engine) outgoing: bool,
    /// Declared byte size of any active `PendingUpload` for `(peer, id)`.
    pub(in crate::engine) pending_upload_size: Option<u64>,
    pub(in crate::engine) attachments: Connect,
}

/// Who waits for an attachment.
#[derive(Clone, Copy)]
pub(in crate::engine) enum Waiter<'a> {
    Viewer(u64),
    Chat(&'a dyn Fn() -> bool),
}

impl<V: VaultStore> Engine<V> {
    /// The bytes of the inline file of history entry `index` of the chat with `peer`.
    pub async fn file(
        &self,
        peer: AccountId,
        index: u64,
    ) -> Result<Arc<Zeroizing<Vec<u8>>>, String> {
        let guard = self.lock_inner().await;
        let inner = guard.as_ref().ok_or("locked")?;
        inner
            .vault
            .file(&peer, index)
            .await
            .map(|bytes| Arc::new(Zeroizing::new(bytes)))
            .map_err(|e| describe(&e))
    }

    /// Open the attachment `pointer`, in the chat with `peer`, in the viewer.
    pub async fn open_attachment(
        &self,
        token: u64,
        peer: AccountId,
        index: u64,
        pointer: AttachmentPointer,
        clock: u64,
    ) -> Result<(), String> {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return Ok(());
        }
        if pointer.id.is_empty() {
            let safe_name = crate::util::sanitize_filename(&pointer.name);
            let waiting_card = self.ui.uploads.with_untracked(|uploads| {
                uploads
                    .iter()
                    .find(|u| u.peer == peer && u.awaiting_allocation && u.history_index == index)
                    .map(|u| (u.state.clone(), u.pause_reason))
            });
            match waiting_card {
                Some((UploadState::Paused(_), Some(crate::state::UploadPauseReason::SignIn))) => {
                    return Err(format!("{safe_name} goes once you sign in to the server."));
                }
                Some((UploadState::Paused(reason), _)) => {
                    return Err(format!("{safe_name} cannot be opened yet: {reason}."));
                }
                Some(_) => {
                    return Err(format!("{safe_name} is still uploading."));
                }
                None => {
                    let still_awaited = {
                        let guard = self.lock_inner().await;
                        guard.as_ref().is_some_and(|inner| {
                            inner.contacts.iter().any(|c| {
                                c.peer == peer
                                    && c.state
                                        .outbox
                                        .iter()
                                        .any(|o| o.history_index == index && o.awaits_upload)
                            })
                        })
                    };
                    if still_awaited {
                        return Err(format!("{safe_name} is waiting to upload."));
                    }
                    return Err(format!("{safe_name} was never uploaded."));
                }
            }
        }
        let Ok(id) = <[u8; 16]>::try_from(pointer.id.as_slice()) else {
            return Err("the attachment is malformed".to_string());
        };
        self.ui.opening.set(Some(Opening {
            token,
            peer,
            id,
            name: pointer.name.clone(),
            size: pointer.size,
            done: 0,
            waiting: false,
        }));
        let fetched = self
            .fetch_attachment(peer, index, &id, pointer, clock, Waiter::Viewer(token))
            .await;
        if !self.is_live(vgen) {
            return Ok(());
        }
        if let Err(FetchError::NotFound {
            conversation_gen, ..
        }) = &fetched
        {
            let _ = self
                .note_gone_by_id_for_gen(&peer, Some(index), &id, *conversation_gen)
                .await;
        }
        let opened = self
            .told_downloaded(
                peer,
                index,
                clock,
                fetched.map_err(FetchError::into_message),
            )
            .await;
        if !self.is_live(vgen) || !self.opening(token, &id) {
            return Ok(());
        }
        match opened {
            Ok(Some(attachment)) => {
                self.ui.viewer.set(Some(attachment));
                self.ui.opening.set(None);
                Ok(())
            }
            Ok(None) => {
                self.ui.opening.set(None);
                Ok(())
            }
            Err(e) => {
                self.ui.opening.set(None);
                Err(e)
            }
        }
    }

    /// Fetch the attachment `pointer` for inline chat display while `shows` remains true.
    pub async fn media(
        &self,
        peer: AccountId,
        index: u64,
        pointer: AttachmentPointer,
        clock: u64,
        shows: &dyn Fn() -> bool,
    ) -> Result<Option<Attachment>, String> {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return Ok(None);
        }
        let Ok(id) = <[u8; 16]>::try_from(pointer.id.as_slice()) else {
            return Err("the attachment is malformed".to_string());
        };
        let fetched = self
            .fetch_attachment(peer, index, &id, pointer, clock, Waiter::Chat(shows))
            .await;
        if !self.is_live(vgen) {
            return Ok(None);
        }
        if let Err(FetchError::NotFound {
            conversation_gen, ..
        }) = &fetched
        {
            let _ = self
                .note_gone_by_id_for_gen(&peer, Some(index), &id, *conversation_gen)
                .await;
        }
        self.told_downloaded(
            peer,
            index,
            clock,
            fetched.map_err(FetchError::into_message),
        )
        .await
    }

    async fn told_downloaded(
        &self,
        peer: AccountId,
        index: u64,
        clock: u64,
        fetched: Result<Option<(Attachment, bool, Option<u64>)>, String>,
    ) -> Result<Option<Attachment>, String> {
        let vgen = self.vault_gen();
        let Some((attachment, from_server, conversation_gen)) = fetched? else {
            return Ok(None);
        };
        if !self.is_live(vgen) {
            return Ok(None);
        }
        if clock > 0
            && let Err(e) = self
                .downloaded_for_gen(peer, index, clock, conversation_gen, from_server)
                .await
            && self.is_live(vgen)
        {
            self.ui.link.set(Link::Offline(e));
        }
        Ok(Some(attachment))
    }

    /// Persist a peer attachment download receipt locally under `Engine::inner`, returning `true`
    /// when a new receipt was queued in `contact.state.events` and needs delivery.
    pub(in crate::engine) async fn queue_downloaded_for_gen(
        &self,
        peer: AccountId,
        index: u64,
        clock: u64,
        expected_gen: Option<u64>,
        from_server: bool,
    ) -> Result<bool, String> {
        let vgen = self.vault_gen();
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
            if let Some(expected) = expected_gen {
                self.media
                    .clear_pending_download_receipt(&peer, index, clock, expected);
            }
            return Err("no such chat".into());
        };
        if expected_gen.is_some_and(|expected| conv_gen != expected) {
            if let Some(expected) = expected_gen {
                self.media
                    .clear_pending_download_receipt(&peer, index, clock, expected);
            }
            return Ok(false);
        }
        match inner.vault.entry(&peer, index).await {
            Ok(Some(entry)) => {
                let mut entry_guard = crate::vault::ZeroizingHistoryEntry::new(entry);
                let matches_incoming = entry_guard.as_ref().is_some_and(|e| {
                    !e.outgoing && e.content.as_ref().is_some_and(|c| c.clock == clock)
                });
                if matches_incoming {
                    let entry = entry_guard.as_mut().unwrap();
                    if entry.downloaded_notified {
                        self.media
                            .clear_pending_download_receipt(&peer, index, clock, conv_gen);
                        Ok(false)
                    } else {
                        entry.downloaded_notified = true;
                        let prev_events = inner
                            .contact(&peer)
                            .and_then(|contact| contact.state.events.clone());
                        let _ = inner
                            .contact(&peer)
                            .is_some_and(|contact| contact.tell_downloaded(clock));
                        let to_save = [(index, entry_guard.take().unwrap())];
                        let save_res = inner.save(&records(&peer, &to_save)).await;
                        for (_, mut saved_entry) in to_save {
                            saved_entry.zeroize_secrets();
                        }
                        if let Err(e) = save_res {
                            if let Some(contact) = inner.contact(&peer) {
                                contact.state.events = prev_events;
                            }
                            self.media.record_pending_download_receipt(
                                peer, index, clock, conv_gen, true,
                            );
                            return Err(describe(&e));
                        }
                        self.media
                            .clear_pending_download_receipt(&peer, index, clock, conv_gen);
                        Ok(true)
                    }
                } else {
                    self.queue_fallback_download_receipt(
                        inner,
                        peer,
                        index,
                        clock,
                        conv_gen,
                        from_server,
                    )
                    .await
                }
            }
            Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {
                self.queue_fallback_download_receipt(
                    inner,
                    peer,
                    index,
                    clock,
                    conv_gen,
                    from_server,
                )
                .await
            }
            Err(e) => {
                self.media.record_pending_download_receipt(
                    peer,
                    index,
                    clock,
                    conv_gen,
                    from_server,
                );
                Err(describe(&e))
            }
        }
    }

    async fn queue_fallback_download_receipt(
        &self,
        inner: &mut crate::engine::Inner<V>,
        peer: AccountId,
        index: u64,
        clock: u64,
        conv_gen: u64,
        from_server: bool,
    ) -> Result<bool, String> {
        let retry_pending = self
            .media
            .has_pending_download_receipt_with_fallback(&peer, index, clock, conv_gen);
        if from_server || retry_pending {
            let prev_events = inner
                .contact(&peer)
                .and_then(|contact| contact.state.events.clone());
            let queued = inner
                .contact(&peer)
                .is_some_and(|contact| contact.tell_downloaded(clock));
            if queued {
                if let Err(e) = inner.save_state().await {
                    if let Some(contact) = inner.contact(&peer) {
                        contact.state.events = prev_events;
                    }
                    self.media
                        .record_pending_download_receipt(peer, index, clock, conv_gen, true);
                    return Err(describe(&e));
                }
                self.media
                    .clear_pending_download_receipt(&peer, index, clock, conv_gen);
                Ok(true)
            } else {
                self.media
                    .clear_pending_download_receipt(&peer, index, clock, conv_gen);
                Ok(false)
            }
        } else {
            self.media
                .clear_pending_download_receipt(&peer, index, clock, conv_gen);
            Ok(false)
        }
    }

    pub(in crate::engine) async fn downloaded_for_gen(
        &self,
        peer: AccountId,
        index: u64,
        clock: u64,
        expected_gen: Option<u64>,
        from_server: bool,
    ) -> Result<(), String> {
        let vgen = self.vault_gen();
        let should_flush = self
            .queue_downloaded_for_gen(peer, index, clock, expected_gen, from_server)
            .await?;
        if !should_flush {
            return Ok(());
        }
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        // Receipt is already durably persisted in IndexedDB: on wasm32, schedule delivery in the
        // background so opening a downloaded attachment never blocks on a stalled outbound push.
        #[cfg(target_arch = "wasm32")]
        {
            self.schedule_peer_flush(vgen, peer);
            Ok(())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.flush_background(&peer).await.map(drop)
        }
    }

    fn opening(&self, token: u64, id: &[u8; 16]) -> bool {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return false;
        }
        self.ui.opening.with_untracked(|opening| {
            opening
                .as_ref()
                .is_some_and(|opening| opening.token == token && opening.id == *id)
        })
    }

    pub(in crate::engine) fn opened(&self, token: u64, id: &[u8; 16], done: u64, waiting: bool) {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return;
        }
        self.ui.opening.update(|opening| {
            if let Some(opening) = opening
                .as_mut()
                .filter(|opening| opening.token == token && opening.id == *id)
            {
                (opening.done, opening.waiting) = (done, waiting);
            }
        });
    }

    pub(in crate::engine) fn waits(&self, waiter: Waiter<'_>, id: &[u8; 16]) -> bool {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return false;
        }
        match waiter {
            Waiter::Viewer(token) => self.opening(token, id),
            Waiter::Chat(shows) => shows(),
        }
    }

    /// Fetch the attachment `pointer`, decrypted into memory, checking the decoupled local
    /// sender preview cache first for our own outgoing attachments.
    pub(in crate::engine) async fn fetch_attachment(
        &self,
        peer: AccountId,
        index: u64,
        id: &[u8; 16],
        mut pointer: AttachmentPointer,
        clock: u64,
        waiter: Waiter<'_>,
    ) -> Result<Option<(Attachment, bool, Option<u64>)>, FetchError> {
        let vgen = self.vault_gen();
        let key_hash = attachment_key_hash(&pointer.key);
        let preview_lookup = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Ok(None);
            }
            if let Some(inner) = guard.as_ref() {
                let conv_gen = inner
                    .contacts
                    .iter()
                    .find(|c| c.peer == peer)
                    .map(|c| c.state.conversation_gen);
                if let Some(conv_gen) = conv_gen
                    && let Some(file) = self
                        .uploads
                        .get_preview_file(&(peer, conv_gen, *id, key_hash))
                {
                    let outgoing = match inner.vault.entry(&peer, index).await {
                        Ok(Some(entry)) => {
                            let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
                            entry.as_ref().is_some_and(|e| e.outgoing)
                        }
                        Ok(None) | Err(_) => false,
                    };
                    let pending_matches = if outgoing {
                        let cp = inner
                            .vault
                            .tracked_upload_checkpoints(Some(&peer))
                            .into_iter()
                            .find(|cp| {
                                cp.is_uploading() && cp.relay_id.as_slice() == id.as_slice()
                            });
                        match cp {
                            Some(cp) => match inner.vault.upload(&peer, &cp.attempt_id).await {
                                Ok(Some(pending)) => pending.size == pointer.size,
                                Ok(None) => true,
                                Err(_) => false,
                            },
                            None => true,
                        }
                    } else {
                        false
                    };
                    (outgoing && pending_matches).then_some((conv_gen, file))
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some((conv_gen, file)) = preview_lookup {
            let cached = if file.size() == pointer.size {
                match file.read_all().await {
                    Ok(data) if data.len() as u64 == pointer.size => Some(data),
                    Ok(_) => None,
                    Err(ReadAllError::TooLarge(msg)) => return Err(FetchError::Other(msg)),
                    Err(ReadAllError::Unreadable) => None,
                }
            } else {
                None
            };
            if !self.is_live(vgen) {
                return Ok(None);
            }
            if let Some(data) = cached {
                let attachment = Attachment {
                    name: std::mem::take(&mut pointer.name),
                    mime: std::mem::take(&mut pointer.mime),
                    data: Arc::new(data),
                };
                return Ok(Some((attachment, false, Some(conv_gen))));
            }
            // Evict ONLY the decoupled preview handle; active upload handles remain untouched.
            self.uploads
                .remove_preview_file_if_same(&(peer, conv_gen, *id, key_hash), &file);
        }
        let fetching = self
            .fetching_with_clock(peer, index, &pointer, clock)
            .await
            .map_err(FetchError::Other)?;
        let mut chunks: Vec<Zeroizing<Vec<u8>>> = Vec::new();
        let (mut total_len, mut fetched) = (0u64, false);
        for chunk_index in 0..fetching.chunks {
            let Some((plaintext, from_server)) = self.chunk(&fetching, chunk_index, waiter).await?
            else {
                return Ok(None);
            };
            fetched |= from_server;
            total_len = total_len.saturating_add(plaintext.len() as u64);
            chunks.push(plaintext);
            if let Waiter::Viewer(token) = waiter {
                self.opened(token, id, total_len, false);
            }
        }
        if total_len != pointer.size {
            return Err(FetchError::Other(format!(
                "{} is not the size it should be",
                pointer.name
            )));
        }
        let total_usize = usize::try_from(total_len).map_err(|_| {
            FetchError::Other(format!("{} is too large for this device", pointer.name))
        })?;
        let mut data = Zeroizing::new(Vec::new());
        data.try_reserve_exact(total_usize).map_err(|_| {
            FetchError::Other(format!("{} is too large for this device", pointer.name))
        })?;
        for chunk in chunks {
            data.extend_from_slice(&chunk);
        }
        let attachment = Attachment {
            name: std::mem::take(&mut pointer.name),
            mime: std::mem::take(&mut pointer.mime),
            data: Arc::new(data),
        };
        Ok(Some((attachment, fetched, Some(fetching.conversation_gen))))
    }

    pub(in crate::engine) async fn fetching_with_clock(
        &self,
        peer: AccountId,
        index: u64,
        pointer: &AttachmentPointer,
        clock: u64,
    ) -> Result<Fetching, String> {
        let malformed = || "the attachment is malformed".to_string();
        let id = <[u8; 16]>::try_from(pointer.id.as_slice()).map_err(|_| malformed())?;
        let key = copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(&pointer.key)
            .ok_or_else(malformed)?;
        let key_hash = attachment_key_hash(key.as_slice());
        if pointer.size > MAX_FILE_SIZE as u64 {
            return Err(format!(
                "{} is {}; files go up to {}.",
                pointer.name,
                size_u64(pointer.size),
                size_u64(MAX_FILE_SIZE as u64)
            ));
        }
        let chunks =
            u32::try_from(attachment::chunk_count(pointer.size)).map_err(|_| malformed())?;
        let guard = self.lock_inner().await;
        let inner = guard.as_ref().ok_or("locked")?;
        let server_now = inner.client.clock().now();
        let (conversation_gen, deleted_in_state) = inner
            .contacts
            .iter()
            .find(|c| c.peer == peer)
            .map(|c| (c.state.conversation_gen, c.is_attachment_deleted(&id)))
            .ok_or("no such chat")?;
        let is_expired = expired(pointer, server_now);
        let _ = clock;
        let (entry_gone_flag, outgoing) = match inner.vault.entry(&peer, index).await {
            Ok(Some(entry)) => {
                let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
                entry
                    .as_ref()
                    .map_or((false, false), |e| (e.gone, e.outgoing))
            }
            Ok(None) | Err(_) => (false, false),
        };
        let known_gone = deleted_in_state || entry_gone_flag || is_expired;
        let matching_cp = inner
            .vault
            .tracked_upload_checkpoints(Some(&peer))
            .into_iter()
            .find(|cp| cp.is_uploading() && cp.relay_id.as_slice() == id.as_slice());
        let (unfinished, pending_upload_size) = if let Some(cp) = matching_cp {
            match inner.vault.upload(&peer, &cp.attempt_id).await {
                Ok(Some(pending)) => (Some(pending.uploaded), Some(pending.size)),
                Ok(None) | Err(crate::vault::Error::Corrupt(_)) => (Some(cp.uploaded), None),
                Err(e) => return Err(describe(&e)),
            }
        } else {
            (None, None)
        };
        Ok(Fetching {
            peer,
            conversation_gen,
            index,
            id,
            key,
            key_hash,
            name: pointer.name.clone(),
            size: pointer.size,
            chunks,
            unfinished,
            known_gone,
            outgoing,
            pending_upload_size,
            attachments: Fetch::client(&inner.server),
        })
    }

    /// Fetch and decrypt chunk `index` of `fetching` (from IndexedDB cache or server).
    pub(in crate::engine) async fn chunk(
        &self,
        fetching: &Fetching,
        index: u32,
        waiter: Waiter<'_>,
    ) -> Result<Option<(Zeroizing<Vec<u8>>, bool)>, FetchError> {
        if !self.waits(waiter, &fetching.id) {
            return Ok(None);
        }
        let last = index + 1 == fetching.chunks;
        let expected_len =
            expected_chunk_len(fetching.size, index, fetching.chunks).ok_or_else(|| {
                FetchError::Other(format!("{} is not the size it should be", fetching.name))
            })?;
        let decrypt_and_validate = |ciphertext: &[u8]| -> Result<Zeroizing<Vec<u8>>, FetchError> {
            let plaintext = Zeroizing::new(
                attachment::decrypt_chunk(&fetching.key, &fetching.id, index, last, ciphertext)
                    .map_err(|_| {
                        FetchError::Other(format!("{} does not decrypt", fetching.name))
                    })?,
            );
            if plaintext.len() != expected_len {
                return Err(FetchError::Other(format!(
                    "{} is not the size it should be",
                    fetching.name
                )));
            }
            Ok(plaintext)
        };
        if let Some(cached) = self
            .kept_chunk(
                &fetching.peer,
                fetching.conversation_gen,
                &fetching.id,
                index,
            )
            .await
            .map_err(FetchError::Other)?
            && let Ok(plaintext) = decrypt_and_validate(&cached)
        {
            return Ok(Some((plaintext, false)));
        }
        if fetching.known_gone {
            // Do NOT return `FetchError::NotFound` here: `known_gone` can be triggered by an
            // unauthenticated peer-controlled `pointer.expires`, so reserve `FetchError::NotFound`
            // strictly for an authoritative HTTP 404 returned by the relay.
            return Err(FetchError::Other(format!(
                "{} is gone from the server",
                fetching.name
            )));
        }
        let chunk = if fetching
            .unfinished
            .is_some_and(|uploaded| index >= uploaded)
            && !self.uploads.is_relay_id_uploading(&fetching.id)
        {
            match attachment::download_chunk(&fetching.attachments, &fetching.id, index).await {
                Ok(Some(chunk)) => chunk,
                Ok(None) => {
                    return Err(FetchError::Other(format!(
                        "{} is not all uploaded: choose the file again to go on",
                        fetching.name
                    )));
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    return Err(FetchError::NotFound {
                        message: format!(
                            "{} is no longer on the server: it was deleted from the server, its \
                             upload was cancelled, or it expired (the server keeps attachments \
                             temporarily)",
                            fetching.name
                        ),
                        conversation_gen: Some(fetching.conversation_gen),
                    });
                }
                Err(e) => return Err(FetchError::Other(describe(&e))),
            }
        } else {
            let Some(chunk) = self
                .await_chunk(
                    &fetching.attachments,
                    &fetching.name,
                    &fetching.id,
                    index,
                    fetching.conversation_gen,
                    waiter,
                )
                .await?
            else {
                return Ok(None);
            };
            chunk
        };
        let plaintext = decrypt_and_validate(&chunk)?;
        // Never cache server-returned chunks at or beyond `pending.uploaded` while the sender's
        // own upload is unfinished, preventing relay/peer cache poisoning during crash recovery.
        if !fetching
            .unfinished
            .is_some_and(|uploaded| index >= uploaded)
        {
            match self
                .keep_chunk_for_gen(
                    &fetching.peer,
                    &fetching.id,
                    index,
                    &chunk,
                    Some(fetching.conversation_gen),
                )
                .await
                .map_err(FetchError::Other)?
            {
                KeepChunkOutcome::Kept => {}
                KeepChunkOutcome::SkippedStaleOrDeleted => return Ok(None),
                KeepChunkOutcome::QuotaExceeded(reason) => {
                    self.ui.log(format!(
                        "Storage quota exceeded while caching chunk {index} of {} ({reason}); continuing playback without local cache.",
                        fetching.name
                    ));
                }
            }
        }
        Ok(Some((plaintext, true)))
    }

    async fn await_chunk(
        &self,
        attachments: &Connect,
        name: &str,
        id: &[u8; 16],
        index: u32,
        conversation_gen: u64,
        waiter: Waiter<'_>,
    ) -> Result<Option<Vec<u8>>, FetchError> {
        let (mut waited, mut wait) = (0, POLL_CHUNK_MIN);
        loop {
            if !self.waits(waiter, id) {
                return Ok(None);
            }
            match attachment::download_chunk(attachments, id, index).await {
                Ok(Some(chunk)) => return Ok(Some(chunk)),
                Ok(None) if waited < STALLED => {
                    if let Waiter::Viewer(token) = waiter {
                        self.ui.opening.update(|opening| {
                            if let Some(opening) = opening
                                .as_mut()
                                .filter(|opening| opening.token == token && opening.id == *id)
                            {
                                opening.waiting = true;
                            }
                        });
                    }
                    sleep(wait).await;
                    waited += wait;
                    wait = (wait * 2).min(POLL_CHUNK_MAX);
                }
                Ok(None) => {
                    return Err(FetchError::Other(format!(
                        "{name} is still being uploaded, but nothing came for a while; open it \
                         again later"
                    )));
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    return Err(FetchError::NotFound {
                        message: format!(
                            "{name} is no longer on the server: it was deleted from the server, its \
                             upload was cancelled, or it expired (the server keeps attachments \
                             temporarily)"
                        ),
                        conversation_gen: Some(conversation_gen),
                    });
                }
                Err(e) => return Err(FetchError::Other(describe(&e))),
            }
        }
    }

    /// Persist encrypted chunk `index` locally for `(peer, id)` strictly if `peer` still owns
    /// `expected_gen` and `id` is not deleted/pending unconditional deletion.
    ///
    /// Classifies browser storage quota exhaustion separately so cache-only callers can proceed
    /// with already-decrypted bytes instead of failing playback/open.
    pub(in crate::engine) async fn keep_chunk_for_gen(
        &self,
        peer: &AccountId,
        id: &[u8],
        index: u32,
        chunk: &[u8],
        expected_gen: Option<u64>,
    ) -> Result<KeepChunkOutcome, String> {
        let guard = self.lock_inner().await;
        let inner = guard.as_ref().ok_or("locked")?;
        let Some(contact) = inner.contacts.iter().find(|c| {
            c.peer == *peer && expected_gen.is_none_or(|want| c.state.conversation_gen == want)
        }) else {
            return Ok(KeepChunkOutcome::SkippedStaleOrDeleted);
        };
        if contact.is_attachment_deleted(id)
            || inner
                .state
                .pending_attachment_deletes
                .iter()
                .any(|d| d.id.as_slice() == id && !d.only_if_incomplete)
        {
            return Ok(KeepChunkOutcome::SkippedStaleOrDeleted);
        }
        match inner.vault.put_chunk(peer, id, index, chunk).await {
            Ok(()) => Ok(KeepChunkOutcome::Kept),
            Err(crate::vault::Error::QuotaExceeded(reason)) => {
                Ok(KeepChunkOutcome::QuotaExceeded(reason))
            }
            Err(e) => Err(describe(&e)),
        }
    }

    async fn kept_chunk(
        &self,
        peer: &AccountId,
        expected_gen: u64,
        id: &[u8],
        index: u32,
    ) -> Result<Option<Vec<u8>>, String> {
        let guard = self.lock_inner().await;
        let inner = guard.as_ref().ok_or("locked")?;
        if !inner
            .contacts
            .iter()
            .any(|c| c.peer == *peer && c.state.conversation_gen == expected_gen)
        {
            return Ok(None);
        }
        match inner.vault.chunk(peer, id, index).await {
            Ok(chunk) => Ok(chunk),
            // Treat a malformed/corrupt cached chunk as a cache miss so the download path fetches,
            // authenticates, and overwrites it cleanly from the relay.
            Err(crate::vault::Error::Corrupt(_)) => Ok(None),
            Err(e) => Err(describe(&e)),
        }
    }

    /// The files of the chat with `peer`, newest first, for the chat's file browser.
    pub async fn files(&self, peer: AccountId) -> Result<Vec<FileView>, String> {
        let vgen = self.vault_gen();
        let mut files = vec![];
        let now = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            guard.as_ref().ok_or("locked")?.client.clock().now()
        };
        let mut end = u64::MAX;
        loop {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_ref().ok_or("locked")?;
            let contact = inner
                .contacts
                .iter()
                .find(|contact| contact.peer == peer)
                .ok_or("no such chat")?;
            end = end.min(contact.state.history_len);
            if end == 0 {
                break;
            }
            let page = inner
                .vault
                .history_for_recovery(&peer, end, HISTORY_SHOWN)
                .await
                .map_err(|e| describe(&e))?
                .entries;
            for (index, entry) in page.into_iter().rev() {
                let sort = entry.sort();
                let gone = entry.gone;
                let message = contact.message_at(index, entry, now);
                let (name, mime, size) = match &message.body {
                    Body::File(file) => (file.name.clone(), file.mime.clone(), file.size),
                    Body::Remote(remote) => (
                        remote.pointer.name.clone(),
                        remote.pointer.mime.clone(),
                        remote.pointer.size,
                    ),
                    _ => continue,
                };
                let (deletable, gone) = match &message.body {
                    Body::Remote(remote) => {
                        let gone = gone
                            || contact.is_attachment_deleted(&remote.pointer.id)
                            || expired(&remote.pointer, now);
                        (!gone && uploaded(&remote.pointer), gone)
                    }
                    _ => (false, false),
                };
                files.push(FileView {
                    index,
                    conversation_gen: contact.state.conversation_gen,
                    at: message.at,
                    outgoing: message.outgoing,
                    deletable,
                    gone,
                    failed: message.delivery == Delivery::Failed,
                    sort: match sort {
                        Sort::Unknown => preview::sort(&name, &mime, &[]),
                        sort => sort,
                    },
                    name,
                    size,
                    body: message.body,
                });
            }
            end = end.saturating_sub(HISTORY_SHOWN);
        }
        Ok(files)
    }
}
