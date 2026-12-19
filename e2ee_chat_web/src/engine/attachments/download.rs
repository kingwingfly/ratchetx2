//! Attachment download, decryption, streaming support, download receipts, and chat file listing.

use super::{ReadAllError, copy_zeroizing_array, expected_chunk_len, expired, uploaded};
use crate::content::{AttachmentPointer, Kind};
use crate::engine::{
    Engine, HISTORY_SHOWN, MAX_FILE_SIZE, POLL_CHUNK_MAX, POLL_CHUNK_MIN, STALLED, VaultStore,
    attachment_key_hash,
};
use crate::preview::{self, Sort};
use crate::state::{Attachment, Body, Delivery, FileView, Link, Opening, UploadState};
use crate::transport::{Connect, Fetch};
use crate::util::{
    CancelSignal, describe, monotonic_now_ms, sanitize_filename, size_u64, sleep, sleep_until,
};
use futures_util::future::{Either, select};
use leptos::prelude::*;
use pq_identity::AccountId;
use session::ErrorKind;
use session::attachment;
use std::future::Future;
use std::sync::Arc;
use zeroize::Zeroizing;

/// Race `fut` against up to two optional cooperative cancellation signals (`P2-16`, Round 5c-2
/// Fix 1).
///
/// Dropping `fut` on cancellation immediately aborts read-only cache lookups, browser XHR
/// requests (`transport::Handlers`), local file reads, and retry sleeps without waiting for slow
/// operations to finish. Callers MUST NOT wrap IndexedDB write transactions (`put_chunk`, `save`)
/// in `run_cancellable2` because dropping an active `CheckedWrite` invalidates the vault handle.
pub(in crate::engine) async fn run_cancellable2<T>(
    first: Option<&CancelSignal>,
    second: Option<&CancelSignal>,
    fut: impl Future<Output = T>,
) -> Option<T> {
    if first.is_some_and(CancelSignal::is_cancelled)
        || second.is_some_and(CancelSignal::is_cancelled)
    {
        return None;
    }
    match (first, second) {
        (None, None) => Some(fut.await),
        (Some(sig), None) | (None, Some(sig)) => {
            let cancel_fut = std::pin::pin!(sig.cancelled());
            let work_fut = std::pin::pin!(fut);
            match select(cancel_fut, work_fut).await {
                Either::Left(_) => None,
                Either::Right((value, _)) => (!sig.is_cancelled()).then_some(value),
            }
        }
        (Some(a), Some(b)) => {
            let cancel_both = async {
                let fa = std::pin::pin!(a.cancelled());
                let fb = std::pin::pin!(b.cancelled());
                let _ = select(fa, fb).await;
            };
            let cancel_fut = std::pin::pin!(cancel_both);
            let work_fut = std::pin::pin!(fut);
            match select(cancel_fut, work_fut).await {
                Either::Left(_) => None,
                Either::Right((value, _)) => {
                    (!a.is_cancelled() && !b.is_cancelled()).then_some(value)
                }
            }
        }
    }
}

/// Verify that a readable persisted [`HistoryEntry`] matches the requested download identity
/// `(id, key, direction, clock)` (`P2-15`).
fn entry_matches_download_pointer(
    entry: &crate::vault::HistoryEntry,
    id: &[u8; 16],
    key: &[u8; attachment::KEY_LENGTH],
    clock: u64,
) -> bool {
    let Some(content) = entry.content.as_ref() else {
        return false;
    };
    let Some(Kind::Attachment(ptr)) = content.kind.as_ref() else {
        return false;
    };
    if ptr.id.as_slice() != id.as_slice() || ptr.key.as_slice() != key.as_slice() {
        return false;
    }
    if clock > 0 {
        !entry.outgoing && content.clock == clock
    } else {
        entry.outgoing || content.clock == 0
    }
}

/// Outcome of persisting an encrypted attachment chunk into the local IndexedDB cache (`P2-19`).
#[derive(Debug)]
pub(in crate::engine) enum KeepChunkOutcome {
    /// Chunk was written into IndexedDB.
    Kept,
    /// Contact vanished, vault locked, or conversation generation changed; caller should abort.
    SkippedStale,
    /// Attachment is already confirmed deleted on the server (`contact.is_attachment_deleted`).
    ConfirmedDeleted,
    /// An unsettled unconditional delete is still pending for this attachment; caller should
    /// surface a clear retryable error rather than silently closing playback.
    PendingDelete,
    /// Local IndexedDB cache write failed transiently or hit browser quota while the vault handle
    /// and tab lock remain valid; caller may continue playback using the already-authenticated
    /// plaintext without recording the chunk cached.
    CacheUnavailable(String),
    /// Vault-level integrity or lifecycle failure (`Conflict`, invalidated handle, lost tab lock,
    /// or non-recoverable storage corruption) that MUST propagate instead of continuing playback.
    FatalVault(String),
}

enum KeptChunkLookup {
    Hit(Vec<u8>),
    Miss,
    /// Local cache read failed transiently while the vault handle and tab lock remain healthy;
    /// caller logs and fetches from the relay.
    ReadFailed(String),
    Stale,
}

/// Outcome of [`Engine::chunk`], distinguishing delivery of plaintext from a waiter cancellation
/// that occurred after an already-initiated chunk write settled durably in IndexedDB (Round 5c-2
/// Fixes 1 & 7).
pub(in crate::engine) enum ChunkOutcome {
    /// Authenticated plaintext ready to deliver to the caller.
    Data {
        plaintext: Zeroizing<Vec<u8>>,
        from_server: bool,
    },
    /// Waiter cancelled while (or immediately after) the chunk was durably persisted into
    /// IndexedDB: plaintext was dropped immediately, while callers that track completion receipts
    /// (`stream_chunk_cancellable`) still run `all_kept()` + receipt queueing while live.
    CancelledAfterPersist { from_server: bool },
    /// Waiter cancelled or vault/conversation became stale before persisting any new chunk.
    Cancelled,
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
    /// Sanitized filename safe for user-facing error/log notices (`P3-9`).
    pub(in crate::engine) safe_name: String,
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

/// Who waits for an attachment, optionally carrying up to two immediate cooperative
/// [`CancelSignal`]s (e.g. per-range request abort + per-stream close) (`P2-16`, Round 5c-2 Fix 1).
#[derive(Clone, Copy)]
pub(in crate::engine) enum Waiter<'a> {
    Viewer {
        token: u64,
        cancel: &'a CancelSignal,
    },
    Chat {
        shows: &'a dyn Fn() -> bool,
        cancel: Option<&'a CancelSignal>,
        secondary_cancel: Option<&'a CancelSignal>,
    },
}

impl<'a> Waiter<'a> {
    pub(in crate::engine) fn cancel_signals(
        self,
    ) -> (Option<&'a CancelSignal>, Option<&'a CancelSignal>) {
        match self {
            Self::Viewer { cancel, .. } => (Some(cancel), None),
            Self::Chat {
                cancel,
                secondary_cancel,
                ..
            } => (cancel, secondary_cancel),
        }
    }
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

    /// Conversation-generation-pinned attachment opener (`P2-15`, `P2-16`).
    pub async fn open_attachment_for_gen(
        &self,
        token: u64,
        peer: AccountId,
        expected_gen: u64,
        index: u64,
        pointer: AttachmentPointer,
        clock: u64,
    ) -> Result<(), String> {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return Ok(());
        }
        let expected_gen = (expected_gen != 0).then_some(expected_gen);
        if pointer.id.is_empty() {
            let safe_name = sanitize_filename(&pointer.name);
            let waiting_card = self.ui.uploads.with_untracked(|uploads| {
                uploads
                    .iter()
                    .find(|u| {
                        u.peer == peer
                            && expected_gen.is_none_or(|want| u.conversation_gen == want)
                            && u.awaiting_allocation
                            && u.history_index == index
                    })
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
                                    && expected_gen
                                        .is_none_or(|want| c.state.conversation_gen == want)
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
        let key_hash = attachment_key_hash(&pointer.key);
        let cancel = self.media.register_viewer_open(token, peer);
        let _open_guard = scopeguard::guard(token, |t| {
            self.media.finish_viewer_open(t);
        });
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
            .fetch_attachment(
                peer,
                expected_gen,
                index,
                &id,
                pointer,
                clock,
                Waiter::Viewer {
                    token,
                    cancel: &cancel,
                },
            )
            .await;
        if !self.is_live(vgen) {
            return Ok(());
        }
        if let Err(FetchError::NotFound {
            conversation_gen, ..
        }) = &fetched
        {
            self.note_gone_or_defer(vgen, peer, Some(index), id, *conversation_gen)
                .await;
        }
        let opened = self
            .told_downloaded(
                vgen,
                peer,
                index,
                clock,
                Some(id),
                Some(key_hash),
                fetched.map_err(FetchError::into_message),
            )
            .await;
        if !self.is_live(vgen) || cancel.is_cancelled() || !self.opening(token, &id) {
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

    /// Conversation-generation-pinned, cooperatively cancellable media fetcher (`P2-15`, `P2-16`).
    #[allow(clippy::too_many_arguments)]
    pub async fn media_for_gen(
        &self,
        peer: AccountId,
        expected_gen: u64,
        index: u64,
        pointer: AttachmentPointer,
        clock: u64,
        shows: &dyn Fn() -> bool,
        cancel: Option<&CancelSignal>,
    ) -> Result<Option<Attachment>, String> {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) || cancel.is_some_and(CancelSignal::is_cancelled) {
            return Ok(None);
        }
        let Ok(id) = <[u8; 16]>::try_from(pointer.id.as_slice()) else {
            return Err("the attachment is malformed".to_string());
        };
        let key_hash = attachment_key_hash(&pointer.key);
        let expected_gen = (expected_gen != 0).then_some(expected_gen);
        let fetched = self
            .fetch_attachment(
                peer,
                expected_gen,
                index,
                &id,
                pointer,
                clock,
                Waiter::Chat {
                    shows,
                    cancel,
                    secondary_cancel: None,
                },
            )
            .await;
        if !self.is_live(vgen) {
            return Ok(None);
        }
        if let Err(FetchError::NotFound {
            conversation_gen, ..
        }) = &fetched
        {
            self.note_gone_or_defer(vgen, peer, Some(index), id, *conversation_gen)
                .await;
        }
        self.told_downloaded(
            vgen,
            peer,
            index,
            clock,
            Some(id),
            Some(key_hash),
            fetched.map_err(FetchError::into_message),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn told_downloaded(
        &self,
        vgen: u64,
        peer: AccountId,
        index: u64,
        clock: u64,
        expected_id: Option<[u8; 16]>,
        expected_key_hash: Option<[u8; 32]>,
        fetched: Result<Option<(Attachment, bool, Option<u64>)>, String>,
    ) -> Result<Option<Attachment>, String> {
        let Some((attachment, from_server, conversation_gen)) = fetched? else {
            return Ok(None);
        };
        if !self.is_live(vgen) {
            return Ok(None);
        }
        if clock > 0
            && let Err(e) = self
                .downloaded_for_gen_with_identity(
                    vgen,
                    peer,
                    index,
                    clock,
                    conversation_gen,
                    from_server,
                    expected_id,
                    expected_key_hash,
                )
                .await
            && self.is_live(vgen)
        {
            self.ui.link.set(Link::Offline(e));
        }
        // P2-6: Recheck vault generation AFTER the awaited receipt persistence before returning
        // decrypted plaintext to the caller.
        if !self.is_live(vgen) {
            return Ok(None);
        }
        Ok(Some(attachment))
    }

    /// Persist a peer attachment download receipt locally under `Engine::inner` after verifying
    /// pointer identity, returning `true` when a new receipt was queued in `contact.state.events`
    /// and needs delivery (`P2-15`, `P2-6`, `P2-22`, `P3-15`).
    #[allow(clippy::too_many_arguments)]
    pub(in crate::engine) async fn queue_downloaded_for_gen_with_identity(
        &self,
        peer: AccountId,
        index: u64,
        clock: u64,
        expected_gen: Option<u64>,
        from_server: bool,
        expected_id: Option<[u8; 16]>,
        expected_key_hash: Option<[u8; 32]>,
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
                // Round 5c-2 Fix 15: Guard successful history reads BEFORE checking liveness so
                // teardown during the async read still wipes entry secrets on drop.
                let mut entry_guard = crate::vault::ZeroizingHistoryEntry::new(entry);
                if !self.is_live(vgen) {
                    return Err("locked".into());
                }
                let matches_incoming = entry_guard.as_ref().is_some_and(|e| {
                    !e.outgoing
                        && e.content.as_ref().is_some_and(|c| {
                            if c.clock != clock {
                                return false;
                            }
                            if let (Some(want_id), Some(want_kh)) = (expected_id, expected_key_hash)
                            {
                                matches!(
                                    c.kind.as_ref(),
                                    Some(Kind::Attachment(ptr))
                                        if ptr.id.as_slice() == want_id.as_slice()
                                            && attachment_key_hash(&ptr.key) == want_kh
                                )
                            } else {
                                true
                            }
                        })
                });
                if matches_incoming {
                    let entry = entry_guard.as_mut().unwrap();
                    if entry.downloaded_notified {
                        if inner
                            .contact(&peer)
                            .is_some_and(|c| c.clear_durable_pending_download_receipt(index, clock))
                        {
                            let _ = inner.save(&[]).await;
                        }
                        if self.is_live(vgen) {
                            self.media
                                .clear_pending_download_receipt(&peer, index, clock, conv_gen);
                            self.media
                                .mark_download_receipt_notified(peer, index, clock, conv_gen);
                        }
                        Ok(false)
                    } else {
                        let prev_events = inner
                            .contact(&peer)
                            .and_then(|contact| contact.state.events.clone());
                        let prev_pending_receipts = inner
                            .contact(&peer)
                            .map(|contact| contact.state.pending_download_receipts.clone());
                        match inner
                            .contact(&peer)
                            .map(|contact| contact.tell_downloaded(clock))
                        {
                            Some(crate::engine::contact::QueueDownloadReceiptOutcome::Full) => {
                                // Round 8e M6 + DR #9: Never silently evict an older durable
                                // receipt or prematurely mark `downloaded_notified = true` when
                                // the bounded wire batch is full; persist the overflow intent
                                // durably on `ContactState` so it survives reloads/teardown.
                                let added_durable = inner.contact(&peer).is_some_and(|c| {
                                    c.record_durable_pending_download_receipt(
                                        index,
                                        clock,
                                        expected_id,
                                        expected_key_hash,
                                    )
                                });
                                if added_durable && let Err(e) = inner.save(&[]).await {
                                    if let (Some(contact), Some(prev)) =
                                        (inner.contact(&peer), prev_pending_receipts)
                                    {
                                        contact.state.pending_download_receipts = prev;
                                    }
                                    if self.is_live(vgen) {
                                        self.media.record_pending_download_receipt(
                                            peer,
                                            index,
                                            clock,
                                            conv_gen,
                                            true,
                                            expected_id,
                                            expected_key_hash,
                                        );
                                    }
                                    return Err(describe(&e));
                                }
                                if self.is_live(vgen) {
                                    self.media.record_pending_download_receipt(
                                        peer,
                                        index,
                                        clock,
                                        conv_gen,
                                        true,
                                        expected_id,
                                        expected_key_hash,
                                    );
                                }
                                Ok(false)
                            }
                            Some(
                                crate::engine::contact::QueueDownloadReceiptOutcome::Queued
                                | crate::engine::contact::QueueDownloadReceiptOutcome::AlreadyQueued,
                            ) => {
                                if let Some(contact) = inner.contact(&peer) {
                                    contact.clear_durable_pending_download_receipt(index, clock);
                                }
                                entry.downloaded_notified = true;
                                // P2-22 + Round 8e DR #11: Pass the single owned record wrapped in
                                // RAII `ZeroizingHistoryRecords` so even future cancellation
                                // during `inner.save(...).await` deterministically wipes secrets.
                                let to_save = crate::vault::ZeroizingHistoryRecords(vec![(
                                    peer,
                                    index,
                                    entry_guard.take().unwrap(),
                                )]);
                                let save_res = inner.save(&to_save).await;
                                drop(to_save);
                                if let Err(e) = save_res {
                                    if let Some(contact) = inner.contact(&peer) {
                                        contact.state.events = prev_events;
                                        if let Some(prev) = prev_pending_receipts {
                                            contact.state.pending_download_receipts = prev;
                                        }
                                    }
                                    // P2-6: Never repopulate cleared runtime registries after teardown.
                                    if self.is_live(vgen) {
                                        self.media.record_pending_download_receipt(
                                            peer,
                                            index,
                                            clock,
                                            conv_gen,
                                            true,
                                            expected_id,
                                            expected_key_hash,
                                        );
                                    }
                                    return Err(describe(&e));
                                }
                                if !self.is_live(vgen) {
                                    return Err("locked".into());
                                }
                                self.media
                                    .clear_pending_download_receipt(&peer, index, clock, conv_gen);
                                self.media
                                    .mark_download_receipt_notified(peer, index, clock, conv_gen);
                                Ok(true)
                            }
                            None => Err("no such chat".into()),
                        }
                    }
                } else {
                    // P2-15: Readable conflicting entry (wrong direction, clock, or attachment
                    // pointer) MUST NOT fall back to queuing a receipt!
                    self.media
                        .clear_pending_download_receipt(&peer, index, clock, conv_gen);
                    Ok(false)
                }
            }
            _ if !self.is_live(vgen) => Err("locked".into()),
            Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {
                self.queue_fallback_download_receipt(
                    vgen,
                    inner,
                    peer,
                    index,
                    clock,
                    conv_gen,
                    from_server,
                    expected_id,
                    expected_key_hash,
                )
                .await
            }
            Err(e) => {
                if self.is_live(vgen) {
                    self.media.record_pending_download_receipt(
                        peer,
                        index,
                        clock,
                        conv_gen,
                        from_server,
                        expected_id,
                        expected_key_hash,
                    );
                }
                Err(describe(&e))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn queue_fallback_download_receipt(
        &self,
        vgen: u64,
        inner: &mut crate::engine::Inner<V>,
        peer: AccountId,
        index: u64,
        clock: u64,
        conv_gen: u64,
        from_server: bool,
        expected_id: Option<[u8; 16]>,
        expected_key_hash: Option<[u8; 32]>,
    ) -> Result<bool, String> {
        let retry_pending = self
            .media
            .has_pending_download_receipt_with_fallback(&peer, index, clock, conv_gen)
            || inner.contact(&peer).is_some_and(|c| {
                c.state
                    .pending_download_receipts
                    .iter()
                    .any(|r| r.history_index == index && r.clock == clock)
            });
        if from_server || retry_pending {
            let prev_events = inner
                .contact(&peer)
                .and_then(|contact| contact.state.events.clone());
            let prev_pending_receipts = inner
                .contact(&peer)
                .map(|contact| contact.state.pending_download_receipts.clone());
            match inner
                .contact(&peer)
                .map(|contact| contact.tell_downloaded(clock))
            {
                Some(crate::engine::contact::QueueDownloadReceiptOutcome::Queued) => {
                    if let Some(contact) = inner.contact(&peer) {
                        contact.clear_durable_pending_download_receipt(index, clock);
                    }
                    if let Err(e) = inner.save_state().await {
                        if let Some(contact) = inner.contact(&peer) {
                            contact.state.events = prev_events;
                            if let Some(prev) = prev_pending_receipts {
                                contact.state.pending_download_receipts = prev;
                            }
                        }
                        if self.is_live(vgen) {
                            self.media.record_pending_download_receipt(
                                peer,
                                index,
                                clock,
                                conv_gen,
                                true,
                                expected_id,
                                expected_key_hash,
                            );
                        }
                        return Err(describe(&e));
                    }
                    if !self.is_live(vgen) {
                        return Err("locked".into());
                    }
                    self.media
                        .clear_pending_download_receipt(&peer, index, clock, conv_gen);
                    self.media
                        .mark_download_receipt_notified(peer, index, clock, conv_gen);
                    Ok(true)
                }
                Some(crate::engine::contact::QueueDownloadReceiptOutcome::AlreadyQueued) => {
                    if inner
                        .contact(&peer)
                        .is_some_and(|c| c.clear_durable_pending_download_receipt(index, clock))
                    {
                        let _ = inner.save_state().await;
                    }
                    if self.is_live(vgen) {
                        self.media
                            .clear_pending_download_receipt(&peer, index, clock, conv_gen);
                        self.media
                            .mark_download_receipt_notified(peer, index, clock, conv_gen);
                    }
                    Ok(false)
                }
                Some(crate::engine::contact::QueueDownloadReceiptOutcome::Full) => {
                    let added_durable = inner.contact(&peer).is_some_and(|c| {
                        c.record_durable_pending_download_receipt(
                            index,
                            clock,
                            expected_id,
                            expected_key_hash,
                        )
                    });
                    if added_durable && let Err(e) = inner.save_state().await {
                        if let (Some(contact), Some(prev)) =
                            (inner.contact(&peer), prev_pending_receipts)
                        {
                            contact.state.pending_download_receipts = prev;
                        }
                        if self.is_live(vgen) {
                            self.media.record_pending_download_receipt(
                                peer,
                                index,
                                clock,
                                conv_gen,
                                true,
                                expected_id,
                                expected_key_hash,
                            );
                        }
                        return Err(describe(&e));
                    }
                    if self.is_live(vgen) {
                        self.media.record_pending_download_receipt(
                            peer,
                            index,
                            clock,
                            conv_gen,
                            true,
                            expected_id,
                            expected_key_hash,
                        );
                    }
                    Ok(false)
                }
                None => Err("no such chat".into()),
            }
        } else {
            self.media
                .clear_pending_download_receipt(&peer, index, clock, conv_gen);
            Ok(false)
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn downloaded_for_gen_with_identity(
        &self,
        vgen: u64,
        peer: AccountId,
        index: u64,
        clock: u64,
        expected_gen: Option<u64>,
        from_server: bool,
        expected_id: Option<[u8; 16]>,
        expected_key_hash: Option<[u8; 32]>,
    ) -> Result<(), String> {
        let should_flush = self
            .queue_downloaded_for_gen_with_identity(
                peer,
                index,
                clock,
                expected_gen,
                from_server,
                expected_id,
                expected_key_hash,
            )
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
        let (c1, c2) = waiter.cancel_signals();
        if c1.is_some_and(CancelSignal::is_cancelled) || c2.is_some_and(CancelSignal::is_cancelled)
        {
            return false;
        }
        match waiter {
            Waiter::Viewer { token, .. } => self.opening(token, id),
            Waiter::Chat { shows, .. } => shows(),
        }
    }

    /// Fetch the attachment `pointer`, decrypted into memory, checking the decoupled local
    /// sender preview cache first for our own outgoing attachments.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::engine) async fn fetch_attachment(
        &self,
        peer: AccountId,
        expected_gen: Option<u64>,
        index: u64,
        id: &[u8; 16],
        mut pointer: AttachmentPointer,
        clock: u64,
        waiter: Waiter<'_>,
    ) -> Result<Option<(Attachment, bool, Option<u64>)>, FetchError> {
        let vgen = self.vault_gen();
        let safe_name = sanitize_filename(&pointer.name);
        let key = copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(&pointer.key)
            .ok_or_else(|| FetchError::Other("the attachment is malformed".into()))?;
        let key_hash = attachment_key_hash(key.as_slice());
        // P2-15 + Round 5c-2 Fixes 6 & 10: Pin `conversation_gen` from the initial lookup so any
        // fallback from local sender preview to relay fetching stays bound to the exact same
        // conversation incarnation, propagate fatal vault errors instead of masking them, and
        // validate `preview_file_rev` across `read_all()` so resume file swaps discard stale bytes.
        let (pinned_gen, preview_allowed) = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) || !self.waits(waiter, id) {
                return Ok(None);
            }
            if let Some(inner) = guard.as_ref() {
                let Some(conv_gen) = inner
                    .contacts
                    .iter()
                    .find(|c| c.peer == peer)
                    .map(|c| c.state.conversation_gen)
                else {
                    return Err(FetchError::Other("no such chat".into()));
                };
                if expected_gen.is_some_and(|want| want != conv_gen) {
                    return Err(FetchError::Other("chat changed".into()));
                }
                let preview_key = (peer, conv_gen, *id, key_hash);
                let allowed = if self.uploads.preview_file_rev(&preview_key) != 0 {
                    let outgoing = match inner.vault.entry(&peer, index).await {
                        Ok(Some(entry)) => {
                            let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
                            entry.as_ref().is_some_and(|e| {
                                e.outgoing && entry_matches_download_pointer(e, id, &key, clock)
                            })
                        }
                        Ok(None) | Err(crate::vault::Error::Corrupt(_)) => false,
                        Err(e) => return Err(FetchError::Other(describe(&e))),
                    };
                    let pending_matches = if outgoing {
                        let cp = inner
                            .vault
                            .tracked_upload_checkpoints(Some(&peer))
                            .into_iter()
                            .find(|cp| {
                                cp.is_uploading()
                                    && cp.conversation_gen == conv_gen
                                    && cp.relay_id.as_slice() == id.as_slice()
                            });
                        match cp {
                            Some(cp) => match inner.vault.upload(&peer, &cp.attempt_id).await {
                                Ok(Some(pending)) => pending.size == pointer.size,
                                Ok(None) => true,
                                Err(crate::vault::Error::Corrupt(_)) => false,
                                Err(e) => return Err(FetchError::Other(describe(&e))),
                            },
                            None => true,
                        }
                    } else {
                        false
                    };
                    (outgoing && pending_matches).then_some(conv_gen)
                } else {
                    None
                };
                (Some(conv_gen), allowed)
            } else {
                return Ok(None);
            }
        };
        if let Some(conv_gen) = preview_allowed {
            let preview_key = (peer, conv_gen, *id, key_hash);
            let (c1, c2) = waiter.cancel_signals();
            for _ in 0..2 {
                let Some((read_rev, file)) = self.uploads.get_preview_file_with_rev(&preview_key)
                else {
                    break;
                };
                let read_res = if file.size() == pointer.size {
                    match run_cancellable2(c1, c2, file.read_all()).await {
                        None => return Ok(None),
                        Some(res) => Some(res),
                    }
                } else {
                    None
                };
                if !self.is_live(vgen) || !self.waits(waiter, id) {
                    return Ok(None);
                }
                // Round 5c-2 Fix 6: If resume replaced the local preview file while `read_all()`
                // was pending, drop and zeroize the stale buffer and retry against the new source.
                if self.uploads.preview_file_rev(&preview_key) != read_rev {
                    continue;
                }
                let cached = match read_res {
                    Some(Ok(data)) if data.len() as u64 == pointer.size => Some(data),
                    Some(Ok(_)) | Some(Err(ReadAllError::Unreadable)) | None => None,
                    Some(Err(ReadAllError::TooLarge(msg))) => return Err(FetchError::Other(msg)),
                };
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
                    .remove_preview_file_if_same(&preview_key, &file);
                break;
            }
        }
        let fetching = self
            .fetching_with_clock_for_gen(peer, pinned_gen.or(expected_gen), index, &pointer, clock)
            .await
            .map_err(FetchError::Other)?;
        if !self.is_live(vgen) || !self.waits(waiter, id) {
            return Ok(None);
        }
        // P2-18: Preallocate ONE validated zeroizing destination buffer before fetching chunks and
        // append each verified chunk directly, halving peak plaintext RAM (~100 MiB vs ~200 MiB).
        let total_usize = usize::try_from(fetching.size)
            .map_err(|_| FetchError::Other(format!("{safe_name} is too large for this device")))?;
        let mut data = Zeroizing::new(Vec::new());
        data.try_reserve_exact(total_usize)
            .map_err(|_| FetchError::Other(format!("{safe_name} is too large for this device")))?;
        let (mut total_len, mut fetched) = (0u64, false);
        for chunk_index in 0..fetching.chunks {
            let (plaintext, from_server) = match self.chunk(&fetching, chunk_index, waiter).await? {
                ChunkOutcome::Data {
                    plaintext,
                    from_server,
                } => (plaintext, from_server),
                ChunkOutcome::CancelledAfterPersist { from_server } => {
                    // Round 8e M5: If the viewer closed while the final chunk committed to
                    // IndexedDB, reuse the detached generation-pinned verification task so the
                    // sender still receives the download receipt while suppressing plaintext
                    // delivery to the cancelled viewer.
                    fetched |= from_server;
                    if clock > 0 && self.is_live(vgen) {
                        let fetching_rc = std::rc::Rc::new(fetching);
                        self.schedule_stream_download_receipt_check(
                            vgen,
                            &fetching_rc,
                            clock,
                            fetched,
                        )
                        .await;
                    }
                    return Ok(None);
                }
                ChunkOutcome::Cancelled => {
                    return Ok(None);
                }
            };
            if !self.is_live(vgen) || !self.waits(waiter, id) {
                return Ok(None);
            }
            fetched |= from_server;
            total_len = total_len.saturating_add(plaintext.len() as u64);
            if total_len > fetching.size
                || data
                    .len()
                    .checked_add(plaintext.len())
                    .is_none_or(|n| n > total_usize)
            {
                return Err(FetchError::Other(format!(
                    "{safe_name} is not the size it should be"
                )));
            }
            data.extend_from_slice(&plaintext);
            drop(plaintext);
            if let Waiter::Viewer { token, .. } = waiter {
                self.opened(token, id, total_len, false);
            }
        }
        if total_len != fetching.size || data.len() != total_usize {
            return Err(FetchError::Other(format!(
                "{safe_name} is not the size it should be"
            )));
        }
        if !self.is_live(vgen) || !self.waits(waiter, id) {
            return Ok(None);
        }
        let attachment = Attachment {
            name: std::mem::take(&mut pointer.name),
            mime: std::mem::take(&mut pointer.mime),
            data: Arc::new(data),
        };
        Ok(Some((attachment, fetched, Some(fetching.conversation_gen))))
    }

    pub(in crate::engine) async fn fetching_with_clock_for_gen(
        &self,
        peer: AccountId,
        expected_gen: Option<u64>,
        index: u64,
        pointer: &AttachmentPointer,
        clock: u64,
    ) -> Result<Fetching, String> {
        let malformed = || "the attachment is malformed".to_string();
        let safe_name = sanitize_filename(&pointer.name);
        let id = <[u8; 16]>::try_from(pointer.id.as_slice()).map_err(|_| malformed())?;
        let key = copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(&pointer.key)
            .ok_or_else(malformed)?;
        let key_hash = attachment_key_hash(key.as_slice());
        if pointer.size > MAX_FILE_SIZE as u64 {
            return Err(format!(
                "{safe_name} is {}; files go up to {}.",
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
        if expected_gen.is_some_and(|want| want != conversation_gen) {
            return Err("chat changed".into());
        }
        let is_expired = expired(pointer, server_now);
        // P2-15: Verify pointer identity `(id, key, direction, clock)` against any readable
        // history entry, distinguishing an unavailable/corrupt entry from a readable conflicting
        // entry (which must be rejected rather than silently rebound).
        let (entry_gone_flag, outgoing) = match inner.vault.entry(&peer, index).await {
            Ok(Some(entry)) => {
                let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
                let e = entry.as_ref().expect("entry just constructed");
                if !entry_matches_download_pointer(e, &id, &key, clock) {
                    return Err("attachment no longer matches this message".into());
                }
                (e.gone, e.outgoing)
            }
            Ok(None) | Err(crate::vault::Error::Corrupt(_)) => (false, false),
            Err(e) => return Err(describe(&e)),
        };
        let known_gone = deleted_in_state || entry_gone_flag || is_expired;
        let matching_cp = inner
            .vault
            .tracked_upload_checkpoints(Some(&peer))
            .into_iter()
            .find(|cp| {
                cp.is_uploading()
                    && cp.conversation_gen == conversation_gen
                    && cp.relay_id.as_slice() == id.as_slice()
            });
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
            safe_name,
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
    ///
    /// Races read-only cache lookups, network RPCs, and retry sleeps against `waiter`'s
    /// cancellation signals while letting any already-initiated `keep_chunk_for_gen` IndexedDB
    /// write commit cleanly so cancellation never drops a `CheckedWrite` (Round 5c-2 Fixes 1 & 7).
    pub(in crate::engine) async fn chunk(
        &self,
        fetching: &Fetching,
        index: u32,
        waiter: Waiter<'_>,
    ) -> Result<ChunkOutcome, FetchError> {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) || !self.waits(waiter, &fetching.id) {
            return Ok(ChunkOutcome::Cancelled);
        }
        let (c1, c2) = waiter.cancel_signals();
        let last = index + 1 == fetching.chunks;
        let expected_len =
            expected_chunk_len(fetching.size, index, fetching.chunks).ok_or_else(|| {
                FetchError::Other(format!(
                    "{} is not the size it should be",
                    fetching.safe_name
                ))
            })?;
        let decrypt_and_validate = |ciphertext: &[u8]| -> Result<Zeroizing<Vec<u8>>, FetchError> {
            let plaintext = Zeroizing::new(
                attachment::decrypt_chunk(&fetching.key, &fetching.id, index, last, ciphertext)
                    .map_err(|_| {
                        FetchError::Other(format!("{} does not decrypt", fetching.safe_name))
                    })?,
            );
            if plaintext.len() != expected_len {
                return Err(FetchError::Other(format!(
                    "{} is not the size it should be",
                    fetching.safe_name
                )));
            }
            Ok(plaintext)
        };
        let Some(kept_res) = run_cancellable2(
            c1,
            c2,
            self.kept_chunk(
                &fetching.peer,
                fetching.conversation_gen,
                &fetching.id,
                index,
            ),
        )
        .await
        else {
            return Ok(ChunkOutcome::Cancelled);
        };
        // P2-16: Recheck cancellation immediately after cache access BEFORE starting any GET.
        if !self.is_live(vgen) || !self.waits(waiter, &fetching.id) {
            return Ok(ChunkOutcome::Cancelled);
        }
        match kept_res {
            Ok(KeptChunkLookup::Hit(cached)) => {
                if let Ok(plaintext) = decrypt_and_validate(&cached) {
                    return Ok(ChunkOutcome::Data {
                        plaintext,
                        from_server: false,
                    });
                }
            }
            Ok(KeptChunkLookup::Stale) => return Ok(ChunkOutcome::Cancelled),
            Ok(KeptChunkLookup::Miss) => {}
            Ok(KeptChunkLookup::ReadFailed(reason)) => {
                // P2-19 + Round 5c-2 Fix 10: Treat recoverable local cache read failures as a
                // cache miss while the vault handle & tab lock remain healthy so online playback
                // can fetch and authenticate the chunk from the relay.
                self.ui.log(format!(
                    "Local cache read failed for chunk {index} of {} ({reason}); fetching from server.",
                    fetching.safe_name
                ));
            }
            Err(reason) => return Err(FetchError::Other(reason)),
        }
        if fetching.known_gone {
            // Do NOT return `FetchError::NotFound` here: `known_gone` can be triggered by an
            // unauthenticated peer-controlled `pointer.expires`, so reserve `FetchError::NotFound`
            // strictly for an authoritative HTTP 404 returned by the relay.
            return Err(FetchError::Other(format!(
                "{} is gone from the server",
                fetching.safe_name
            )));
        }
        let chunk = if fetching
            .unfinished
            .is_some_and(|uploaded| index >= uploaded)
            && !self.uploads.is_relay_id_uploading(&fetching.id)
        {
            let Some(res) = run_cancellable2(
                c1,
                c2,
                attachment::download_chunk(&fetching.attachments, &fetching.id, index),
            )
            .await
            else {
                return Ok(ChunkOutcome::Cancelled);
            };
            match res {
                Ok(Some(chunk)) => chunk,
                Ok(None) => {
                    return Err(FetchError::Other(format!(
                        "{} is not all uploaded: choose the file again to go on",
                        fetching.safe_name
                    )));
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    return Err(FetchError::NotFound {
                        message: format!(
                            "{} is no longer on the server: it was deleted from the server, its \
                             upload was cancelled, or it expired (the server keeps attachments \
                             temporarily)",
                            fetching.safe_name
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
                    &fetching.safe_name,
                    &fetching.id,
                    index,
                    fetching.conversation_gen,
                    waiter,
                )
                .await?
            else {
                return Ok(ChunkOutcome::Cancelled);
            };
            chunk
        };
        // P2-16: Recheck cancellation right after GET before decrypting/caching.
        if !self.is_live(vgen) || !self.waits(waiter, &fetching.id) {
            return Ok(ChunkOutcome::Cancelled);
        }
        let plaintext = decrypt_and_validate(&chunk)?;
        if !self.is_live(vgen) || !self.waits(waiter, &fetching.id) {
            return Ok(ChunkOutcome::Cancelled);
        }
        // Never cache server-returned chunks at or beyond `pending.uploaded` while the sender's
        // own upload is unfinished, preventing relay/peer cache poisoning during crash recovery.
        // Round 5c-2 Fix 1: Once initiated, `keep_chunk_for_gen` is NEVER raced against
        // cancellation so its IndexedDB `CheckedWrite` always settles cleanly without invalidating
        // the vault handle.
        let mut persisted = false;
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
            {
                KeepChunkOutcome::Kept => {
                    persisted = true;
                }
                KeepChunkOutcome::SkippedStale => return Ok(ChunkOutcome::Cancelled),
                KeepChunkOutcome::ConfirmedDeleted => {
                    return Err(FetchError::Other(format!(
                        "{} is gone from the server",
                        fetching.safe_name
                    )));
                }
                KeepChunkOutcome::PendingDelete => {
                    return Err(FetchError::Other(format!(
                        "{} is being deleted from the server; retry if deletion did not complete",
                        fetching.safe_name
                    )));
                }
                KeepChunkOutcome::CacheUnavailable(reason) => {
                    // P2-19: Authenticated plaintext is valid; continue playback without recording
                    // the chunk cached locally.
                    if self.is_live(vgen) {
                        self.ui.log(format!(
                            "Could not cache chunk {index} of {} locally ({reason}); continuing playback without local cache.",
                            fetching.safe_name
                        ));
                    }
                }
                KeepChunkOutcome::FatalVault(reason) => {
                    return Err(FetchError::Other(reason));
                }
            }
        }
        if !self.is_live(vgen) {
            return Ok(ChunkOutcome::Cancelled);
        }
        if !self.waits(waiter, &fetching.id) {
            drop(plaintext);
            return Ok(if persisted {
                ChunkOutcome::CancelledAfterPersist { from_server: true }
            } else {
                ChunkOutcome::Cancelled
            });
        }
        Ok(ChunkOutcome::Data {
            plaintext,
            from_server: true,
        })
    }

    async fn await_chunk(
        &self,
        attachments: &Connect,
        safe_name: &str,
        id: &[u8; 16],
        index: u32,
        conversation_gen: u64,
        waiter: Waiter<'_>,
    ) -> Result<Option<Vec<u8>>, FetchError> {
        // P3-7 + Round 5c-2 Fix 13: Enforce a monotonic absolute stall deadline BEFORE and DURING
        // every network GET as well as across retry sleeps, while racing both against cancellation.
        let deadline_ms = monotonic_now_ms().saturating_add(STALLED.max(0) as u64);
        let (c1, c2) = waiter.cancel_signals();
        let mut wait = POLL_CHUNK_MIN;
        let stalled_err = || {
            FetchError::Other(format!(
                "{safe_name} is still being uploaded, but nothing came for a while; \
                 open it again later"
            ))
        };
        loop {
            if !self.waits(waiter, id) {
                return Ok(None);
            }
            if monotonic_now_ms() >= deadline_ms {
                return Err(stalled_err());
            }
            let get_fut = async {
                let rpc_fut = std::pin::pin!(attachment::download_chunk(attachments, id, index));
                let timeout_fut = std::pin::pin!(sleep_until(deadline_ms));
                match select(rpc_fut, timeout_fut).await {
                    Either::Left((res, _)) => Some(res),
                    Either::Right(_) => None,
                }
            };
            let Some(timed_res) = run_cancellable2(c1, c2, get_fut).await else {
                return Ok(None);
            };
            let Some(res) = timed_res else {
                return Err(stalled_err());
            };
            match res {
                Ok(Some(chunk)) => return Ok(Some(chunk)),
                Ok(None) => {
                    let now_ms = monotonic_now_ms();
                    if now_ms >= deadline_ms {
                        return Err(stalled_err());
                    }
                    if let Waiter::Viewer { token, .. } = waiter {
                        self.ui.opening.update(|opening| {
                            if let Some(opening) = opening
                                .as_mut()
                                .filter(|opening| opening.token == token && opening.id == *id)
                            {
                                opening.waiting = true;
                            }
                        });
                    }
                    let remaining_ms = deadline_ms.saturating_sub(now_ms);
                    let sleep_ms =
                        (wait.max(0) as u64).min(remaining_ms).min(i32::MAX as u64) as i32;
                    if run_cancellable2(c1, c2, sleep(sleep_ms)).await.is_none() {
                        return Ok(None);
                    }
                    wait = (wait * 2).min(POLL_CHUNK_MAX);
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    return Err(FetchError::NotFound {
                        message: format!(
                            "{safe_name} is no longer on the server: it was deleted from the \
                             server, its upload was cancelled, or it expired (the server keeps \
                             attachments temporarily)"
                        ),
                        conversation_gen: Some(conversation_gen),
                    });
                }
                Err(e) => return Err(FetchError::Other(describe(&e))),
            }
        }
    }

    /// Persist encrypted chunk `index` locally for `(peer, id)` strictly if `peer` still owns
    /// `expected_gen` and `id` is not deleted/pending unconditional deletion (`P2-19`, Round 5c-2
    /// Fix 10).
    ///
    /// Distinguishes stale conversation/lock state, confirmed deletion, unsettled pending
    /// deletion, recoverable cache write failures (`QuotaExceeded` / transient storage I/O while
    /// vault & tab lock remain healthy), and fatal vault errors (`Conflict`, invalidated handle,
    /// lost tab lock, or corruption).
    pub(in crate::engine) async fn keep_chunk_for_gen(
        &self,
        peer: &AccountId,
        id: &[u8],
        index: u32,
        chunk: &[u8],
        expected_gen: Option<u64>,
    ) -> KeepChunkOutcome {
        let vgen = self.vault_gen();
        let guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return KeepChunkOutcome::SkippedStale;
        }
        let Some(inner) = guard.as_ref() else {
            return KeepChunkOutcome::SkippedStale;
        };
        let Some(contact) = inner.contacts.iter().find(|c| {
            c.peer == *peer && expected_gen.is_none_or(|want| c.state.conversation_gen == want)
        }) else {
            return KeepChunkOutcome::SkippedStale;
        };
        if contact.is_attachment_deleted(id) {
            return KeepChunkOutcome::ConfirmedDeleted;
        }
        if inner
            .state
            .pending_attachment_deletes
            .iter()
            .any(|d| d.id.as_slice() == id && !d.only_if_incomplete)
        {
            return KeepChunkOutcome::PendingDelete;
        }
        match inner.vault.put_chunk(peer, id, index, chunk).await {
            Ok(()) => KeepChunkOutcome::Kept,
            Err(e) if inner.is_recoverable_cache_error(&e) => {
                KeepChunkOutcome::CacheUnavailable(describe(&e))
            }
            Err(e) => KeepChunkOutcome::FatalVault(describe(&e)),
        }
    }

    async fn kept_chunk(
        &self,
        peer: &AccountId,
        expected_gen: u64,
        id: &[u8],
        index: u32,
    ) -> Result<KeptChunkLookup, String> {
        let guard = self.lock_inner().await;
        let Some(inner) = guard.as_ref() else {
            return Ok(KeptChunkLookup::Stale);
        };
        if !inner
            .contacts
            .iter()
            .any(|c| c.peer == *peer && c.state.conversation_gen == expected_gen)
        {
            return Ok(KeptChunkLookup::Stale);
        }
        match inner.vault.chunk(peer, id, index).await {
            Ok(Some(chunk)) => Ok(KeptChunkLookup::Hit(chunk)),
            // Treat a missing or malformed/corrupt cached chunk as a cache miss so the download
            // path fetches, authenticates, and overwrites it cleanly from the relay.
            Ok(None) | Err(crate::vault::Error::Corrupt(_)) => Ok(KeptChunkLookup::Miss),
            Err(e) if inner.is_recoverable_cache_error(&e) => {
                Ok(KeptChunkLookup::ReadFailed(describe(&e)))
            }
            Err(e) => Err(describe(&e)),
        }
    }

    /// The files of the chat with `peer`, newest first, for the chat's file browser.
    ///
    /// P2-15 / P2-12: List files for `peer`, pinning `conversation_gen` across paginated history
    /// reads and checking `cancel` between pages so superseded shelf refreshes or closed file
    /// browsers stop scanning immediately.
    pub async fn files_cancellable(
        &self,
        peer: AccountId,
        cancel: Option<&CancelSignal>,
    ) -> Result<Option<Vec<FileView>>, String> {
        if cancel.is_some_and(CancelSignal::is_cancelled) {
            return Ok(None);
        }
        let vgen = self.vault_gen();
        let mut files = vec![];
        let (now, pinned_gen) = {
            let guard = self.lock_inner().await;
            if cancel.is_some_and(CancelSignal::is_cancelled) {
                return Ok(None);
            }
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_ref().ok_or("locked")?;
            let conv_gen = inner
                .contacts
                .iter()
                .find(|contact| contact.peer == peer)
                .map(|c| c.state.conversation_gen)
                .ok_or("no such chat")?;
            (inner.client.clock().now(), conv_gen)
        };
        let mut end = u64::MAX;
        loop {
            if cancel.is_some_and(CancelSignal::is_cancelled) {
                return Ok(None);
            }
            let guard = self.lock_inner().await;
            if cancel.is_some_and(CancelSignal::is_cancelled) {
                return Ok(None);
            }
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_ref().ok_or("locked")?;
            let contact = inner
                .contacts
                .iter()
                .find(|contact| contact.peer == peer)
                .ok_or("no such chat")?;
            if contact.state.conversation_gen != pinned_gen {
                return Err("chat changed".into());
            }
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
            // Guard every decrypted entry before checking cancellation so an early exit never
            // drops unguarded plaintext entries without zeroizing them (`P2-01`).
            let mut guarded_page: Vec<(u64, crate::vault::ZeroizingHistoryEntry)> = page
                .into_iter()
                .rev()
                .map(|(index, entry)| (index, crate::vault::ZeroizingHistoryEntry::new(entry)))
                .collect();
            if cancel.is_some_and(CancelSignal::is_cancelled) {
                drop(guarded_page);
                return Ok(None);
            }
            for (index, mut entry_guard) in guarded_page.drain(..) {
                let is_file_or_remote = entry_guard.as_ref().is_some_and(|e| {
                    !e.evicted
                        && !e.synthetic_attachment_placeholder
                        && e.call_log.is_none()
                        && matches!(
                            e.content.as_ref().and_then(|c| c.kind.as_ref()),
                            Some(Kind::Image(_) | Kind::File(_) | Kind::Attachment(_))
                        )
                });
                if !is_file_or_remote {
                    continue;
                }
                let owned_entry = entry_guard.take().unwrap();
                let sort = owned_entry.sort();
                let gone = owned_entry.gone;
                let message = contact.message_at(index, owned_entry, now);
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
                    conversation_gen: pinned_gen,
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
        Ok(Some(files))
    }
}
