//! Range requests and decrypted chunk caching for streaming media.

use super::attachments::{
    ChunkOutcome, FetchError, Fetching, Waiter, expected_chunk_len, read_chunk, run_cancellable2,
};
use super::{ChunkOf, DecryptedChunk, Engine, VaultStore};
use crate::content::AttachmentPointer;
use crate::glue::{self, MediaError, MediaRange, MediaRequest};
use crate::state::Link;
use crate::util::{CancelSignal, hex};
use leptos::prelude::*;
use pq_identity::AccountId;
use session::attachment::{self, CHUNK_SIZE};
use std::cell::Cell;
use std::rc::Rc;
use zeroize::Zeroizing;

/// An attachment playing as it is fetched, through the service worker, see [`Engine::stream`].
pub(super) struct Stream {
    pub(super) fetching: Rc<Fetching>,
    /// Its MIME type, as its first chunk tells once it is here, or as its sender gave it.
    pub(super) mime: String,
    /// The clock of the peer's message it came in, to tell the peer once it is all here; 0 for
    /// this client's own.
    pub(super) clock: u64,
    /// Cooperative cancellation signal fired on `end_stream`, chat deletion, or teardown (`P2-16`).
    pub(super) cancel: CancelSignal,
}

/// Outcome of verifying whether all kept chunks for an attachment are intact and match its
/// cryptographic metadata (`R36-P2-7`, `R36-P3-3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AllKept {
    Complete,
    Incomplete,
    TransientError,
}

/// Outcome of [`Engine::load_stream_chunk`], keeping completed chunk persistence visible to
/// `stream_chunk_cancellable` even when the range request aborted mid-commit (Round 5c-2 Fix 7).
enum LoadedStreamChunk {
    Ready {
        chunk: DecryptedChunk,
        from_server: bool,
    },
    CancelledAfterPersist {
        from_server: bool,
    },
    Cancelled,
}

impl<V: VaultStore> Engine<V> {
    /// A URL that plays the attachment `pointer`, in the chat with `peer`, as it is fetched,
    /// through the service worker, see `media-worker.js`: a chunk at a time, as the player asks
    /// for it, so that it plays, and seeks, while it downloads. The peer is told once it is all
    /// here, as when opened, if it is the peer's, sent in its message at `clock`. None if no
    /// service worker controls the page, which then fetches it whole, or if it is malformed. It
    /// plays until [`end_stream`](Self::end_stream).
    #[cfg(all(test, not(target_arch = "wasm32")))]
    #[allow(dead_code)]
    pub async fn stream(
        &self,
        peer: AccountId,
        index: u64,
        pointer: &AttachmentPointer,
        clock: u64,
    ) -> Option<String> {
        self.stream_for_gen(peer, 0, index, pointer, clock).await
    }

    /// Conversation-generation-pinned variant of [`Self::stream`] (`P2-15`).
    pub async fn stream_for_gen(
        &self,
        peer: AccountId,
        expected_gen: u64,
        index: u64,
        pointer: &AttachmentPointer,
        clock: u64,
    ) -> Option<String> {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) || !glue::streaming() {
            return None;
        }
        let expected_gen = (expected_gen != 0).then_some(expected_gen);
        let fetching = self
            .fetching_with_clock_for_gen(peer, expected_gen, index, pointer, clock)
            .await
            .ok()?;
        if !self.is_live(vgen) {
            return None;
        }
        let mut token = [0; 16];
        getrandom::fill(&mut token).ok()?;
        let token = hex(&token);
        let stream = Stream {
            fetching: Rc::new(fetching),
            mime: stream_mime(&pointer.mime),
            clock,
            cancel: CancelSignal::default(),
        };
        self.media.insert_stream(token.clone(), stream);
        Some(format!("/media/{token}"))
    }

    /// End the stream at `url`, as its player went.
    pub fn end_stream(&self, url: &str) {
        if let Some(token) = url.strip_prefix("/media/") {
            self.media.remove_stream(token);
        }
    }

    /// The first chunk of the stream at `url`, e.g. to read the tags of audio from.
    pub async fn stream_head(&self, url: &str) -> Option<DecryptedChunk> {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return None;
        }
        let token = url.strip_prefix("/media/")?;
        // R36-P2-9: Abort immediately if the stream was removed (e.g. `end_stream` or
        // `delete_inner` -> `media.remove_peer`) while a local file read was in flight.
        let aborted = || !self.is_live(vgen) || !self.media.contains_stream(token);
        self.stream_chunk_cancellable(token, 0, &aborted, None)
            .await
            .ok()
            .flatten()
    }

    /// Answer the service worker's `request` for a stream's bytes.
    pub(super) async fn serve_media(&self, request: MediaRequest, vgen: u64) {
        if !self.is_live(vgen) || request.is_aborted() {
            return;
        }
        let req_cancel = request.cancel_signal();
        let reply = {
            let aborted = || request.is_aborted() || !self.is_live(vgen);
            self.media_range_cancellable(
                &request.token,
                &request.range,
                &aborted,
                Some(&req_cancel),
            )
            .await
        };
        if !self.is_live(vgen) || request.is_aborted() {
            return;
        }
        match reply {
            Ok((size, start, mime, bytes)) => request.reply(Ok((size, start, &mime, &bytes))),
            Err(err) => request.reply(Err(err)),
        }
    }

    /// Returns the starting single-chunk byte slice of `token` for `range`, together with the total
    /// stream size, resolved start offset, and MIME type (or the HTTP error explaining why not).
    ///
    /// Always serves at most one 2 MiB chunk per IPC reply so `media-worker.js` streams multi-chunk
    /// explicit or suffix `206 Partial Content` ranges incrementally via `ReadableStream.pull()`
    /// with bounded WASM RAM, immediate time-to-first-byte, and per-chunk cancellation.
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) async fn media_range(
        &self,
        token: &str,
        range: &MediaRange,
        aborted: &dyn Fn() -> bool,
    ) -> Result<(u64, u64, String, Zeroizing<Vec<u8>>), MediaError> {
        self.media_range_cancellable(token, range, aborted, None)
            .await
    }

    async fn media_range_cancellable(
        &self,
        token: &str,
        range: &MediaRange,
        aborted: &dyn Fn() -> bool,
        req_cancel: Option<&CancelSignal>,
    ) -> Result<(u64, u64, String, Zeroizing<Vec<u8>>), MediaError> {
        const GONE: u16 = 404;
        if aborted() || req_cancel.is_some_and(CancelSignal::is_cancelled) {
            return Err(MediaError::Status(GONE));
        }
        let size = self
            .media
            .stream_size(token)
            .ok_or(MediaError::Status(GONE))?;
        let (start, end) = match *range {
            MediaRange::Whole => {
                if size == 0 {
                    // R32-P3-7: A zero-byte attachment still has one authenticated chunk (chunk 0).
                    // Fetch & authenticate it via `stream_chunk` so deleted/missing empty media
                    // never reports HTTP 200 and intact peer media still emits its download receipt.
                    let chunk = match self
                        .stream_chunk_cancellable(token, 0, aborted, req_cancel)
                        .await
                    {
                        Ok(Some(chunk)) => chunk,
                        Ok(None) => return Err(MediaError::Status(GONE)),
                        Err(_) => return Err(MediaError::Status(502)),
                    };
                    if !chunk.is_empty() {
                        return Err(MediaError::Status(502));
                    }
                    let mime = self
                        .media
                        .stream_mime(token)
                        .ok_or(MediaError::Status(GONE))?;
                    return Ok((0, 0, mime, Zeroizing::new(Vec::new())));
                }
                (0, None)
            }
            MediaRange::Invalid => return Err(MediaError::OutOfRange { size }),
            MediaRange::Suffix(suffix) => {
                if suffix == 0 || size == 0 {
                    return Err(MediaError::OutOfRange { size });
                }
                (size.saturating_sub(suffix), Some(size - 1))
            }
            MediaRange::From { start, end } => {
                if size == 0 || start >= size || end.is_some_and(|end| end < start) {
                    return Err(MediaError::OutOfRange { size });
                }
                (start, end)
            }
        };
        let first_index = u32::try_from(start / CHUNK_SIZE as u64)
            .map_err(|_| MediaError::OutOfRange { size })?;
        let chunk = match self
            .stream_chunk_cancellable(token, first_index, aborted, req_cancel)
            .await
        {
            Ok(Some(chunk)) => chunk,
            Ok(None) => return Err(MediaError::Status(GONE)),
            // E.g. its sender cancelled it.
            Err(_) => return Err(MediaError::Status(502)),
        };
        let chunk_base = u64::from(first_index) * CHUNK_SIZE as u64;
        let from = start - chunk_base;
        let available = size.saturating_sub(chunk_base).min(chunk.len() as u64);
        let to = end.map_or(available, |explicit_end| {
            let clamped = explicit_end.min(size - 1);
            from.saturating_add(clamped - start)
                .saturating_add(1)
                .min(available)
        });
        let bytes = Zeroizing::new(
            chunk
                .get(from as usize..to as usize)
                .filter(|bytes| !bytes.is_empty())
                .ok_or(MediaError::OutOfRange { size })?
                .to_vec(),
        );
        let mime = self
            .media
            .stream_mime(token)
            .ok_or(MediaError::Status(GONE))?;
        Ok((size, start, mime, bytes))
    }

    fn current_stream_source_rev(&self, fetching: &Fetching) -> u64 {
        if fetching.outgoing
            && fetching
                .pending_upload_size
                .is_none_or(|ps| ps == fetching.size)
        {
            let preview_key = (
                fetching.peer,
                fetching.conversation_gen,
                fetching.id,
                fetching.key_hash,
            );
            self.uploads.preview_file_rev(&preview_key)
        } else {
            0
        }
    }

    /// Chunk `index` of the stream `token`, decrypted: one decrypted lately, or from this
    /// client's own file, while on the page that chose it, or else as [`chunk`](Self::chunk)
    /// has it. Once all its chunks are here, as one came from the server now, the peer is told.
    /// None if the stream ended or the request was aborted.
    pub(super) async fn stream_chunk_cancellable(
        &self,
        token: &str,
        index: u32,
        aborted: &dyn Fn() -> bool,
        req_cancel: Option<&CancelSignal>,
    ) -> Result<Option<DecryptedChunk>, String> {
        let vgen = self.vault_gen();
        let (fetching, clock, stream_cancel, chunk_of) = loop {
            if aborted()
                || !self.is_live(vgen)
                || req_cancel.is_some_and(CancelSignal::is_cancelled)
            {
                return Ok(None);
            }
            let Some((fetching, clock)) = self.media.stream_fetching_and_clock(token) else {
                return Ok(None);
            };
            let stream_cancel = self.media.stream_cancel(token);
            let source_rev = self.current_stream_source_rev(&fetching);
            let chunk_of = (
                fetching.peer,
                fetching.conversation_gen,
                fetching.outgoing,
                source_rev,
                fetching.id,
                fetching.key_hash,
                fetching.size,
                index,
            );
            if let Some(chunk) = self.decrypted_chunk(&chunk_of)
                && expected_chunk_len(fetching.size, index, fetching.chunks) == Some(chunk.len())
            {
                if index == 0 {
                    self.media.sniff_stream_mime(token, &fetching, &chunk);
                }
                // R34-P3-2 + R35-P2-7 + R35-P3-3 + R39-P3-3 + P3-15 + Round 8a #3: Kick off
                // detached single-flight receipt verification without blocking ready range delivery
                // on cold full-file decryption.
                if clock > 0 && self.is_live(vgen) {
                    self.schedule_stream_download_receipt_check(vgen, &fetching, clock, false)
                        .await;
                }
                if aborted()
                    || !self.is_live(vgen)
                    || req_cancel.is_some_and(CancelSignal::is_cancelled)
                    || !self.media.contains_stream(token)
                {
                    return Ok(None);
                }
                return Ok(Some(chunk));
            }
            let Some(waiting) = self.media.begin_or_wait_loading(chunk_of) else {
                break (fetching, clock, stream_cancel, chunk_of);
            };
            // P2-16: Wake immediately if this request or stream cancels while waiting on another
            // single-flight chunk loader.
            if run_cancellable2(req_cancel, stream_cancel.as_ref(), waiting)
                .await
                .is_none()
            {
                return Ok(None);
            }
        };
        // Ensure cancelled or panicking range requests always remove `chunk_of` and wake waiters.
        let loading_guard = scopeguard::guard(chunk_of, |key| {
            self.media.finish_loading(&key);
        });
        let loaded = self
            .load_stream_chunk(
                vgen,
                token,
                index,
                &fetching,
                aborted,
                req_cancel,
                stream_cancel.as_ref(),
            )
            .await;
        drop(loading_guard);
        let (maybe_chunk, fetched) = match loaded? {
            LoadedStreamChunk::Ready { chunk, from_server } => (Some(chunk), from_server),
            LoadedStreamChunk::CancelledAfterPersist { from_server } => (None, from_server),
            LoadedStreamChunk::Cancelled => return Ok(None),
        };
        // R32-P3-8 + R33-P3-7 + R35-P2-7 + R36-P3-3 + R37-P3-3 + P3-15 + Round 5c-2 Fix 7 +
        // Round 8a #3: Once a peer attachment chunk persists (`clock > 0`), schedule one
        // independently owned, single-flight verification + receipt persistence task without
        // blocking the ready range response on cold full-file decryption. Even if the player
        // aborted or closed the stream mid-commit (`CancelledAfterPersist`), the detached task
        // still completes while `is_live(vgen)`.
        if clock > 0 && self.is_live(vgen) {
            self.schedule_stream_download_receipt_check(vgen, &fetching, clock, fetched)
                .await;
        }
        let Some(chunk) = maybe_chunk else {
            return Ok(None);
        };
        if aborted()
            || !self.is_live(vgen)
            || req_cancel.is_some_and(CancelSignal::is_cancelled)
            || stream_cancel
                .as_ref()
                .is_some_and(CancelSignal::is_cancelled)
            || !self.media.contains_stream(token)
        {
            return Ok(None);
        }
        Ok(Some(chunk))
    }

    /// Schedule one independently owned, single-flight verification and download-receipt
    /// persistence pass for `(fetching.peer, fetching.index, clock, fetching.conversation_gen)`
    /// (`Round 8a #3`). On `wasm32`, spawns immediately so range delivery never blocks on cold
    /// full-file verification; on host tests, runs inline by default or defers when
    /// `set_defer_stream_receipt_jobs(true)` is enabled to test non-blocking delivery explicitly.
    pub(in crate::engine) async fn schedule_stream_download_receipt_check(
        &self,
        vgen: u64,
        fetching: &Rc<Fetching>,
        clock: u64,
        from_server: bool,
    ) {
        let key = (
            fetching.peer,
            fetching.index,
            clock,
            fetching.conversation_gen,
        );
        if !self.is_live(vgen)
            || self
                .media
                .is_download_receipt_notified(&key.0, key.1, key.2, key.3)
            || !self
                .media
                .try_begin_stream_receipt_job(key, Rc::clone(fetching), from_server)
        {
            return;
        }
        #[cfg(target_arch = "wasm32")]
        {
            let Some(engine) = self.handle.upgrade() else {
                self.media.finish_stream_receipt_job(&key);
                return;
            };
            let fetching = Rc::clone(fetching);
            leptos::task::spawn_local(async move {
                engine
                    .run_stream_download_receipt_job(vgen, key, fetching, from_server)
                    .await;
            });
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if self.media.should_defer_stream_receipt_jobs() {
                self.media.enqueue_deferred_stream_receipt_job((
                    vgen,
                    key,
                    Rc::clone(fetching),
                    from_server,
                ));
                return;
            }
            self.run_stream_download_receipt_job(vgen, key, Rc::clone(fetching), from_server)
                .await;
        }
    }

    /// Drain all deferred stream receipt verification jobs queued under host test deferral mode.
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) async fn drain_deferred_stream_receipt_jobs(&self) {
        while let Some((vgen, key, fetching, from_server)) =
            self.media.pop_deferred_stream_receipt_job()
        {
            self.run_stream_download_receipt_job(vgen, key, fetching, from_server)
                .await;
        }
    }

    /// Single-flight verification + receipt persistence body for one peer attachment message.
    /// Never issues a receipt before cryptographic verification (`all_kept == Complete`).
    async fn run_stream_download_receipt_job(
        &self,
        vgen: u64,
        key: (AccountId, u64, u64, u64),
        mut fetching: Rc<Fetching>,
        mut from_server: bool,
    ) {
        let _job_guard = scopeguard::guard(key, |k| {
            self.media.finish_stream_receipt_job(&k);
        });
        loop {
            if !self.is_live(vgen)
                || self
                    .media
                    .is_download_receipt_notified(&key.0, key.1, key.2, key.3)
            {
                return;
            }
            let verified = self.all_kept(vgen, &fetching).await;
            // Merge any `from_server=true` upgrade that coalesced into this job while `all_kept`
            // was awaiting vault I/O (`Round 8a diff #3`).
            from_server |= self.media.stream_receipt_job_from_server(&key);
            match verified {
                AllKept::Complete if self.is_live(vgen) => {
                    self.queue_stream_download_receipt(vgen, &fetching, key.2, from_server)
                        .await;
                    if self
                        .media
                        .is_download_receipt_notified(&key.0, key.1, key.2, key.3)
                    {
                        return;
                    }
                }
                AllKept::TransientError if self.is_live(vgen) => {
                    self.media.record_pending_download_receipt_unverified(
                        fetching.peer,
                        fetching.index,
                        key.2,
                        fetching.conversation_gen,
                        fetching.clone(),
                        from_server,
                    );
                    return;
                }
                _ => {}
            }
            let Some((next_fetching, next_from_server)) =
                self.media.take_stream_receipt_job_dirty(&key)
            else {
                return;
            };
            fetching = next_fetching;
            from_server |= next_from_server;
        }
    }

    /// Persist a completed stream's download receipt locally and schedule asynchronous delivery
    /// without blocking `stream_chunk` / `media-worker.js` on peer outbox network flushes
    /// (`R35-P2-7`).
    async fn queue_stream_download_receipt(
        &self,
        vgen: u64,
        fetching: &Fetching,
        clock: u64,
        from_server: bool,
    ) {
        match self
            .queue_downloaded_for_gen_with_identity(
                fetching.peer,
                fetching.index,
                clock,
                Some(fetching.conversation_gen),
                from_server,
                Some(fetching.id),
                Some(fetching.key_hash),
            )
            .await
        {
            Ok(true) if self.is_live(vgen) => {
                self.wake();
            }
            Ok(_) => {}
            Err(e) if self.is_live(vgen) => {
                self.ui.link.set(Link::Offline(e));
            }
            Err(_) => {}
        }
    }

    /// The chunk `chunk_of`, if the streams decrypted it lately, which keeps it longer.
    pub(super) fn decrypted_chunk(&self, chunk_of: &ChunkOf) -> Option<DecryptedChunk> {
        self.media.get_decrypted(chunk_of)
    }

    /// Chunk `index` of the stream `token`, which fetches `fetching`, as
    /// [`stream_chunk`](Self::stream_chunk) has it, kept among those decrypted, and whether it
    /// came from the server.
    #[allow(clippy::too_many_arguments)]
    async fn load_stream_chunk(
        &self,
        vgen: u64,
        token: &str,
        index: u32,
        fetching: &Fetching,
        aborted: &dyn Fn() -> bool,
        req_cancel: Option<&CancelSignal>,
        stream_cancel: Option<&CancelSignal>,
    ) -> Result<LoadedStreamChunk, String> {
        // Only read or evict the decoupled sender preview file cache for our own outgoing
        // attachment pointers whose declared size matches any active `PendingUpload`, so a peer
        // echoing an announced `(id, key)` with a conflicting `pointer.size` can never evict an
        // active upload's `ChunkSource` or clear `paused_for_sign_in`.
        let preview_key = (
            fetching.peer,
            fetching.conversation_gen,
            fetching.id,
            fetching.key_hash,
        );
        // P2-17: Loop at most twice if a resume file replacement bumps `source_rev` while our
        // local preview `read_chunk` is in flight, discarding stale bytes and re-reading the new
        // source file (or falling back to relay fetch if evicted).
        let mut cached_chunk: Option<(u64, Zeroizing<Vec<u8>>)> = None;
        for _ in 0..2 {
            if !fetching.outgoing
                || !fetching
                    .pending_upload_size
                    .is_none_or(|ps| ps == fetching.size)
            {
                break;
            }
            let Some((read_rev, file)) = self.uploads.get_preview_file_with_rev(&preview_key)
            else {
                break;
            };
            let expected = expected_chunk_len(fetching.size, index, fetching.chunks);
            let valid = if file.size() == fetching.size && expected.is_some() {
                let Some(read_res) = run_cancellable2(
                    req_cancel,
                    stream_cancel,
                    read_chunk(&file, index, fetching.size),
                )
                .await
                else {
                    return Ok(LoadedStreamChunk::Cancelled);
                };
                read_res.ok().filter(|bytes| Some(bytes.len()) == expected)
            } else {
                None
            };
            // Abort immediately if the vault tore down or the stream/chat was deleted while reading.
            if !self.is_live(vgen)
                || aborted()
                || req_cancel.is_some_and(CancelSignal::is_cancelled)
                || stream_cancel.is_some_and(CancelSignal::is_cancelled)
                || !self.media.contains_stream(token)
            {
                return Ok(LoadedStreamChunk::Cancelled);
            }
            // P2-17: If the preview file was replaced during `read_chunk`, discard stale bytes
            // and retry with the newer revision instead of returning or caching old-file bytes!
            if self.uploads.preview_file_rev(&preview_key) != read_rev {
                continue;
            }
            if let Some(bytes) = valid {
                cached_chunk = Some((read_rev, bytes));
            } else {
                // Cached preview handle is unreadable or changed size on disk; evict ONLY this
                // exact failing preview handle without touching active upload handles.
                self.uploads
                    .remove_preview_file_if_same(&preview_key, &file);
            }
            break;
        }
        let (used_source_rev, plaintext, fetched) = match cached_chunk {
            Some((read_rev, plaintext)) => (read_rev, plaintext, false),
            None => {
                let plays = || {
                    !aborted()
                        && !req_cancel.is_some_and(CancelSignal::is_cancelled)
                        && !stream_cancel.is_some_and(CancelSignal::is_cancelled)
                        && self.media.contains_stream(token)
                };
                // Round 5c-2 Fix 1: Pass BOTH cancellation signals directly into `self.chunk`
                // instead of wrapping `self.chunk` in `run_cancellable`, so read-only cache
                // lookups, GETs, and retry sleeps cancel immediately while any already-started
                // `vault.put_chunk` IndexedDB write settles cleanly without invalidating the vault.
                let chunk_res = self
                    .chunk(
                        fetching,
                        index,
                        Waiter::Chat {
                            shows: &plays,
                            cancel: req_cancel,
                            secondary_cancel: stream_cancel,
                        },
                    )
                    .await;
                match chunk_res {
                    Ok(ChunkOutcome::Data {
                        plaintext,
                        from_server,
                    }) => (0, plaintext, from_server),
                    Ok(ChunkOutcome::CancelledAfterPersist { from_server }) => {
                        return Ok(LoadedStreamChunk::CancelledAfterPersist { from_server });
                    }
                    Ok(ChunkOutcome::Cancelled) => return Ok(LoadedStreamChunk::Cancelled),
                    Err(FetchError::NotFound { message: msg, .. }) => {
                        // P2-14: Retain a retryable local gone mark if IndexedDB persistence fails.
                        self.note_gone_or_defer(
                            vgen,
                            fetching.peer,
                            Some(fetching.index),
                            fetching.id,
                            Some(fetching.conversation_gen),
                        )
                        .await;
                        return Err(msg);
                    }
                    Err(FetchError::Other(msg)) => return Err(msg),
                }
            }
        };
        if !self.is_live(vgen) {
            return Ok(LoadedStreamChunk::Cancelled);
        }
        // P2-17: Final check before caching a locally read chunk: ensure `preview_file_rev` has
        // not moved on while we were finalizing.
        if used_source_rev != 0 && self.uploads.preview_file_rev(&preview_key) != used_source_rev {
            return Ok(LoadedStreamChunk::Cancelled);
        }
        let chunk = Rc::new(plaintext);
        // R36-P2-9: Require the stream token to still exist before reinserting plaintext into the
        // LRU cache so chat deletion (`media.remove_peer`) can never be raced by an in-flight read.
        if !aborted()
            && !req_cancel.is_some_and(CancelSignal::is_cancelled)
            && !stream_cancel.is_some_and(CancelSignal::is_cancelled)
            && self.media.contains_stream(token)
        {
            self.media.cache_decrypted(
                (
                    fetching.peer,
                    fetching.conversation_gen,
                    fetching.outgoing,
                    used_source_rev,
                    fetching.id,
                    fetching.key_hash,
                    fetching.size,
                    index,
                ),
                chunk.clone(),
            );
            // Served from the page's origin: only ever as video or audio.
            if index == 0 {
                self.media.sniff_stream_mime(token, fetching, &chunk);
            }
        }
        Ok(LoadedStreamChunk::Ready {
            chunk,
            from_server: fetched,
        })
    }

    /// Whether all chunks of `fetching` are kept here AND cryptographically match `fetching.key`,
    /// `fetching.chunks`, and `fetching.size` (`R35-P2-6`, `R36-P2-7`, `R36-P3-3`, `P3-15`),
    /// single-flighted per `(peer, conversation_gen, id, key_hash, size)` so concurrent range
    /// requests never duplicate full-file decryption.
    pub(super) async fn all_kept(&self, vgen: u64, fetching: &Fetching) -> AllKept {
        if fetching.chunks == 0 || !self.is_live(vgen) {
            return AllKept::Incomplete;
        }
        let verify_key = (
            fetching.peer,
            fetching.conversation_gen,
            fetching.id,
            fetching.key_hash,
            fetching.size,
        );
        loop {
            if !self.is_live(vgen) {
                return AllKept::Incomplete;
            }
            if self.media.is_complete_size_validated(
                &fetching.peer,
                fetching.conversation_gen,
                &fetching.id,
                &fetching.key_hash,
                fetching.size,
            ) {
                return AllKept::Complete;
            }
            let Some(waiter) = self.media.begin_or_wait_complete_verify(verify_key) else {
                break;
            };
            match waiter.await {
                Ok(result) => return result,
                // Previous verifier was cancelled/dropped before finishing: retry cleanly.
                Err(_) => continue,
            }
        }
        let published = Rc::new(Cell::new(None));
        let _verify_guard = {
            let published = Rc::clone(&published);
            scopeguard::guard(verify_key, move |key| {
                self.media.finish_complete_verify(&key, published.get());
            })
        };
        let result = self.verify_all_kept_inner(vgen, fetching).await;
        if result == AllKept::Complete && self.is_live(vgen) {
            self.media.mark_complete_size_validated(
                fetching.peer,
                fetching.conversation_gen,
                fetching.id,
                fetching.key_hash,
                fetching.size,
            );
        }
        published.set(Some(result));
        result
    }

    async fn verify_all_kept_inner(&self, vgen: u64, fetching: &Fetching) -> AllKept {
        {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return AllKept::Incomplete;
            }
            let Some(inner) = guard.as_ref() else {
                return AllKept::Incomplete;
            };
            if !inner.contacts.iter().any(|c| {
                c.peer == fetching.peer && c.state.conversation_gen == fetching.conversation_gen
            }) {
                return AllKept::Incomplete;
            }
            match inner.vault.chunks_kept(&fetching.peer, &fetching.id).await {
                Ok(kept) if kept >= fetching.chunks => {}
                Ok(_) => return AllKept::Incomplete,
                Err(crate::vault::Error::Corrupt(_)) => return AllKept::Incomplete,
                Err(_) => return AllKept::TransientError,
            }
        }
        for idx in 0..fetching.chunks {
            let Some(expected_len) = expected_chunk_len(fetching.size, idx, fetching.chunks) else {
                return AllKept::Incomplete;
            };
            let ct = {
                let guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    return AllKept::Incomplete;
                }
                let Some(inner) = guard.as_ref() else {
                    return AllKept::Incomplete;
                };
                if !inner.contacts.iter().any(|c| {
                    c.peer == fetching.peer && c.state.conversation_gen == fetching.conversation_gen
                }) {
                    return AllKept::Incomplete;
                }
                match inner.vault.chunk(&fetching.peer, &fetching.id, idx).await {
                    Ok(Some(ct)) => ct,
                    Ok(None) | Err(crate::vault::Error::Corrupt(_)) => return AllKept::Incomplete,
                    Err(_) => return AllKept::TransientError,
                }
            };
            let last = idx + 1 == fetching.chunks;
            let Ok(plain) = attachment::decrypt_chunk(&fetching.key, &fetching.id, idx, last, &ct)
                .map(Zeroizing::new)
            else {
                return AllKept::Incomplete;
            };
            if plain.len() != expected_len {
                return AllKept::Incomplete;
            }
        }
        if !self.is_live(vgen) {
            return AllKept::Incomplete;
        }
        AllKept::Complete
    }
}

/// The MIME type a stream is served as until its first bytes tell, from the page's origin: the
/// bare `video/*` or `audio/*` essence its sender gave (accepting valid parameters such as
/// `; codecs=...` and stripping them cleanly), else `application/octet-stream`.
pub(super) fn stream_mime(mime: &str) -> String {
    e2ee_chat_preview::sniff::stream_media_mime(mime)
}

#[cfg(test)]
mod tests {
    use super::stream_mime;

    #[test]
    fn stream_mime_requires_single_slash_non_empty_media_subtype() {
        assert_eq!(stream_mime("VIDEO/MP4"), "video/mp4");
        assert_eq!(stream_mime("audio/x-matroska"), "audio/x-matroska");
        assert_eq!(stream_mime("video/mp4; codecs=avc1"), "video/mp4");
        assert_eq!(stream_mime("audio/webm; codecs=opus"), "audio/webm");
        assert_eq!(
            stream_mime("video/mp4; codecs=\"avc1.42E01E, mp4a.40.2\""),
            "video/mp4"
        );
        assert_eq!(stream_mime("video/"), "application/octet-stream");
        assert_eq!(stream_mime("audio/"), "application/octet-stream");
        assert_eq!(stream_mime("video/a/b"), "application/octet-stream");
        assert_eq!(stream_mime("text/html"), "application/octet-stream");
        assert_eq!(
            stream_mime("text/html; codecs=avc1"),
            "application/octet-stream"
        );
        assert_eq!(
            stream_mime("video/mp4; badparam"),
            "application/octet-stream"
        );
        assert_eq!(
            stream_mime("video/mp4; codecs=\"unterminated"),
            "application/octet-stream"
        );
        assert_eq!(
            stream_mime("video/mp4; codecs=\"a\r\nX-Bad: 1\""),
            "application/octet-stream"
        );
    }
}
