//! Range requests and decrypted chunk caching for streaming media.

use super::attachments::{FetchError, Fetching, Waiter, expected_chunk_len, read_chunk};
use super::{ChunkOf, DecryptedChunk, Engine, VaultStore};
use crate::content::AttachmentPointer;
use crate::glue::{self, MediaError, MediaRange, MediaRequest};
use crate::state::Link;
use crate::util::hex;
use leptos::prelude::*;
use session::PublicKey;
use session::attachment::{self, CHUNK_SIZE};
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
}

impl<V: VaultStore> Engine<V> {
    /// A URL that plays the attachment `pointer`, in the chat with `peer`, as it is fetched,
    /// through the service worker, see `media-worker.js`: a chunk at a time, as the player asks
    /// for it, so that it plays, and seeks, while it downloads. The peer is told once it is all
    /// here, as when opened, if it is the peer's, sent in its message at `clock`. None if no
    /// service worker controls the page, which then fetches it whole, or if it is malformed. It
    /// plays until [`end_stream`](Self::end_stream).
    pub async fn stream(
        &self,
        peer: PublicKey,
        index: u64,
        pointer: &AttachmentPointer,
        clock: u64,
    ) -> Option<String> {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) || !glue::streaming() {
            return None;
        }
        let fetching = self.fetching(peer, index, pointer).await.ok()?;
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
        let aborted = || !self.is_live(vgen);
        self.stream_chunk(token, 0, &aborted).await.ok().flatten()
    }

    /// Answer the service worker's `request` for a stream's bytes.
    pub(super) async fn serve_media(&self, request: MediaRequest, vgen: u64) {
        if !self.is_live(vgen) || request.is_aborted() {
            return;
        }
        let reply = {
            let aborted = || request.is_aborted() || !self.is_live(vgen);
            self.media_range(&request.token, &request.range, &aborted)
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

    /// The bytes of the stream `token` for `range`, as far as the chunk they start in goes, with
    /// total size, resolved start offset, and MIME type; or the HTTP error that says why not.
    pub(super) async fn media_range(
        &self,
        token: &str,
        range: &MediaRange,
        aborted: &dyn Fn() -> bool,
    ) -> Result<(u64, u64, String, Vec<u8>), MediaError> {
        const GONE: u16 = 404;
        if aborted() {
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
                    let chunk = match self.stream_chunk(token, 0, aborted).await {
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
                    return Ok((0, 0, mime, Vec::new()));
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
        let index = u32::try_from(start / CHUNK_SIZE as u64)
            .map_err(|_| MediaError::OutOfRange { size })?;
        let chunk = match self.stream_chunk(token, index, aborted).await {
            Ok(Some(chunk)) => chunk,
            Ok(None) => return Err(MediaError::Status(GONE)),
            // E.g. its sender cancelled it.
            Err(_) => return Err(MediaError::Status(502)),
        };
        let chunk_base = u64::from(index) * CHUNK_SIZE as u64;
        let from = start - chunk_base;
        let available = size.saturating_sub(chunk_base).min(chunk.len() as u64);
        let to = end.map_or(available, |end| {
            from.saturating_add(end - start)
                .saturating_add(1)
                .min(available)
        });
        let bytes = chunk
            .get(from as usize..to as usize)
            .filter(|bytes| !bytes.is_empty())
            .ok_or(MediaError::OutOfRange { size })?
            .to_vec();
        let mime = self
            .media
            .stream_mime(token)
            .ok_or(MediaError::Status(GONE))?;
        Ok((size, start, mime, bytes))
    }

    /// Chunk `index` of the stream `token`, decrypted: one decrypted lately, or from this
    /// client's own file, while on the page that chose it, or else as [`chunk`](Self::chunk)
    /// has it. Once all its chunks are here, as one came from the server now, the peer is told.
    /// None if the stream ended or the request was aborted.
    pub(super) async fn stream_chunk(
        &self,
        token: &str,
        index: u32,
        aborted: &dyn Fn() -> bool,
    ) -> Result<Option<DecryptedChunk>, String> {
        let vgen = self.vault_gen();
        let (fetching, clock) = loop {
            if aborted() || !self.is_live(vgen) {
                return Ok(None);
            }
            let Some((fetching, clock)) = self.media.stream_fetching_and_clock(token) else {
                return Ok(None);
            };
            let chunk_of = (
                fetching.peer,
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
                // R34-P3-2 + R35-P2-7 + R35-P3-3: If an earlier download-receipt save failed after
                // caching plaintext, persist the receipt locally and wake/spawn background delivery
                // WITHOUT blocking the already-local byte response on network outbox flushes
                // (avoiding `media-worker.js` 120s HTTP 504 timeouts).
                if clock > 0
                    && self.is_live(vgen)
                    && self.all_kept(&fetching).await
                    && self.is_live(vgen)
                {
                    self.queue_stream_download_receipt(vgen, &fetching, clock, false)
                        .await;
                }
                if aborted() || !self.is_live(vgen) {
                    return Ok(None);
                }
                return Ok(Some(chunk));
            }
            let Some(waiting) = self.media.begin_or_wait_loading(chunk_of) else {
                break (fetching, clock);
            };
            // Then among those decrypted, unless fetching it failed, or stopped as its stream
            // ended: then fetched here.
            let _ = waiting.await;
        };
        let chunk_of = (
            fetching.peer,
            fetching.id,
            fetching.key_hash,
            fetching.size,
            index,
        );
        // Ensure cancelled or panicking range requests always remove `chunk_of` and wake waiters.
        let loading_guard = scopeguard::guard(chunk_of, |key| {
            self.media.finish_loading(&key);
        });
        let loaded = self
            .load_stream_chunk(vgen, token, index, &fetching, aborted)
            .await;
        drop(loading_guard);
        let Some((chunk, fetched)) = loaded? else {
            return Ok(None);
        };
        // R32-P3-8 + R33-P3-7 + R35-P2-7: Once all chunks are durably kept in IndexedDB for a peer
        // attachment (`clock > 0`), durably queue the peer's download receipt locally and trigger
        // non-blocking delivery as long as the vault is live (`is_live(vgen)`), even if the player
        // aborted its range request mid-commit.
        if clock > 0 && self.is_live(vgen) && self.all_kept(&fetching).await && self.is_live(vgen) {
            self.queue_stream_download_receipt(vgen, &fetching, clock, fetched)
                .await;
        }
        if aborted() || !self.is_live(vgen) {
            return Ok(None);
        }
        Ok(Some(chunk))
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
            .queue_downloaded_for_gen(
                fetching.peer,
                fetching.index,
                clock,
                Some(fetching.conversation_gen),
                from_server,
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
    async fn load_stream_chunk(
        &self,
        vgen: u64,
        token: &str,
        index: u32,
        fetching: &Fetching,
        aborted: &dyn Fn() -> bool,
    ) -> Result<Option<(DecryptedChunk, bool)>, String> {
        let cached_chunk = if let Some(file) =
            self.uploads
                .get_file(&(fetching.peer, fetching.id, fetching.key_hash))
        {
            let expected = expected_chunk_len(fetching.size, index, fetching.chunks);
            let valid = if file.size() == fetching.size && expected.is_some() {
                read_chunk(&file, index, fetching.size)
                    .await
                    .ok()
                    .filter(|bytes| Some(bytes.len()) == expected)
            } else {
                None
            };
            if valid.is_none() {
                // R31-P3-3 + R35-P3-1: Cached handle is unreadable or changed size on disk; evict
                // it (also clearing any `paused_for_sign_in` marker) and reconcile sign-in wait
                // flags before falling back to kept vault/server chunks.
                self.uploads
                    .remove_attachment_files(&fetching.peer, &fetching.id);
                self.reconcile_waiting_upload_flags_async(vgen).await;
            }
            valid
        } else {
            None
        };
        let (plaintext, fetched) = match cached_chunk {
            Some(plaintext) => (plaintext, false),
            None => {
                let plays = || !aborted() && self.media.contains_stream(token);
                match self.chunk(fetching, index, Waiter::Chat(&plays)).await {
                    Ok(Some(chunk)) => chunk,
                    Ok(None) => return Ok(None),
                    Err(FetchError::NotFound { message: msg, .. }) => {
                        let _ = self
                            .note_gone_by_id_for_gen(
                                &fetching.peer,
                                Some(fetching.index),
                                &fetching.id,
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
            return Ok(None);
        }
        let chunk = Rc::new(Zeroizing::new(plaintext));
        if !aborted() {
            self.media.cache_decrypted(
                (
                    fetching.peer,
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
        Ok(Some((chunk, fetched)))
    }

    /// Whether all chunks of `fetching` are kept here AND cryptographically match `fetching.key`,
    /// `fetching.chunks`, and `fetching.size` (`R35-P2-6`), preventing a second message with the
    /// same `(peer, id, key)` and a forged smaller declared size from triggering a receipt.
    pub(super) async fn all_kept(&self, fetching: &Fetching) -> bool {
        if fetching.chunks == 0 {
            return false;
        }
        let last_idx = fetching.chunks - 1;
        let Some(expected_last_len) = expected_chunk_len(fetching.size, last_idx, fetching.chunks)
        else {
            return false;
        };
        if self.media.is_complete_size_validated(
            &fetching.peer,
            &fetching.id,
            &fetching.key_hash,
            fetching.size,
        ) {
            return true;
        }
        let last_ct = {
            let guard = self.lock_inner().await;
            let Some(inner) = guard.as_ref() else {
                return false;
            };
            let Ok(kept) = inner.vault.chunks_kept(&fetching.peer, &fetching.id).await else {
                return false;
            };
            if kept < fetching.chunks {
                return false;
            }
            match inner
                .vault
                .chunk(&fetching.peer, &fetching.id, last_idx)
                .await
            {
                Ok(Some(ct)) => ct,
                _ => return false,
            }
        };
        let Ok(last_plain) =
            attachment::decrypt_chunk(&fetching.key, &fetching.id, last_idx, true, &last_ct)
                .map(Zeroizing::new)
        else {
            return false;
        };
        if last_plain.len() != expected_last_len {
            return false;
        }
        self.media.mark_complete_size_validated(
            fetching.peer,
            fetching.id,
            fetching.key_hash,
            fetching.size,
        );
        true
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
