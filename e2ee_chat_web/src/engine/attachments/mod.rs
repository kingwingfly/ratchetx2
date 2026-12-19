//! Modular attachment upload, cancel, durable deletion, download, and local file storage.
//!
//! - [`machine`]: Pure deterministic upload-attempt and durable-delete state machines, verified
//!   exhaustively by a BFS state-space model checker.
//! - [`upload`]: Single-source-of-truth upload lifecycle keyed by immutable `attempt_id`.
//! - [`delete`]: Explicit "Delete from server", chat-deletion credential collection, and the
//!   single unified durable `AppState.pending_attachment_deletes` drainer.
//! - [`download`]: Chunked download, decryption, streaming support, download receipts, and chat
//!   file browser listing.

pub(super) mod delete;
pub(super) mod download;
pub(super) mod machine;
pub(super) mod upload;

pub(super) use download::{ChunkOutcome, FetchError, Fetching, Waiter, run_cancellable2};

use crate::content::AttachmentPointer;
use crate::util::js_error;
use crate::vault::PendingUpload;
use session::attachment::{self, CHUNK_SIZE, Upload};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use wasm_bindgen_futures::JsFuture;
use zeroize::Zeroizing;

#[cfg(all(test, not(target_arch = "wasm32")))]
type ChunkReadGate = std::rc::Rc<
    std::cell::RefCell<
        Option<(
            futures_channel::oneshot::Sender<()>,
            futures_channel::oneshot::Receiver<()>,
        )>,
    >,
>;

/// Local plaintext file source for an active upload or cached sender preview.
#[derive(Clone)]
pub(super) enum ChunkSource {
    File(web_sys::File),
    /// In-memory zeroizing source bytes (used for browser-generated voice recordings restored
    /// from encrypted Vault v4 upload-source records as well as native tests) (`Round 8e H2`).
    Bytes {
        name: String,
        mime: String,
        data: Arc<Zeroizing<Vec<u8>>>,
    },
    #[cfg(all(test, not(target_arch = "wasm32")))]
    GatedBytes {
        name: String,
        mime: String,
        data: Arc<Vec<u8>>,
        gate: ChunkReadGate,
    },
}

#[derive(Debug)]
pub(super) enum ReadAllError {
    TooLarge(String),
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    Unreadable,
}

impl ChunkSource {
    pub(super) fn from_zeroizing_bytes(
        name: impl Into<String>,
        mime: impl Into<String>,
        data: Zeroizing<Vec<u8>>,
    ) -> Self {
        Self::Bytes {
            name: name.into(),
            mime: mime.into(),
            data: Arc::new(data),
        }
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn from_bytes(
        name: impl Into<String>,
        mime: impl Into<String>,
        data: impl Into<Vec<u8>>,
    ) -> Self {
        Self::from_zeroizing_bytes(name, mime, Zeroizing::new(data.into()))
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    #[allow(dead_code)]
    pub(super) fn from_gated_bytes(
        name: impl Into<String>,
        mime: impl Into<String>,
        data: impl Into<Vec<u8>>,
    ) -> (
        Self,
        futures_channel::oneshot::Receiver<()>,
        futures_channel::oneshot::Sender<()>,
    ) {
        let (entered_tx, entered_rx) = futures_channel::oneshot::channel();
        let (release_tx, release_rx) = futures_channel::oneshot::channel();
        (
            Self::GatedBytes {
                name: name.into(),
                mime: mime.into(),
                data: Arc::new(data.into()),
                gate: std::rc::Rc::new(std::cell::RefCell::new(Some((entered_tx, release_rx)))),
            },
            entered_rx,
            release_tx,
        )
    }

    pub(super) fn name(&self) -> String {
        match self {
            Self::File(file) => file.name(),
            Self::Bytes { name, .. } => name.clone(),
            #[cfg(all(test, not(target_arch = "wasm32")))]
            Self::GatedBytes { name, .. } => name.clone(),
        }
    }

    pub(super) fn mime(&self) -> String {
        match self {
            Self::File(file) => file.type_(),
            Self::Bytes { mime, .. } => mime.clone(),
            #[cfg(all(test, not(target_arch = "wasm32")))]
            Self::GatedBytes { mime, .. } => mime.clone(),
        }
    }

    pub(super) fn size(&self) -> u64 {
        match self {
            Self::File(file) => file.size() as u64,
            Self::Bytes { data, .. } => data.len() as u64,
            #[cfg(all(test, not(target_arch = "wasm32")))]
            Self::GatedBytes { data, .. } => data.len() as u64,
        }
    }

    /// Exact handle identity comparison used when evicting a broken/mutated local handle so a
    /// newly selected replacement handle is never evicted.
    pub(super) fn is_same_handle(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::File(a), Self::File(b)) => js_sys::Object::is(a.as_ref(), b.as_ref()),
            (Self::Bytes { data: a, .. }, Self::Bytes { data: b, .. }) => Arc::ptr_eq(a, b),
            #[cfg(all(test, not(target_arch = "wasm32")))]
            (
                Self::GatedBytes {
                    data: a, gate: ga, ..
                },
                Self::GatedBytes {
                    data: b, gate: gb, ..
                },
            ) => Arc::ptr_eq(a, b) && std::rc::Rc::ptr_eq(ga, gb),
            _ => false,
        }
    }

    pub(super) async fn read_all(&self) -> Result<Zeroizing<Vec<u8>>, ReadAllError> {
        match self {
            Self::File(file) => {
                let safe_name = crate::util::sanitize_filename(&file.name());
                let buffer = await_array_buffer_with_cancel_wipe(file.array_buffer())
                    .await
                    .map_err(|_| ReadAllError::Unreadable)?;
                let arr = js_sys::Uint8Array::new(&buffer);
                let len = usize::try_from(arr.length()).map_err(|_| {
                    arr.fill(0, 0, arr.length());
                    ReadAllError::TooLarge(format!("{safe_name} is too large for this device"))
                })?;
                let mut bytes = Zeroizing::new(Vec::new());
                if bytes.try_reserve_exact(len).is_err() {
                    arr.fill(0, 0, arr.length());
                    return Err(ReadAllError::TooLarge(format!(
                        "{safe_name} is too large for this device"
                    )));
                }
                bytes.resize(len, 0);
                arr.copy_to(&mut bytes);
                arr.fill(0, 0, arr.length());
                Ok(bytes)
            }
            Self::Bytes { name, data, .. } => {
                let safe_name = crate::util::sanitize_filename(name);
                let mut bytes = Zeroizing::new(Vec::new());
                bytes.try_reserve_exact(data.len()).map_err(|_| {
                    ReadAllError::TooLarge(format!("{safe_name} is too large for this device"))
                })?;
                bytes.extend_from_slice(data.as_slice());
                Ok(bytes)
            }
            #[cfg(all(test, not(target_arch = "wasm32")))]
            Self::GatedBytes {
                name, data, gate, ..
            } => {
                let safe_name = crate::util::sanitize_filename(name);
                let pending = gate.borrow_mut().take();
                if let Some((entered_tx, release_rx)) = pending {
                    let _ = entered_tx.send(());
                    let _ = release_rx.await;
                }
                let mut bytes = Zeroizing::new(Vec::new());
                bytes.try_reserve_exact(data.len()).map_err(|_| {
                    ReadAllError::TooLarge(format!("{safe_name} is too large for this device"))
                })?;
                bytes.extend_from_slice(data);
                Ok(bytes)
            }
        }
    }
}

/// Verified prefix state produced by [`ResumeVerifier::finish`], preserving the exact bytes of
/// `pending.uploaded..pending.encrypted` so re-encryption cannot suffer a file-mutation TOCTOU.
pub(super) struct VerifiedResume {
    pub(super) hasher: Sha256,
    pub(super) verified_chunks: HashMap<u32, Zeroizing<Vec<u8>>>,
    pub(super) digests: HashMap<u32, [u8; 32]>,
}

impl VerifiedResume {
    pub(super) fn fresh() -> Self {
        Self {
            hasher: Sha256::new(),
            verified_chunks: HashMap::new(),
            digests: HashMap::new(),
        }
    }
}

/// Pure, incrementally-fed verifier for resumed upload prefixes (`0..pending.encrypted`),
/// confirming both `prefix_hash` and `sealed_chunk_hash` while retaining the exact verified bytes
/// for `pending.uploaded..pending.encrypted`.
pub(super) struct ResumeVerifier {
    uploaded: u32,
    encrypted: u32,
    next_index: u32,
    size: u64,
    chunks: u32,
    expected_prefix_hash: Zeroizing<Vec<u8>>,
    expected_sealed_chunk_hash: Zeroizing<Vec<u8>>,
    name: String,
    hasher: Sha256,
    verified_chunks: HashMap<u32, Zeroizing<Vec<u8>>>,
    digests: HashMap<u32, [u8; 32]>,
}

impl Drop for VerifiedResume {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for digest in self.digests.values_mut() {
            digest.zeroize();
        }
    }
}

impl Drop for ResumeVerifier {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for digest in self.digests.values_mut() {
            digest.zeroize();
        }
    }
}

impl ResumeVerifier {
    pub(super) fn new(pending: &PendingUpload, file_size: u64) -> Result<Self, String> {
        let safe_name = crate::util::sanitize_filename(&pending.name);
        let other = || format!("that is not {safe_name}, or it changed");
        let corrupt = || format!("the upload of {safe_name} is corrupt");
        let chunks = pending.validate().map_err(|_| corrupt())?;
        if file_size != pending.size {
            return Err(other());
        }
        Ok(Self {
            uploaded: pending.uploaded,
            encrypted: pending.encrypted,
            next_index: 0,
            size: pending.size,
            chunks,
            expected_prefix_hash: Zeroizing::new(pending.prefix_hash.clone()),
            expected_sealed_chunk_hash: Zeroizing::new(pending.sealed_chunk_hash.clone()),
            name: safe_name,
            hasher: Sha256::new(),
            verified_chunks: HashMap::new(),
            digests: HashMap::new(),
        })
    }

    pub(super) fn push_chunk(&mut self, bytes: Zeroizing<Vec<u8>>) -> Result<(), String> {
        let other = || format!("that is not {}, or it changed", self.name);
        let index = self.next_index;
        if index >= self.encrypted {
            return Err(other());
        }
        let expected_len = expected_chunk_len(self.size, index, self.chunks).ok_or_else(other)?;
        if bytes.len() != expected_len {
            return Err(other());
        }
        self.hasher.update(&bytes);
        if index >= self.uploaded {
            let digest: [u8; 32] = Sha256::digest(&bytes).into();
            if index == self.uploaded
                && !self.expected_sealed_chunk_hash.is_empty()
                && digest.as_slice() != self.expected_sealed_chunk_hash.as_slice()
            {
                return Err(other());
            }
            self.digests.insert(index, digest);
            self.verified_chunks.insert(index, bytes);
        }
        self.next_index += 1;
        Ok(())
    }

    pub(super) fn finish(mut self) -> Result<VerifiedResume, String> {
        let other = || format!("that is not {}, or it changed", self.name);
        if self.next_index != self.encrypted {
            return Err(other());
        }
        if self.hasher.clone().finalize().as_slice() != self.expected_prefix_hash.as_slice() {
            return Err(other());
        }
        Ok(VerifiedResume {
            hasher: self.hasher.clone(),
            verified_chunks: std::mem::take(&mut self.verified_chunks),
            digests: std::mem::take(&mut self.digests),
        })
    }
}

/// Expected plaintext byte length of chunk `index` for an attachment of `total_size` bytes split
/// into `chunks` chunks (`CHUNK_SIZE` for every non-last chunk, remainder for the last).
pub(super) fn expected_chunk_len(total_size: u64, index: u32, chunks: u32) -> Option<usize> {
    if chunks == 0 || index >= chunks {
        return None;
    }
    if index + 1 < chunks {
        let end = u64::from(index + 1).checked_mul(CHUNK_SIZE as u64)?;
        (end <= total_size).then_some(CHUNK_SIZE)
    } else {
        let start = u64::from(index).checked_mul(CHUNK_SIZE as u64)?;
        let rem = total_size.checked_sub(start)?;
        (rem <= CHUNK_SIZE as u64)
            .then(|| usize::try_from(rem).ok())
            .flatten()
    }
}

/// Copy `bytes` directly into a `Zeroizing<[u8; N]>` without creating an unzeroized stack array.
pub(super) fn copy_zeroizing_array<const N: usize>(bytes: &[u8]) -> Option<Zeroizing<[u8; N]>> {
    if bytes.len() != N {
        return None;
    }
    let mut out = Zeroizing::new([0u8; N]);
    out.copy_from_slice(bytes);
    Some(out)
}

/// Chunk `index` of `file`, of `size` bytes, as the attachment cuts it, wrapped immediately in
/// `Zeroizing` so cancellation or validation errors never drop unwiped plaintext.
pub(super) async fn read_chunk(
    file: &ChunkSource,
    index: u32,
    size: u64,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let start = u64::from(index) * CHUNK_SIZE as u64;
    let end = (start + CHUNK_SIZE as u64).min(size);
    match file {
        ChunkSource::File(file) => read_file_slice(file, start, end).await,
        ChunkSource::Bytes { name, data, .. } => {
            let safe_name = crate::util::sanitize_filename(name);
            let start = usize::try_from(start)
                .map_err(|_| format!("cannot read {safe_name}: offset overflow"))?;
            let end = usize::try_from(end)
                .map_err(|_| format!("cannot read {safe_name}: offset overflow"))?;
            data.as_slice()
                .get(start..end)
                .map(|slice| Zeroizing::new(slice.to_vec()))
                .ok_or_else(|| format!("cannot read {safe_name}: slice out of bounds"))
        }
        #[cfg(all(test, not(target_arch = "wasm32")))]
        ChunkSource::GatedBytes {
            name, data, gate, ..
        } => {
            let safe_name = crate::util::sanitize_filename(name);
            let pending = gate.borrow_mut().take();
            if let Some((entered_tx, release_rx)) = pending {
                let _ = entered_tx.send(());
                let _ = release_rx.await;
            }
            let start = usize::try_from(start)
                .map_err(|_| format!("cannot read {safe_name}: offset overflow"))?;
            let end = usize::try_from(end)
                .map_err(|_| format!("cannot read {safe_name}: offset overflow"))?;
            data.get(start..end)
                .map(|slice| Zeroizing::new(slice.to_vec()))
                .ok_or_else(|| format!("cannot read {safe_name}: slice out of bounds"))
        }
    }
}

/// Verify `file` against `pending`'s durable prefix & sealed-chunk hashes outside `Engine::inner`.
pub(super) async fn verify_resume_source(
    pending: &PendingUpload,
    file: &ChunkSource,
    aborted: &dyn Fn() -> bool,
) -> Result<Option<VerifiedResume>, String> {
    let safe_name = crate::util::sanitize_filename(&pending.name);
    if pending.validate().is_err() {
        return Err(format!("the upload of {safe_name} is corrupt"));
    }
    if pending.encrypted == 0 {
        if file.size() != pending.size {
            return Err(format!("that is not {safe_name}, or it changed"));
        }
        return Ok(Some(VerifiedResume::fresh()));
    }
    let mut verifier = ResumeVerifier::new(pending, file.size())?;
    for idx in 0..pending.encrypted {
        if aborted() {
            return Ok(None);
        }
        let bytes = read_chunk(file, idx, pending.size).await?;
        if aborted() {
            return Ok(None);
        }
        verifier.push_chunk(bytes)?;
    }
    verifier.finish().map(Some)
}

/// Whether `pointer` went up to the server, rather than waiting for sign-in.
pub(super) fn uploaded(pointer: &AttachmentPointer) -> bool {
    pointer.id.len() == 16 && pointer.key.len() == 32
}

/// Whether `pointer` expired by `now`, the server's time, as far as its message tells.
pub(super) fn expired(pointer: &AttachmentPointer, now: u64) -> bool {
    pointer.expires != 0 && pointer.expires <= now
}

/// Whether a server expiry timestamp (`0` = no expiry) has elapsed by `now`.
pub(super) fn expires_elapsed(expires: u64, now: u64) -> bool {
    expires != 0 && expires <= now
}

/// Construct a [`session::attachment::Upload`] from `pending` bound to verified chunk digests.
pub(super) fn upload_of_with_digests(
    pending: &PendingUpload,
    digests: HashMap<u32, [u8; 32]>,
) -> Result<Upload, String> {
    let safe_name = crate::util::sanitize_filename(&pending.name);
    let corrupt = || format!("the upload of {safe_name} is corrupt");
    let chunks = pending.validate().map_err(|_| corrupt())?;
    let relay_id: [u8; 16] = pending
        .relay_id
        .as_slice()
        .try_into()
        .map_err(|_| corrupt())?;
    let token = copy_zeroizing_array::<16>(&pending.token).ok_or_else(corrupt)?;
    let key =
        copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(&pending.key).ok_or_else(corrupt)?;
    let sealed_chunks = pending.encrypted.max(pending.uploaded);
    Ok(Upload::resume_with_digests(
        relay_id,
        token,
        key,
        chunks,
        sealed_chunks,
        digests,
    ))
}

/// Await a browser `Blob.arrayBuffer()` promise while guaranteeing that if the Rust future is
/// dropped early (e.g. cooperative cancellation), any plaintext `ArrayBuffer` the promise
/// eventually resolves to is still zero-filled immediately before being discarded (`P3-4`).
async fn await_array_buffer_with_cancel_wipe(
    promise: js_sys::Promise,
) -> Result<wasm_bindgen::JsValue, wasm_bindgen::JsValue> {
    #[cfg(target_arch = "wasm32")]
    {
        use wasm_bindgen::JsCast;

        let (tx, rx) = futures_channel::oneshot::channel::<
            Result<wasm_bindgen::JsValue, wasm_bindgen::JsValue>,
        >();
        wasm_bindgen_futures::spawn_local(async move {
            let res = JsFuture::from(promise).await;
            if let Err(Ok(value)) = tx.send(res)
                && value.is_instance_of::<js_sys::ArrayBuffer>()
            {
                let arr = js_sys::Uint8Array::new(&value);
                arr.fill(0, 0, arr.length());
            }
        });
        rx.await
            .unwrap_or_else(|_| Err(wasm_bindgen::JsValue::from_str("file read cancelled")))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        JsFuture::from(promise).await
    }
}

/// Read `file[start..end]` into `Zeroizing<Vec<u8>>` and immediately wipe the JS `ArrayBuffer`.
async fn read_file_slice(
    file: &web_sys::File,
    start: u64,
    end: u64,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let safe_name = crate::util::sanitize_filename(&file.name());
    let failed = |e| format!("cannot read {safe_name}: {}", js_error(e));
    let part = file
        .slice_with_f64_and_f64(start as f64, end as f64)
        .map_err(failed)?;
    let buffer = await_array_buffer_with_cancel_wipe(part.array_buffer())
        .await
        .map_err(failed)?;
    let arr = js_sys::Uint8Array::new(&buffer);
    let bytes = Zeroizing::new(arr.to_vec());
    arr.fill(0, 0, arr.length());
    Ok(bytes)
}
