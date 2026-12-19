//! The vault: everything the client keeps, in IndexedDB (schema v4), encrypted with
//! XChaCha20-Poly1305 under HKDF-SHA256 subkeys derived from a random 32-byte `root_key` wrapped
//! by the passphrase-derived Argon2id KEK.
//!
//! The database `e2ee-chat` (IndexedDB version 4) has one object store of records:
//! - `vault`: the [`VaultHeader`] (v4), in the clear: Argon2id parameters & salt, schema version
//!   (`4`), monotonic CAS `revision`, static 16-byte `vault_id`, and 72-byte `wrapped_root_key`.
//! - `state`: the [`AppState`], encrypted under `state_key` with AAD
//!   `b"state/v4\0" || encoded(VaultHeader)`, holding `sealed_identity_root`, identity/certs/prekeys, contacts,
//!   upload checkpoints (with commit revisions), structured outbox revisions, compact `peer_storage`
//!   indices, pending write-token revokes, random non-zero `record_epoch`, and the SHA-256 digest
//!   of the deferred sidecar.
//! - All other IndexedDB keys are flat 64-hex opaque `HMAC-SHA256(idb_mac_key, len_prefixed(domain, parts...))`
//!   tags with zero cleartext prefixes, peer keys, or counters leaked in IDB metadata:
//!   - `("deferred",)` — [`DeferredRecord`] (deferred initials, carried timestamps, and buffered
//!     `DeferredEnvelope`s), encrypted under `record_key` with AAD `b"deferred/v4\0" || epoch_be`
//!     and bound via SHA-256 digest in `STATE`.
//!   - `("history", peer, index_be)` — [`HistoryEntry`] under `record_key` with static AAD.
//!   - `("file", peer, index_be)` — [`FileRecord`] under `record_key` with static AAD.
//!   - `("outbox", peer, index_be)` — [`OutgoingRecord`] under `record_key` with revision-bound AAD.
//!   - `("upload", peer, id)` — [`PendingUpload`] under `record_key` with revision-bound AAD.
//!   - `("chunk", peer, id, index_be)` — server-side encrypted attachment chunk tracked via bitmap
//!     in `AppState.peer_storage`.
//!
//! Every `ReadWrite` transaction enforces monotonic `revision` compare-and-swap (CAS) against the
//! persisted `VaultHeader` inside the transaction and updates the external `localStorage` rollback
//! anchor (`e2ee-chat.vault.anchor.v4`, format `v4:{max_revision}:{vault_id_hex}`).

use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, HashMap, HashSet},
    fmt,
    rc::Rc,
};

use bytes::Bytes;
use chacha20poly1305::{
    AeadCore, KeyInit, XChaCha20Poly1305,
    aead::{Aead, Payload, array::typenum::Unsigned},
};
use futures_channel::oneshot;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use idb::{Database, Factory, ObjectStoreParams, TransactionMode};
use js_sys::{ArrayBuffer, Uint8Array};
use pq_identity::{AccountId, ROOT_SECRET_KEY_LENGTH, RootPublicKey, SecretBytes};
use prost::Message;
use session::{Sealed, protocol::mailbox_v3::PushV3Request};
use sha2::{Digest, Sha256, Sha512};
use wasm_bindgen::{JsCast, JsValue, closure::Closure};
use web_sys::{
    DomException, Event, IdbDatabase, IdbOpenDbRequest, IdbRequest, IdbRequestReadyState,
    IdbTransaction, IdbVersionChangeEvent,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    content::{Content, Events, Kind},
    kdf_worker::{KdfCancelToken, KdfError, derive_kek_async},
    preview::{self, Sort},
    state::{CallLogOutcome, Delivery, LastMessage, LastMessageKind},
    util::{hex, js_error},
};

type HmacSha256 = Hmac<Sha256>;

const DATABASE: &str = "e2ee-chat";
/// IndexedDB schema version 4 fence (Pure-PQC v3).
const DATABASE_VERSION: u32 = 4;
const STORE: &str = "records";
const HEADER: &str = "vault";
const STATE: &str = "state";
/// `localStorage` key storing the monotonic v4 rollback anchor (`v4:{max_revision}:{vault_id_hex}`).
const ROLLBACK_ANCHOR_KEY: &str = "e2ee-chat.vault.anchor.v4";

/// Vault v4 schema version (Pure-PQC v3: XChaCha20-Poly1305, KEK-wrapped root key, HKDF subkeys, opaque HMAC keys).
pub const VAULT_VERSION_V4: u32 = 4;

const VAULT_ID_LEN: usize = 16;
const NONCE_LEN: usize = <XChaCha20Poly1305 as AeadCore>::NonceSize::USIZE;
const TAG_LEN: usize = <XChaCha20Poly1305 as AeadCore>::TagSize::USIZE;
/// 24B nonce || 32B root key ciphertext || 16B Poly1305 tag.
const WRAPPED_ROOT_KEY_LEN: usize = NONCE_LEN + 32 + TAG_LEN;

/// Domain prefix for the static KEK root-key wrap AAD (deliberately omits `revision`).
const ROOT_KEY_WRAP_AAD_PREFIX: &[u8] = b"root-key/v4\0";
/// Prefix for v4 `STATE` associated data: `b"state/v4\0" || header_bytes`.
const STATE_V4_AAD_PREFIX: &[u8] = b"state/v4\0";
/// Prefix for `history` per-record AAD.
const HISTORY_V4_AAD_PREFIX: &[u8] = b"history/v4\0";
/// Prefix for `file` per-record AAD.
const FILE_V4_AAD_PREFIX: &[u8] = b"file/v4\0";
/// Prefix for `outbox` per-record AAD.
const OUTBOX_V4_AAD_PREFIX: &[u8] = b"outbox/v4\0";
/// Prefix for `upload` per-record AAD.
const UPLOAD_V4_AAD_PREFIX: &[u8] = b"upload/v4\0";
/// Prefix for `upload-source` (persisted browser-generated voice recording) per-record AAD.
const UPLOAD_SOURCE_V4_AAD_PREFIX: &[u8] = b"upload-source/v4\0";
/// Prefix for `deferred` per-record AAD and SHA-256 digest.
const DEFERRED_V4_PREFIX: &[u8] = b"deferred/v4\0";
/// Prefix for authenticated SHA-256 digest binding outbox/awaiting entries to history/file content.
const CONTENT_KIND_DIGEST_PREFIX: &[u8] = b"outbox-content/v4\0";

/// HKDF-SHA256 info strings for the three Vault v4 subkeys.
const HKDF_INFO_STATE: &[u8] = b"ratchetx2/vault/v4/state";
const HKDF_INFO_RECORD: &[u8] = b"ratchetx2/vault/v4/record";
const HKDF_INFO_IDB_KEY: &[u8] = b"ratchetx2/vault/v4/idb-key";

/// Maximum chunk bitmap byte length accepted (supports >500k chunks; `MAX_FILE_SIZE` is ~1024 chunks).
const MAX_CHUNK_BITMAP_BYTES: usize = 65_536;
/// Symmetric read/write upper bound on a raw `VaultHeader` record in IndexedDB (64 KiB).
const MAX_HEADER_RECORD_BYTES: usize = 64 * 1024;
/// Symmetric read/write upper bound on an encrypted `AppState` or `DeferredRecord` in IndexedDB
/// (256 MiB — comfortably accommodates up to 4,096 cached SLH-DSA-SHA2-256f peer certificates).
const MAX_STATE_RECORD_BYTES: usize = 256 * 1024 * 1024;
/// Symmetric read/write upper bound on any individual encrypted record/file/chunk in IndexedDB
/// (256 MiB — comfortably accommodates maximum inline files and chunks plus AEAD framing).
const MAX_RECORD_BYTES: usize = 256 * 1024 * 1024;

/// Verify that sealing a protobuf message of `encoded_len` bytes stays within `max_bytes`
/// (including the 24-byte nonce and 16-byte Poly1305 tag) before allocating or writing.
fn check_sealed_size(encoded_len: usize, max_bytes: usize, label: &str) -> Result<()> {
    let total = encoded_len
        .checked_add(NONCE_LEN + TAG_LEN)
        .ok_or_else(|| Error::Storage(format!("{label} size overflow")))?;
    if total > max_bytes {
        return Err(Error::Storage(format!(
            "{label} size {total} exceeds maximum supported vault record bound {max_bytes}"
        )));
    }
    Ok(())
}

/// Allowed Argon2id parameter bounds (enforced on untrusted headers BEFORE key derivation).
pub const ARGON2_MEMORY_MIN: u32 = 16 * 1024;
pub const ARGON2_MEMORY_MAX: u32 = 256 * 1024;
/// Default Argon2id memory for new vaults: 64 MiB.
pub const ARGON2_DEFAULT_MEMORY: u32 = 64 * 1024;
pub const ARGON2_ITERATIONS_MIN: u32 = 1;
pub const ARGON2_ITERATIONS_MAX: u32 = 10;
pub const ARGON2_DEFAULT_ITERATIONS: u32 = 2;
pub const ARGON2_PARALLELISM_MIN: u32 = 1;
pub const ARGON2_PARALLELISM_MAX: u32 = 4;
pub const ARGON2_DEFAULT_PARALLELISM: u32 = 1;
pub const ARGON2_SALT_MIN: usize = 16;
pub const ARGON2_SALT_MAX: usize = 64;

/// Per-contact security alert state stored in [`ContactState::security_alert`].
pub const SECURITY_ALERT_NONE: u32 = 0;
pub const SECURITY_ALERT_DOWNGRADE: u32 = 1;
pub const SECURITY_ALERT_MANIFEST_EXPIRED: u32 = 2;
pub const SECURITY_ALERT_CERT_REVOKED: u32 = 3;
pub const SECURITY_ALERT_CERT_EQUIVOCATION: u32 = 4;

/// Initial-greeting delivery state stored in [`ContactState::greeting_delivery`].
pub const GREETING_DELIVERY_UNSENT: u32 = 1;
pub const GREETING_DELIVERY_UNCERTAIN: u32 = 2;
pub const GREETING_DELIVERY_CONFIRMED: u32 = 3;

/// Explicit upload lifecycle phase stored in [`PendingUpload::phase`] and [`UploadCheckpoint::phase`].
/// Waiting for server sign-in before `StartUpload` allocates a relay blob.
pub const UPLOAD_PHASE_WAITING: u32 = 1;
/// Started on the server AND durably announced in chat history/outbox in one atomic transaction.
pub const UPLOAD_PHASE_UPLOADING: u32 = 2;

/// Three HKDF-SHA256 subkeys derived from `(vault_id, root_key)` (96 bytes in RAM, zeroized on drop).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct VaultKeys {
    pub state_key: [u8; 32],
    pub record_key: [u8; 32],
    pub idb_mac_key: [u8; 32],
}

impl VaultKeys {
    /// Derive `(state_key, record_key, idb_mac_key)` via HKDF-SHA256 salted by static `vault_id`.
    pub fn derive(vault_id: &[u8], root_key: &[u8; 32]) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(vault_id), root_key.as_slice());
        let mut state_key = [0u8; 32];
        let mut record_key = [0u8; 32];
        let mut idb_mac_key = [0u8; 32];
        hk.expand(HKDF_INFO_STATE, &mut state_key)
            .expect("32 bytes is a valid HKDF-SHA256 output length");
        hk.expand(HKDF_INFO_RECORD, &mut record_key)
            .expect("32 bytes is a valid HKDF-SHA256 output length");
        hk.expand(HKDF_INFO_IDB_KEY, &mut idb_mac_key)
            .expect("32 bytes is a valid HKDF-SHA256 output length");
        Self {
            state_key,
            record_key,
            idb_mac_key,
        }
    }
}

/// Short-lived HKDF-SHA512 subkey used only while creating or opening the vault.
struct IdentityWrapKey(Zeroizing<[u8; 32]>);

impl IdentityWrapKey {
    fn derive(vault_id: &[u8], encryption_root: &[u8; 32]) -> Self {
        let mut key = Zeroizing::new([0; 32]);
        Hkdf::<Sha512>::new(Some(vault_id), encryption_root)
            .expand(b"ratchetx2/vault/v4/identity-root", key.as_mut_slice())
            .expect("32-byte HKDF output");
        Self(key)
    }

    fn aad(vault_id: &[u8], pk: &RootPublicKey) -> Vec<u8> {
        [b"identity-root/v4\0".as_slice(), vault_id, pk.as_bytes()].concat()
    }

    fn seal(&self, vault_id: &[u8], pk: &RootPublicKey, bytes: &[u8]) -> Result<Vec<u8>> {
        if bytes.len() != ROOT_SECRET_KEY_LENGTH {
            return Err(Error::Corrupt("invalid identity signing key length".into()));
        }
        try_seal_bytes(&self.0, &Self::aad(vault_id, pk), bytes)
    }

    fn open(
        &self,
        vault_id: &[u8],
        pk: &RootPublicKey,
        sealed: &[u8],
    ) -> Result<SecretBytes<ROOT_SECRET_KEY_LENGTH>> {
        if sealed.len() != NONCE_LEN + ROOT_SECRET_KEY_LENGTH + TAG_LEN {
            return Err(Error::Corrupt(
                "invalid sealed identity signing key length".into(),
            ));
        }
        let plain = open_bytes(&self.0, &Self::aad(vault_id, pk), sealed)
            .ok_or_else(|| Error::Corrupt("identity signing key failed authentication".into()))?;
        let mut bytes = Zeroizing::new([0; ROOT_SECRET_KEY_LENGTH]);
        bytes.copy_from_slice(&plain);
        Ok(SecretBytes::new(bytes))
    }
}

/// Compute a flat 64-hex opaque IndexedDB key via length-prefixed `HMAC-SHA256(idb_mac_key, ...)`.
pub fn opaque_idb_key(idb_mac_key: &[u8; 32], domain: &[u8], parts: &[&[u8]]) -> String {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(idb_mac_key)
        .expect("HMAC-SHA256 accepts any 32-byte key");
    mac.update(&(domain.len() as u32).to_be_bytes());
    mac.update(domain);
    for part in parts {
        mac.update(&(part.len() as u32).to_be_bytes());
        mac.update(part);
    }
    hex(&mac.finalize().into_bytes())
}

pub fn opaque_deferred_key(idb_mac_key: &[u8; 32]) -> String {
    opaque_idb_key(idb_mac_key, b"deferred", &[])
}

pub fn opaque_history_key(idb_mac_key: &[u8; 32], peer: &AccountId, index: u64) -> String {
    opaque_idb_key(
        idb_mac_key,
        b"history",
        &[peer.as_bytes(), &index.to_be_bytes()],
    )
}

pub fn opaque_file_key(idb_mac_key: &[u8; 32], peer: &AccountId, index: u64) -> String {
    opaque_idb_key(
        idb_mac_key,
        b"file",
        &[peer.as_bytes(), &index.to_be_bytes()],
    )
}

pub fn opaque_outbox_key(idb_mac_key: &[u8; 32], peer: &AccountId, index: u64) -> String {
    opaque_idb_key(
        idb_mac_key,
        b"outbox",
        &[peer.as_bytes(), &index.to_be_bytes()],
    )
}

pub fn opaque_upload_key(idb_mac_key: &[u8; 32], peer: &AccountId, id: &[u8]) -> String {
    opaque_idb_key(idb_mac_key, b"upload", &[peer.as_bytes(), id])
}

/// Opaque IndexedDB key for a persisted encrypted upload source blob (browser-generated voice
/// recording), disjoint from `opaque_upload_key` (`Round 8e H2`).
pub fn opaque_upload_source_key(idb_mac_key: &[u8; 32], peer: &AccountId, id: &[u8]) -> String {
    opaque_idb_key(idb_mac_key, b"upload-source", &[peer.as_bytes(), id])
}

pub fn opaque_chunk_key(idb_mac_key: &[u8; 32], peer: &AccountId, id: &[u8], index: u32) -> String {
    opaque_idb_key(
        idb_mac_key,
        b"chunk",
        &[peer.as_bytes(), id, &index.to_be_bytes()],
    )
}

/// Static KEK wrap AAD for `VaultHeader.wrapped_root_key` (deliberately omits `revision` so
/// normal CAS revision increments never require re-wrapping the root key or retaining the KEK).
pub fn root_key_wrap_aad(header: &VaultHeader) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        ROOT_KEY_WRAP_AAD_PREFIX.len() + header.vault_id.len() + 20 + header.salt.len(),
    );
    aad.extend_from_slice(ROOT_KEY_WRAP_AAD_PREFIX);
    aad.extend_from_slice(&header.vault_id);
    aad.extend_from_slice(&header.version.to_be_bytes());
    aad.extend_from_slice(&header.memory.to_be_bytes());
    aad.extend_from_slice(&header.iterations.to_be_bytes());
    aad.extend_from_slice(&header.parallelism.to_be_bytes());
    aad.extend_from_slice(&(header.salt.len() as u32).to_be_bytes());
    aad.extend_from_slice(&header.salt);
    aad
}

/// Build the v4 `STATE` associated data binding `header_bytes`: `b"state/v4\0" || header_bytes`.
pub fn state_v4_aad(header_bytes: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(STATE_V4_AAD_PREFIX.len() + header_bytes.len());
    aad.extend_from_slice(STATE_V4_AAD_PREFIX);
    aad.extend_from_slice(header_bytes);
    aad
}

/// Static per-record AAD for `history` records:
/// `b"history/v4\0" || peer || index_be || epoch_be || conversation_gen_be`.
pub fn history_aad(peer: &AccountId, index: u64, epoch: u64, conversation_gen: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(HISTORY_V4_AAD_PREFIX.len() + 32 + 24);
    aad.extend_from_slice(HISTORY_V4_AAD_PREFIX);
    aad.extend_from_slice(peer.as_bytes());
    aad.extend_from_slice(&index.to_be_bytes());
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(&conversation_gen.to_be_bytes());
    aad
}

/// Static per-record AAD for `file` records:
/// `b"file/v4\0" || peer || index_be || epoch_be || conversation_gen_be`.
pub fn file_aad(peer: &AccountId, index: u64, epoch: u64, conversation_gen: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(FILE_V4_AAD_PREFIX.len() + 32 + 24);
    aad.extend_from_slice(FILE_V4_AAD_PREFIX);
    aad.extend_from_slice(peer.as_bytes());
    aad.extend_from_slice(&index.to_be_bytes());
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(&conversation_gen.to_be_bytes());
    aad
}

/// SHA-256 digest binding an [`Outgoing`] or [`Awaiting`] entry inside authenticated `STATE`
/// to the exact serialized [`Kind`] bytes stored in its `history`/`file` records.
pub fn content_kind_digest(bytes: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(CONTENT_KIND_DIGEST_PREFIX);
    hasher.update(bytes);
    hasher.finalize().to_vec()
}

/// Wipe sensitive plaintext/key buffers inside a [`crate::content::Kind`] in place (`R46-P3-5`).
pub fn wipe_kind(kind: &mut crate::content::Kind) {
    match kind {
        crate::content::Kind::Text(text) => text.zeroize(),
        crate::content::Kind::File(file) => {
            file.data.zeroize();
            file.name.zeroize();
        }
        crate::content::Kind::Image(image) => image.zeroize(),
        crate::content::Kind::Attachment(pointer) => {
            pointer.key.zeroize();
            pointer.name.zeroize();
            pointer.waveform.zeroize();
            pointer.duration_ms = 0;
            pointer.voice_note = false;
        }
        crate::content::Kind::Contact(contact) => {
            contact.key.zeroize();
            contact.name.zeroize();
        }
        crate::content::Kind::Hello(hello) => {
            hello.name.zeroize();
        }
        crate::content::Kind::Deleted(_) => {}
    }
}

/// Drop guard that wipes an owned [`crate::content::Kind`] plaintext payload when dropped
/// (`R46-P3-5`, `R47-P3-2`).
pub struct ZeroizingKind(Option<crate::content::Kind>);

impl ZeroizingKind {
    pub fn new(kind: crate::content::Kind) -> Self {
        Self(Some(kind))
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        crate::content::Kind::from_bytes(bytes).map(Self::new)
    }

    pub fn as_ref(&self) -> Option<&crate::content::Kind> {
        self.0.as_ref()
    }

    pub fn as_mut(&mut self) -> Option<&mut crate::content::Kind> {
        self.0.as_mut()
    }

    pub fn take(&mut self) -> Option<crate::content::Kind> {
        self.0.take()
    }
}

impl Drop for ZeroizingKind {
    fn drop(&mut self) {
        if let Some(kind) = self.0.as_mut() {
            wipe_kind(kind);
        }
    }
}

/// Drop guard that wipes an owned [`HistoryEntry`] plaintext/key payload when dropped (`R48-P3-3`).
pub struct ZeroizingHistoryEntry(Option<HistoryEntry>);

impl ZeroizingHistoryEntry {
    pub fn new(entry: HistoryEntry) -> Self {
        Self(Some(entry))
    }

    /// Decode a [`HistoryEntry`] into an already-guarded [`ZeroizingHistoryEntry`] via
    /// [`prost::Message::merge`] so partially decoded plaintext/key fields are wiped on decode
    /// errors (`R50-P3-1`).
    pub fn decode(bytes: &[u8]) -> std::result::Result<Self, prost::DecodeError> {
        let mut guard = Self(Some(HistoryEntry::default()));
        if let Some(entry) = guard.0.as_mut() {
            entry.merge(bytes)?;
        }
        Ok(guard)
    }

    pub fn as_ref(&self) -> Option<&HistoryEntry> {
        self.0.as_ref()
    }

    pub fn as_mut(&mut self) -> Option<&mut HistoryEntry> {
        self.0.as_mut()
    }

    pub fn take(&mut self) -> Option<HistoryEntry> {
        self.0.take()
    }
}

impl Drop for ZeroizingHistoryEntry {
    fn drop(&mut self) {
        if let Some(entry) = self.0.as_mut() {
            entry.zeroize_secrets();
        }
    }
}

/// RAII collection of `(peer, index, HistoryEntry)` records that wipes every entry's plaintext
/// and attachment key buffers on drop, including on save failures and early returns (`Round 8e L3`).
#[derive(Default)]
pub struct ZeroizingHistoryRecords(pub Vec<(AccountId, u64, HistoryEntry)>);

impl ZeroizingHistoryRecords {
    pub fn new() -> Self {
        Self(Vec::new())
    }
}

impl std::ops::Deref for ZeroizingHistoryRecords {
    type Target = Vec<(AccountId, u64, HistoryEntry)>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for ZeroizingHistoryRecords {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<'a> IntoIterator for &'a ZeroizingHistoryRecords {
    type Item = &'a (AccountId, u64, HistoryEntry);
    type IntoIter = std::slice::Iter<'a, (AccountId, u64, HistoryEntry)>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl<'a> IntoIterator for &'a mut ZeroizingHistoryRecords {
    type Item = &'a mut (AccountId, u64, HistoryEntry);
    type IntoIter = std::slice::IterMut<'a, (AccountId, u64, HistoryEntry)>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter_mut()
    }
}

impl IntoIterator for ZeroizingHistoryRecords {
    type Item = (AccountId, u64, HistoryEntry);
    type IntoIter = std::vec::IntoIter<(AccountId, u64, HistoryEntry)>;

    fn into_iter(mut self) -> Self::IntoIter {
        std::mem::take(&mut self.0).into_iter()
    }
}

impl Drop for ZeroizingHistoryRecords {
    fn drop(&mut self) {
        for (_, _, entry) in &mut self.0 {
            entry.zeroize_secrets();
        }
    }
}

/// RAII per-peer history batch map that wipes every remaining [`HistoryEntry`] on drop
/// (`Round 8e L3`).
#[derive(Default)]
pub struct ZeroizingHistoryMap(pub BTreeMap<AccountId, Vec<(u64, HistoryEntry)>>);

impl ZeroizingHistoryMap {
    pub fn new() -> Self {
        Self(BTreeMap::new())
    }
}

impl std::ops::Deref for ZeroizingHistoryMap {
    type Target = BTreeMap<AccountId, Vec<(u64, HistoryEntry)>>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for ZeroizingHistoryMap {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for ZeroizingHistoryMap {
    fn drop(&mut self) {
        for entries in self.0.values_mut() {
            for (_, entry) in entries {
                entry.zeroize_secrets();
            }
        }
    }
}

/// RAII per-index modified history map that wipes every remaining [`HistoryEntry`] on drop
/// (`Round 8e L3`).
#[derive(Default)]
pub struct ZeroizingHistoryBTree(pub BTreeMap<u64, HistoryEntry>);

impl ZeroizingHistoryBTree {
    pub fn new() -> Self {
        Self(BTreeMap::new())
    }

    pub fn into_vec(mut self) -> Vec<(u64, HistoryEntry)> {
        std::mem::take(&mut self.0).into_iter().collect()
    }
}

impl std::ops::Deref for ZeroizingHistoryBTree {
    type Target = BTreeMap<u64, HistoryEntry>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for ZeroizingHistoryBTree {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for ZeroizingHistoryBTree {
    fn drop(&mut self) {
        for entry in self.0.values_mut() {
            entry.zeroize_secrets();
        }
    }
}

/// Serialize `kind` into a `Zeroizing<Vec<u8>>` temporary and compute its [`content_kind_digest`]
/// so attachment pointer keys and plaintext are wiped immediately on drop (`R45-P3-3`).
pub fn content_kind_digest_of(kind: &crate::content::Kind) -> Vec<u8> {
    let bytes = Zeroizing::new(kind.to_bytes());
    content_kind_digest(&bytes)
}

/// Revision-bound AAD for `outbox` records: `b"outbox/v4\0" || peer || index_be || epoch_be || rev_be`.
pub fn outbox_aad(peer: &AccountId, index: u64, epoch: u64, revision: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(OUTBOX_V4_AAD_PREFIX.len() + 32 + 24);
    aad.extend_from_slice(OUTBOX_V4_AAD_PREFIX);
    aad.extend_from_slice(peer.as_bytes());
    aad.extend_from_slice(&index.to_be_bytes());
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(&revision.to_be_bytes());
    aad
}

/// Revision-bound AAD for `upload` records: `b"upload/v4\0" || peer || id || epoch_be || rev_be`.
pub fn upload_aad(peer: &AccountId, id: &[u8], epoch: u64, revision: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(UPLOAD_V4_AAD_PREFIX.len() + 32 + id.len() + 16);
    aad.extend_from_slice(UPLOAD_V4_AAD_PREFIX);
    aad.extend_from_slice(peer.as_bytes());
    aad.extend_from_slice(id);
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(&revision.to_be_bytes());
    aad
}

/// Conversation-generation-bound AAD for persisted voice upload source records:
/// `b"upload-source/v4\0" || peer || id || epoch_be || conv_gen_be` (`Round 8e H2`).
pub fn upload_source_aad(
    peer: &AccountId,
    id: &[u8],
    epoch: u64,
    conversation_gen: u64,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(UPLOAD_SOURCE_V4_AAD_PREFIX.len() + 32 + id.len() + 16);
    aad.extend_from_slice(UPLOAD_SOURCE_V4_AAD_PREFIX);
    aad.extend_from_slice(peer.as_bytes());
    aad.extend_from_slice(id);
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(&conversation_gen.to_be_bytes());
    aad
}

/// Per-record AAD for the `deferred` sidecar: `b"deferred/v4\0" || epoch_be`.
pub fn deferred_aad(epoch: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(DEFERRED_V4_PREFIX.len() + 8);
    aad.extend_from_slice(DEFERRED_V4_PREFIX);
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad
}

/// SHA-256 digest of a [`DeferredRecord`] bound into `AppState`.
pub fn deferred_record_digest(record: &DeferredRecord) -> Vec<u8> {
    let encoded = Zeroizing::new(record.encode_to_vec());
    let mut hasher = Sha256::new();
    hasher.update(DEFERRED_V4_PREFIX);
    hasher.update(encoded.as_slice());
    hasher.finalize().to_vec()
}

/// Strictly verify `record` against the 32-byte SHA-256 digest stored in `AppState`.
pub fn verify_deferred_record_digest(expected: &[u8], record: &DeferredRecord) -> Result<()> {
    if expected.len() != 32 {
        return Err(Error::Corrupt(
            "missing or invalid deferred record digest in vault state".into(),
        ));
    }
    let actual = deferred_record_digest(record);
    if expected != actual.as_slice() {
        return Err(Error::Corrupt(
            "deferred record does not match authenticated state digest".into(),
        ));
    }
    Ok(())
}

/// Monotonic v4 rollback anchor persisted outside IndexedDB in `localStorage`.
/// Keyed by static `vault_id_hex` (32 lowercase hex chars) so future passphrase/salt rotation
/// does not false-positive as a vault swap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackAnchor {
    pub max_revision: u64,
    /// 32-char lowercase hex encoding of `VaultHeader.vault_id`.
    pub vault_id_hex: String,
}

impl RollbackAnchor {
    pub fn for_v4_header(header: &VaultHeader) -> Self {
        Self {
            max_revision: header.revision,
            vault_id_hex: hex(&header.vault_id),
        }
    }

    #[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
    pub fn encode(&self) -> String {
        format!("v4:{}:{}", self.max_revision, self.vault_id_hex)
    }

    #[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
    pub fn parse(raw: &str) -> Option<Self> {
        let mut parts = raw.trim().split(':');
        if parts.next()? != "v4" {
            return None;
        }
        let max_revision: u64 = parts.next()?.parse().ok()?;
        if max_revision == 0 {
            return None;
        }
        let vault_id_hex = parts.next()?.to_ascii_lowercase();
        if parts.next().is_some() {
            return None;
        }
        if vault_id_hex.len() != VAULT_ID_LEN * 2
            || !vault_id_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return None;
        }
        Some(Self {
            max_revision,
            vault_id_hex,
        })
    }
}

/// Reject revision rollback or vault replacement against an external [`RollbackAnchor`].
pub fn check_unlock_against_anchor(
    anchor: Option<&RollbackAnchor>,
    header: &VaultHeader,
) -> Result<()> {
    let Some(anchor) = anchor else {
        return Ok(());
    };
    if anchor.max_revision == 0 {
        return Err(Error::Corrupt(
            "vault rollback anchor has invalid revision 0".into(),
        ));
    }
    let current_id = hex(&header.vault_id);
    if anchor.vault_id_hex != current_id {
        return Err(Error::Corrupt(
            "vault rollback or replacement detected (vault_id does not match anchor)".into(),
        ));
    }
    if header.revision < anchor.max_revision {
        return Err(Error::Corrupt(format!(
            "vault rollback detected (revision {} is behind anchor {})",
            header.revision, anchor.max_revision
        )));
    }
    Ok(())
}

/// Failure modes when reading, writing, or clearing the external `localStorage` rollback anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub enum AnchorError {
    /// Browser `localStorage` is unavailable or threw on read/access.
    StorageUnavailable(String),
    /// A stored rollback anchor entry exists but failed syntax or hex validation.
    Malformed,
    /// Writing the rollback anchor failed (e.g. `QuotaExceededError`).
    WriteFailed(String),
    /// Clearing the rollback anchor failed during vault destruction.
    ClearFailed(String),
}

impl fmt::Display for AnchorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StorageUnavailable(msg) => {
                write!(f, "browser rollback-anchor storage unavailable: {msg}")
            }
            Self::Malformed => f.write_str("stored rollback anchor is malformed"),
            Self::WriteFailed(msg) => write!(f, "failed to persist rollback anchor: {msg}"),
            Self::ClearFailed(msg) => write!(f, "failed to clear rollback anchor: {msg}"),
        }
    }
}

impl std::error::Error for AnchorError {}

/// Parse a raw `localStorage.getItem(ROLLBACK_ANCHOR_KEY)` value into a structured anchor result,
/// distinguishing missing (`Ok(None)`), valid (`Ok(Some(_))`), and tampered/malformed
/// (`Err(AnchorError::Malformed)`).
#[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
pub fn parse_anchor_storage_value(
    raw: Option<&str>,
) -> std::result::Result<Option<RollbackAnchor>, AnchorError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    RollbackAnchor::parse(raw)
        .map(Some)
        .ok_or(AnchorError::Malformed)
}

/// Advance an existing anchor monotonically for a committed v4 header.
fn advance_anchor(existing: Option<&RollbackAnchor>, header: &VaultHeader) -> RollbackAnchor {
    let current_id = hex(&header.vault_id);
    let prev_rev = existing
        .filter(|a| a.vault_id_hex == current_id)
        .map_or(0, |a| a.max_revision);
    RollbackAnchor {
        max_revision: prev_rev.max(header.revision),
        vault_id_hex: current_id,
    }
}

#[cfg(target_arch = "wasm32")]
fn local_storage() -> std::result::Result<web_sys::Storage, AnchorError> {
    let window = web_sys::window()
        .ok_or_else(|| AnchorError::StorageUnavailable("browser window unavailable".into()))?;
    window
        .local_storage()
        .map_err(|e| AnchorError::StorageUnavailable(js_error(e)))?
        .ok_or_else(|| AnchorError::StorageUnavailable("localStorage is disabled".into()))
}

fn read_rollback_anchor() -> std::result::Result<Option<RollbackAnchor>, AnchorError> {
    #[cfg(target_arch = "wasm32")]
    {
        let storage = local_storage()?;
        let raw = storage
            .get_item(ROLLBACK_ANCHOR_KEY)
            .map_err(|e| AnchorError::StorageUnavailable(js_error(e)))?;
        parse_anchor_storage_value(raw.as_deref())
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = ROLLBACK_ANCHOR_KEY;
        Ok(None)
    }
}

fn write_rollback_anchor(anchor: &RollbackAnchor) -> std::result::Result<(), AnchorError> {
    #[cfg(target_arch = "wasm32")]
    {
        let storage = local_storage()?;
        storage
            .set_item(ROLLBACK_ANCHOR_KEY, &anchor.encode())
            .map_err(|e| AnchorError::WriteFailed(js_error(e)))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = anchor;
        Ok(())
    }
}

fn clear_rollback_anchor() -> std::result::Result<(), AnchorError> {
    #[cfg(target_arch = "wasm32")]
    {
        let storage = local_storage()?;
        storage
            .remove_item(ROLLBACK_ANCHOR_KEY)
            .map_err(|e| AnchorError::ClearFailed(js_error(e)))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = ROLLBACK_ANCHOR_KEY;
        Ok(())
    }
}

/// The v4 vault header stored in the clear under key `"vault"`.
/// Bound into `STATE` AAD (`state/v4\0 || encoded(VaultHeader)`) so tampering fails unlock.
#[derive(Clone, PartialEq, prost::Message)]
pub struct VaultHeader {
    #[prost(bytes = "vec", tag = "1")]
    pub salt: Vec<u8>,
    /// Argon2id's memory, in KiB.
    #[prost(uint32, tag = "2")]
    pub memory: u32,
    #[prost(uint32, tag = "3")]
    pub iterations: u32,
    #[prost(uint32, tag = "4")]
    pub parallelism: u32,
    /// Schema version (must equal [`VAULT_VERSION_V4`]).
    #[prost(uint32, tag = "5")]
    pub version: u32,
    /// Monotonic state revision enforced with compare-and-swap inside every RW transaction.
    #[prost(uint64, tag = "6")]
    pub revision: u64,
    /// Static random 16-byte vault identifier (salts HKDF subkeys & rollback anchor).
    #[prost(bytes = "vec", tag = "7")]
    pub vault_id: Vec<u8>,
    /// XChaCha20-Poly1305 wrapped 32-byte random root key (72B: 24B nonce || 32B ct || 16B tag).
    #[prost(bytes = "vec", tag = "8")]
    pub wrapped_root_key: Vec<u8>,
}

fn verify_checked_header(expected: &VaultHeader, raw: &[u8]) -> Result<VaultHeader> {
    let decoded = VaultHeader::decode(raw).map_err(|e| Error::Corrupt(e.to_string()))?;
    if decoded.version != VAULT_VERSION_V4 || decoded.revision != expected.revision {
        return Err(Error::Conflict {
            expected: expected.revision,
            actual: decoded.revision,
        });
    }
    if expected.version != VAULT_VERSION_V4
        || decoded != *expected
        || raw != expected.encode_to_vec()
    {
        return Err(Error::Corrupt(
            "vault header was modified unexpectedly".into(),
        ));
    }
    Ok(expected.clone())
}

#[cfg(all(test, not(target_arch = "wasm32")))]
fn reseal_state_for_next_revision(
    state_key: &[u8; 32],
    current: &VaultHeader,
    sealed_state: &[u8],
) -> Result<(VaultHeader, Vec<u8>, Vec<u8>)> {
    let plain = open_bytes(
        state_key,
        &state_v4_aad(&current.encode_to_vec()),
        sealed_state,
    )
    .ok_or_else(|| Error::Corrupt("vault state failed authentication".into()))?;
    let next = current.next_revision()?;
    let header = next.encode_to_vec();
    let sealed = try_seal_bytes(state_key, &state_v4_aad(&header), plain.as_slice())?;
    Ok((next, header, sealed))
}

impl VaultHeader {
    fn next_revision(&self) -> Result<Self> {
        let revision = self
            .revision
            .checked_add(1)
            .ok_or_else(|| Error::Corrupt("vault revision overflow".into()))?;
        Ok(Self {
            revision,
            ..self.clone()
        })
    }

    /// Create a fresh v4 header with random salt, random 16B `vault_id`, and a random 32B
    /// `root_key` wrapped under the Argon2id KEK derived via the ephemeral `vault_kdf` worker (on
    /// `wasm32`) or `e2ee_chat_kdf` (on host). Immediately drops both `kek` and `root_key`.
    async fn create_with_passphrase_async(
        passphrase: &[u8],
        cancel: &KdfCancelToken,
    ) -> Result<(Self, VaultKeys, IdentityWrapKey)> {
        Self::create_with_params_async(
            passphrase,
            ARGON2_DEFAULT_MEMORY,
            ARGON2_DEFAULT_ITERATIONS,
            ARGON2_DEFAULT_PARALLELISM,
            cancel,
        )
        .await
    }

    async fn create_with_params_async(
        passphrase: &[u8],
        memory: u32,
        iterations: u32,
        parallelism: u32,
        cancel: &KdfCancelToken,
    ) -> Result<(Self, VaultKeys, IdentityWrapKey)> {
        let mut salt = vec![0u8; 16];
        getrandom::fill(&mut salt)
            .map_err(|e| Error::Storage(format!("random salt generation failed: {e}")))?;
        let mut vault_id = vec![0u8; VAULT_ID_LEN];
        getrandom::fill(&mut vault_id)
            .map_err(|e| Error::Storage(format!("random vault_id generation failed: {e}")))?;
        let mut root_key = Zeroizing::new([0u8; 32]);
        getrandom::fill(root_key.as_mut_slice())
            .map_err(|e| Error::Storage(format!("random root key generation failed: {e}")))?;

        let mut header = Self {
            salt,
            memory,
            iterations,
            parallelism,
            version: VAULT_VERSION_V4,
            revision: 1,
            vault_id,
            wrapped_root_key: vec![0u8; WRAPPED_ROOT_KEY_LEN],
        };
        header.validate()?;
        let kek = derive_kek_async(
            passphrase,
            &header.salt,
            header.memory,
            header.iterations,
            header.parallelism,
            cancel,
        )
        .await?;
        let wrap_aad = root_key_wrap_aad(&header);
        header.wrapped_root_key = try_seal_bytes(&kek, &wrap_aad, root_key.as_slice())?;
        drop(kek);
        header.validate()?;
        let keys = VaultKeys::derive(&header.vault_id, &root_key);
        let identity = IdentityWrapKey::derive(&header.vault_id, &root_key);
        Ok((header, keys, identity))
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    fn create_with_params(
        passphrase: &[u8],
        memory: u32,
        iterations: u32,
        parallelism: u32,
    ) -> Result<(Self, VaultKeys)> {
        let mut salt = vec![0u8; 16];
        getrandom::fill(&mut salt)
            .map_err(|e| Error::Storage(format!("random salt generation failed: {e}")))?;
        let mut vault_id = vec![0u8; VAULT_ID_LEN];
        getrandom::fill(&mut vault_id)
            .map_err(|e| Error::Storage(format!("random vault_id generation failed: {e}")))?;
        let mut root_key = Zeroizing::new([0u8; 32]);
        getrandom::fill(root_key.as_mut_slice())
            .map_err(|e| Error::Storage(format!("random root key generation failed: {e}")))?;

        let mut header = Self {
            salt,
            memory,
            iterations,
            parallelism,
            version: VAULT_VERSION_V4,
            revision: 1,
            vault_id,
            wrapped_root_key: vec![0u8; WRAPPED_ROOT_KEY_LEN],
        };
        header.validate()?;
        let kek = header.derive_kek(passphrase)?;
        let wrap_aad = root_key_wrap_aad(&header);
        header.wrapped_root_key = try_seal_bytes(&kek, &wrap_aad, root_key.as_slice())?;
        drop(kek);
        header.validate()?;
        let keys = VaultKeys::derive(&header.vault_id, &root_key);
        drop(root_key);
        Ok((header, keys))
    }

    /// Validate untrusted header version, revision, salt length, Argon2id bounds, `vault_id`
    /// length, and `wrapped_root_key` length BEFORE running Argon2id KDF.
    pub fn validate(&self) -> Result<()> {
        if self.version != VAULT_VERSION_V4 {
            return Err(Error::IncompatibleVersion(self.version));
        }
        if self.revision == 0 {
            return Err(Error::Corrupt(
                "v4 vault header has invalid revision 0".into(),
            ));
        }
        if !(ARGON2_SALT_MIN..=ARGON2_SALT_MAX).contains(&self.salt.len()) {
            return Err(Error::Corrupt(format!(
                "invalid vault salt length {}",
                self.salt.len()
            )));
        }
        if !(ARGON2_MEMORY_MIN..=ARGON2_MEMORY_MAX).contains(&self.memory) {
            return Err(Error::Corrupt(format!(
                "Argon2 memory {} KiB outside allowed range [{}..={}]",
                self.memory, ARGON2_MEMORY_MIN, ARGON2_MEMORY_MAX
            )));
        }
        if !(ARGON2_ITERATIONS_MIN..=ARGON2_ITERATIONS_MAX).contains(&self.iterations) {
            return Err(Error::Corrupt(format!(
                "Argon2 iterations {} outside allowed range [{}..={}]",
                self.iterations, ARGON2_ITERATIONS_MIN, ARGON2_ITERATIONS_MAX
            )));
        }
        if !(ARGON2_PARALLELISM_MIN..=ARGON2_PARALLELISM_MAX).contains(&self.parallelism) {
            return Err(Error::Corrupt(format!(
                "Argon2 parallelism {} outside allowed range [{}..={}]",
                self.parallelism, ARGON2_PARALLELISM_MIN, ARGON2_PARALLELISM_MAX
            )));
        }
        if self.vault_id.len() != VAULT_ID_LEN {
            return Err(Error::Corrupt(format!(
                "invalid vault_id length {}",
                self.vault_id.len()
            )));
        }
        if self.wrapped_root_key.len() != WRAPPED_ROOT_KEY_LEN {
            return Err(Error::Corrupt(format!(
                "invalid wrapped_root_key length {}",
                self.wrapped_root_key.len()
            )));
        }
        Ok(())
    }

    /// Derive the temporary 32-byte Argon2id KEK synchronously on host targets.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn derive_kek(&self, passphrase: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        self.validate()?;
        e2ee_chat_kdf::derive_kek(
            passphrase,
            &self.salt,
            self.memory,
            self.iterations,
            self.parallelism,
        )
        .map_err(|err| Error::Corrupt(err.to_string()))
    }

    /// Unwrap `wrapped_root_key` with `kek`, drop `kek` and `root_key`, and return the three
    /// HKDF-SHA256 subkeys.
    fn unwrap_keys_with_kek(
        &self,
        kek: Zeroizing<[u8; 32]>,
    ) -> Result<(VaultKeys, IdentityWrapKey)> {
        let wrap_aad = root_key_wrap_aad(self);
        let unwrapped =
            open_bytes(&kek, &wrap_aad, &self.wrapped_root_key).ok_or(Error::WrongPassphrase)?;
        drop(kek);
        let mut root_key = Zeroizing::new([0u8; 32]);
        if unwrapped.len() != 32 {
            return Err(Error::Corrupt(
                "unwrapped root key has unexpected length".into(),
            ));
        }
        root_key.copy_from_slice(unwrapped.as_slice());
        drop(unwrapped);
        let keys = VaultKeys::derive(&self.vault_id, &root_key);
        let identity = IdentityWrapKey::derive(&self.vault_id, &root_key);
        Ok((keys, identity))
    }

    /// Unwrap `wrapped_root_key` asynchronously via the ephemeral `vault_kdf` worker (on `wasm32`)
    /// or `e2ee_chat_kdf` (on host), validating header bounds BEFORE spawning the worker.
    async fn unwrap_keys_async(
        &self,
        passphrase: &[u8],
        cancel: &KdfCancelToken,
    ) -> Result<(VaultKeys, IdentityWrapKey)> {
        self.validate()?;
        let kek = derive_kek_async(
            passphrase,
            &self.salt,
            self.memory,
            self.iterations,
            self.parallelism,
            cancel,
        )
        .await?;
        self.unwrap_keys_with_kek(kek)
    }

    /// Synchronous host-only unwrap for unit tests.
    #[cfg(not(target_arch = "wasm32"))]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn unwrap_keys(&self, passphrase: &[u8]) -> Result<VaultKeys> {
        let kek = self.derive_kek(passphrase)?;
        self.unwrap_keys_with_kek(kek).map(|(keys, _)| keys)
    }
}

/// Fallibly encrypt `plaintext` under `key` with XChaCha20-Poly1305 and associated data `aad`.
pub fn try_seal_bytes(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0; NONCE_LEN];
    getrandom::fill(&mut nonce)
        .map_err(|e| Error::Storage(format!("random nonce generation failed: {e}")))?;
    let ciphertext = XChaCha20Poly1305::new(key.into())
        .encrypt(
            &nonce.into(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::Corrupt("XChaCha20-Poly1305 encryption failed".into()))?;
    let mut sealed = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    sealed.extend_from_slice(&nonce);
    sealed.extend_from_slice(&ciphertext);
    Ok(sealed)
}

/// Encrypt `plaintext` under `key` with XChaCha20-Poly1305 and associated data `aad`.
#[cfg(all(test, not(target_arch = "wasm32")))]
pub fn seal_bytes(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    try_seal_bytes(key, aad, plaintext).expect("XChaCha20-Poly1305 sealing in tests")
}

/// Decrypt `sealed` under `key` with XChaCha20-Poly1305 and associated data `aad`; zeroized on drop.
pub fn open_bytes(key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let (nonce, ciphertext) = sealed.split_at_checked(NONCE_LEN)?;
    XChaCha20Poly1305::new(key.into())
        .decrypt(
            &<[u8; NONCE_LEN]>::try_from(nonce).ok()?.into(),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .ok()
        .map(Zeroizing::new)
}

fn generate_record_epoch() -> Result<u64> {
    let mut buf = [0u8; 8];
    loop {
        getrandom::fill(&mut buf)
            .map_err(|e| Error::Storage(format!("random epoch generation failed: {e}")))?;
        let epoch = u64::from_be_bytes(buf);
        if epoch != 0 {
            return Ok(epoch);
        }
    }
}

/// Everything but the chats' histories.
#[derive(Clone, PartialEq, prost::Message)]
pub struct AppState {
    #[prost(message, optional, tag = "1")]
    pub client: Option<session::proto::ClientState>,
    /// The server's address; empty for the page's own.
    #[prost(string, tag = "2")]
    pub server: String,
    /// The name this client goes by, which its greetings carry.
    #[prost(string, tag = "3")]
    pub name: String,
    #[prost(message, repeated, tag = "4")]
    pub contacts: Vec<ContactState>,
    /// When the signed prekey was last published/rotated; 0 if never.
    #[prost(uint64, tag = "5")]
    pub published_at: u64,
    /// One-time prekeys used since last publish or refill.
    #[prost(uint32, tag = "6")]
    pub used_one_time_prekeys: u32,
    /// The messages telling peers that this client deleted their chats, to push.
    #[prost(message, repeated, tag = "7")]
    pub farewells: Vec<Farewell>,
    /// Whether a full manifest/prekey publish is pending.
    #[prost(bool, tag = "9")]
    pub needs_publish: bool,
    /// Locally processed v3 inbox IDs awaiting acknowledgement after durable persistence.
    #[prost(uint64, repeated, tag = "10")]
    pub pending_inbox_acks: Vec<u64>,
    /// Monotonic floor for newly started chat `Hello.session_seq` values so recreating a deleted
    /// chat never reuses `session_seq = 1` against a peer who kept the old history.
    #[prost(uint64, tag = "13")]
    pub next_session_seq: u64,
    /// Authenticated per-upload watermarks, hashes, and commit revisions bound inside `STATE`.
    #[prost(message, repeated, tag = "14")]
    pub upload_checkpoints: Vec<UploadCheckpoint>,
    /// Random non-zero vault-instance epoch bound into per-record AADs.
    #[prost(uint64, tag = "15")]
    pub record_epoch: u64,
    /// SHA-256 digest of the committed `DeferredRecord` sidecar.
    #[prost(bytes = "vec", tag = "16")]
    pub deferred_initials_digest: Vec<u8>,
    /// Structured per-outbox-record commit revisions bound into `outbox` AADs.
    #[prost(message, repeated, tag = "17")]
    pub outbox_revisions: Vec<OutboxRevision>,
    /// Compact per-peer storage indices (history length, file indices, kept chunk bitmaps)
    /// authenticated inside `STATE`, replacing all IndexedDB prefix scans.
    #[prost(message, repeated, tag = "18")]
    pub peer_storage: Vec<PeerStorageIndex>,
    /// Durable pending write-token revocations staged on chat deletion and flushed on sync.
    #[prost(message, repeated, tag = "19")]
    pub pending_revokes: Vec<PendingRevoke>,
    /// Vault-wide monotonic conversation generation allocator (starts at 1). Allocated when
    /// creating a new chat so forgotten peers need zero residual entries in `peer_storage`.
    #[prost(uint64, tag = "20")]
    pub next_conversation_gen: u64,
    /// Durable flag indicating an SPK-only greeting on the current signed prekey requested a
    /// bounded OPK refill probe.
    #[prost(bool, tag = "21")]
    pub opk_fallback_probe_pending: bool,
    /// Durable Unix ms deadline before which SPK-only greetings skip OPK refill probing.
    #[prost(uint64, tag = "22")]
    pub opk_fallback_probe_cooldown_until: u64,
    /// Durable pending relay attachment deletions staged atomically when a live contact's
    /// attachment message permanently fails or drops.
    #[prost(message, repeated, tag = "25")]
    pub pending_attachment_deletes: Vec<PendingAttachmentDelete>,
    /// Immutable nonce, ciphertext and tag for the separately sealed identity signing root.
    #[prost(bytes = "vec", tag = "27")]
    pub sealed_identity_root: Vec<u8>,
    /// Persisted IP-privacy preference forcing `iceTransportPolicy: "relay"` on calls.
    #[prost(bool, tag = "28")]
    pub relay_only: bool,
    /// Persisted preferred microphone `deviceId` (empty = browser default).
    #[prost(string, tag = "29")]
    pub preferred_audio_in: String,
    /// Persisted preferred camera `deviceId` (empty = browser default).
    #[prost(string, tag = "30")]
    pub preferred_video_in: String,
    /// Persisted preferred audio output (speaker) `deviceId` (empty = browser default).
    #[prost(string, tag = "31")]
    pub preferred_audio_out: String,
    /// Persisted multi-theme appearance preference (`System Auto` vs `Fixed` and theme slots).
    #[prost(message, optional, tag = "32")]
    pub theme: Option<ThemeState>,
    /// Opt-in preference allowing direct P2P media (`iceTransportPolicy: "all"`) even when the
    /// server advertises TURN. Defaults to `false` so calls automatically relay through TURN for
    /// IP privacy whenever TURN is available.
    #[prost(bool, tag = "33")]
    pub allow_direct_p2p: bool,
}

/// Persisted multi-theme appearance preference stored inside encrypted Vault v4 [`AppState`].
#[derive(Clone, PartialEq, Eq, Hash, prost::Message)]
pub struct ThemeState {
    /// Theme mode slug (`"auto"` or `"fixed"`).
    #[prost(string, tag = "1")]
    pub mode: String,
    /// Fixed resolved theme slug (one of the 7 resolved theme slugs).
    #[prost(string, tag = "2")]
    pub fixed: String,
    /// Preferred light theme slug in `System Auto` mode.
    #[prost(string, tag = "3")]
    pub auto_light: String,
    /// Preferred dark theme slug in `System Auto` mode.
    #[prost(string, tag = "4")]
    pub auto_dark: String,
}

impl ThemeState {
    pub fn from_preference(pref: crate::theme::ThemePreference) -> Self {
        Self {
            mode: pref.mode.as_slug().to_string(),
            fixed: pref.fixed.as_slug().to_string(),
            auto_light: pref.auto_light.as_slug().to_string(),
            auto_dark: pref.auto_dark.as_slug().to_string(),
        }
    }

    pub fn to_preference(&self) -> crate::theme::ThemePreference {
        let defaults = crate::theme::ThemePreference::default();
        crate::theme::ThemePreference {
            mode: crate::theme::ThemeMode::from_slug(&self.mode).unwrap_or(defaults.mode),
            fixed: crate::theme::ResolvedTheme::from_slug(&self.fixed).unwrap_or(defaults.fixed),
            auto_light: crate::theme::LightTheme::from_slug(&self.auto_light)
                .unwrap_or(defaults.auto_light),
            auto_dark: crate::theme::DarkTheme::from_slug(&self.auto_dark)
                .unwrap_or(defaults.auto_dark),
        }
    }
}

// Only the unlock migration reads the previous draft's field 26. AppState cannot serialize it.
#[derive(prost::Message, Zeroize, ZeroizeOnDrop)]
#[prost(skip_debug)]
struct LegacyIdentityRoot {
    #[prost(bytes = "vec", tag = "26")]
    bytes: Vec<u8>,
}

impl fmt::Debug for LegacyIdentityRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LegacyIdentityRoot")
            .field("bytes_len", &self.bytes.len())
            .finish()
    }
}

/// Drop guard wiping sensitive fields inside an owned [`AppState`] on every exit path, including
/// early returns and partial protobuf decode errors.
#[derive(PartialEq)]
pub struct GuardedAppState(Option<AppState>);

impl fmt::Debug for GuardedAppState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardedAppState")
            .field("present", &self.0.is_some())
            .field("contacts", &self.0.as_ref().map_or(0, |s| s.contacts.len()))
            .finish()
    }
}

impl GuardedAppState {
    pub fn new(state: AppState) -> Self {
        Self(Some(state))
    }

    /// Decode an [`AppState`] directly into an already-guarded value via [`prost::Message::merge`]
    /// so partially decoded secrets are wiped if decoding fails midway.
    pub fn decode(bytes: &[u8]) -> std::result::Result<Self, prost::DecodeError> {
        let mut guard = Self(Some(AppState::default()));
        if let Some(state) = guard.0.as_mut() {
            state.merge(bytes)?;
        }
        Ok(guard)
    }

    /// Remove all `ContactState` entries matching `peer`, explicitly zeroizing their sensitive
    /// fields before dropping them.
    pub fn remove_contact(&mut self, peer: &AccountId) {
        if let Some(state) = self.0.as_mut() {
            let mut i = 0;
            while i < state.contacts.len() {
                if state.contacts[i].peer.as_slice() == peer.as_bytes() {
                    let mut removed = state.contacts.remove(i);
                    removed.zeroize_secrets();
                } else {
                    i += 1;
                }
            }
        }
    }

    /// Transfer ownership of the inner [`AppState`] without running cleanup on drop.
    pub fn into_inner(mut self) -> AppState {
        self.0.take().expect("GuardedAppState already transferred")
    }
}

impl std::ops::Deref for GuardedAppState {
    type Target = AppState;

    fn deref(&self) -> &Self::Target {
        self.0
            .as_ref()
            .expect("GuardedAppState already transferred")
    }
}

impl std::ops::DerefMut for GuardedAppState {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.0
            .as_mut()
            .expect("GuardedAppState already transferred")
    }
}

impl Drop for GuardedAppState {
    fn drop(&mut self) {
        if let Some(state) = self.0.as_mut() {
            state.zeroize_secrets();
        }
    }
}

/// Durable pending relay attachment deletion stored in [`AppState`].
///
/// Every cancelled upload, failed undispatched attachment, deleted-chat incomplete upload, or
/// explicit "Delete from server" action stages one row here atomically with its local state
/// transition and drains it through the single `drain_pending_deletes` pass.
#[derive(Clone, PartialEq, Eq, Hash, prost::Message)]
#[prost(skip_debug)]
pub struct PendingAttachmentDelete {
    /// 16-byte relay attachment ID.
    #[prost(bytes = "vec", tag = "1")]
    pub id: Vec<u8>,
    /// 32-byte attachment encryption/delete key (empty if unavailable).
    #[prost(bytes = "vec", tag = "2")]
    pub key: Vec<u8>,
    /// 32-byte live contact peer public key, or empty once detached on chat deletion.
    #[prost(bytes = "vec", tag = "3")]
    pub peer: Vec<u8>,
    /// Conversation generation of `peer` when staged (`0` when peerless/detached).
    #[prost(uint64, tag = "4")]
    pub conversation_gen: u64,
    /// Optional history entry index for marking `entry.gone = true` once relay deletion confirms.
    #[prost(uint64, optional, tag = "5")]
    pub history_index: Option<u64>,
    /// Optional 16-byte relay upload token preserved for active upload cancellation.
    #[prost(bytes = "vec", tag = "7")]
    pub upload_token: Vec<u8>,
    /// When `true`, only delete the attachment on the relay if its upload is still incomplete
    /// (used when forgetting a chat with an already-dispatched upload so completed blobs remain
    /// downloadable by the peer).
    #[prost(bool, tag = "9")]
    pub only_if_incomplete: bool,
    /// Server expiry timestamp in Unix ms (`0` if unknown).
    #[prost(uint64, tag = "11")]
    pub expires: u64,
}

impl fmt::Debug for PendingAttachmentDelete {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingAttachmentDelete")
            .field("id_len", &self.id.len())
            .field("key", &"<redacted>")
            .field("upload_token", &"<redacted>")
            .field("peer_len", &self.peer.len())
            .field("conversation_gen", &self.conversation_gen)
            .field("history_index", &self.history_index)
            .field("only_if_incomplete", &self.only_if_incomplete)
            .field("expires", &self.expires)
            .finish()
    }
}

impl PendingAttachmentDelete {
    pub fn zeroize_secrets(&mut self) {
        self.key.zeroize();
        self.upload_token.zeroize();
    }
}

impl Drop for PendingAttachmentDelete {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl ZeroizeOnDrop for PendingAttachmentDelete {}

impl AppState {
    /// Read the persisted appearance theme preference, defaulting to `System Auto`
    /// (`Liquid Glass Light` / `Liquid Glass Dark`) for legacy vaults without tag 32.
    pub fn theme_preference(&self) -> crate::theme::ThemePreference {
        self.theme.as_ref().map_or_else(
            crate::theme::ThemePreference::default,
            ThemeState::to_preference,
        )
    }

    /// Store `pref` into tag 32 (`theme`).
    pub fn set_theme_preference(&mut self, pref: crate::theme::ThemePreference) {
        self.theme = Some(ThemeState::from_preference(pref));
    }

    /// Wipe secret key material and sensitive buffers held in this protobuf copy.
    pub fn zeroize_secrets(&mut self) {
        // `session::proto::ClientState` derives `ZeroizeOnDrop`.
        drop(self.client.take());
        for contact in &mut self.contacts {
            contact.zeroize_secrets();
        }
        // `Farewell` implements `Drop` + `ZeroizeOnDrop`.
        self.farewells.clear();
        for cp in &mut self.upload_checkpoints {
            cp.prefix_hash.zeroize();
            cp.sealed_chunk_hash.zeroize();
        }
        for del in &mut self.pending_attachment_deletes {
            del.zeroize_secrets();
        }
        self.pending_attachment_deletes.clear();
        self.deferred_initials_digest.zeroize();
        self.preferred_audio_in.zeroize();
        self.preferred_video_in.zeroize();
        self.preferred_audio_out.zeroize();
    }
}

/// Compact upload watermark and commit revision authenticated inside `STATE`.
#[derive(Clone, PartialEq, Eq, Hash, prost::Message)]
#[prost(skip_debug)]
pub struct UploadCheckpoint {
    #[prost(bytes = "vec", tag = "1")]
    pub peer: Vec<u8>,
    /// Immutable 16-byte client attempt ID (primary key of the upload record in IndexedDB).
    #[prost(bytes = "vec", tag = "2")]
    pub attempt_id: Vec<u8>,
    #[prost(uint32, tag = "3")]
    pub uploaded: u32,
    #[prost(uint32, tag = "4")]
    pub encrypted: u32,
    #[prost(bytes = "vec", tag = "5")]
    pub prefix_hash: Vec<u8>,
    #[prost(bytes = "vec", tag = "6")]
    pub sealed_chunk_hash: Vec<u8>,
    /// Explicit upload lifecycle phase (`UPLOAD_PHASE_WAITING` or `UPLOAD_PHASE_UPLOADING`).
    #[prost(uint32, tag = "7")]
    pub phase: u32,
    #[prost(uint64, tag = "8")]
    pub revision: u64,
    #[prost(uint64, tag = "9")]
    pub history_index: u64,
    /// 16-byte relay-assigned attachment ID (empty while `UPLOAD_PHASE_WAITING`).
    #[prost(bytes = "vec", tag = "10")]
    pub relay_id: Vec<u8>,
    /// Conversation generation of `peer` bound when this upload was created.
    #[prost(uint64, tag = "11")]
    pub conversation_gen: u64,
}

impl fmt::Debug for UploadCheckpoint {
    /// Shows only structural metadata; omits hashes and raw identifiers.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UploadCheckpoint")
            .field("peer_len", &self.peer.len())
            .field("attempt_id_len", &self.attempt_id.len())
            .field("uploaded", &self.uploaded)
            .field("encrypted", &self.encrypted)
            .field("has_prefix_hash", &!self.prefix_hash.is_empty())
            .field("has_sealed_chunk_hash", &!self.sealed_chunk_hash.is_empty())
            .field("phase", &self.phase)
            .field("revision", &self.revision)
            .field("history_index", &self.history_index)
            .field("has_relay_id", &!self.relay_id.is_empty())
            .field("conversation_gen", &self.conversation_gen)
            .finish()
    }
}

impl Drop for UploadCheckpoint {
    fn drop(&mut self) {
        self.prefix_hash.zeroize();
        self.sealed_chunk_hash.zeroize();
    }
}

impl ZeroizeOnDrop for UploadCheckpoint {}

impl UploadCheckpoint {
    fn from_upload(peer: &AccountId, upload: &PendingUpload, revision: u64) -> Self {
        Self {
            peer: peer.as_bytes().to_vec(),
            attempt_id: upload.attempt_id.clone(),
            uploaded: upload.uploaded,
            encrypted: upload.encrypted,
            prefix_hash: upload.prefix_hash.clone(),
            sealed_chunk_hash: upload.sealed_chunk_hash.clone(),
            phase: upload.phase,
            revision,
            history_index: upload.history_index,
            relay_id: upload.relay_id.clone(),
            conversation_gen: upload.conversation_gen,
        }
    }

    pub fn is_uploading(&self) -> bool {
        self.phase == UPLOAD_PHASE_UPLOADING
    }

    pub fn is_waiting(&self) -> bool {
        self.phase == UPLOAD_PHASE_WAITING
    }

    fn matches(&self, peer: &AccountId, upload: &PendingUpload) -> bool {
        self.peer.as_slice() == peer.as_bytes()
            && self.attempt_id == upload.attempt_id
            && self.uploaded == upload.uploaded
            && self.encrypted == upload.encrypted
            && self.prefix_hash == upload.prefix_hash
            && self.sealed_chunk_hash == upload.sealed_chunk_hash
            && self.phase == upload.phase
            && self.history_index == upload.history_index
            && self.relay_id == upload.relay_id
            && self.conversation_gen == upload.conversation_gen
    }
}

/// Structured authenticated revision binding for an active outbox record `(peer, index)`.
#[derive(Clone, PartialEq, Eq, Hash, prost::Message)]
pub struct OutboxRevision {
    #[prost(bytes = "vec", tag = "1")]
    pub peer: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub index: u64,
    #[prost(uint64, tag = "3")]
    pub revision: u64,
}

/// Compact per-peer storage index authenticated inside `STATE`.
#[derive(Clone, PartialEq, Eq, Hash, prost::Message)]
pub struct PeerStorageIndex {
    #[prost(bytes = "vec", tag = "1")]
    pub peer: Vec<u8>,
    /// Exclusive upper bound on history indices written for `peer`.
    #[prost(uint64, tag = "2")]
    pub max_history_len: u64,
    /// Sorted deduplicated history indices that have a separate `file` record.
    #[prost(uint64, repeated, tag = "3")]
    pub file_indices: Vec<u64>,
    /// Kept attachment chunk bitmaps for `peer`.
    #[prost(message, repeated, tag = "4")]
    pub kept_chunks: Vec<AttachmentChunks>,
    /// Monotonic conversation generation incremented on [`Vault::forget`] so deleted history and
    /// file ciphertexts cannot be spliced into a future chat with the same `peer`.
    #[prost(uint64, tag = "5")]
    pub conversation_gen: u64,
}

/// Bitmap tracking which chunk indices of attachment `id` are cached locally in IndexedDB.
#[derive(Clone, PartialEq, Eq, Hash, prost::Message)]
pub struct AttachmentChunks {
    #[prost(bytes = "vec", tag = "1")]
    pub id: Vec<u8>,
    /// Bit `i` (byte `i / 8`, mask `1 << (i % 8)`) is set iff chunk `i` is kept in IndexedDB.
    #[prost(bytes = "vec", tag = "2")]
    pub chunks_bitmap: Vec<u8>,
}

impl AttachmentChunks {
    pub fn has_bit(&self, index: u32) -> bool {
        let byte_idx = (index / 8) as usize;
        let mask = 1u8 << (index % 8);
        self.chunks_bitmap
            .get(byte_idx)
            .is_some_and(|b| b & mask != 0)
    }

    /// Set bit `index`, returning `true` if newly set or `false` if already set.
    pub fn set_bit(&mut self, index: u32) -> Result<bool> {
        let byte_idx = (index / 8) as usize;
        if byte_idx >= MAX_CHUNK_BITMAP_BYTES {
            return Err(Error::Corrupt(format!(
                "attachment chunk index {index} exceeds bitmap bound"
            )));
        }
        let mask = 1u8 << (index % 8);
        if self.chunks_bitmap.len() <= byte_idx {
            self.chunks_bitmap.resize(byte_idx + 1, 0);
        }
        let prev = self.chunks_bitmap[byte_idx];
        self.chunks_bitmap[byte_idx] |= mask;
        Ok((prev & mask) == 0)
    }

    pub fn count(&self) -> u32 {
        self.chunks_bitmap.iter().map(|b| b.count_ones()).sum()
    }

    pub fn indices(&self) -> impl Iterator<Item = u32> + '_ {
        self.chunks_bitmap
            .iter()
            .enumerate()
            .flat_map(|(byte_idx, &byte)| {
                (0u32..8).filter_map(move |bit| {
                    ((byte & (1u8 << bit)) != 0).then_some((byte_idx as u32) * 8 + bit)
                })
            })
    }
}

/// Pending mailbox write-token revocation staged on chat deletion and flushed on sync.
#[derive(Clone, PartialEq, Eq, Hash, prost::Message)]
pub struct PendingRevoke {
    #[prost(bytes = "vec", tag = "1")]
    pub peer_slot_id: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub min_grant_version: u64,
}

/// One encrypted inbox initial retained until a transient failure clears, together with when it
/// was first deferred (Unix ms, `0` if unknown).
#[derive(Clone, PartialEq, prost::Message)]
pub struct DeferredInitial {
    #[prost(message, optional, tag = "1")]
    pub initial: Option<session::protocol::handshake_v3::ListedInitialV3>,
    #[prost(uint64, tag = "2")]
    pub deferred_at: u64,
}

/// Earliest timestamp (Unix ms) at which a carried initial referencing `signed_prekey` (64-byte
/// `PrekeyId`) was retained, bounding signed-prekey preservation across rotations.
#[derive(Clone, PartialEq, prost::Message)]
pub struct CarriedDeferredTimestamp {
    #[prost(bytes = "vec", tag = "1")]
    pub signed_prekey: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub deferred_at: u64,
}

/// Raw mailbox envelope buffered locally for a stalled/rekeying peer so the server mailbox cursor
/// advances immediately for all active peers (cross-peer stall isolation).
#[derive(Clone, PartialEq, prost::Message)]
pub struct DeferredEnvelope {
    #[prost(bytes = "vec", tag = "1")]
    pub peer: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub sequence: u64,
    #[prost(message, optional, tag = "3")]
    pub message: Option<party::EncryptedMessage>,
    #[prost(message, optional, tag = "4")]
    pub initial_message: Option<session::protocol::handshake_v3::ListedInitialV3>,
    #[prost(uint64, tag = "5")]
    pub deferred_at: u64,
}

/// Separate encrypted sidecar record committed atomically with `STATE` under opaque key `("deferred",)`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct DeferredRecord {
    #[prost(message, repeated, tag = "1")]
    pub entries: Vec<DeferredInitial>,
    #[prost(message, repeated, tag = "2")]
    pub carried_timestamps: Vec<CarriedDeferredTimestamp>,
    #[prost(message, repeated, tag = "3")]
    pub envelopes: Vec<DeferredEnvelope>,
}

impl DeferredRecord {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.carried_timestamps.is_empty() && self.envelopes.is_empty()
    }
}

/// Fallibly seal a [`DeferredRecord`] under `record_key` with `deferred_aad(epoch)`.
pub fn try_seal_deferred(
    record_key: &[u8; 32],
    epoch: u64,
    record: &DeferredRecord,
) -> Result<Vec<u8>> {
    check_sealed_size(
        record.encoded_len(),
        MAX_STATE_RECORD_BYTES,
        "deferred sidecar",
    )?;
    let plaintext = Zeroizing::new(record.encode_to_vec());
    try_seal_bytes(record_key, &deferred_aad(epoch), &plaintext)
}

/// Open a sealed [`DeferredRecord`] under `record_key` with `deferred_aad(epoch)`.
pub fn open_deferred(record_key: &[u8; 32], epoch: u64, sealed: &[u8]) -> Result<DeferredRecord> {
    let plain = open_bytes(record_key, &deferred_aad(epoch), sealed)
        .ok_or_else(|| Error::Corrupt("deferred sidecar does not decrypt".into()))?;
    DeferredRecord::decode(plain.as_slice()).map_err(|e| Error::Corrupt(e.to_string()))
}

/// A peer, and the session with it.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ContactState {
    /// 32-byte `AccountId` derived from `root_pk`.
    #[prost(bytes = "vec", tag = "1")]
    pub peer: Vec<u8>,
    #[prost(string, tag = "2")]
    pub name: String,
    /// The peer started the session, and it is not accepted yet.
    #[prost(bool, tag = "3")]
    pub request: bool,
    #[prost(message, optional, tag = "4")]
    pub session: Option<session::proto::SessionState>,
    /// Messages not pushed yet, in order.
    #[prost(message, repeated, tag = "5")]
    pub outbox: Vec<Outgoing>,
    #[prost(uint32, tag = "7")]
    pub unread: u32,
    /// Number of entries in the history.
    #[prost(uint64, tag = "8")]
    pub history_len: u64,
    /// When the last message was sent or received.
    #[prost(uint64, tag = "9")]
    pub last_activity: u64,
    /// The name the peer gave in its greeting.
    #[prost(string, tag = "10")]
    pub hello_name: String,
    /// The chat's Lamport clock: the highest place of its messages, both ways, so far.
    #[prost(uint64, tag = "11")]
    pub clock: u64,
    /// The place of the peer's last message, which the next one goes after.
    #[prost(uint64, tag = "12")]
    pub peer_last: u64,
    /// The highest place of this client's messages that the peer says it read, which the peer's
    /// next message goes after.
    #[prost(uint64, tag = "13")]
    pub read_by_peer: u64,
    /// This client's messages pushed whose last event has not come, oldest first.
    #[prost(message, repeated, tag = "14")]
    pub awaiting: Vec<Awaiting>,
    /// The clocks of the peer's messages that came while the chat was not on screen, which are
    /// read once it is.
    #[prost(uint64, repeated, tag = "15")]
    pub unseen: Vec<u64>,
    /// What to tell the peer it did with its messages, once it can be.
    #[prost(message, optional, tag = "16")]
    pub events: Option<Events>,
    /// Events encrypted for the peer whose push has not gone yet.
    #[prost(message, optional, tag = "17")]
    pub sealed_events: Option<SealedEvents>,
    /// Active security alert (`SECURITY_ALERT_*`).
    #[prost(uint32, tag = "23")]
    pub security_alert: u32,
    /// A replacement session took over before the sealed outbox could be rebuilt from history.
    #[prost(bool, tag = "25")]
    pub needs_requeue_sealed: bool,
    /// Carried initial messages persisted atomically with the mailbox cursor until durably joined.
    #[prost(bytes = "vec", repeated, tag = "26")]
    pub pending_carried_initials: Vec<Vec<u8>>,
    /// Delivery status of the initial greeting (`GREETING_DELIVERY_*`).
    #[prost(uint32, tag = "27")]
    pub greeting_delivery: u32,
    /// Coalesced half-open history index ranges `[start, end)` already acknowledged on screen.
    #[prost(message, repeated, tag = "28")]
    pub acked_ranges: Vec<IndexRange>,
    /// Durable fallback farewells from a previously established session.
    #[prost(message, repeated, tag = "29")]
    pub fallback_farewells: Vec<Farewell>,
    /// Structured single-line preview of the most recent message in this chat.
    #[prost(message, optional, tag = "30")]
    pub last_message: Option<LastMessageRecord>,
    /// Durable flag set when an outbound chat/rekey hits `WriteTokenRejected` while
    /// `!is_known_by_peer()`, keeping the awaiting-acceptance notice stable across reloads and
    /// manual syncs until the peer accepts or a push succeeds.
    #[prost(bool, tag = "31")]
    pub awaiting_peer_acceptance: bool,
    /// Monotonic conversation generation assigned when this contact was created, matching its
    /// `PeerStorageIndex.conversation_gen` and distinguishing recreated conversations with the
    /// same peer across concurrent async flows.
    #[prost(uint64, tag = "32")]
    pub conversation_gen: u64,
    /// Provisional outbound contact created by `start_chat` before final submission confirmation.
    #[prost(bool, tag = "34")]
    pub provisional: bool,
    /// Peer signed `PrekeyManifestV3.generation` targeted by the current active greeting (`0` if unknown).
    #[prost(uint64, tag = "35")]
    pub greeting_target_generation: u64,
    /// Local wall-clock Unix ms when the current active greeting was first transmitted or confirmed.
    #[prost(uint64, tag = "36")]
    pub greeting_sent_at: u64,
    /// Set once a post-2-rotation `CONFIRMED` greeting probe succeeded (`Added { inserted: false }`).
    #[prost(bool, tag = "37")]
    pub greeting_delivery_verified: bool,
    /// Bounded, deduplicated list of attachments confirmed deleted or missing on the server.
    #[prost(message, repeated, tag = "38")]
    pub deleted_attachments: Vec<DeletedAttachment>,
    /// Permanent 64-byte `SLH-DSA-SHA2-256f` root public key of this peer.
    #[prost(bytes = "vec", tag = "39")]
    pub root_pk: Vec<u8>,
    /// Durable overflow download receipt intents waiting for space in `events.downloaded`
    /// (`Round 8e DR #9`), preserving verified receipts across page reloads and teardowns.
    #[prost(message, repeated, tag = "40")]
    pub pending_download_receipts: Vec<PendingDownloadReceipt>,
    /// Sealed Flight-3 `HandshakeConfirm` envelope produced by Alice's
    /// `complete_handshake_challenge_v3` awaiting `PushV3` confirmation on Bob's mailbox.
    #[prost(message, optional, tag = "41")]
    pub pending_handshake_confirm: Option<OutgoingRecord>,
}

/// Durable overflow download receipt intent persisted on [`ContactState`] when `events.downloaded`
/// is at `EVENTS_KEPT` (`Round 8e DR #9`).
#[derive(Clone, PartialEq, Eq, Hash, prost::Message)]
pub struct PendingDownloadReceipt {
    #[prost(uint64, tag = "1")]
    pub history_index: u64,
    #[prost(uint64, tag = "2")]
    pub clock: u64,
    /// Optional 16-byte expected attachment ID bound at download completion.
    #[prost(bytes = "vec", tag = "3")]
    pub attachment_id: Vec<u8>,
    /// Optional 32-byte SHA-256 expected attachment key hash bound at download completion.
    #[prost(bytes = "vec", tag = "4")]
    pub key_hash: Vec<u8>,
}

/// Tombstone for an attachment confirmed deleted or missing on the server (`R22-P3-4`).
#[derive(Clone, PartialEq, Eq, Hash, prost::Message)]
pub struct DeletedAttachment {
    /// 16-byte attachment ID.
    #[prost(bytes = "vec", tag = "1")]
    pub id: Vec<u8>,
    /// Server expiry timestamp in Unix ms (`0` if unknown).
    #[prost(uint64, tag = "2")]
    pub expires: u64,
}

/// Persisted structured preview of the most recent message in a chat.
#[derive(Clone, PartialEq, Eq, Hash, prost::Message)]
pub struct LastMessageRecord {
    #[prost(enumeration = "LastMessageKind", tag = "1")]
    pub kind: i32,
    #[prost(bool, tag = "2")]
    pub outgoing: bool,
    /// Sanitized single-line text, filename, or shared contact label.
    #[prost(string, tag = "3")]
    pub text: String,
}

impl LastMessageRecord {
    pub fn to_view(&self) -> Option<LastMessage> {
        if self.kind == i32::from(LastMessageKind::None) {
            return None;
        }
        let kind = LastMessageKind::try_from(self.kind).unwrap_or(LastMessageKind::Unknown);
        Some(LastMessage {
            kind,
            outgoing: self.outgoing,
            text: self.text.clone(),
        })
    }

    pub fn zeroize_secrets(&mut self) {
        self.text.zeroize();
        self.kind = 0;
        self.outgoing = false;
    }
}

impl Drop for LastMessageRecord {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl ZeroizeOnDrop for LastMessageRecord {}

impl ContactState {
    pub fn zeroize_secrets(&mut self) {
        // `session::proto::SessionState` derives `ZeroizeOnDrop`.
        drop(self.session.take());
        if let Some(mut last) = self.last_message.take() {
            last.zeroize_secrets();
        }
        for buf in &mut self.pending_carried_initials {
            buf.zeroize();
        }
        self.fallback_farewells.clear();
        if let Some(sealed) = &mut self.sealed_events
            && let Some(rec) = &mut sealed.record
        {
            rec.zeroize_secrets();
        }
        if let Some(confirm) = &mut self.pending_handshake_confirm {
            confirm.zeroize_secrets();
        }
    }
}

/// Coalesced half-open history index range `[start, end)` already acknowledged on screen.
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct IndexRange {
    #[prost(uint64, tag = "1")]
    pub start: u64,
    #[prost(uint64, tag = "2")]
    pub end: u64,
}

/// Events encrypted for the peer, waiting to be pushed, see [`ContactState::sealed_events`].
#[derive(Clone, PartialEq, prost::Message)]
pub struct SealedEvents {
    /// The message, encrypted.
    #[prost(message, optional, tag = "1")]
    pub record: Option<OutgoingRecord>,
    /// The ID of the session it was encrypted on.
    #[prost(bytes = "vec", tag = "2")]
    pub session: Vec<u8>,
    /// What it tells, which [`ContactState::events`] forgets once it went.
    #[prost(message, optional, tag = "3")]
    pub events: Option<Events>,
}

/// A message this client pushed, waiting for the peer to read it, or to download its attachment.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Awaiting {
    /// Its place, which events name it by.
    #[prost(uint64, tag = "1")]
    pub place: u64,
    /// Its entry in the history.
    #[prost(uint64, tag = "2")]
    pub history_index: u64,
    /// Whether the peer read it already, its attachment waiting to be downloaded.
    #[prost(bool, tag = "3")]
    pub read: bool,
    /// Whether it is an attachment, which waits for both.
    #[prost(bool, tag = "4")]
    pub attachment: bool,
    /// SHA-256 digest of the serialized [`Kind`] bytes in history/file records, verified before
    /// reconstructing an outbox resend on peer chat deletion.
    #[prost(bytes = "vec", tag = "5")]
    pub content_digest: Vec<u8>,
    /// Original chronological `HistoryEntry.place` when an abandoned resend's `HistoryEntry`
    /// kept its pre-resend display position (`prior_place`) while `Awaiting.place` tracks the
    /// newer retry clock (`R7-7`), allowing late receipts for the retry clock to match.
    #[prost(uint64, tag = "6")]
    pub entry_place: u64,
    /// Set when the sender explicitly cancelled a held dispatched row via `cancel_held` (`R8-1`):
    /// the row remains eligible for late peer receipts (`Read`/`Downloaded`) if the original push
    /// reached the peer, but MUST NOT be automatically resent on a later peer chat deletion.
    #[prost(bool, tag = "7")]
    pub cancelled_by_sender: bool,
    /// Set when this `Awaiting` row was created from an unconfirmed `Step::Unknown` / corrupt
    /// dispatched drop (`Delivery::Pending`, never confirmed `Sent`) (`R8-6`): a later peer
    /// deletion still protects the completed relay blob (`blob_may_be_announced = true`), but MUST
    /// NOT promote unconfirmed delivery to `previously_announced = true` / `Delivery::Sent`.
    #[prost(bool, tag = "8")]
    pub delivery_unconfirmed: bool,
}

/// An attachment being uploaded, keyed by its immutable client `attempt_id` so promoting from
/// `UPLOAD_PHASE_WAITING` to `UPLOAD_PHASE_UPLOADING` updates the exact same record in place.
#[derive(Clone, PartialEq, prost::Message)]
#[prost(skip_debug)]
pub struct PendingUpload {
    /// Immutable 16-byte client attempt ID (primary key in IndexedDB and `UploadView`).
    #[prost(bytes = "vec", tag = "1")]
    pub attempt_id: Vec<u8>,
    /// 16-byte relay upload token (empty while `UPLOAD_PHASE_WAITING`).
    #[prost(bytes = "vec", tag = "2")]
    pub token: Vec<u8>,
    /// 32-byte attachment encryption key (empty while `UPLOAD_PHASE_WAITING`).
    #[prost(bytes = "vec", tag = "3")]
    pub key: Vec<u8>,
    #[prost(string, tag = "4")]
    pub name: String,
    #[prost(string, tag = "5")]
    pub mime: String,
    #[prost(uint64, tag = "6")]
    pub size: u64,
    /// Chunks the server has, which the upload goes on after.
    #[prost(uint32, tag = "7")]
    pub uploaded: u32,
    /// Chunks that may have been encrypted, and so may be on their way.
    #[prost(uint32, tag = "8")]
    pub encrypted: u32,
    /// SHA-256 of the file's first `encrypted` chunks.
    #[prost(bytes = "vec", tag = "9")]
    pub prefix_hash: Vec<u8>,
    /// History entry index owned by this upload in the chat with `peer`.
    #[prost(uint64, tag = "12")]
    pub history_index: u64,
    /// When the server deletes it, in milliseconds since the Unix epoch; 0 if it did not say.
    #[prost(uint64, tag = "13")]
    pub expires: u64,
    /// Explicit upload lifecycle phase (`UPLOAD_PHASE_WAITING` or `UPLOAD_PHASE_UPLOADING`).
    #[prost(uint32, tag = "14")]
    pub phase: u32,
    /// SHA-256 of chunk `uploaded` persisted before encrypting it (`encrypted == uploaded + 1`),
    /// passed to `Upload::resume_with_digests` so resumed uploads verify exact plaintext identity.
    #[prost(bytes = "vec", tag = "15")]
    pub sealed_chunk_hash: Vec<u8>,
    /// 16-byte relay-assigned attachment ID (empty while `UPLOAD_PHASE_WAITING`).
    #[prost(bytes = "vec", tag = "16")]
    pub relay_id: Vec<u8>,
    /// Conversation generation of `peer` bound at upload creation.
    #[prost(uint64, tag = "17")]
    pub conversation_gen: u64,
    /// Whether this upload carries encrypted voice-message metadata.
    #[prost(bool, tag = "18")]
    pub voice_note: bool,
    /// Recorded voice-message duration in milliseconds.
    #[prost(uint32, tag = "19")]
    pub duration_ms: u32,
    /// Quantized voice-message waveform peaks (`0..=255`, max 128 bytes).
    #[prost(bytes = "vec", tag = "20")]
    pub waveform: Vec<u8>,
}

impl PendingUpload {
    pub fn is_waiting(&self) -> bool {
        self.phase == UPLOAD_PHASE_WAITING
    }

    pub fn is_uploading(&self) -> bool {
        self.phase == UPLOAD_PHASE_UPLOADING
    }

    pub fn attempt_id_array(&self) -> Option<[u8; 16]> {
        self.attempt_id.as_slice().try_into().ok()
    }

    pub fn relay_id_array(&self) -> Option<[u8; 16]> {
        self.relay_id.as_slice().try_into().ok()
    }

    /// Zeroize any previous `prefix_hash` bytes before replacing the buffer (`P3-11`).
    pub fn replace_prefix_hash(&mut self, next: Vec<u8>) {
        self.prefix_hash.zeroize();
        self.prefix_hash = next;
    }

    /// Zeroize any previous `sealed_chunk_hash` bytes before replacing the buffer (`P3-11`).
    pub fn replace_sealed_chunk_hash(&mut self, next: Vec<u8>) {
        self.sealed_chunk_hash.zeroize();
        self.sealed_chunk_hash = next;
    }

    /// Zeroize and release `sealed_chunk_hash` once the sealed chunk is acknowledged (`P3-11`).
    pub fn clear_sealed_chunk_hash(&mut self) {
        self.sealed_chunk_hash.zeroize();
        self.sealed_chunk_hash.clear();
    }

    /// Validate all structural & semantic invariants of a persisted [`PendingUpload`] (`P2-8`),
    /// returning the validated non-zero `total_chunks` count on success.
    pub fn validate(&self) -> std::result::Result<u32, &'static str> {
        if self.attempt_id.len() != 16 {
            return Err("invalid attempt_id length");
        }
        if self.size > crate::engine::MAX_FILE_SIZE as u64 {
            return Err("upload size exceeds maximum");
        }
        let total_chunks = u32::try_from(session::attachment::chunk_count(self.size))
            .ok()
            .filter(|&c| c > 0)
            .ok_or("invalid chunk count")?;
        match self.phase {
            UPLOAD_PHASE_WAITING => {
                if !self.relay_id.is_empty()
                    || !self.key.is_empty()
                    || !self.token.is_empty()
                    || self.uploaded != 0
                    || self.encrypted != 0
                    || !self.prefix_hash.is_empty()
                    || !self.sealed_chunk_hash.is_empty()
                {
                    return Err("waiting upload contains unexpected uploading fields");
                }
                Ok(total_chunks)
            }
            UPLOAD_PHASE_UPLOADING => {
                if self.relay_id.len() != 16
                    || self.key.len() != session::attachment::KEY_LENGTH
                    || self.token.len() != 16
                {
                    return Err("uploading record has invalid relay credentials");
                }
                if self.uploaded > self.encrypted || self.encrypted > total_chunks {
                    return Err("upload watermarks out of bounds");
                }
                if self.encrypted.saturating_sub(self.uploaded) > 1 {
                    return Err("upload has more than one unacknowledged encrypted chunk");
                }
                if !self.prefix_hash.is_empty() && self.prefix_hash.len() != 32 {
                    return Err("invalid prefix_hash length");
                }
                if self.encrypted > 0 && self.prefix_hash.len() != 32 {
                    return Err("missing prefix_hash for encrypted chunks");
                }
                if !self.sealed_chunk_hash.is_empty() && self.sealed_chunk_hash.len() != 32 {
                    return Err("invalid sealed_chunk_hash length");
                }
                if self.encrypted == self.uploaded && !self.sealed_chunk_hash.is_empty() {
                    return Err("stale sealed_chunk_hash without pending encrypted chunk");
                }
                Ok(total_chunks)
            }
            _ => Err("unsupported upload phase"),
        }
    }

    fn clear_secrets(&mut self) {
        self.token.zeroize();
        self.key.zeroize();
        self.prefix_hash.zeroize();
        self.sealed_chunk_hash.zeroize();
        self.waveform.zeroize();
        self.duration_ms = 0;
        self.voice_note = false;
    }
}

impl Drop for PendingUpload {
    fn drop(&mut self) {
        self.clear_secrets();
    }
}

impl ZeroizeOnDrop for PendingUpload {}

impl fmt::Debug for PendingUpload {
    /// Shows no filename, key, token, waveform, or hash.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingUpload")
            .field("name_len", &self.name.len())
            .field("size", &self.size)
            .field("uploaded", &self.uploaded)
            .field("encrypted", &self.encrypted)
            .field("phase", &self.phase)
            .finish_non_exhaustive()
    }
}

/// A message not pushed yet, whose [`OutgoingRecord`] is kept apart.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Outgoing {
    /// Its entry in the history.
    #[prost(uint64, tag = "2")]
    pub history_index: u64,
    /// Whether it is encrypted, as it goes next.
    #[prost(bool, tag = "4")]
    pub sealed: bool,
    /// Its place, given as it was encrypted.
    #[prost(uint64, tag = "5")]
    pub clock: u64,
    /// It is an attachment whose upload has not started.
    #[prost(bool, tag = "6")]
    pub awaits_upload: bool,
    /// SHA-256 digest of the serialized [`Kind`] bytes in history/file records, verified before
    /// reconstructing a missing/corrupt or requeued [`OutgoingRecord`].
    #[prost(bytes = "vec", tag = "7")]
    pub content_digest: Vec<u8>,
    /// Persisted before transmitting `PushV2` so a reload or lost response after a concurrent
    /// rekey reconciles the exact same `client_message_id` idempotently instead of unsealing and
    /// duplicating delivery; cleared only on definitive relay non-delivery.
    #[prost(bool, tag = "8")]
    pub dispatched: bool,
    /// Authenticated 16-byte attachment ID when this outbox entry announces an attachment pointer,
    /// allowing `Engine::flush` and orphan-upload recovery to identify unuploaded 0-chunk
    /// attachments even if the separate `HistoryEntry` record is missing (`R14-P2-2`, `R14-P2-3`).
    #[prost(bytes = "vec", tag = "9")]
    pub attachment_id: Vec<u8>,
    /// Authenticated marker set when this outbox entry is known NOT to be an attachment (e.g. a
    /// text message), persisted across sealing so a missing `HistoryEntry` on a sealed row can
    /// never fall back to an index-only stale `ANNOUNCED` upload checkpoint (`R43-P2-5`).
    #[prost(bool, tag = "10")]
    pub non_attachment: bool,
    /// Authenticated attachment expiry timestamp (`AttachmentPointer.expires`, ms since Unix
    /// epoch; `Some(0)` means verified no expiry) bound when queued, promoted, or sealed from a
    /// digest-verified `OutgoingRecord`, preventing a damaged `HistoryEntry.expires` from
    /// discarding a valid attachment (`R43-P2-7`).
    #[prost(uint64, optional, tag = "11")]
    pub attachment_expires: Option<u64>,
    /// Immutable 16-byte client upload `attempt_id` linking this outbox row directly to its
    /// [`PendingUpload`] (present for both `WaitingSignIn` and `Uploading` attachment rows).
    #[prost(bytes = "vec", tag = "12")]
    pub upload_attempt_id: Vec<u8>,
    /// Persisted marker set when an outbox row is a requeued resend of an attachment whose pointer
    /// was already announced/delivered to the peer in an earlier session (even if `HistoryEntry`
    /// was reset back to `Delivery::Pending`). Prevents local chat deletion, held-row cancellation,
    /// or resend refusal from destroying the completed relay blob.
    #[prost(bool, tag = "13")]
    pub previously_announced: bool,
    /// Persisted marker set on a `dispatched` outbox row when the peer sends `Deleted` before the
    /// row's delayed `PushV2` response reconciles, ensuring the unread message/attachment is
    /// requeued for the replacement chat once the original push settles.
    #[prost(bool, tag = "14")]
    pub resend_after_delete: bool,
    /// Original chronological `HistoryEntry.place` saved when staging an unread resend (which
    /// temporarily sets `place = 0` while pending), restored if the resend is later abandoned so
    /// the message returns to its original position instead of sticking at the end of the chat.
    #[prost(uint64, tag = "15")]
    pub prior_place: u64,
    /// Persisted marker set whenever an outbox row is restaged after an earlier wire dispatch whose
    /// delivery status was unknown (`Step::Unknown`) or confirmed (`Step::Pushed`), guaranteeing that
    /// chat deletion or resend abandonment NEVER stages an unconditional delete for a completed
    /// relay blob whose pointer may already have reached the peer (`R7-1`).
    #[prost(bool, tag = "16")]
    pub blob_may_be_announced: bool,
}

impl Outgoing {
    /// Whether an earlier wire dispatch for this message may have delivered its attachment pointer
    /// to the peer, so a completed relay blob MUST NOT be unconditionally deleted on chat delete
    /// or resend abandonment.
    pub fn protects_completed_blob(&self) -> bool {
        self.previously_announced || self.blob_may_be_announced
    }
}

/// What a message not pushed yet is: its content, encrypted just before it goes.
#[derive(Clone, PartialEq, prost::Message)]
#[prost(skip_debug)]
pub struct OutgoingRecord {
    /// The message, once encrypted.
    #[prost(message, optional, tag = "1")]
    pub message: Option<party::EncryptedMessage>,
    /// Its content, until it is encrypted.
    #[prost(bytes = "vec", tag = "3")]
    pub content: Vec<u8>,
    /// Raw 32-byte mailbox write token for this sealed message (`PushV2Request.write_token`).
    #[prost(bytes = "vec", tag = "4")]
    pub write_token: Vec<u8>,
    /// Optional encoded `InitialMessageV2` carried alongside this sealed message.
    #[prost(bytes = "vec", tag = "5")]
    pub carried_initial: Vec<u8>,
    /// Session ID that produced `message`, `write_token`, and `carried_initial`.
    #[prost(bytes = "vec", tag = "6")]
    pub session_id: Vec<u8>,
}

impl OutgoingRecord {
    /// Build an unsealed [`OutgoingRecord`] carrying plaintext `content` bytes waiting to be
    /// encrypted once its position in the chat is fixed.
    pub fn unsealed(content: Vec<u8>) -> Self {
        Self {
            message: None,
            content,
            write_token: Vec::new(),
            carried_initial: Vec::new(),
            session_id: Vec::new(),
        }
    }

    /// Build a sealed [`OutgoingRecord`] bound to `session_id`.
    pub fn sealed(sealed: Sealed, session_id: &[u8]) -> Self {
        Self {
            message: Some(sealed.message.clone()),
            content: vec![],
            write_token: sealed.write_token.to_vec(),
            carried_initial: sealed
                .initial_message
                .as_ref()
                .map(|bytes| bytes.to_vec())
                .unwrap_or_default(),
            session_id: session_id.to_vec(),
        }
    }

    /// Reconstruct and structurally validate a [`Sealed`] payload via
    /// [`Sealed::from_persisted_parts`] (checking non-empty header/ciphertext, push limits,
    /// 32-byte `write_token`, and decodability of any `carried_initial`, `B3-P2-5`).
    pub fn to_sealed(&self) -> Option<Sealed> {
        let message = self.message.clone()?;
        let write_token: [u8; 32] = self.write_token.as_slice().try_into().ok()?;
        let initial_message = (!self.carried_initial.is_empty())
            .then(|| Bytes::copy_from_slice(&self.carried_initial));
        Sealed::from_persisted_parts(message, Zeroizing::new(write_token), initial_message).ok()
    }

    /// Build a wire [`PushV3Request`] for `recipient` if this record holds a valid sealed message
    /// and 32-byte `write_token`.
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub fn to_push_v3_request(&self, recipient: &AccountId) -> Option<PushV3Request> {
        let message = self.message.clone()?;
        let write_token: [u8; 32] = self.write_token.as_slice().try_into().ok()?;
        let initial_message = if self.carried_initial.is_empty() {
            None
        } else {
            Some(session::protocol::mailbox_v3::decode_carried_initial(
                &self.carried_initial,
            )?)
        };
        let client_message_id = Bytes::copy_from_slice(&Sealed::client_message_id_for(&message));
        Some(PushV3Request {
            recipient_account_id: Bytes::copy_from_slice(recipient.as_bytes()),
            message: Some(message),
            initial_message,
            client_message_id,
            write_token: Bytes::copy_from_slice(&write_token),
        })
    }

    /// Wipe plaintext content, write token, carried initial, and session binding.
    pub fn zeroize_secrets(&mut self) {
        self.content.zeroize();
        self.write_token.zeroize();
        self.carried_initial.zeroize();
        self.session_id.zeroize();
    }
}

impl Drop for OutgoingRecord {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl ZeroizeOnDrop for OutgoingRecord {}

impl fmt::Debug for OutgoingRecord {
    /// Shows no plaintext content, write token, or ciphertext bytes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutgoingRecord")
            .field("has_message", &self.message.is_some())
            .field("content_len", &self.content.len())
            .field("has_write_token", &(self.write_token.len() == 32))
            .field("has_carried_initial", &!self.carried_initial.is_empty())
            .field("session_id_len", &self.session_id.len())
            .finish()
    }
}

/// The bytes of a file in the history.
#[derive(Clone, PartialEq, prost::Message)]
#[prost(skip_debug)]
pub struct FileRecord {
    #[prost(bytes = "vec", tag = "1")]
    pub data: Vec<u8>,
}

impl fmt::Debug for FileRecord {
    /// Shows only payload byte length; never dumps file bytes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileRecord")
            .field("data_len", &self.data.len())
            .finish()
    }
}

impl Drop for FileRecord {
    fn drop(&mut self) {
        self.data.zeroize();
    }
}

impl ZeroizeOnDrop for FileRecord {}

/// A message telling a peer that this client deleted the chat, not pushed yet.
#[derive(Clone, PartialEq, prost::Message)]
#[prost(skip_debug)]
pub struct Farewell {
    /// Encoded `protocol::mailbox_v3::PushV3Request` preserving carried `InitialBodyV3`
    /// and the 32-byte `write_token`.
    #[prost(bytes = "vec", tag = "3")]
    pub push_v3: Vec<u8>,
}

impl Farewell {
    /// Recipient account ID of this farewell.
    pub fn recipient(&self) -> Option<AccountId> {
        if self.push_v3.is_empty() {
            return None;
        }
        PushV3Request::decode(self.push_v3.as_slice())
            .ok()
            .and_then(|v3| AccountId::from_slice(v3.recipient_account_id.as_ref()).ok())
    }
}

impl Drop for Farewell {
    fn drop(&mut self) {
        self.push_v3.zeroize();
    }
}

impl ZeroizeOnDrop for Farewell {}

impl fmt::Debug for Farewell {
    /// Shows no encoded `PushV3Request` / `write_token` bytes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Farewell")
            .field("push_v3_len", &self.push_v3.len())
            .finish()
    }
}

/// Compact local call summary stored inside encrypted Vault history (`HistoryEntry.call_log`).
#[derive(Clone, PartialEq, Eq, Hash, prost::Message)]
pub struct CallLogEntry {
    #[prost(bool, tag = "1")]
    pub video: bool,
    #[prost(bool, tag = "2")]
    pub outgoing: bool,
    #[prost(enumeration = "CallLogOutcome", tag = "3")]
    pub outcome: i32,
    #[prost(uint64, optional, tag = "4")]
    pub duration_secs: Option<u64>,
}

/// A message sent or received.
#[derive(Clone, PartialEq, prost::Message)]
#[prost(skip_debug)]
pub struct HistoryEntry {
    #[prost(bool, tag = "1")]
    pub outgoing: bool,
    /// When it was sent or received.
    #[prost(uint64, tag = "2")]
    pub at: u64,
    /// Its content, with the clock its sender gave it.
    #[prost(message, optional, tag = "3")]
    pub content: Option<Content>,
    /// How far it got, if it is this client's.
    #[prost(enumeration = "Delivery", tag = "4")]
    pub delivery: i32,
    /// Its place in the chat.
    #[prost(uint64, tag = "5")]
    pub place: u64,
    /// The size of its file, if its content is one, whose bytes are in a record of their own.
    #[prost(uint64, tag = "6")]
    pub file: u64,
    /// The MIME type of its file, if it is an image, a video or audio, by its first bytes.
    #[prost(string, tag = "7")]
    pub media: String,
    /// The sort of its file, by its content, which the chat's file browser groups it by.
    #[prost(enumeration = "Sort", tag = "8")]
    pub sort: i32,
    /// Whether its attachment, if its content is one, is gone from the server.
    #[prost(bool, tag = "9")]
    pub gone: bool,
    /// Whether this entry represents a message whose skipped ratchet key was evicted before arrival.
    #[prost(bool, tag = "10")]
    pub evicted: bool,
    /// Whether this client has durably queued the `Downloaded` receipt for this incoming attachment
    /// (`R33-P3-7`), ensuring reload/crash between final `put_chunk` and receipt persistence still
    /// delivers the receipt on replay/open without repeating receipts once queued.
    #[prost(bool, tag = "11")]
    pub downloaded_notified: bool,
    /// Whether this entry's empty attachment pointer was synthesized by local recovery (missing,
    /// corrupt, or kindless history tombstoning, `R57-P3-3`), so `Contact::message_at` renders it
    /// consistently as `Body::Unknown` on both incremental updates and chat reopen without
    /// misclassifying authoritative unnamed zero-byte attachments.
    #[prost(bool, tag = "12")]
    pub synthetic_attachment_placeholder: bool,
    /// Compact local call summary when this history entry records a call event.
    #[prost(message, optional, tag = "13")]
    pub call_log: Option<CallLogEntry>,
}

impl fmt::Debug for HistoryEntry {
    /// Shows only structural metadata; never prints plaintext message text, filenames, or keys.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HistoryEntry")
            .field("outgoing", &self.outgoing)
            .field("at", &self.at)
            .field("has_content", &self.content.is_some())
            .field("delivery", &self.delivery)
            .field("place", &self.place)
            .field("file", &self.file)
            .field("sort", &self.sort)
            .field("gone", &self.gone)
            .field("evicted", &self.evicted)
            .field("downloaded_notified", &self.downloaded_notified)
            .field(
                "synthetic_attachment_placeholder",
                &self.synthetic_attachment_placeholder,
            )
            .field("has_call_log", &self.call_log.is_some())
            .finish()
    }
}

impl HistoryEntry {
    /// Whether this entry carries inline file or image bytes that will be stored in a separate
    /// [`FileRecord`] when persisted.
    pub(crate) fn has_inline_file(&self) -> bool {
        match self.content.as_ref().and_then(|c| c.kind.as_ref()) {
            Some(Kind::File(file)) => !file.data.is_empty(),
            Some(Kind::Image(data)) => !data.is_empty(),
            _ => false,
        }
    }

    /// The entry without the bytes of its file, if any, which it notes, and the bytes.
    pub(crate) fn without_file(&self) -> (ZeroizingHistoryEntry, Option<Zeroizing<Vec<u8>>>) {
        let mut entry = ZeroizingHistoryEntry::new(self.clone());
        let data = match entry
            .0
            .as_mut()
            .and_then(|e| e.content.as_mut())
            .and_then(|content| content.kind.as_mut())
        {
            Some(Kind::File(file)) if !file.data.is_empty() => {
                let media = preview::media_mime(&file.name, &file.mime, &file.data)
                    .unwrap_or_default()
                    .to_string();
                let sort: i32 = preview::sort(&file.name, &file.mime, &file.data).into();
                let data = std::mem::take(&mut file.data);
                if let Some(e) = entry.0.as_mut() {
                    e.media = media;
                    e.sort = sort;
                }
                data
            }
            Some(Kind::Image(data)) if !data.is_empty() => {
                let media = preview::media_mime("image", "", data)
                    .unwrap_or_default()
                    .to_string();
                let sort: i32 = preview::sort("image", "", data).into();
                let data = std::mem::take(data);
                if let Some(e) = entry.0.as_mut() {
                    e.media = media;
                    e.sort = sort;
                }
                data
            }
            _ => return (entry, None),
        };
        if let Some(e) = entry.0.as_mut() {
            e.file = data.len() as u64;
        }
        (entry, Some(Zeroizing::new(data)))
    }

    /// Wipe sensitive plaintext/key material (including `Kind::Hello.name`, `content.call_signal`,
    /// and `call_log`) from this copy (`R48-P3-3`).
    pub fn zeroize_secrets(&mut self) {
        if let Some(content) = self.content.as_mut() {
            if let Some(kind) = content.kind.as_mut() {
                wipe_kind(kind);
            }
            if let Some(signal) = content.call_signal.as_mut() {
                signal.zeroize();
            }
            content.call_signal = None;
        }
        self.call_log = None;
    }
}

/// Compute the inclusive `[first, last]` history index bounds for `(history_len, limit)`.
fn history_bounds(history_len: u64, limit: u64) -> Option<(u64, u64)> {
    if limit == 0 {
        return None;
    }
    let last = history_len.checked_sub(1)?;
    let first = history_len.saturating_sub(limit);
    Some((first, last))
}

/// Mutation to apply to a [`PendingUpload`] inside an atomic [`Vault::commit_upload_tx`] transaction.
pub enum UploadMutation<'a> {
    /// Leave existing upload records untouched.
    None,
    /// Upsert `upload` at `(peer, upload.attempt_id)` with monotonic watermark/phase verification.
    Upsert {
        peer: AccountId,
        upload: &'a PendingUpload,
    },
    /// Upsert `upload` together with an encrypted browser-generated recording source blob
    /// (`Round 8e H2`) atomically in the same IndexedDB transaction.
    UpsertWithSource {
        peer: AccountId,
        upload: &'a PendingUpload,
        source_bytes: &'a [u8],
    },
    /// Delete the upload record, any persisted upload source blob, and checkpoint at
    /// `(peer, attempt_id)`.
    Delete {
        peer: AccountId,
        attempt_id: [u8; 16],
    },
}

type UploadCheckpointMap = BTreeMap<(AccountId, [u8; 16]), UploadCheckpoint>;

fn upload_checkpoints_to_proto(map: &UploadCheckpointMap) -> Vec<UploadCheckpoint> {
    map.values().cloned().collect()
}

fn validate_upload_checkpoint(cp: &UploadCheckpoint) -> Result<(AccountId, [u8; 16])> {
    let peer = AccountId::from_slice(cp.peer.as_slice())
        .map_err(|_| Error::Corrupt("upload checkpoint has invalid peer identifier".into()))?;
    let attempt_id = <[u8; 16]>::try_from(cp.attempt_id.as_slice())
        .map_err(|_| Error::Corrupt("upload checkpoint has invalid attempt_id length".into()))?;
    if !matches!(cp.phase, UPLOAD_PHASE_WAITING | UPLOAD_PHASE_UPLOADING) {
        return Err(Error::Corrupt(format!(
            "upload checkpoint has invalid phase {}",
            cp.phase
        )));
    }
    if cp.revision == 0 {
        return Err(Error::Corrupt(
            "upload checkpoint has invalid revision 0".into(),
        ));
    }
    if cp.uploaded > cp.encrypted {
        return Err(Error::Corrupt(
            "upload checkpoint uploaded watermark exceeds encrypted watermark".into(),
        ));
    }
    if !cp.relay_id.is_empty() && cp.relay_id.len() != 16 {
        return Err(Error::Corrupt(
            "upload checkpoint has invalid relay_id length".into(),
        ));
    }
    Ok((peer, attempt_id))
}

fn upload_checkpoints_from_proto(list: &[UploadCheckpoint]) -> Result<UploadCheckpointMap> {
    let mut map = BTreeMap::new();
    for cp in list {
        let key = validate_upload_checkpoint(cp)?;
        if map.insert(key, cp.clone()).is_some() {
            return Err(Error::Corrupt(
                "duplicate upload checkpoint for same peer and attempt_id".into(),
            ));
        }
    }
    Ok(map)
}

fn upsert_upload_checkpoint(
    checkpoints: &mut UploadCheckpointMap,
    peer: &AccountId,
    upload: &PendingUpload,
    revision: u64,
) -> Result<()> {
    let cp = UploadCheckpoint::from_upload(peer, upload, revision);
    let key = validate_upload_checkpoint(&cp)?;
    if let Some(existing) = checkpoints.get_mut(&key) {
        // Never allow a racing or stale save to roll back an upload's phase, encryption, or upload
        // watermark, or alter its immutable conversation_gen / relay_id once assigned.
        if upload.phase < existing.phase
            || upload.encrypted < existing.encrypted
            || upload.uploaded < existing.uploaded
            || (existing.conversation_gen != 0
                && upload.conversation_gen != existing.conversation_gen)
            || (!existing.relay_id.is_empty() && upload.relay_id != existing.relay_id)
        {
            return Err(Error::Corrupt(
                "refused to roll back upload encryption checkpoint".into(),
            ));
        }
        *existing = cp;
    } else {
        checkpoints.insert(key, cp);
    }
    Ok(())
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod upload_checkpoint_monotonic_tests {
    use super::*;

    #[test]
    fn sealed_identity_root_binds_vault_and_account_and_survives_rewrap() {
        let root_key = [0x31; 32];
        let id = [0x21; 16];
        let pk = RootPublicKey::from_bytes([0xa7; 64]);
        let sk = [0xb3; ROOT_SECRET_KEY_LENGTH];
        let identity = IdentityWrapKey::derive(&id, &root_key);
        let sealed = identity.seal(&id, &pk, &sk).unwrap();
        assert_eq!(sealed.len(), NONCE_LEN + ROOT_SECRET_KEY_LENGTH + TAG_LEN);
        assert_eq!(
            IdentityWrapKey::derive(&id, &root_key)
                .open(&id, &pk, &sealed)
                .unwrap()
                .as_bytes(),
            &sk
        );
        assert!(identity.open(&[1; 16], &pk, &sealed).is_err());
        assert!(
            identity
                .open(&id, &RootPublicKey::from_bytes([1; 64]), &sealed)
                .is_err()
        );
        assert!(
            IdentityWrapKey::derive(&id, &[3; 32])
                .open(&id, &pk, &sealed)
                .is_err()
        );
        let keys = VaultKeys::derive(&id, &root_key);
        assert!(open_bytes(&keys.state_key, &IdentityWrapKey::aad(&id, &pk), &sealed).is_none());
        assert!(open_bytes(&keys.record_key, &IdentityWrapKey::aad(&id, &pk), &sealed).is_none());
        let bytes = AppState {
            sealed_identity_root: sealed,
            ..Default::default()
        }
        .encode_to_vec();
        assert!(!bytes.windows(sk.len()).any(|w| w == sk));
        assert!(
            LegacyIdentityRoot::decode(bytes.as_slice())
                .unwrap()
                .bytes
                .is_empty()
        );
    }

    #[test]
    fn upsert_upload_checkpoint_rejects_encrypted_or_uploaded_or_phase_rollback() {
        let peer = AccountId::from_bytes([0x11u8; 32]);
        let attempt_id = [0x22u8; 16];
        let mut checkpoints = UploadCheckpointMap::new();
        let mut upload = PendingUpload::default();
        upload.attempt_id = attempt_id.to_vec();
        upload.relay_id = vec![0x33u8; 16];
        upload.phase = UPLOAD_PHASE_UPLOADING;
        upload.conversation_gen = 1;
        upload.encrypted = 3;
        upload.uploaded = 2;
        upsert_upload_checkpoint(&mut checkpoints, &peer, &upload, 1).unwrap();
        assert_eq!(checkpoints.len(), 1);
        assert_eq!(checkpoints[&(peer, attempt_id)].encrypted, 3);
        assert_eq!(checkpoints[&(peer, attempt_id)].uploaded, 2);

        // Equal or advancing watermarks succeed.
        upload.uploaded = 3;
        upsert_upload_checkpoint(&mut checkpoints, &peer, &upload, 2).unwrap();
        assert_eq!(checkpoints[&(peer, attempt_id)].uploaded, 3);
        assert_eq!(checkpoints[&(peer, attempt_id)].revision, 2);

        // Rolling back `encrypted` MUST be rejected without mutating existing checkpoint.
        let mut stale_enc = upload.clone();
        stale_enc.encrypted = 2;
        assert!(matches!(
            upsert_upload_checkpoint(&mut checkpoints, &peer, &stale_enc, 3),
            Err(Error::Corrupt(_))
        ));
        assert_eq!(checkpoints[&(peer, attempt_id)].encrypted, 3);
        assert_eq!(checkpoints[&(peer, attempt_id)].revision, 2);

        // Rolling back `uploaded` MUST also be rejected.
        let mut stale_up = upload.clone();
        stale_up.uploaded = 2;
        assert!(matches!(
            upsert_upload_checkpoint(&mut checkpoints, &peer, &stale_up, 4),
            Err(Error::Corrupt(_))
        ));
        assert_eq!(checkpoints[&(peer, attempt_id)].uploaded, 3);

        // Rolling back `phase` (`Uploading -> Waiting`) MUST also be rejected.
        let mut stale_phase = upload.clone();
        stale_phase.phase = UPLOAD_PHASE_WAITING;
        assert!(matches!(
            upsert_upload_checkpoint(&mut checkpoints, &peer, &stale_phase, 5),
            Err(Error::Corrupt(_))
        ));
        assert_eq!(
            checkpoints[&(peer, attempt_id)].phase,
            UPLOAD_PHASE_UPLOADING
        );
    }
}

fn remove_upload_checkpoint(
    checkpoints: &mut UploadCheckpointMap,
    peer: &AccountId,
    attempt_id: &[u8],
) {
    if let Ok(id) = <[u8; 16]>::try_from(attempt_id) {
        checkpoints.remove(&(*peer, id));
    }
}

fn find_upload_checkpoint<'a>(
    checkpoints: &'a UploadCheckpointMap,
    peer: &AccountId,
    attempt_id: &[u8],
) -> Option<&'a UploadCheckpoint> {
    let id = <[u8; 16]>::try_from(attempt_id).ok()?;
    checkpoints.get(&(*peer, id))
}

/// Outcome of loading a single tracked upload record during batched recovery.
#[derive(Debug)]
pub enum LoadedUpload {
    /// Upload record decrypted and matched its authenticated `STATE` checkpoint.
    Intact(Box<PendingUpload>),
    /// Upload record was missing, malformed, failed authentication, or mismatched its checkpoint.
    MissingOrCorrupt,
}

/// Result of a single-transaction recovery page read over a chat's history range.
#[derive(Debug, Default)]
pub struct HistoryRecoveryPage {
    /// All intact history entries in ascending index order.
    pub entries: Vec<(u64, HistoryEntry)>,
    /// Indices in the requested window whose records were corrupt or unreadable.
    pub corrupt_indices: Vec<u64>,
    /// Diagnostic reason from the first corrupt record encountered, if any.
    pub first_corrupt_reason: Option<String>,
}

fn decode_upload_with_checkpoint(
    record_key: &[u8; 32],
    record_epoch: u64,
    cp: &UploadCheckpoint,
    peer: &AccountId,
    sealed: &[u8],
) -> Option<PendingUpload> {
    let aad = upload_aad(peer, &cp.attempt_id, record_epoch, cp.revision);
    let plain = open_bytes(record_key, &aad, sealed)?;
    let upload = PendingUpload::decode(plain.as_slice()).ok()?;
    cp.matches(peer, &upload).then_some(upload)
}

/// Pre-KDF inspection result for the browser vault header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultPresence {
    /// No vault exists in IndexedDB.
    None,
    /// A compatible v4 vault exists and can be unlocked with a passphrase.
    Compatible,
    /// A vault with an incompatible schema version exists (detected pre-KDF) and requires reset.
    IncompatibleVersion(u32),
}

#[derive(Debug)]
pub enum Error {
    /// IndexedDB or localStorage failed, e.g. storage is disabled in a private window.
    Storage(String),
    /// Browser storage quota was exhausted (IndexedDB `QuotaExceededError`).
    QuotaExceeded(String),
    /// The passphrase does not open the vault.
    WrongPassphrase,
    /// Key derivation was explicitly cancelled by the user or aborted on `pagehide`.
    Cancelled,
    /// The ephemeral `vault_kdf` worker failed or timed out.
    Kdf(String),
    /// Existing vault has an unsupported/legacy or newer schema version (detected pre-KDF).
    IncompatibleVersion(u32),
    /// A record does not decode, failed parameter validation, or failed rollback/integrity check.
    Corrupt(String),
    /// The vault revision changed underneath this tab (concurrent writer detected via CAS).
    Conflict { expected: u64, actual: u64 },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(e) => write!(f, "the browser's storage failed: {e}"),
            Self::QuotaExceeded(e) => write!(f, "browser storage quota exceeded: {e}"),
            Self::WrongPassphrase => write!(f, "wrong passphrase"),
            Self::Cancelled => write!(f, "key derivation was cancelled"),
            Self::Kdf(e) => f.write_str(e),
            Self::IncompatibleVersion(v) => write!(
                f,
                "incompatible vault format version {v} (expected v{VAULT_VERSION_V4})"
            ),
            Self::Corrupt(e) => write!(f, "the vault is corrupt: {e}"),
            Self::Conflict { expected, actual } => write!(
                f,
                "the vault was modified elsewhere (expected revision {expected}, found {actual}); reload this page"
            ),
        }
    }
}

impl From<KdfError> for Error {
    fn from(error: KdfError) -> Self {
        match error {
            KdfError::Cancelled => Self::Cancelled,
            KdfError::InvalidParams(msg) => Self::Corrupt(msg),
            KdfError::StartupTimeout | KdfError::Timeout => Self::Kdf(error.to_string()),
            KdfError::Worker(msg) => Self::Kdf(msg),
        }
    }
}

impl std::error::Error for Error {}

fn classify_dom_exception_parts(name: &str, message: &str) -> Error {
    let detail = if message.is_empty() {
        name.to_string()
    } else if name.is_empty() {
        message.to_string()
    } else {
        format!("{name}: {message}")
    };
    match name {
        "QuotaExceededError" => Error::QuotaExceeded(detail),
        _ => Error::Storage(detail),
    }
}

fn classify_dom_exception(dom: &DomException) -> Error {
    classify_dom_exception_parts(&dom.name(), &dom.message())
}

impl From<idb::Error> for Error {
    fn from(error: idb::Error) -> Self {
        match error {
            idb::Error::DomException(dom) => classify_dom_exception(&dom),
            other => {
                let text = other.to_string();
                if text.contains("QuotaExceededError") {
                    Self::QuotaExceeded(text)
                } else {
                    Self::Storage(text)
                }
            }
        }
    }
}

pub type Result<T> = core::result::Result<T, Error>;

/// Owned IndexedDB connection keeping its `versionchange` handler alive so another tab's upgrade
/// or an explicit reset never blocks on a stale connection, while also providing strict-durability
/// `ReadWrite` transactions.
struct VaultDb {
    database: Database,
    raw: IdbDatabase,
}

impl VaultDb {
    fn from_raw(raw: IdbDatabase) -> Self {
        let close_handle = raw.clone();
        let tx_handle = raw.clone();
        let mut database = Database::from(raw);
        database.on_version_change(move |_| {
            close_handle.close();
        });
        Self {
            database,
            raw: tx_handle,
        }
    }

    fn ro_transaction(&self) -> Result<idb::Transaction> {
        self.database
            .transaction(&[STORE], TransactionMode::ReadOnly)
            .map_err(Error::from)
    }

    fn rw_transaction(&self, strict: bool) -> Result<(idb::Transaction, IdbTransaction)> {
        let raw_tx = if strict {
            match open_strict_rw_tx(&self.raw) {
                Ok(tx) => tx,
                Err(_) => self
                    .database
                    .transaction(&[STORE], TransactionMode::ReadWrite)?
                    .into(),
            }
        } else {
            self.database
                .transaction(&[STORE], TransactionMode::ReadWrite)?
                .into()
        };
        let handle = raw_tx.clone();
        Ok((idb::Transaction::from(raw_tx), handle))
    }

    #[cfg(all(test, target_arch = "wasm32"))]
    fn transaction(&self, stores: &[&str], mode: TransactionMode) -> Result<idb::Transaction> {
        self.database.transaction(stores, mode).map_err(Error::from)
    }

    fn close(&self) {
        self.database.close();
    }
}

impl Drop for VaultDb {
    fn drop(&mut self) {
        self.database.close();
    }
}

/// Request `durability: "strict"` on a `ReadWrite` IndexedDB transaction using standard JS
/// reflection so we avoid `web_sys_unstable_apis` while gracefully falling back on older engines.
fn open_strict_rw_tx(raw_db: &IdbDatabase) -> std::result::Result<IdbTransaction, JsValue> {
    let opts = js_sys::Object::new();
    js_sys::Reflect::set(
        &opts,
        &JsValue::from_str("durability"),
        &JsValue::from_str("strict"),
    )?;
    let tx_fn = js_sys::Reflect::get(raw_db.as_ref(), &JsValue::from_str("transaction"))?
        .dyn_into::<js_sys::Function>()?;
    let args = js_sys::Array::of3(
        &JsValue::from_str(STORE),
        &JsValue::from_str("readwrite"),
        &opts,
    );
    tx_fn
        .apply(raw_db.as_ref(), &args)?
        .dyn_into::<IdbTransaction>()
}

/// RAII wrapper around an IndexedDB `ReadWrite` transaction enforcing tab-lock ownership,
/// synchronous teardown abort registration via [`crate::glue::register_active_write_tx`],
/// drop-time abort + vault handle invalidation on uncertain outcomes (including drops mid-commit),
/// and structured DOMException error capture on commit/abort.
struct CheckedWrite<'a> {
    vault: Option<&'a Vault>,
    lock_generation: u64,
    transaction: Option<idb::Transaction>,
    raw_tx: IdbTransaction,
    _active_guard: crate::glue::ActiveWriteTxGuard,
    writes_submitted: bool,
    commit_started: bool,
    settled: bool,
}

impl<'a> CheckedWrite<'a> {
    fn open(
        db: &VaultDb,
        lock_generation: u64,
        strict: bool,
        vault: Option<&'a Vault>,
    ) -> Result<Self> {
        if let Some(v) = vault {
            v.ensure_lock_owned()?;
        } else {
            ensure_vault_lock_owned(lock_generation)?;
        }
        let (transaction, raw_tx) = db.rw_transaction(strict)?;
        let abort_handle = raw_tx.clone();
        let active_guard = crate::glue::register_active_write_tx(move || {
            let _ = abort_handle.abort();
        });
        if let Some(v) = vault {
            if let Err(e) = v.ensure_lock_owned() {
                let _ = raw_tx.abort();
                drop(active_guard);
                return Err(e);
            }
        } else if let Err(e) = ensure_vault_lock_owned(lock_generation) {
            let _ = raw_tx.abort();
            drop(active_guard);
            return Err(e);
        }
        Ok(Self {
            vault,
            lock_generation,
            transaction: Some(transaction),
            raw_tx,
            _active_guard: active_guard,
            writes_submitted: false,
            commit_started: false,
            settled: false,
        })
    }

    fn store(&self) -> Result<idb::ObjectStore> {
        self.transaction
            .as_ref()
            .ok_or_else(|| Error::Storage("transaction already consumed".into()))?
            .object_store(STORE)
            .map_err(Error::from)
    }

    fn mark_writes_submitted(&mut self) {
        self.writes_submitted = true;
    }

    /// Explicitly abort before commit. If `raw_tx.abort()` succeeds, IndexedDB guarantees rollback,
    /// so we do NOT invalidate the vault handle; only an abort failure after writes were submitted
    /// leaves durable state uncertain and invalidates the handle.
    fn abort_and_err<T>(mut self, err: Error) -> Result<T> {
        self.settled = true;
        self.transaction.take();
        let abort_res = self.raw_tx.abort();
        if self.writes_submitted
            && abort_res.is_err()
            && let Some(vault) = self.vault
        {
            vault.invalidated.set(true);
        }
        Err(err)
    }

    async fn commit(mut self) -> Result<()> {
        let transaction = self
            .transaction
            .take()
            .ok_or_else(|| Error::Storage("transaction already consumed".into()))?;
        self.commit_started = true;
        let outcome = commit(transaction).await;
        // `commit()` settles strictly on `complete` (Ok) or `abort` (Err); reaching this line
        // means the future was NOT dropped mid-commit.
        self.settled = true;
        match outcome {
            Ok(()) => {
                if let Err(e) = ensure_vault_lock_owned(self.lock_generation) {
                    if let Some(vault) = self.vault {
                        vault.invalidated.set(true);
                    }
                    return Err(e);
                }
                Ok(())
            }
            Err(e) => Err(e),
        }
    }
}

impl Drop for CheckedWrite<'_> {
    fn drop(&mut self) {
        if !self.settled {
            self.transaction.take();
            let abort_res = self.raw_tx.abort();
            // If dropped after writes were submitted during `commit()` (even if `complete` already
            // queued before Rust cancelled the future) or if `abort()` threw (transaction already
            // committing/finished), durable state may differ from memory: invalidate fail-closed.
            if self.writes_submitted
                && (self.commit_started || abort_res.is_err())
                && let Some(vault) = self.vault
            {
                vault.invalidated.set(true);
            }
        }
    }
}

type AnchorStatusHook = Rc<dyn Fn(bool, Option<&str>)>;

/// The open v4 vault.
pub struct Vault {
    database: VaultDb,
    keys: VaultKeys,
    header: RefCell<VaultHeader>,
    /// Random non-zero vault-instance epoch bound into per-record AADs.
    record_epoch: u64,
    /// Monotonic `glue::lock_generation()` captured when this vault was created/opened.
    lock_generation: u64,
    /// Set if an interrupted write may have committed without in-memory publication, forcing a
    /// fail-closed reload instead of operating with stale revision metadata.
    invalidated: Cell<bool>,
    /// Set if reading or writing the external `localStorage` rollback anchor failed or found
    /// contradictory evidence after an IndexedDB commit.
    anchor_degraded: Cell<bool>,
    /// Optional engine hook notified whenever rollback-anchor protection degrades or recovers.
    anchor_status_hook: RefCell<Option<AnchorStatusHook>>,
    /// Authoritative upload checkpoints persisted inside `STATE`, indexed by `(peer, attempt_id)`.
    upload_checkpoints: RefCell<UploadCheckpointMap>,
    /// Authoritative per-outbox-record revisions persisted inside `STATE`.
    outbox_revisions: RefCell<BTreeMap<(AccountId, u64), u64>>,
    /// Authoritative compact per-peer storage indices persisted inside `STATE`.
    peer_storage: RefCell<BTreeMap<AccountId, PeerStorageIndex>>,
    /// Vault-wide monotonic conversation generation allocator persisted in `AppState`.
    next_conversation_gen: Cell<u64>,
}

/// Fail closed before opening or committing any IndexedDB transaction once `pagehide` has released
/// this tab's exclusive Web Lock or bumped `glue::lock_generation()`.
fn ensure_vault_lock_owned(expected_generation: u64) -> Result<()> {
    if !crate::glue::owns_lock()
        || crate::glue::lock_released()
        || crate::glue::lock_generation() != expected_generation
    {
        return Err(Error::Storage("page is closing; tab lock released".into()));
    }
    Ok(())
}

fn validate_create_identity(state: &AppState, expected_pk: &RootPublicKey) -> Result<()> {
    let client_pk = state
        .client
        .as_ref()
        .and_then(|c| RootPublicKey::from_slice(&c.root_pk).ok())
        .ok_or_else(|| {
            Error::Corrupt("vault creation requires a valid client identity public key".into())
        })?;
    if client_pk != *expected_pk {
        return Err(Error::Corrupt(
            "vault creation identity public key does not match signing root".into(),
        ));
    }
    Ok(())
}

fn outbox_revisions_to_proto(map: &BTreeMap<(AccountId, u64), u64>) -> Vec<OutboxRevision> {
    map.iter()
        .map(|((peer, index), &revision)| OutboxRevision {
            peer: peer.as_bytes().to_vec(),
            index: *index,
            revision,
        })
        .collect()
}

fn outbox_revisions_from_proto(list: &[OutboxRevision]) -> Result<BTreeMap<(AccountId, u64), u64>> {
    let mut map = BTreeMap::new();
    for entry in list {
        let peer = AccountId::from_slice(entry.peer.as_slice())
            .map_err(|_| Error::Corrupt("outbox revision has invalid peer identifier".into()))?;
        if entry.revision == 0 {
            return Err(Error::Corrupt(
                "outbox revision entry has invalid revision 0".into(),
            ));
        }
        if map.insert((peer, entry.index), entry.revision).is_some() {
            return Err(Error::Corrupt(
                "duplicate outbox revision entry in vault state".into(),
            ));
        }
    }
    Ok(map)
}

fn peer_storage_to_proto(map: &BTreeMap<AccountId, PeerStorageIndex>) -> Vec<PeerStorageIndex> {
    map.values().cloned().collect()
}

fn peer_storage_from_proto(
    list: &[PeerStorageIndex],
) -> Result<BTreeMap<AccountId, PeerStorageIndex>> {
    let mut map = BTreeMap::new();
    for item in list {
        let peer = AccountId::from_slice(item.peer.as_slice())
            .map_err(|_| Error::Corrupt("peer storage index has invalid peer identifier".into()))?;
        if item.max_history_len > session::protocol::MAX_SAFE_INTEGER {
            return Err(Error::Corrupt(
                "peer storage max_history_len exceeds supported bound".into(),
            ));
        }
        if item.file_indices.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(Error::Corrupt(
                "peer storage file_indices are unsorted or contain duplicates".into(),
            ));
        }
        let mut seen_attachments = HashSet::with_capacity(item.kept_chunks.len());
        for chunks in &item.kept_chunks {
            let id = <[u8; 16]>::try_from(chunks.id.as_slice()).map_err(|_| {
                Error::Corrupt("peer storage kept_chunks entry has invalid attachment ID".into())
            })?;
            if chunks.chunks_bitmap.len() > MAX_CHUNK_BITMAP_BYTES {
                return Err(Error::Corrupt(
                    "peer storage kept_chunks bitmap exceeds maximum bound".into(),
                ));
            }
            if !seen_attachments.insert(id) {
                return Err(Error::Corrupt(
                    "duplicate kept_chunks attachment ID in peer storage index".into(),
                ));
            }
        }
        if map.insert(peer, item.clone()).is_some() {
            return Err(Error::Corrupt(
                "duplicate peer storage index entry in vault state".into(),
            ));
        }
    }
    Ok(map)
}

fn peer_conversation_gen(storage: &BTreeMap<AccountId, PeerStorageIndex>, peer: &AccountId) -> u64 {
    storage.get(peer).map_or(0, |ps| ps.conversation_gen)
}

fn checked_next_gen(generation: u64) -> Result<u64> {
    generation
        .checked_add(1)
        .ok_or_else(|| Error::Corrupt("conversation generation counter overflow".into()))
}

fn allocate_peer_conversation_gen(
    next_gen: &mut u64,
    contacts: &[ContactState],
    peer: &AccountId,
) -> Result<u64> {
    if let Some(conv_gen) = contacts
        .iter()
        .find(|c| c.peer.as_slice() == peer.as_bytes())
        .map(|c| c.conversation_gen)
        .filter(|&g| g > 0)
    {
        *next_gen = (*next_gen).max(checked_next_gen(conv_gen)?);
        Ok(conv_gen)
    } else {
        let conv_gen = (*next_gen).max(1);
        *next_gen = checked_next_gen(conv_gen)?;
        Ok(conv_gen)
    }
}

fn validate_occupied_peer_storage_gen(
    ps: &PeerStorageIndex,
    contacts: &[ContactState],
    peer: &AccountId,
) -> Result<()> {
    if ps.conversation_gen == 0 {
        return Ok(());
    }
    if let Some(contact_gen) = contacts
        .iter()
        .find(|c| c.peer.as_slice() == peer.as_bytes())
        .map(|c| c.conversation_gen)
        .filter(|&g| g > 0)
        && ps.conversation_gen != contact_gen
    {
        return Err(Error::Corrupt(format!(
            "peer storage generation {} does not match contact generation {contact_gen}",
            ps.conversation_gen
        )));
    }
    Ok(())
}

fn record_peer_entry(
    storage: &mut BTreeMap<AccountId, PeerStorageIndex>,
    next_gen: &mut u64,
    contacts: &[ContactState],
    peer: AccountId,
    index: u64,
    has_file: bool,
) -> Result<()> {
    let next_len = index
        .checked_add(1)
        .filter(|&len| len <= session::protocol::MAX_SAFE_INTEGER)
        .ok_or_else(|| Error::Corrupt("history index exceeds supported bound".into()))?;
    let ps = match storage.entry(peer) {
        std::collections::btree_map::Entry::Occupied(entry) => {
            let ps = entry.into_mut();
            validate_occupied_peer_storage_gen(ps, contacts, &peer)?;
            ps
        }
        std::collections::btree_map::Entry::Vacant(entry) => {
            let conversation_gen = allocate_peer_conversation_gen(next_gen, contacts, &peer)?;
            entry.insert(PeerStorageIndex {
                peer: peer.as_bytes().to_vec(),
                max_history_len: 0,
                file_indices: Vec::new(),
                kept_chunks: Vec::new(),
                conversation_gen,
            })
        }
    };
    ps.max_history_len = ps.max_history_len.max(next_len);
    if has_file && let Err(pos) = ps.file_indices.binary_search(&index) {
        ps.file_indices.insert(pos, index);
    }
    Ok(())
}

fn set_peer_chunk_bit(
    storage: &mut BTreeMap<AccountId, PeerStorageIndex>,
    next_gen: &mut u64,
    contacts: &[ContactState],
    peer: AccountId,
    id: &[u8],
    index: u32,
) -> Result<bool> {
    if id.len() != 16 {
        return Err(Error::Corrupt(
            "attachment chunk ID must be 16 bytes".into(),
        ));
    }
    let ps = match storage.entry(peer) {
        std::collections::btree_map::Entry::Occupied(entry) => {
            let ps = entry.into_mut();
            validate_occupied_peer_storage_gen(ps, contacts, &peer)?;
            ps
        }
        std::collections::btree_map::Entry::Vacant(entry) => {
            let conversation_gen = allocate_peer_conversation_gen(next_gen, contacts, &peer)?;
            entry.insert(PeerStorageIndex {
                peer: peer.as_bytes().to_vec(),
                max_history_len: 0,
                file_indices: Vec::new(),
                kept_chunks: Vec::new(),
                conversation_gen,
            })
        }
    };
    if let Some(existing) = ps.kept_chunks.iter_mut().find(|a| a.id.as_slice() == id) {
        existing.set_bit(index)
    } else {
        let mut chunks = AttachmentChunks {
            id: id.to_vec(),
            chunks_bitmap: Vec::new(),
        };
        let added = chunks.set_bit(index)?;
        ps.kept_chunks.push(chunks);
        Ok(added)
    }
}

/// Validate a rollback anchor read before reading/committing `header`: rejects malformed anchors,
/// mismatched `vault_id`, or an anchor ahead of `header.revision`.
fn validate_anchor_for_header(
    read_res: std::result::Result<Option<RollbackAnchor>, AnchorError>,
    header: &VaultHeader,
) -> Result<Option<RollbackAnchor>> {
    let anchor = match read_res {
        Ok(anchor) => anchor,
        Err(AnchorError::Malformed) => {
            return Err(Error::Corrupt(
                "rollback anchor in browser storage is malformed; reset the vault explicitly to recover".into(),
            ));
        }
        Err(e) => return Err(Error::Storage(e.to_string())),
    };
    check_unlock_against_anchor(anchor.as_ref(), header)?;
    Ok(anchor)
}

impl Vault {
    /// Whether the most recent rollback-anchor update failed or observed contradictory evidence
    /// after an IndexedDB commit.
    pub fn is_anchor_degraded(&self) -> bool {
        self.anchor_degraded.get()
    }

    /// Install a session-wide listener notified whenever rollback-anchor protection degrades
    /// (`degraded = true`, with diagnostic detail) or recovers (`degraded = false`).
    pub fn set_anchor_status_hook(&self, hook: impl Fn(bool, Option<&str>) + 'static) {
        *self.anchor_status_hook.borrow_mut() = Some(Rc::new(hook));
    }

    fn update_anchor_degraded(&self, degraded: bool, detail: Option<&str>) {
        let prev = self.anchor_degraded.replace(degraded);
        if degraded != prev
            && let Some(hook) = self.anchor_status_hook.borrow().clone()
        {
            hook(degraded, detail);
        }
    }

    /// Inspect the stored vault header pre-KDF to distinguish absent, compatible (v4),
    /// incompatible/legacy, and partially restored/corrupt vaults.
    pub async fn inspect() -> Result<VaultPresence> {
        let database = match open().await {
            Ok(db) => db,
            Err(Error::IncompatibleVersion(v)) => return Ok(VaultPresence::IncompatibleVersion(v)),
            Err(e) => return Err(e),
        };
        let (raw, has_state, count) = {
            let tx = database.ro_transaction()?;
            let store = tx.object_store(STORE)?;
            let header_req = PendingIdbRequest::new(store.get(JsValue::from_str(HEADER))?.into());
            let state_key_req =
                PendingIdbRequest::new(store.get_key(JsValue::from_str(STATE))?.into());
            let header = match header_req.finish_optional().await? {
                Some(v) => Some(read_record_bytes(&v, MAX_HEADER_RECORD_BYTES)?),
                None => None,
            };
            let has_state = state_key_req.finish_optional().await?.is_some();
            let count = if header.is_none() {
                PendingIdbRequest::new(store.count(None)?.into())
                    .finish_u32()
                    .await?
            } else {
                0
            };
            (header, has_state, count)
        };
        database.close();
        let Some(raw) = raw else {
            if count > 0 {
                return Err(Error::Corrupt(
                    "vault header is missing while encrypted vault records remain; reset the vault explicitly to start over".into(),
                ));
            }
            match read_rollback_anchor() {
                Ok(None) => return Ok(VaultPresence::None),
                Ok(Some(_)) => {
                    return Err(Error::Corrupt(
                        "vault header is missing while a rollback anchor remains in browser storage; reset the vault explicitly to start over".into(),
                    ));
                }
                Err(AnchorError::Malformed) => {
                    return Err(Error::Corrupt(
                        "vault header is missing while a malformed rollback anchor remains in browser storage; reset the vault explicitly to start over".into(),
                    ));
                }
                Err(e) => return Err(Error::Storage(e.to_string())),
            }
        };
        let header =
            VaultHeader::decode(raw.as_slice()).map_err(|e| Error::Corrupt(e.to_string()))?;
        if header.version != VAULT_VERSION_V4 {
            return Ok(VaultPresence::IncompatibleVersion(header.version));
        }
        header.validate()?;
        if !has_state {
            return Err(Error::Corrupt(
                "vault state record is missing; reset the vault explicitly to start over".into(),
            ));
        }
        validate_anchor_for_header(read_rollback_anchor(), &header)?;
        Ok(VaultPresence::Compatible)
    }

    /// Whether this vault handle was permanently invalidated after an interrupted write
    /// transaction (`CheckedWrite::drop`), requiring a page reload (`DR-P2-10`).
    pub fn is_invalidated(&self) -> bool {
        self.invalidated.get()
    }

    fn ensure_lock_owned(&self) -> Result<()> {
        if self.invalidated.get() {
            return Err(Error::Storage(
                "vault handle invalidated after interrupted write; reload this page".into(),
            ));
        }
        ensure_vault_lock_owned(self.lock_generation)
    }

    /// Create a new v4 vault holding `state` under `passphrase` in an empty store.
    ///
    /// Validates client identity consistency before running Argon2id, refuses to overwrite
    /// existing records or a surviving rollback anchor (use [`Vault::destroy`] for explicit
    /// reset), and aborts if cancelled before commit.
    pub async fn create(
        passphrase: &[u8],
        state: &mut AppState,
        root: &crate::signer::RootHandle,
        cancel: &KdfCancelToken,
    ) -> Result<Self> {
        let lock_generation = crate::glue::lock_generation();
        ensure_vault_lock_owned(lock_generation)?;
        let pk = root.public_key().map_err(|_| Error::Cancelled)?;
        validate_create_identity(state, &pk)?;
        let (header, keys, identity) =
            VaultHeader::create_with_passphrase_async(passphrase, cancel).await?;
        state.sealed_identity_root = root
            .with_bytes(|bytes| identity.seal(&header.vault_id, &pk, bytes))
            .map_err(|_| Error::Cancelled)??;
        drop(identity);
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        ensure_vault_lock_owned(lock_generation)?;
        let database = open().await?;
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        ensure_vault_lock_owned(lock_generation)?;
        let header_bytes = header.encode_to_vec();
        if header_bytes.len() > MAX_HEADER_RECORD_BYTES {
            return Err(Error::Storage(format!(
                "vault header size {} exceeds maximum bound {MAX_HEADER_RECORD_BYTES}",
                header_bytes.len()
            )));
        }
        let record_epoch = generate_record_epoch()?;
        let next_gen = state.next_conversation_gen.max(1);
        let mut state_to_save = GuardedAppState::new(state.clone());
        state_to_save.record_epoch = record_epoch;
        state_to_save.next_conversation_gen = next_gen;
        state_to_save.upload_checkpoints.clear();
        state_to_save.outbox_revisions.clear();
        state_to_save.peer_storage.clear();
        state_to_save.deferred_initials_digest = deferred_record_digest(&DeferredRecord::default());
        let vault = Self {
            database,
            keys,
            header: RefCell::new(header.clone()),
            record_epoch,
            lock_generation,
            invalidated: Cell::new(false),
            anchor_degraded: Cell::new(false),
            anchor_status_hook: RefCell::new(None),
            upload_checkpoints: RefCell::new(BTreeMap::new()),
            outbox_revisions: RefCell::new(BTreeMap::new()),
            peer_storage: RefCell::new(BTreeMap::new()),
            next_conversation_gen: Cell::new(next_gen),
        };
        let sealed_state = vault.seal_state(&state_v4_aad(&header_bytes), &*state_to_save)?;
        drop(state_to_save);
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        vault.ensure_lock_owned()?;
        let mut tx = CheckedWrite::open(&vault.database, lock_generation, true, Some(&vault))?;
        let store = tx.store()?;
        let count_req = PendingIdbRequest::new(store.count(None)?.into());
        let existing_count = match count_req.finish_u32().await {
            Ok(count) => count,
            Err(e) => return tx.abort_and_err(e),
        };
        if existing_count > 0 {
            return tx.abort_and_err(Error::Corrupt(
                "refusing to overwrite an existing or partial vault without explicit reset".into(),
            ));
        }
        match read_rollback_anchor() {
            Ok(None) => {}
            Ok(Some(_)) | Err(AnchorError::Malformed) => {
                return tx.abort_and_err(Error::Corrupt(
                    "refusing to overwrite an existing or partial vault without explicit reset"
                        .into(),
                ));
            }
            Err(e) => return tx.abort_and_err(Error::Storage(e.to_string())),
        }
        if cancel.is_cancelled() {
            return tx.abort_and_err(Error::Cancelled);
        }
        if let Err(e) = vault.ensure_lock_owned() {
            return tx.abort_and_err(e);
        }
        tx.mark_writes_submitted();
        let write_res: Result<()> = (|| {
            store.put(&bytes(&sealed_state), Some(&STATE.into()))?;
            store.put(&bytes(&header_bytes), Some(&HEADER.into()))?;
            Ok(())
        })();
        if let Err(e) = write_res {
            return tx.abort_and_err(e);
        }
        tx.commit().await?;
        if write_rollback_anchor(&RollbackAnchor::for_v4_header(&header)).is_err() {
            vault.anchor_degraded.set(true);
        }
        Ok(vault)
    }

    /// Open the v4 vault with `passphrase`, enforcing pre-KDF header/version/anchor validation,
    /// ephemeral worker KDF + KEK unwrapping, HKDF subkey derivation, and strict deferred sidecar
    /// digest verification.
    pub async fn unlock(
        passphrase: &[u8],
        root: &crate::signer::RootHandle,
        cancel: &KdfCancelToken,
    ) -> Result<(Self, AppState, DeferredRecord, bool)> {
        let lock_generation = crate::glue::lock_generation();
        ensure_vault_lock_owned(lock_generation)?;
        let database = open().await?;
        ensure_vault_lock_owned(lock_generation)?;
        // Read HEADER and STATE in one consistent ReadOnly snapshot with eagerly armed requests.
        let (header_bytes, sealed_state) = {
            let tx = database.ro_transaction()?;
            let store = tx.object_store(STORE)?;
            let header_req = PendingIdbRequest::new(store.get(JsValue::from_str(HEADER))?.into());
            let state_req = PendingIdbRequest::new(store.get(JsValue::from_str(STATE))?.into());
            let header = match header_req.finish_optional().await? {
                Some(v) => read_record_bytes(&v, MAX_HEADER_RECORD_BYTES)?,
                None => return Err(Error::Corrupt("no vault".into())),
            };
            let state = match state_req.finish_optional().await? {
                Some(v) => read_record_bytes(&v, MAX_STATE_RECORD_BYTES)?,
                None => return Err(Error::Corrupt("no state".into())),
            };
            (header, state)
        };
        ensure_vault_lock_owned(lock_generation)?;
        let header = VaultHeader::decode(header_bytes.as_slice())
            .map_err(|e| Error::Corrupt(e.to_string()))?;
        // Validate version, revision, salt, Argon2 bounds, vault_id, wrapped_root_key, and
        // rollback anchor BEFORE deriving the Argon2id KEK.
        header.validate()?;
        let _initial_anchor = validate_anchor_for_header(read_rollback_anchor(), &header)?;

        let (keys, identity) = header.unwrap_keys_async(passphrase, cancel).await?;
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        ensure_vault_lock_owned(lock_generation)?;
        let plain = open_bytes(&keys.state_key, &state_v4_aad(&header_bytes), &sealed_state)
            .ok_or_else(|| Error::Corrupt("vault state failed authentication".into()))?;
        let mut state =
            GuardedAppState::decode(plain.as_slice()).map_err(|e| Error::Corrupt(e.to_string()))?;
        if state.record_epoch == 0 {
            return Err(Error::Corrupt("vault state missing record_epoch".into()));
        }

        let pk = state
            .client
            .as_ref()
            .and_then(|c| RootPublicKey::from_slice(&c.root_pk).ok())
            .ok_or_else(|| Error::Corrupt("missing identity public key".into()))?;
        let migrate = state.sealed_identity_root.is_empty();
        if migrate {
            let legacy = LegacyIdentityRoot::decode(plain.as_slice())
                .map_err(|e| Error::Corrupt(e.to_string()))?;
            state.sealed_identity_root = identity.seal(&header.vault_id, &pk, &legacy.bytes)?;
        }
        drop(plain);
        let encoded = identity.open(&header.vault_id, &pk, &state.sealed_identity_root)?;
        drop(identity);
        root.stage(encoded).map_err(|_| Error::Cancelled)?;
        let deferred_key = opaque_deferred_key(&keys.idb_mac_key);
        let sealed_deferred = get(&database, &deferred_key, MAX_STATE_RECORD_BYTES).await?;
        ensure_vault_lock_owned(lock_generation)?;
        let deferred = match sealed_deferred {
            Some(sealed) => open_deferred(&keys.record_key, state.record_epoch, &sealed)?,
            None => DeferredRecord::default(),
        };
        verify_deferred_record_digest(&state.deferred_initials_digest, &deferred)?;

        ensure_vault_lock_owned(lock_generation)?;
        let record_epoch = state.record_epoch;
        let checkpoints = upload_checkpoints_from_proto(&state.upload_checkpoints)?;
        let outbox_revs = outbox_revisions_from_proto(&state.outbox_revisions)?;
        let peer_storage = peer_storage_from_proto(&state.peer_storage)?;
        let max_existing_gen = peer_storage
            .values()
            .map(|ps| ps.conversation_gen)
            .chain(state.contacts.iter().map(|c| c.conversation_gen))
            .max()
            .unwrap_or(0);
        let next_conversation_gen = state
            .next_conversation_gen
            .max(checked_next_gen(max_existing_gen)?)
            .max(1);
        state.next_conversation_gen = next_conversation_gen;
        // Re-read and re-validate the rollback anchor right before final publication so any
        // newer, mismatched, or malformed anchor appearing during KDF is never overwritten.
        let latest_anchor = validate_anchor_for_header(read_rollback_anchor(), &header)?;
        let next_anchor = advance_anchor(latest_anchor.as_ref(), &header);
        let anchor_degraded = write_rollback_anchor(&next_anchor).is_err();
        let vault = Self {
            database,
            keys,
            header: RefCell::new(header),
            record_epoch,
            lock_generation,
            invalidated: Cell::new(false),
            anchor_degraded: Cell::new(anchor_degraded),
            anchor_status_hook: RefCell::new(None),
            upload_checkpoints: RefCell::new(checkpoints),
            outbox_revisions: RefCell::new(outbox_revs),
            peer_storage: RefCell::new(peer_storage),
            next_conversation_gen: Cell::new(next_conversation_gen),
        };
        Ok((vault, state.into_inner(), deferred, migrate))
    }

    /// Open an IndexedDB RW transaction and enforce lock ownership, generation match,
    /// monotonic CAS revision, and non-contradictory rollback-anchor evidence BEFORE any writes.
    async fn begin_checked_rw_tx(
        &self,
        strict: bool,
    ) -> Result<(CheckedWrite<'_>, idb::ObjectStore, VaultHeader)> {
        let tx = CheckedWrite::open(&self.database, self.lock_generation, strict, Some(self))?;
        let store = tx.store()?;
        let header_req = PendingIdbRequest::new(store.get(JsValue::from_str(HEADER))?.into());
        let raw_val = match header_req.finish_optional().await {
            Ok(v) => v,
            Err(e) => return tx.abort_and_err(e),
        };
        let current = match raw_val {
            Some(v) => match read_record_bytes(&v, MAX_HEADER_RECORD_BYTES) {
                Ok(bytes) => bytes,
                Err(e) => return tx.abort_and_err(e),
            },
            None => return tx.abort_and_err(Error::Corrupt("vault header missing".into())),
        };
        if let Err(e) = self.ensure_lock_owned() {
            return tx.abort_and_err(e);
        }
        let trusted = match verify_checked_header(&self.header.borrow(), &current) {
            Ok(trusted) => trusted,
            Err(e) => return tx.abort_and_err(e),
        };
        // Reject malformed or contradictory external anchor evidence before mutating IndexedDB
        // (while still allowing writes when localStorage is transiently unavailable).
        match read_rollback_anchor() {
            Ok(Some(anchor)) => {
                if let Err(e) = check_unlock_against_anchor(Some(&anchor), &trusted) {
                    return tx.abort_and_err(e);
                }
            }
            Err(AnchorError::Malformed) => {
                return tx.abort_and_err(Error::Corrupt(
                    "rollback anchor in browser storage is malformed; reload or reset the vault"
                        .into(),
                ));
            }
            Ok(None) | Err(AnchorError::StorageUnavailable(_)) => {}
            Err(e) => return tx.abort_and_err(Error::Storage(e.to_string())),
        }
        Ok((tx, store, trusted))
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_state_for_commit(
        &self,
        state: &AppState,
        deferred: &DeferredRecord,
        checkpoints: &UploadCheckpointMap,
        outbox_revs: &BTreeMap<(AccountId, u64), u64>,
        peer_storage: &BTreeMap<AccountId, PeerStorageIndex>,
        next_conversation_gen: u64,
        next_header_bytes: &[u8],
    ) -> Result<Vec<u8>> {
        let mut stamped = GuardedAppState::new(state.clone());
        stamped.record_epoch = self.record_epoch;
        stamped.next_conversation_gen = stamped.next_conversation_gen.max(next_conversation_gen);
        stamped.upload_checkpoints = upload_checkpoints_to_proto(checkpoints);
        stamped.outbox_revisions = outbox_revisions_to_proto(outbox_revs);
        stamped.peer_storage = peer_storage_to_proto(peer_storage);
        stamped.deferred_initials_digest = deferred_record_digest(deferred);
        self.seal_state(&state_v4_aad(next_header_bytes), &*stamped)
    }

    /// Publish the newly committed header into memory first (so callers never retry an already
    /// committed revision) and monotonically advance the external rollback anchor without ever
    /// overwriting malformed or contradictory anchor evidence.
    fn commit_header_and_anchor(&self, next_header: VaultHeader) {
        *self.header.borrow_mut() = next_header.clone();
        match read_rollback_anchor() {
            Ok(existing) => {
                if let Err(e) = check_unlock_against_anchor(existing.as_ref(), &next_header) {
                    let detail = e.to_string();
                    self.update_anchor_degraded(true, Some(&detail));
                    return;
                }
                let next_anchor = advance_anchor(existing.as_ref(), &next_header);
                match write_rollback_anchor(&next_anchor) {
                    Ok(()) => self.update_anchor_degraded(false, None),
                    Err(e) => {
                        let detail = e.to_string();
                        self.update_anchor_degraded(true, Some(&detail));
                    }
                }
            }
            Err(e) => {
                let detail = e.to_string();
                self.update_anchor_degraded(true, Some(&detail));
            }
        }
    }

    /// Shared atomic transaction planner & committer for [`save`](Self::save),
    /// [`commit_upload_tx`](Self::commit_upload_tx), and [`forget`](Self::forget).
    async fn commit_planned_tx<'a>(
        &self,
        state: &AppState,
        deferred: &DeferredRecord,
        forget_peer: Option<&AccountId>,
        upload: UploadMutation<'_>,
        entries: impl IntoIterator<Item = &'a (AccountId, u64, HistoryEntry)>,
        outgoing: impl IntoIterator<Item = &'a (AccountId, u64, Option<OutgoingRecord>)>,
    ) -> Result<()> {
        let (mut tx, store, trusted) = self.begin_checked_rw_tx(true).await?;
        let next_header = match trusted.next_revision() {
            Ok(h) => h,
            Err(e) => return tx.abort_and_err(e),
        };
        let next_header_bytes = next_header.encode_to_vec();
        if next_header_bytes.len() > MAX_HEADER_RECORD_BYTES {
            return tx.abort_and_err(Error::Storage(format!(
                "vault header size {} exceeds maximum bound {MAX_HEADER_RECORD_BYTES}",
                next_header_bytes.len()
            )));
        }
        let entries_vec: Vec<&(AccountId, u64, HistoryEntry)> = entries.into_iter().collect();
        let outgoing_vec: Vec<(AccountId, u64, Option<&OutgoingRecord>)> = outgoing
            .into_iter()
            .map(|(p, index, record)| (*p, *index, record.as_ref()))
            .collect();

        let mut next_peer_storage = self.peer_storage.borrow().clone();
        let mut next_outbox_revs = self.outbox_revisions.borrow().clone();
        let mut next_checkpoints = self.upload_checkpoints.borrow().clone();
        let mut next_gen = self
            .next_conversation_gen
            .get()
            .max(state.next_conversation_gen)
            .max(1);

        let mut forgotten_peer_storage: Option<PeerStorageIndex> = None;
        let mut forgotten_outbox_indices: Vec<u64> = Vec::new();
        let mut forgotten_upload_ids: Vec<[u8; 16]> = Vec::new();

        if let Some(peer) = forget_peer {
            // Retain compact index metadata to stream opaque deletes directly during the write
            // phase without materializing all history key strings in WASM linear memory.
            if let Some(old_ps) = next_peer_storage.remove(peer) {
                match checked_next_gen(old_ps.conversation_gen) {
                    Ok(bumped) => next_gen = next_gen.max(bumped),
                    Err(e) => return tx.abort_and_err(e),
                }
                forgotten_peer_storage = Some(old_ps);
            }
            next_outbox_revs.retain(|&(p, idx), _| {
                if p == *peer {
                    forgotten_outbox_indices.push(idx);
                    false
                } else {
                    true
                }
            });
            next_checkpoints.retain(|&(p, attempt_id), _| {
                if p == *peer {
                    forgotten_upload_ids.push(attempt_id);
                    false
                } else {
                    true
                }
            });
        }

        for &(p, index, record) in &outgoing_vec {
            if record.is_some() {
                next_outbox_revs.insert((p, index), next_header.revision);
            } else {
                next_outbox_revs.remove(&(p, index));
            }
        }
        for &(p, index, entry) in &entries_vec {
            if let Err(e) = record_peer_entry(
                &mut next_peer_storage,
                &mut next_gen,
                &state.contacts,
                *p,
                *index,
                entry.has_inline_file(),
            ) {
                return tx.abort_and_err(e);
            }
        }

        let mut upload_ops: Vec<(String, Option<Vec<u8>>)> = Vec::new();
        match upload {
            UploadMutation::None => {}
            UploadMutation::Upsert { peer, upload } => {
                if let Err(e) = upsert_upload_checkpoint(
                    &mut next_checkpoints,
                    &peer,
                    upload,
                    next_header.revision,
                ) {
                    return tx.abort_and_err(e);
                }
                match self.seal_record(
                    &upload_aad(
                        &peer,
                        &upload.attempt_id,
                        self.record_epoch,
                        next_header.revision,
                    ),
                    upload,
                ) {
                    Ok(sealed) => upload_ops.push((
                        opaque_upload_key(&self.keys.idb_mac_key, &peer, &upload.attempt_id),
                        Some(sealed),
                    )),
                    Err(e) => return tx.abort_and_err(e),
                }
            }
            UploadMutation::UpsertWithSource {
                peer,
                upload,
                source_bytes,
            } => {
                if source_bytes.len().saturating_add(NONCE_LEN + TAG_LEN) > MAX_RECORD_BYTES {
                    return tx.abort_and_err(Error::Storage(format!(
                        "upload source size {} exceeds maximum vault record bound {MAX_RECORD_BYTES}",
                        source_bytes.len()
                    )));
                }
                if let Err(e) = upsert_upload_checkpoint(
                    &mut next_checkpoints,
                    &peer,
                    upload,
                    next_header.revision,
                ) {
                    return tx.abort_and_err(e);
                }
                match self.seal_record(
                    &upload_aad(
                        &peer,
                        &upload.attempt_id,
                        self.record_epoch,
                        next_header.revision,
                    ),
                    upload,
                ) {
                    Ok(sealed) => upload_ops.push((
                        opaque_upload_key(&self.keys.idb_mac_key, &peer, &upload.attempt_id),
                        Some(sealed),
                    )),
                    Err(e) => return tx.abort_and_err(e),
                }
                if let Err(e) =
                    check_sealed_size(source_bytes.len(), MAX_RECORD_BYTES, "upload source")
                {
                    return tx.abort_and_err(e);
                }
                match try_seal_bytes(
                    &self.keys.record_key,
                    &upload_source_aad(
                        &peer,
                        &upload.attempt_id,
                        self.record_epoch,
                        upload.conversation_gen,
                    ),
                    source_bytes,
                ) {
                    Ok(sealed_source) => upload_ops.push((
                        opaque_upload_source_key(&self.keys.idb_mac_key, &peer, &upload.attempt_id),
                        Some(sealed_source),
                    )),
                    Err(e) => return tx.abort_and_err(e),
                }
            }
            UploadMutation::Delete { peer, attempt_id } => {
                remove_upload_checkpoint(&mut next_checkpoints, &peer, &attempt_id);
                upload_ops.push((
                    opaque_upload_key(&self.keys.idb_mac_key, &peer, &attempt_id),
                    None,
                ));
                upload_ops.push((
                    opaque_upload_source_key(&self.keys.idb_mac_key, &peer, &attempt_id),
                    None,
                ));
            }
        }

        let sealed_state = match self.prepare_state_for_commit(
            state,
            deferred,
            &next_checkpoints,
            &next_outbox_revs,
            &next_peer_storage,
            next_gen,
            &next_header_bytes,
        ) {
            Ok(s) => s,
            Err(e) => return tx.abort_and_err(e),
        };

        tx.mark_writes_submitted();
        let write_res: Result<()> = (|| {
            if let Some(peer) = forget_peer {
                if let Some(old_ps) = &forgotten_peer_storage {
                    for idx in 0..old_ps.max_history_len {
                        let key = opaque_history_key(&self.keys.idb_mac_key, peer, idx);
                        store.delete(JsValue::from_str(&key))?;
                    }
                    for &idx in &old_ps.file_indices {
                        let key = opaque_file_key(&self.keys.idb_mac_key, peer, idx);
                        store.delete(JsValue::from_str(&key))?;
                    }
                    for ac in &old_ps.kept_chunks {
                        for chunk_idx in ac.indices() {
                            let key =
                                opaque_chunk_key(&self.keys.idb_mac_key, peer, &ac.id, chunk_idx);
                            store.delete(JsValue::from_str(&key))?;
                        }
                    }
                }
                for idx in &forgotten_outbox_indices {
                    let key = opaque_outbox_key(&self.keys.idb_mac_key, peer, *idx);
                    store.delete(JsValue::from_str(&key))?;
                }
                for attempt_id in &forgotten_upload_ids {
                    let key = opaque_upload_key(&self.keys.idb_mac_key, peer, attempt_id);
                    store.delete(JsValue::from_str(&key))?;
                    let src_key =
                        opaque_upload_source_key(&self.keys.idb_mac_key, peer, attempt_id);
                    store.delete(JsValue::from_str(&src_key))?;
                }
            }
            for (key, maybe_sealed) in &upload_ops {
                match maybe_sealed {
                    Some(sealed) => {
                        store.put(&bytes(sealed), Some(&key.as_str().into()))?;
                    }
                    None => {
                        store.delete(JsValue::from_str(key))?;
                    }
                }
            }
            self.put_entries(&store, &entries_vec, &next_peer_storage)?;
            self.put_outgoing(&store, &outgoing_vec, next_header.revision)?;
            self.put_deferred(&store, deferred)?;
            store.put(&bytes(&sealed_state), Some(&STATE.into()))?;
            store.put(&bytes(&next_header_bytes), Some(&HEADER.into()))?;
            Ok(())
        })();
        if let Err(e) = write_res {
            return tx.abort_and_err(e);
        }
        tx.commit().await?;
        *self.upload_checkpoints.borrow_mut() = next_checkpoints;
        *self.outbox_revisions.borrow_mut() = next_outbox_revs;
        *self.peer_storage.borrow_mut() = next_peer_storage;
        self.next_conversation_gen.set(next_gen);
        self.commit_header_and_anchor(next_header);
        Ok(())
    }

    /// Save `state`, `deferred`, `entries`, each file of theirs in a record of its own, and
    /// `outgoing`, the records of messages waiting to be pushed, or none for one that went,
    /// together, or none of them, enforcing monotonic `revision` CAS inside the transaction.
    pub async fn save<'a>(
        &self,
        state: &AppState,
        deferred: &DeferredRecord,
        entries: impl IntoIterator<Item = &'a (AccountId, u64, HistoryEntry)>,
        outgoing: impl IntoIterator<Item = &'a (AccountId, u64, Option<OutgoingRecord>)>,
    ) -> Result<()> {
        self.commit_planned_tx(
            state,
            deferred,
            None,
            UploadMutation::None,
            entries,
            outgoing,
        )
        .await
    }

    /// Put or delete the separate encrypted [`DeferredRecord`] under its opaque HMAC key.
    fn put_deferred(&self, store: &idb::ObjectStore, deferred: &DeferredRecord) -> Result<()> {
        let key = opaque_deferred_key(&self.keys.idb_mac_key);
        if deferred.is_empty() {
            store.delete(JsValue::from_str(&key))?;
        } else {
            let sealed = try_seal_deferred(&self.keys.record_key, self.record_epoch, deferred)?;
            store.put(&bytes(&sealed), Some(&key.as_str().into()))?;
        }
        Ok(())
    }

    /// Put or delete `outgoing` records in `store`, binding each to `revision`.
    fn put_outgoing(
        &self,
        store: &idb::ObjectStore,
        outgoing: &[(AccountId, u64, Option<&OutgoingRecord>)],
        revision: u64,
    ) -> Result<()> {
        for &(peer, index, record) in outgoing {
            let key = opaque_outbox_key(&self.keys.idb_mac_key, &peer, index);
            match record {
                Some(record) => {
                    let aad = outbox_aad(&peer, index, self.record_epoch, revision);
                    let sealed = self.seal_record(&aad, record)?;
                    store.put(&bytes(&sealed), Some(&key.as_str().into()))?;
                }
                None => {
                    store.delete(JsValue::from_str(&key))?;
                }
            }
        }
        Ok(())
    }

    /// Strip, seal, and store `entries` incrementally one at a time, moving any inline file buffer
    /// into [`FileRecord`] without copying so peak plaintext RAM stays bounded to one file.
    fn put_entries(
        &self,
        store: &idb::ObjectStore,
        entries: &[&(AccountId, u64, HistoryEntry)],
        peer_storage: &BTreeMap<AccountId, PeerStorageIndex>,
    ) -> Result<()> {
        for &(peer, index, raw_entry) in entries {
            let conversation_gen = peer_conversation_gen(peer_storage, peer);
            let (entry, data) = raw_entry.without_file();
            if let Some(mut data) = data {
                let fkey = opaque_file_key(&self.keys.idb_mac_key, peer, *index);
                let record = FileRecord {
                    data: std::mem::take(&mut *data),
                };
                let sealed = self.seal_record(
                    &file_aad(peer, *index, self.record_epoch, conversation_gen),
                    &record,
                )?;
                drop(record);
                store.put(&bytes(&sealed), Some(&fkey.as_str().into()))?;
            }
            let hkey = opaque_history_key(&self.keys.idb_mac_key, peer, *index);
            if let Some(entry_ref) = entry.as_ref() {
                let sealed_entry = self.seal_record(
                    &history_aad(peer, *index, self.record_epoch, conversation_gen),
                    entry_ref,
                )?;
                drop(entry);
                store.put(&bytes(&sealed_entry), Some(&hkey.as_str().into()))?;
            }
        }
        Ok(())
    }

    /// The bytes of the file of the history entry `index` of the chat with `peer`.
    pub async fn file(&self, peer: &AccountId, index: u64) -> Result<Vec<u8>> {
        self.file_data(peer, index)
            .await?
            .ok_or_else(|| Error::Corrupt(format!("file record {index} is missing")))
    }

    async fn file_data(&self, peer: &AccountId, index: u64) -> Result<Option<Vec<u8>>> {
        self.ensure_lock_owned()?;
        let conversation_gen = peer_conversation_gen(&self.peer_storage.borrow(), peer);
        let key = opaque_file_key(&self.keys.idb_mac_key, peer, index);
        let sealed = get(&self.database, &key, MAX_RECORD_BYTES).await?;
        self.ensure_lock_owned()?;
        let Some(sealed) = sealed else {
            return Ok(None);
        };
        let record = open_bytes(
            &self.keys.record_key,
            &file_aad(peer, index, self.record_epoch, conversation_gen),
            &sealed,
        )
        .ok_or_else(|| Error::Corrupt(format!("file record {index} does not decrypt")))?;
        FileRecord::decode(record.as_slice())
            .map(|mut record| Some(std::mem::take(&mut record.data)))
            .map_err(|e| Error::Corrupt(e.to_string()))
    }

    /// The content of the history entry `index` of the chat with `peer`.
    pub async fn content(
        &self,
        peer: &AccountId,
        index: u64,
        entry: &HistoryEntry,
    ) -> Result<Option<Kind>> {
        let mut kind = entry
            .content
            .as_ref()
            .and_then(|content| content.kind.clone())
            .map(ZeroizingKind::new);
        if entry.file > 0 {
            let Some(data) = self.file_data(peer, index).await? else {
                return Ok(None);
            };
            let mut data = Zeroizing::new(data);
            match kind.as_mut().and_then(|k| k.0.as_mut()) {
                Some(Kind::File(file)) => file.data = std::mem::take(&mut *data),
                Some(Kind::Image(image)) => *image = std::mem::take(&mut *data),
                _ => {}
            }
        }
        Ok(kind.and_then(|mut k| k.take()))
    }

    /// The history entry `index` of the chat with `peer`, without its file, if any.
    pub async fn entry(&self, peer: &AccountId, index: u64) -> Result<Option<HistoryEntry>> {
        self.ensure_lock_owned()?;
        let conversation_gen = peer_conversation_gen(&self.peer_storage.borrow(), peer);
        let key = opaque_history_key(&self.keys.idb_mac_key, peer, index);
        let sealed = get(&self.database, &key, MAX_RECORD_BYTES).await?;
        self.ensure_lock_owned()?;
        let Some(sealed) = sealed else {
            return Ok(None);
        };
        let entry = open_bytes(
            &self.keys.record_key,
            &history_aad(peer, index, self.record_epoch, conversation_gen),
            &sealed,
        )
        .ok_or_else(|| Error::Corrupt(format!("history entry {index} does not decrypt")))?;
        let mut decoded = ZeroizingHistoryEntry::decode(entry.as_slice())
            .map_err(|e| Error::Corrupt(e.to_string()))?;
        self.ensure_lock_owned()?;
        Ok(decoded.take())
    }

    /// The record of the message waiting to be pushed that is the history entry `index` of the
    /// chat with `peer`.
    pub async fn outgoing(&self, peer: &AccountId, index: u64) -> Result<OutgoingRecord> {
        self.ensure_lock_owned()?;
        let key = opaque_outbox_key(&self.keys.idb_mac_key, peer, index);
        let sealed = get(&self.database, &key, MAX_RECORD_BYTES).await?;
        self.ensure_lock_owned()?;
        let sealed =
            sealed.ok_or_else(|| Error::Corrupt(format!("outbox record {index} is missing")))?;
        let expected_rev = self
            .outbox_revisions
            .borrow()
            .get(&(*peer, index))
            .copied()
            .ok_or_else(|| Error::Corrupt(format!("outbox record {index} missing revision")))?;
        let record = open_bytes(
            &self.keys.record_key,
            &outbox_aad(peer, index, self.record_epoch, expected_rev),
            &sealed,
        )
        .ok_or_else(|| Error::Corrupt(format!("outbox record {index} does not decrypt")))?;
        OutgoingRecord::decode(record.as_slice()).map_err(|e| Error::Corrupt(e.to_string()))
    }

    /// Decode a raw IndexedDB `history` record value for `(peer, index, conversation_gen)`.
    fn decode_history_value(
        &self,
        peer: &AccountId,
        index: u64,
        conversation_gen: u64,
        value: &JsValue,
    ) -> Result<ZeroizingHistoryEntry> {
        let sealed = read_record_bytes(value, MAX_RECORD_BYTES)?;
        let plain = open_bytes(
            &self.keys.record_key,
            &history_aad(peer, index, self.record_epoch, conversation_gen),
            &sealed,
        )
        .ok_or_else(|| Error::Corrupt(format!("history entry {index} does not decrypt")))?;
        ZeroizingHistoryEntry::decode(plain.as_slice()).map_err(|e| Error::Corrupt(e.to_string()))
    }

    /// The history of the chat with `peer`, oldest first, at most the last `limit` entries,
    /// pipelined as eagerly-armed point gets inside a single `ReadOnly` transaction.
    pub async fn history(
        &self,
        peer: &AccountId,
        history_len: u64,
        limit: u64,
    ) -> Result<Vec<(u64, HistoryEntry)>> {
        self.ensure_lock_owned()?;
        let Some((first, last)) = history_bounds(history_len, limit) else {
            return Ok(vec![]);
        };
        let conversation_gen = peer_conversation_gen(&self.peer_storage.borrow(), peer);
        let transaction = self.database.ro_transaction()?;
        let store = transaction.object_store(STORE)?;
        let mut requests = Vec::with_capacity((last - first + 1) as usize);
        for index in first..=last {
            let key = opaque_history_key(&self.keys.idb_mac_key, peer, index);
            let req = PendingIdbRequest::new(store.get(JsValue::from_str(&key))?.into());
            requests.push((index, req));
        }
        let mut entries: Vec<(u64, ZeroizingHistoryEntry)> = Vec::with_capacity(requests.len());
        for (index, req) in requests {
            let value = req.finish_optional().await?;
            self.ensure_lock_owned()?;
            let Some(value) = value else {
                continue;
            };
            let entry = self.decode_history_value(peer, index, conversation_gen, &value)?;
            entries.push((index, entry));
        }
        self.ensure_lock_owned()?;
        Ok(entries
            .into_iter()
            .filter_map(|(index, mut guard)| guard.take().map(|entry| (index, entry)))
            .collect())
    }

    /// Recovery-oriented single-transaction history read returning all intact entries alongside
    /// any corrupt row indices, while still propagating transient IndexedDB/lock failures.
    pub async fn history_for_recovery(
        &self,
        peer: &AccountId,
        history_len: u64,
        limit: u64,
    ) -> Result<HistoryRecoveryPage> {
        self.ensure_lock_owned()?;
        let Some((first, last)) = history_bounds(history_len, limit) else {
            return Ok(HistoryRecoveryPage::default());
        };
        let conversation_gen = peer_conversation_gen(&self.peer_storage.borrow(), peer);
        let transaction = self.database.ro_transaction()?;
        let store = transaction.object_store(STORE)?;
        let mut requests = Vec::with_capacity((last - first + 1) as usize);
        for index in first..=last {
            let key = opaque_history_key(&self.keys.idb_mac_key, peer, index);
            let req = PendingIdbRequest::new(store.get(JsValue::from_str(&key))?.into());
            requests.push((index, req));
        }
        let mut entries: Vec<(u64, ZeroizingHistoryEntry)> = Vec::with_capacity(requests.len());
        let mut corrupt_indices = Vec::new();
        let mut first_corrupt_reason = None;
        for (index, req) in requests {
            let value = req.finish_optional().await?;
            self.ensure_lock_owned()?;
            let Some(value) = value else {
                continue;
            };
            match self.decode_history_value(peer, index, conversation_gen, &value) {
                Ok(entry) => entries.push((index, entry)),
                Err(Error::Corrupt(reason)) => {
                    if first_corrupt_reason.is_none() {
                        first_corrupt_reason = Some(reason);
                    }
                    corrupt_indices.push(index);
                }
                Err(e) => return Err(e),
            }
        }
        self.ensure_lock_owned()?;
        Ok(HistoryRecoveryPage {
            entries: entries
                .into_iter()
                .filter_map(|(index, mut guard)| guard.take().map(|entry| (index, entry)))
                .collect(),
            corrupt_indices,
            first_corrupt_reason,
        })
    }

    /// Shared read-modify-write helper for auxiliary index/record mutations (`put_chunk` and
    /// `write_upload`) that decrypt `STATE` into a [`GuardedAppState`], validate and prepare all
    /// mutations BEFORE submitting any IndexedDB writes, re-seal `STATE`/`HEADER`, and commit
    /// atomically with strict durability.
    async fn mutate_state_in_tx<T>(
        &self,
        strict: bool,
        mutate: impl FnOnce(
            &mut GuardedAppState,
            &VaultHeader,
        ) -> Result<(T, Vec<(String, Option<Vec<u8>>)>)>,
    ) -> Result<(T, VaultHeader)> {
        let (mut tx, store, trusted) = self.begin_checked_rw_tx(strict).await?;
        let state_req = PendingIdbRequest::new(store.get(JsValue::from_str(STATE))?.into());
        let state_raw = match state_req.finish_optional().await {
            Ok(Some(v)) => v,
            Ok(None) => return tx.abort_and_err(Error::Corrupt("no state".into())),
            Err(e) => return tx.abort_and_err(e),
        };
        if let Err(e) = self.ensure_lock_owned() {
            return tx.abort_and_err(e);
        }
        let state_bytes = match read_record_bytes(&state_raw, MAX_STATE_RECORD_BYTES) {
            Ok(b) => b,
            Err(e) => return tx.abort_and_err(e),
        };
        let plain = match open_bytes(
            &self.keys.state_key,
            &state_v4_aad(&trusted.encode_to_vec()),
            &state_bytes,
        ) {
            Some(p) => p,
            None => {
                return tx
                    .abort_and_err(Error::Corrupt("vault state failed authentication".into()));
            }
        };
        let mut app_state = match GuardedAppState::decode(plain.as_slice()) {
            Ok(s) => s,
            Err(e) => return tx.abort_and_err(Error::Corrupt(e.to_string())),
        };
        drop(plain);
        let next = match trusted.next_revision() {
            Ok(h) => h,
            Err(e) => return tx.abort_and_err(e),
        };
        let header_bytes = next.encode_to_vec();
        if header_bytes.len() > MAX_HEADER_RECORD_BYTES {
            return tx.abort_and_err(Error::Storage(format!(
                "vault header size {} exceeds maximum bound {MAX_HEADER_RECORD_BYTES}",
                header_bytes.len()
            )));
        }
        // Complete ALL validation and encryption BEFORE marking writes submitted or touching IDB.
        let (output, aux_ops) = match mutate(&mut app_state, &next) {
            Ok(res) => res,
            Err(e) => return tx.abort_and_err(e),
        };
        let sealed = match self.seal_state(&state_v4_aad(&header_bytes), &*app_state) {
            Ok(s) => s,
            Err(e) => return tx.abort_and_err(e),
        };
        drop(app_state);
        tx.mark_writes_submitted();
        let write_res: Result<()> = (|| {
            for (aux_key, aux_value) in &aux_ops {
                let aux_key_js = JsValue::from_str(aux_key);
                match aux_value {
                    Some(data) => {
                        store.put(&bytes(data), Some(&aux_key_js))?;
                    }
                    None => {
                        store.delete(aux_key_js)?;
                    }
                }
            }
            store.put(&bytes(&sealed), Some(&STATE.into()))?;
            store.put(&bytes(&header_bytes), Some(&HEADER.into()))?;
            Ok(())
        })();
        if let Err(e) = write_res {
            return tx.abort_and_err(e);
        }
        tx.commit().await?;
        Ok((output, next))
    }

    /// Keep chunk `index` of the attachment `id`, in the chat with `peer`, as the server has it.
    /// Short-circuits `STATE` rewrite when chunk `index` is already recorded in `peer_storage`.
    pub async fn put_chunk(
        &self,
        peer: &AccountId,
        id: &[u8],
        index: u32,
        chunk: &[u8],
    ) -> Result<()> {
        if chunk.len() > MAX_RECORD_BYTES {
            return Err(Error::Storage(format!(
                "attachment chunk size {} exceeds maximum vault record bound {MAX_RECORD_BYTES}",
                chunk.len()
            )));
        }
        let key = opaque_chunk_key(&self.keys.idb_mac_key, peer, id, index);
        let already_tracked = self
            .peer_storage
            .borrow()
            .get(peer)
            .and_then(|ps| ps.kept_chunks.iter().find(|a| a.id.as_slice() == id))
            .is_some_and(|a| a.has_bit(index));

        if already_tracked {
            let (mut tx, store, _) = self.begin_checked_rw_tx(false).await?;
            tx.mark_writes_submitted();
            if let Err(e) = store.put(&bytes(chunk), Some(&key.as_str().into())) {
                return tx.abort_and_err(e.into());
            }
            return tx.commit().await;
        }

        // Newly tracked chunks rewrite authenticated `STATE` and advance `VaultHeader.revision` +
        // the external rollback anchor, so request strict durability just like `save`/`forget`.
        let ((next_peer_storage, next_gen), next) = self
            .mutate_state_in_tx(true, |app_state, _| {
                let mut next_peer_storage = self.peer_storage.borrow().clone();
                let mut next_gen = self
                    .next_conversation_gen
                    .get()
                    .max(app_state.next_conversation_gen)
                    .max(1);
                set_peer_chunk_bit(
                    &mut next_peer_storage,
                    &mut next_gen,
                    &app_state.contacts,
                    *peer,
                    id,
                    index,
                )?;
                app_state.record_epoch = self.record_epoch;
                app_state.next_conversation_gen = app_state.next_conversation_gen.max(next_gen);
                app_state.upload_checkpoints =
                    upload_checkpoints_to_proto(&self.upload_checkpoints.borrow());
                app_state.outbox_revisions =
                    outbox_revisions_to_proto(&self.outbox_revisions.borrow());
                app_state.peer_storage = peer_storage_to_proto(&next_peer_storage);
                Ok((
                    (next_peer_storage, next_gen),
                    vec![(key, Some(chunk.to_vec()))],
                ))
            })
            .await?;
        *self.peer_storage.borrow_mut() = next_peer_storage;
        self.next_conversation_gen.set(next_gen);
        self.commit_header_and_anchor(next);
        Ok(())
    }

    /// Chunk `index` of the attachment `id`, in the chat with `peer`, if kept.
    pub async fn chunk(&self, peer: &AccountId, id: &[u8], index: u32) -> Result<Option<Vec<u8>>> {
        self.ensure_lock_owned()?;
        let key = opaque_chunk_key(&self.keys.idb_mac_key, peer, id, index);
        let chunk = get(&self.database, &key, MAX_RECORD_BYTES).await?;
        self.ensure_lock_owned()?;
        Ok(chunk)
    }

    /// How many chunks of the attachment `id`, in the chat with `peer`, are kept (O(1) bitmap count).
    pub async fn chunks_kept(&self, peer: &AccountId, id: &[u8]) -> Result<u32> {
        Ok(self
            .peer_storage
            .borrow()
            .get(peer)
            .and_then(|ps| ps.kept_chunks.iter().find(|a| a.id.as_slice() == id))
            .map_or(0, AttachmentChunks::count))
    }

    /// Whether any peer in this vault has authenticated kept-chunk metadata referencing attachment
    /// `id` (`R70-P2-8`), so relay-ID collision detection rejects reusing an ID with lingering kept
    /// chunks even if its history row is missing or corrupt.
    pub fn has_kept_chunks_for_id(&self, id: &[u8; 16]) -> bool {
        self.peer_storage.borrow().values().any(|ps| {
            ps.kept_chunks
                .iter()
                .any(|a| a.id.as_slice() == id.as_slice() && a.count() > 0)
        })
    }

    /// Keep `upload` in the chat with `peer`, replacing any previous copy under `upload.attempt_id`,
    /// and bind its checkpoint and commit revision into `STATE` in the same transaction.
    pub async fn save_upload(&self, peer: &AccountId, upload: &PendingUpload) -> Result<()> {
        self.write_upload_with_chunk(peer, &upload.attempt_id, Some(upload), None)
            .await
    }

    /// Atomically cache uploaded encrypted `chunk` (and set its `peer_storage` bitmap bit) while
    /// advancing or removing the `PendingUpload` checkpoint in ONE checked Vault v4 transaction
    /// (`Round 8e L4`), avoiding a redundant full-`STATE` rewrite per uploaded chunk.
    pub async fn put_chunk_and_write_upload(
        &self,
        peer: &AccountId,
        id: &[u8],
        index: u32,
        chunk: &[u8],
        attempt_id: &[u8],
        upload: Option<&PendingUpload>,
    ) -> Result<()> {
        self.write_upload_with_chunk(peer, attempt_id, upload, Some((id, index, chunk)))
            .await
    }

    /// Atomically apply an [`UploadMutation`] together with updated `state`, `deferred`,
    /// `entries`, and `outgoing` in a single IndexedDB RW transaction with monotonic CAS.
    pub async fn commit_upload_tx<'a>(
        &self,
        state: &AppState,
        deferred: &DeferredRecord,
        upload: UploadMutation<'_>,
        entries: impl IntoIterator<Item = &'a (AccountId, u64, HistoryEntry)>,
        outgoing: impl IntoIterator<Item = &'a (AccountId, u64, Option<OutgoingRecord>)>,
    ) -> Result<()> {
        self.commit_planned_tx(state, deferred, None, upload, entries, outgoing)
            .await
    }

    /// Forget the upload `attempt_id`, removing its checkpoint from `STATE` in the same tx.
    pub async fn forget_upload(&self, peer: &AccountId, attempt_id: &[u8]) -> Result<()> {
        self.write_upload_with_chunk(peer, attempt_id, None, None)
            .await
    }

    /// Advance the revision, seal `upload` under `next.revision` (if `Some`), optionally cache
    /// an encrypted attachment chunk and set its `peer_storage` bit, update
    /// `AppState.upload_checkpoints`, and rebind `STATE` to the new header in one atomic RW tx.
    async fn write_upload_with_chunk(
        &self,
        peer: &AccountId,
        attempt_id: &[u8],
        upload: Option<&PendingUpload>,
        chunk_opt: Option<(&[u8], u32, &[u8])>,
    ) -> Result<()> {
        if let Some((_, _, chunk)) = chunk_opt
            && chunk.len() > MAX_RECORD_BYTES
        {
            return Err(Error::Storage(format!(
                "attachment chunk size {} exceeds maximum vault record bound {MAX_RECORD_BYTES}",
                chunk.len()
            )));
        }
        // Round 8e DR #12: Validate upload attempt, relay ID, conversation generation, and chunk
        // bounds BEFORE constructing any IndexedDB writes so inconsistent identities fail closed.
        let attempt_arr: [u8; 16] = attempt_id
            .try_into()
            .map_err(|_| Error::Corrupt("upload attempt_id must be 16 bytes".into()))?;
        if let Some(pending) = upload {
            if pending.attempt_id.as_slice() != attempt_id {
                return Err(Error::Corrupt(
                    "upload attempt_id does not match PendingUpload.attempt_id".into(),
                ));
            }
            if let Some((id, index, _)) = chunk_opt {
                if !pending.is_uploading() {
                    return Err(Error::Corrupt(
                        "combined chunk cache requires an uploading PendingUpload".into(),
                    ));
                }
                if pending.relay_id.as_slice() != id {
                    return Err(Error::Corrupt(
                        "chunk relay_id does not match PendingUpload.relay_id".into(),
                    ));
                }
                let total_chunks = pending
                    .validate()
                    .map_err(|e| Error::Corrupt(format!("invalid PendingUpload: {e}")))?;
                if index >= total_chunks {
                    return Err(Error::Corrupt(format!(
                        "chunk index {index} out of bounds for upload ({total_chunks} chunks)"
                    )));
                }
            }
        } else if let Some((id, _, _)) = chunk_opt
            && let Some(existing) = self.upload_checkpoints.borrow().get(&(*peer, attempt_arr))
            && existing.relay_id.as_slice() != id
        {
            return Err(Error::Corrupt(
                "chunk relay_id does not match tracked upload checkpoint".into(),
            ));
        }
        let key = opaque_upload_key(&self.keys.idb_mac_key, peer, attempt_id);
        let src_key = opaque_upload_source_key(&self.keys.idb_mac_key, peer, attempt_id);
        let chunk_key = chunk_opt
            .map(|(id, index, _)| opaque_chunk_key(&self.keys.idb_mac_key, peer, id, index));
        let ((next_checkpoints, updated_peer_storage), next) = self
            .mutate_state_in_tx(true, |app_state, next| {
                let mut next_checkpoints = self.upload_checkpoints.borrow().clone();
                let mut aux_ops = Vec::with_capacity(3);
                match upload {
                    Some(pending) => {
                        if let Some(existing) = next_checkpoints.get(&(*peer, attempt_arr))
                            && existing.conversation_gen != pending.conversation_gen
                        {
                            return Err(Error::Corrupt(
                                "upload conversation_gen changed across checkpoint update".into(),
                            ));
                        }
                        upsert_upload_checkpoint(
                            &mut next_checkpoints,
                            peer,
                            pending,
                            next.revision,
                        )?;
                        let sealed = self.seal_record(
                            &upload_aad(
                                peer,
                                &pending.attempt_id,
                                self.record_epoch,
                                next.revision,
                            ),
                            pending,
                        )?;
                        aux_ops.push((key, Some(sealed)));
                    }
                    None => {
                        remove_upload_checkpoint(&mut next_checkpoints, peer, attempt_id);
                        aux_ops.push((key, None));
                        aux_ops.push((src_key, None));
                    }
                };
                let updated_peer_storage = if let Some((id, index, chunk)) = chunk_opt {
                    let mut next_peer_storage = self.peer_storage.borrow().clone();
                    let mut next_gen = self
                        .next_conversation_gen
                        .get()
                        .max(app_state.next_conversation_gen)
                        .max(1);
                    set_peer_chunk_bit(
                        &mut next_peer_storage,
                        &mut next_gen,
                        &app_state.contacts,
                        *peer,
                        id,
                        index,
                    )?;
                    if let Some(ckey) = chunk_key.clone() {
                        aux_ops.push((ckey, Some(chunk.to_vec())));
                    }
                    app_state.next_conversation_gen = app_state.next_conversation_gen.max(next_gen);
                    app_state.peer_storage = peer_storage_to_proto(&next_peer_storage);
                    Some((next_peer_storage, next_gen))
                } else {
                    app_state.next_conversation_gen = app_state
                        .next_conversation_gen
                        .max(self.next_conversation_gen.get());
                    app_state.peer_storage = peer_storage_to_proto(&self.peer_storage.borrow());
                    None
                };
                app_state.record_epoch = self.record_epoch;
                app_state.upload_checkpoints = upload_checkpoints_to_proto(&next_checkpoints);
                app_state.outbox_revisions =
                    outbox_revisions_to_proto(&self.outbox_revisions.borrow());
                Ok(((next_checkpoints, updated_peer_storage), aux_ops))
            })
            .await?;
        *self.upload_checkpoints.borrow_mut() = next_checkpoints;
        if let Some((next_peer_storage, next_gen)) = updated_peer_storage {
            *self.peer_storage.borrow_mut() = next_peer_storage;
            self.next_conversation_gen.set(next_gen);
        }
        self.commit_header_and_anchor(next);
        Ok(())
    }

    /// Lightweight metadata-only existence check for a persisted encrypted voice upload source
    /// record using IndexedDB `get_key` (zero ciphertext read, zero AEAD decrypt, zero WASM heap
    /// growth) (`Round 8e DR #10`).
    pub async fn has_upload_source(&self, peer: &AccountId, attempt_id: &[u8]) -> Result<bool> {
        self.ensure_lock_owned()?;
        let key = opaque_upload_source_key(&self.keys.idb_mac_key, peer, attempt_id);
        let transaction = self.database.ro_transaction()?;
        let store = transaction.object_store(STORE)?;
        let req = PendingIdbRequest::new(store.get_key(JsValue::from_str(&key))?.into());
        let exists = req.finish_optional().await?.is_some();
        self.ensure_lock_owned()?;
        Ok(exists)
    }

    /// Load and authenticate the persisted encrypted upload source bytes for a browser-generated
    /// voice recording tied to `(peer, attempt_id, conversation_gen)` (`Round 8e H2`).
    pub async fn upload_source(
        &self,
        peer: &AccountId,
        attempt_id: &[u8],
        conversation_gen: u64,
    ) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.ensure_lock_owned()?;
        let key = opaque_upload_source_key(&self.keys.idb_mac_key, peer, attempt_id);
        let sealed = get(&self.database, &key, MAX_RECORD_BYTES).await?;
        self.ensure_lock_owned()?;
        let Some(sealed) = sealed else {
            return Ok(None);
        };
        let plain = open_bytes(
            &self.keys.record_key,
            &upload_source_aad(peer, attempt_id, self.record_epoch, conversation_gen),
            &sealed,
        )
        .ok_or_else(|| Error::Corrupt("upload source record failed authentication".into()))?;
        Ok(Some(plain))
    }

    /// The upload `id`, in the chat with `peer`, if kept and matching its `STATE` checkpoint.
    pub async fn upload(&self, peer: &AccountId, id: &[u8]) -> Result<Option<PendingUpload>> {
        self.ensure_lock_owned()?;
        let key = opaque_upload_key(&self.keys.idb_mac_key, peer, id);
        let sealed = get(&self.database, &key, MAX_RECORD_BYTES).await?;
        self.ensure_lock_owned()?;
        let Some(sealed) = sealed else {
            if find_upload_checkpoint(&self.upload_checkpoints.borrow(), peer, id).is_some() {
                return Err(Error::Corrupt(
                    "upload record missing for tracked upload checkpoint".into(),
                ));
            }
            return Ok(None);
        };
        let checkpoints = self.upload_checkpoints.borrow();
        let cp = find_upload_checkpoint(&checkpoints, peer, id).ok_or_else(|| {
            Error::Corrupt("upload record missing authenticated upload checkpoint".into())
        })?;
        let upload = decode_upload_with_checkpoint(
            &self.keys.record_key,
            self.record_epoch,
            cp,
            peer,
            &sealed,
        )
        .ok_or_else(|| {
            Error::Corrupt("upload record failed decryption or checkpoint check".into())
        })?;
        Ok(Some(upload))
    }

    /// Snapshot of all authenticated upload checkpoints tracked by the vault header (optionally
    /// filtered to `peer`), enabling orphan-checkpoint recovery on unlock, flush, and cancel when a
    /// separate `PendingUpload` record is missing or failed authentication (`R14-P2-3`).
    pub fn tracked_upload_checkpoints(&self, peer: Option<&AccountId>) -> Vec<UploadCheckpoint> {
        self.upload_checkpoints
            .borrow()
            .iter()
            .filter(|((p, _), _)| peer.is_none_or(|wanted| wanted == p))
            .map(|(_, cp)| cp.clone())
            .collect()
    }

    /// O(log N) point lookup for a single tracked upload checkpoint by `(peer, attempt_id)`.
    pub fn tracked_upload_checkpoint(
        &self,
        peer: &AccountId,
        attempt_id: &[u8; 16],
    ) -> Option<UploadCheckpoint> {
        self.upload_checkpoints
            .borrow()
            .get(&(*peer, *attempt_id))
            .cloned()
    }

    /// Authenticated exclusive upper bound on history indices stored for `peer` inside
    /// `peer_storage` (`R48-P2-16`), bounding recovery scans even if an isolated `ContactState`
    /// carries an invalid `history_len = u64::MAX`.
    pub fn history_upper_bound(&self, peer: &AccountId) -> u64 {
        self.peer_storage
            .borrow()
            .get(peer)
            .map_or(0, |ps| ps.max_history_len)
    }

    /// Pipelined single-transaction read of all tracked upload checkpoints (optionally filtered to
    /// `peer`), returning per-checkpoint [`LoadedUpload`] outcomes while propagating transient
    /// IndexedDB/lock errors.
    pub async fn load_uploads_for_checkpoints(
        &self,
        peer: Option<&AccountId>,
    ) -> Result<Vec<(AccountId, UploadCheckpoint, LoadedUpload)>> {
        self.ensure_lock_owned()?;
        let matching: Vec<(AccountId, UploadCheckpoint)> = self
            .upload_checkpoints
            .borrow()
            .iter()
            .filter(|((p, _), _)| peer.is_none_or(|wanted| wanted == p))
            .map(|((p, _), cp)| (*p, cp.clone()))
            .collect();
        if matching.is_empty() {
            return Ok(Vec::new());
        }
        let transaction = self.database.ro_transaction()?;
        let store = transaction.object_store(STORE)?;
        let mut requests = Vec::with_capacity(matching.len());
        for (p, cp) in matching {
            let key = opaque_upload_key(&self.keys.idb_mac_key, &p, &cp.attempt_id);
            let req = PendingIdbRequest::new(store.get(JsValue::from_str(&key))?.into());
            requests.push((p, cp, req));
        }
        let mut out = Vec::with_capacity(requests.len());
        for (p, cp, req) in requests {
            let val = req.finish_optional().await?;
            self.ensure_lock_owned()?;
            let Some(val) = val else {
                out.push((p, cp, LoadedUpload::MissingOrCorrupt));
                continue;
            };
            let outcome = match read_record_bytes(&val, MAX_RECORD_BYTES) {
                Ok(sealed) => match decode_upload_with_checkpoint(
                    &self.keys.record_key,
                    self.record_epoch,
                    &cp,
                    &p,
                    &sealed,
                ) {
                    Some(upload) => LoadedUpload::Intact(Box::new(upload)),
                    None => LoadedUpload::MissingOrCorrupt,
                },
                Err(_) => LoadedUpload::MissingOrCorrupt,
            };
            out.push((p, cp, outcome));
        }
        self.ensure_lock_owned()?;
        Ok(out)
    }

    /// The uploads kept, those not done, with the peers of their chats: those of the chat with
    /// `peer` only, if given. Point-gets each tracked checkpoint without prefix scanning,
    /// tolerating individual corrupt records.
    pub async fn uploads(
        &self,
        peer: Option<&AccountId>,
    ) -> Result<Vec<(AccountId, PendingUpload)>> {
        Ok(self
            .load_uploads_for_checkpoints(peer)
            .await?
            .into_iter()
            .filter_map(|(p, _, outcome)| match outcome {
                LoadedUpload::Intact(upload) => Some((p, *upload)),
                LoadedUpload::MissingOrCorrupt => None,
            })
            .collect())
    }

    /// Save `state` and `deferred`, point-deleting all history, files, outbox, kept chunks, and
    /// uploads tracked for `peer`, plus `entries` / `outgoing` of other chats, enforcing monotonic
    /// `revision` CAS.
    pub async fn forget<'a>(
        &self,
        state: &AppState,
        deferred: &DeferredRecord,
        peer: &AccountId,
        entries: impl IntoIterator<Item = &'a (AccountId, u64, HistoryEntry)>,
        outgoing: impl IntoIterator<Item = &'a (AccountId, u64, Option<OutgoingRecord>)>,
    ) -> Result<()> {
        self.commit_planned_tx(
            state,
            deferred,
            Some(peer),
            UploadMutation::None,
            entries,
            outgoing,
        )
        .await
    }

    /// Delete the vault for good and clear external rollback anchors.
    ///
    /// Falls back to deleting the IndexedDB database directly when the schema is corrupt (e.g.
    /// missing `records` object store) or from a newer incompatible database version, and
    /// propagates rollback-anchor removal failures rather than silently leaving a stale anchor.
    pub async fn destroy() -> Result<()> {
        let lock_generation = crate::glue::lock_generation();
        ensure_vault_lock_owned(lock_generation)?;
        match open().await {
            Ok(database) => {
                let result: Result<()> = async {
                    let mut tx = CheckedWrite::open(&database, lock_generation, true, None)?;
                    let store = tx.store()?;
                    tx.mark_writes_submitted();
                    if let Err(e) = store.clear() {
                        return tx.abort_and_err(e.into());
                    }
                    tx.commit().await
                }
                .await;
                database.close();
                result?;
            }
            Err(Error::Corrupt(_) | Error::IncompatibleVersion(_)) => {
                ensure_vault_lock_owned(lock_generation)?;
                delete_database().await?;
            }
            Err(e) => return Err(e),
        }
        ensure_vault_lock_owned(lock_generation)?;
        clear_rollback_anchor().map_err(|e| {
            Error::Storage(format!(
                "vault storage cleared, but failed to clear rollback anchor: {e}"
            ))
        })?;
        crate::theme::clear_and_reset();
        Ok(())
    }

    /// Seal `AppState` under `state_key` with `aad`, enforcing the symmetric state size bound
    /// and zeroizing the encoded plaintext buffer.
    fn seal_state(&self, aad: &[u8], record: &impl Message) -> Result<Vec<u8>> {
        check_sealed_size(record.encoded_len(), MAX_STATE_RECORD_BYTES, "vault state")?;
        let plaintext = Zeroizing::new(record.encode_to_vec());
        try_seal_bytes(&self.keys.state_key, aad, &plaintext)
    }

    /// Seal a non-state record under `record_key` with `aad`, enforcing the symmetric record size
    /// bound and zeroizing the encoded plaintext buffer.
    fn seal_record(&self, aad: &[u8], record: &impl Message) -> Result<Vec<u8>> {
        check_sealed_size(record.encoded_len(), MAX_RECORD_BYTES, "vault record")?;
        let plaintext = Zeroizing::new(record.encode_to_vec());
        try_seal_bytes(&self.keys.record_key, aad, &plaintext)
    }
}

/// Pure helper verifying an upload's persisted `sealed_chunk_hash` map for `Upload::resume_with_digests`.
#[allow(dead_code)] // Available to tests and cross-module verification.
pub fn upload_resume_digests(upload: &PendingUpload) -> HashMap<u32, [u8; 32]> {
    let mut digests = HashMap::new();
    if upload.encrypted > upload.uploaded
        && let Ok(hash) = <[u8; 32]>::try_from(upload.sealed_chunk_hash.as_slice())
    {
        digests.insert(upload.uploaded, hash);
    }
    digests
}

/// Checked conversion of a stored IndexedDB record value into bytes, accepting only `Uint8Array`
/// (direct copy, zero extra typed-array allocation) or `ArrayBuffer` within `max_bytes`, and
/// mapping unexpected JS value types or oversized records to [`Error::Corrupt`].
fn read_record_bytes(value: &JsValue, max_bytes: usize) -> Result<Vec<u8>> {
    if let Some(view) = value.dyn_ref::<Uint8Array>() {
        let len = view.byte_length() as usize;
        if len > max_bytes {
            return Err(Error::Corrupt(format!(
                "IndexedDB record length {len} exceeds maximum bound {max_bytes}"
            )));
        }
        let mut out = vec![0u8; len];
        view.copy_to(&mut out);
        return Ok(out);
    }
    if let Some(buffer) = value.dyn_ref::<ArrayBuffer>() {
        let len = buffer.byte_length() as usize;
        if len > max_bytes {
            return Err(Error::Corrupt(format!(
                "IndexedDB record length {len} exceeds maximum bound {max_bytes}"
            )));
        }
        let view = Uint8Array::new(buffer);
        let mut out = vec![0u8; len];
        view.copy_to(&mut out);
        return Ok(out);
    }
    Err(Error::Corrupt(
        "unexpected IndexedDB record value type".into(),
    ))
}

/// Cancellation-safe, eagerly-armed future adapter around a raw [`IdbRequest`].
///
/// Installs `onsuccess` and `onerror` immediately on creation (or reads the result directly if
/// `ready_state == Done`) so pipelined requests can never miss completion events between awaits,
/// and detaches both handlers on `Drop` so dropping a pending future or aborting the enclosing
/// transaction can never invoke a dropped Rust closure.
struct PendingIdbRequest {
    raw: IdbRequest,
    rx: Option<oneshot::Receiver<Result<JsValue>>>,
    immediate: Option<Result<JsValue>>,
    _on_success: Option<Closure<dyn FnMut(Event)>>,
    _on_error: Option<Closure<dyn FnMut(Event)>>,
}

impl PendingIdbRequest {
    fn new(raw: IdbRequest) -> Self {
        if raw.ready_state() == IdbRequestReadyState::Done {
            let immediate = match raw.error().ok().flatten() {
                Some(dom) => Err(classify_dom_exception(&dom)),
                None => raw.result().map_err(|e| Error::Storage(js_error(e))),
            };
            return Self {
                raw,
                rx: None,
                immediate: Some(immediate),
                _on_success: None,
                _on_error: None,
            };
        }
        let (tx, rx) = oneshot::channel::<Result<JsValue>>();
        let tx = Rc::new(RefCell::new(Some(tx)));
        let on_success = {
            let tx = tx.clone();
            let raw_ok = raw.clone();
            Closure::<dyn FnMut(Event)>::new(move |_| {
                let res = raw_ok.result().map_err(|e| Error::Storage(js_error(e)));
                if let Some(sender) = tx.borrow_mut().take() {
                    let _ = sender.send(res);
                }
            })
        };
        let on_error = {
            let tx = tx.clone();
            let raw_err = raw.clone();
            Closure::<dyn FnMut(Event)>::new(move |_| {
                let err = match raw_err.error().ok().flatten() {
                    Some(dom) => classify_dom_exception(&dom),
                    None => Error::Storage("IndexedDB request failed".into()),
                };
                if let Some(sender) = tx.borrow_mut().take() {
                    let _ = sender.send(Err(err));
                }
            })
        };
        raw.set_onsuccess(Some(on_success.as_ref().unchecked_ref()));
        raw.set_onerror(Some(on_error.as_ref().unchecked_ref()));
        Self {
            raw,
            rx: Some(rx),
            immediate: None,
            _on_success: Some(on_success),
            _on_error: Some(on_error),
        }
    }

    async fn finish_value(mut self) -> Result<JsValue> {
        if let Some(immediate) = self.immediate.take() {
            return immediate;
        }
        let rx = self
            .rx
            .take()
            .ok_or_else(|| Error::Storage("IndexedDB request already consumed".into()))?;
        rx.await
            .unwrap_or_else(|_| Err(Error::Storage("IndexedDB request was cancelled".into())))
    }

    async fn finish_optional(self) -> Result<Option<JsValue>> {
        let value = self.finish_value().await?;
        if value.is_undefined() || value.is_null() {
            Ok(None)
        } else {
            Ok(Some(value))
        }
    }

    async fn finish_u32(self) -> Result<u32> {
        let value = self.finish_value().await?;
        value
            .as_f64()
            .filter(|n| n.is_finite() && *n >= 0.0 && *n <= f64::from(u32::MAX))
            .map(|n| n as u32)
            .ok_or_else(|| Error::Storage("IndexedDB count returned non-integer".into()))
    }
}

impl Drop for PendingIdbRequest {
    fn drop(&mut self) {
        self.raw.set_onsuccess(None);
        self.raw.set_onerror(None);
    }
}

/// Owning guard for an [`IdbDatabase`] sent across a oneshot channel: calls `db.close()` on drop
/// if the receiver drops before consuming the connection.
struct OwnedIdbDatabase(Option<IdbDatabase>);

impl OwnedIdbDatabase {
    fn take(mut self) -> IdbDatabase {
        self.0.take().expect("OwnedIdbDatabase already taken")
    }
}

impl Drop for OwnedIdbDatabase {
    fn drop(&mut self) {
        if let Some(db) = self.0.take() {
            db.close();
        }
    }
}

thread_local! {
    /// Late-upgrade aborter installed when a versioned `IdbOpenDbRequest` settles via `blocked` or
    /// drop so a subsequently unblocked upgrade never creates a schema-less v4 database without
    /// the `records` object store.
    static ABORT_LATE_UPGRADE: Closure<dyn FnMut(IdbVersionChangeEvent)> =
        Closure::new(|event: IdbVersionChangeEvent| {
            if let Some(req) = event.target().and_then(|t| t.dyn_into::<IdbOpenDbRequest>().ok())
                && let Some(tx) = req.transaction()
            {
                let _ = tx.abort();
            }
        });

    /// Late-open closer installed when an `IdbOpenDbRequest` settles via `blocked` or drop so a
    /// subsequently unblocked connection is closed immediately instead of leaking.
    static CLOSE_LATE_DB: Closure<dyn FnMut(Event)> = Closure::new(|event: Event| {
        if let Some(req) = event.target().and_then(|t| t.dyn_into::<IdbOpenDbRequest>().ok())
            && let Ok(val) = req.result()
            && let Ok(db) = val.dyn_into::<IdbDatabase>()
        {
            db.close();
        }
    });
}

enum OpenFailure {
    VersionError,
    Error(Error),
}

async fn open_raw_database(version: Option<u32>) -> std::result::Result<IdbDatabase, OpenFailure> {
    let factory = Factory::new().map_err(|e| OpenFailure::Error(e.into()))?;
    let request = factory
        .open(DATABASE, version)
        .map_err(|e| OpenFailure::Error(e.into()))?;
    let raw: IdbOpenDbRequest = request.into();

    let (tx, rx) = oneshot::channel::<std::result::Result<OwnedIdbDatabase, OpenFailure>>();
    let tx = Rc::new(RefCell::new(Some(tx)));
    let terminal = Rc::new(Cell::new(false));
    let upgrade_err: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));
    let active_upgrade_tx: Rc<RefCell<Option<IdbTransaction>>> = Rc::new(RefCell::new(None));

    let on_upgrade = if version.is_some() {
        let raw_up = raw.clone();
        let err_slot = upgrade_err.clone();
        let up_tx_slot = active_upgrade_tx.clone();
        let closure = Closure::<dyn FnMut(IdbVersionChangeEvent)>::new(move |_| {
            *up_tx_slot.borrow_mut() = raw_up.transaction();
            let db = match raw_up
                .result()
                .ok()
                .and_then(|v| v.dyn_into::<IdbDatabase>().ok())
            {
                Some(db) => db,
                None => {
                    *err_slot.borrow_mut() =
                        Some("upgrade event missing database handle".to_string());
                    if let Some(upgrade_tx) = raw_up.transaction() {
                        let _ = upgrade_tx.abort();
                    }
                    return;
                }
            };
            if !db.object_store_names().contains(STORE) {
                let params: web_sys::IdbObjectStoreParameters = ObjectStoreParams::new().into();
                if let Err(err) = db.create_object_store_with_optional_parameters(STORE, &params) {
                    *err_slot.borrow_mut() = Some(js_error(err));
                    if let Some(upgrade_tx) = raw_up.transaction() {
                        let _ = upgrade_tx.abort();
                    }
                }
            }
        });
        raw.set_onupgradeneeded(Some(closure.as_ref().unchecked_ref()));
        Some(closure)
    } else {
        None
    };

    let on_blocked = {
        let tx = tx.clone();
        Closure::<dyn FnMut(IdbVersionChangeEvent)>::new(move |_| {
            if let Some(sender) = tx.borrow_mut().take() {
                let _ = sender.send(Err(OpenFailure::Error(Error::Storage(
                    "vault database is blocked by another open tab or connection; close other tabs and retry".into(),
                ))));
            }
        })
    };
    raw.set_onblocked(Some(on_blocked.as_ref().unchecked_ref()));

    let on_error = {
        let tx = tx.clone();
        let terminal = terminal.clone();
        let raw_err = raw.clone();
        let upgrade_err = upgrade_err.clone();
        Closure::<dyn FnMut(Event)>::new(move |_| {
            terminal.set(true);
            let failure = if let Some(msg) = upgrade_err.borrow_mut().take() {
                OpenFailure::Error(Error::Storage(format!(
                    "vault database upgrade failed: {msg}"
                )))
            } else {
                match raw_err.error().ok().flatten() {
                    Some(dom) if dom.name() == "VersionError" => OpenFailure::VersionError,
                    Some(dom) => OpenFailure::Error(classify_dom_exception(&dom)),
                    None => OpenFailure::Error(Error::Storage(
                        "failed to open IndexedDB database".into(),
                    )),
                }
            };
            if let Some(sender) = tx.borrow_mut().take() {
                let _ = sender.send(Err(failure));
            }
        })
    };
    raw.set_onerror(Some(on_error.as_ref().unchecked_ref()));

    let on_success = {
        let tx = tx.clone();
        let terminal = terminal.clone();
        let raw_ok = raw.clone();
        Closure::<dyn FnMut(Event)>::new(move |_| {
            terminal.set(true);
            let db = match raw_ok
                .result()
                .ok()
                .and_then(|v| v.dyn_into::<IdbDatabase>().ok())
            {
                Some(db) => OwnedIdbDatabase(Some(db)),
                None => {
                    if let Some(sender) = tx.borrow_mut().take() {
                        let _ = sender.send(Err(OpenFailure::Error(Error::Storage(
                            "IndexedDB open succeeded without a database handle".into(),
                        ))));
                    }
                    return;
                }
            };
            if let Some(sender) = tx.borrow_mut().take() {
                let _ = sender.send(Ok(db));
            }
            // If `sender` was None or `send` failed, `OwnedIdbDatabase::drop` closes `db`.
        })
    };
    raw.set_onsuccess(Some(on_success.as_ref().unchecked_ref()));

    let is_versioned = version.is_some();
    let _detach = scopeguard::guard(
        (raw.clone(), terminal, active_upgrade_tx),
        move |(r, term, up_tx)| {
            r.set_onblocked(None);
            r.set_onerror(None);
            if term.get() {
                r.set_onupgradeneeded(None);
                r.set_onsuccess(None);
            } else {
                // Request has not reached a terminal event (settled via `blocked` or dropped early):
                // abort any active upgrade, abort any future late upgrade so an empty v4 DB is never
                // committed without `records`, and close any late-opened connection.
                if let Some(tx) = up_tx.borrow_mut().take() {
                    let _ = tx.abort();
                }
                if is_versioned {
                    ABORT_LATE_UPGRADE.with(|abort_late| {
                        r.set_onupgradeneeded(Some(abort_late.as_ref().unchecked_ref()));
                    });
                } else {
                    r.set_onupgradeneeded(None);
                }
                CLOSE_LATE_DB.with(|close_late| {
                    r.set_onsuccess(Some(close_late.as_ref().unchecked_ref()));
                });
            }
        },
    );

    let result = rx.await.unwrap_or_else(|_| {
        Err(OpenFailure::Error(Error::Storage(
            "IndexedDB open request was cancelled".into(),
        )))
    });
    drop(_detach);
    drop(on_upgrade);
    drop(on_blocked);
    drop(on_error);
    drop(on_success);
    result.map(OwnedIdbDatabase::take)
}

async fn open() -> Result<VaultDb> {
    match open_raw_database(Some(DATABASE_VERSION)).await {
        Ok(raw_db) => {
            if !raw_db.object_store_names().contains(STORE) {
                raw_db.close();
                return Err(Error::Corrupt(
                    "vault database is missing the records object store; reset the vault explicitly to recover".into(),
                ));
            }
            Ok(VaultDb::from_raw(raw_db))
        }
        Err(OpenFailure::VersionError) => match open_raw_database(None).await {
            Ok(existing) => {
                let actual = existing.version() as u32;
                existing.close();
                Err(Error::IncompatibleVersion(actual))
            }
            Err(_) => Err(Error::Storage(
                "vault database has a newer incompatible IndexedDB version".into(),
            )),
        },
        Err(OpenFailure::Error(e)) => Err(e),
    }
}

/// Delete the IndexedDB database, waiting for the terminal `success` or `error` event rather than
/// failing prematurely on `blocked` (which would leave IndexedDB completing deletion after
/// `Vault::destroy` reported failure and left the rollback anchor behind).
async fn delete_database() -> Result<()> {
    let request = Factory::new()?.delete(DATABASE)?;
    let raw: IdbOpenDbRequest = request.into();
    let (tx, rx) = oneshot::channel::<Result<()>>();
    let tx = Rc::new(RefCell::new(Some(tx)));

    let on_error = {
        let tx = tx.clone();
        let raw_err = raw.clone();
        Closure::<dyn FnMut(Event)>::new(move |_| {
            let err = match raw_err.error().ok().flatten() {
                Some(dom) => classify_dom_exception(&dom),
                None => Error::Storage("failed to delete IndexedDB database".into()),
            };
            if let Some(sender) = tx.borrow_mut().take() {
                let _ = sender.send(Err(err));
            }
        })
    };
    raw.set_onerror(Some(on_error.as_ref().unchecked_ref()));

    let on_success = {
        let tx = tx.clone();
        Closure::<dyn FnMut(Event)>::new(move |_| {
            if let Some(sender) = tx.borrow_mut().take() {
                let _ = sender.send(Ok(()));
            }
        })
    };
    raw.set_onsuccess(Some(on_success.as_ref().unchecked_ref()));

    let _detach = scopeguard::guard(raw, |r| {
        r.set_onblocked(None);
        r.set_onerror(None);
        r.set_onsuccess(None);
    });

    let result = rx
        .await
        .unwrap_or_else(|_| Err(Error::Storage("IndexedDB delete was cancelled".into())));
    drop(_detach);
    drop(on_error);
    drop(on_success);
    result
}

async fn get(database: &VaultDb, name: &str, max_bytes: usize) -> Result<Option<Vec<u8>>> {
    let transaction = database.ro_transaction()?;
    let req = PendingIdbRequest::new(
        transaction
            .object_store(STORE)?
            .get(JsValue::from_str(name))?
            .into(),
    );
    let value = req.finish_optional().await?;
    value
        .map(|value| read_record_bytes(&value, max_bytes))
        .transpose()
}

/// Wait for `transaction` to settle exclusively on `complete` or `abort`.
///
/// Captures the originating request's `DomException` during `error` (before default abort
/// processing sets `transaction.error`) as a fallback, then resolves `onabort` using
/// `transaction.error` first so both request-level and commit-time `QuotaExceededError` are
/// accurately preserved.
async fn commit(transaction: idb::Transaction) -> Result<()> {
    let raw: IdbTransaction = transaction.into();
    let (tx, rx) = oneshot::channel::<Result<()>>();
    let tx = Rc::new(RefCell::new(Some(tx)));
    let last_error: Rc<RefCell<Option<Error>>> = Rc::new(RefCell::new(None));

    let on_complete = {
        let tx = tx.clone();
        Closure::<dyn FnMut(Event)>::new(move |_| {
            if let Some(sender) = tx.borrow_mut().take() {
                let _ = sender.send(Ok(()));
            }
        })
    };
    let on_error = {
        let last_error = last_error.clone();
        let raw_err = raw.clone();
        Closure::<dyn FnMut(Event)>::new(move |event: Event| {
            let mut slot = last_error.borrow_mut();
            if slot.is_some() {
                return;
            }
            let dom = event
                .target()
                .and_then(|t| t.dyn_into::<IdbRequest>().ok())
                .and_then(|req| req.error().ok().flatten())
                .or_else(|| raw_err.error());
            if let Some(dom) = dom {
                *slot = Some(classify_dom_exception(&dom));
            }
        })
    };
    let on_abort = {
        let tx = tx.clone();
        let last_error = last_error.clone();
        let raw_abort = raw.clone();
        Closure::<dyn FnMut(Event)>::new(move |_| {
            let err = match raw_abort.error() {
                Some(dom) => classify_dom_exception(&dom),
                None => last_error
                    .borrow_mut()
                    .take()
                    .unwrap_or_else(|| Error::Storage("the transaction was aborted".into())),
            };
            if let Some(sender) = tx.borrow_mut().take() {
                let _ = sender.send(Err(err));
            }
        })
    };

    raw.set_oncomplete(Some(on_complete.as_ref().unchecked_ref()));
    raw.set_onerror(Some(on_error.as_ref().unchecked_ref()));
    raw.set_onabort(Some(on_abort.as_ref().unchecked_ref()));

    let _detach = scopeguard::guard(raw, |r| {
        r.set_oncomplete(None);
        r.set_onerror(None);
        r.set_onabort(None);
    });

    let result = rx
        .await
        .unwrap_or_else(|_| Err(Error::Storage("the transaction was aborted".into())));
    drop(_detach);
    drop(on_complete);
    drop(on_error);
    drop(on_abort);
    result
}

fn bytes(bytes: &[u8]) -> JsValue {
    Uint8Array::from(bytes).into()
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    #[test]
    fn argon2_bounds_match_kdf_crate() {
        assert_eq!(ARGON2_MEMORY_MIN, e2ee_chat_kdf::ARGON2_MEMORY_MIN);
        assert_eq!(ARGON2_MEMORY_MAX, e2ee_chat_kdf::ARGON2_MEMORY_MAX);
        assert_eq!(ARGON2_DEFAULT_MEMORY, e2ee_chat_kdf::ARGON2_DEFAULT_MEMORY);
        assert_eq!(ARGON2_ITERATIONS_MIN, e2ee_chat_kdf::ARGON2_ITERATIONS_MIN);
        assert_eq!(ARGON2_ITERATIONS_MAX, e2ee_chat_kdf::ARGON2_ITERATIONS_MAX);
        assert_eq!(
            ARGON2_DEFAULT_ITERATIONS,
            e2ee_chat_kdf::ARGON2_DEFAULT_ITERATIONS
        );
        assert_eq!(
            ARGON2_PARALLELISM_MIN,
            e2ee_chat_kdf::ARGON2_PARALLELISM_MIN
        );
        assert_eq!(
            ARGON2_PARALLELISM_MAX,
            e2ee_chat_kdf::ARGON2_PARALLELISM_MAX
        );
        assert_eq!(
            ARGON2_DEFAULT_PARALLELISM,
            e2ee_chat_kdf::ARGON2_DEFAULT_PARALLELISM
        );
        assert_eq!(ARGON2_SALT_MIN, e2ee_chat_kdf::ARGON2_SALT_MIN);
        assert_eq!(ARGON2_SALT_MAX, e2ee_chat_kdf::ARGON2_SALT_MAX);
    }

    fn test_header_and_keys(passphrase: &[u8]) -> (VaultHeader, VaultKeys) {
        VaultHeader::create_with_params(passphrase, ARGON2_MEMORY_MIN, 1, 1)
            .expect("create v4 test header")
    }

    #[test]
    fn vault_header_v4_bounds_and_pre_kdf_incompatible_version() {
        let (header, keys) = test_header_and_keys(b"test-passphrase");
        assert_eq!(header.version, VAULT_VERSION_V4);
        assert_eq!(header.revision, 1);
        assert_eq!(header.vault_id.len(), VAULT_ID_LEN);
        assert_eq!(header.wrapped_root_key.len(), WRAPPED_ROOT_KEY_LEN);
        assert!(header.validate().is_ok());

        // Correct passphrase unwraps identical subkeys; wrong passphrase fails cleanly.
        let unwrapped = header.unwrap_keys(b"test-passphrase").unwrap();
        assert_eq!(unwrapped.state_key, keys.state_key);
        assert_eq!(unwrapped.record_key, keys.record_key);
        assert_eq!(unwrapped.idb_mac_key, keys.idb_mac_key);
        assert!(matches!(
            header.unwrap_keys(b"wrong-passphrase"),
            Err(Error::WrongPassphrase)
        ));

        // Legacy/future versions (including v3) return IncompatibleVersion PRE-KDF even with absurd Argon2 memory.
        for bad_ver in [0u32, 1, 2, 3, 5, 99] {
            let incompat = VaultHeader {
                version: bad_ver,
                memory: u32::MAX,
                ..header.clone()
            };
            assert!(matches!(
                incompat.validate(),
                Err(Error::IncompatibleVersion(v)) if v == bad_ver
            ));
            assert!(matches!(
                incompat.unwrap_keys(b"any"),
                Err(Error::IncompatibleVersion(v)) if v == bad_ver
            ));
        }

        // Out-of-range KDF params, revision 0, bad vault_id/wrapped_root_key fail with Corrupt pre-KDF.
        for bad in [
            VaultHeader {
                memory: ARGON2_MEMORY_MIN - 1,
                ..header.clone()
            },
            VaultHeader {
                memory: ARGON2_MEMORY_MAX + 1,
                ..header.clone()
            },
            VaultHeader {
                iterations: 0,
                ..header.clone()
            },
            VaultHeader {
                iterations: ARGON2_ITERATIONS_MAX + 1,
                ..header.clone()
            },
            VaultHeader {
                parallelism: 0,
                ..header.clone()
            },
            VaultHeader {
                parallelism: ARGON2_PARALLELISM_MAX + 1,
                ..header.clone()
            },
            VaultHeader {
                salt: vec![0u8; 8],
                ..header.clone()
            },
            VaultHeader {
                revision: 0,
                ..header.clone()
            },
            VaultHeader {
                vault_id: vec![0u8; 15],
                ..header.clone()
            },
            VaultHeader {
                wrapped_root_key: vec![0u8; 71],
                ..header.clone()
            },
        ] {
            assert!(
                matches!(bad.validate(), Err(Error::Corrupt(_))),
                "expected Corrupt for {bad:?}"
            );
            assert!(matches!(bad.unwrap_keys(b"pass"), Err(Error::Corrupt(_))));
        }
    }

    #[test]
    fn kek_wrap_survives_revision_bumps_and_salt_rotation_preserves_subkeys_and_anchor() {
        let (header, keys) = test_header_and_keys(b"old-passphrase");
        // Bumping revision keeps wrapped_root_key valid because root_key_wrap_aad omits revision.
        let bumped = VaultHeader {
            revision: 42,
            ..header.clone()
        };
        let unwrapped_bumped = bumped.unwrap_keys(b"old-passphrase").unwrap();
        assert_eq!(unwrapped_bumped.state_key, keys.state_key);
        assert_eq!(unwrapped_bumped.record_key, keys.record_key);
        assert_eq!(unwrapped_bumped.idb_mac_key, keys.idb_mac_key);

        // Tampering KDF params or vault_id invalidates KEK wrap AAD.
        let mut tampered_id = header.clone();
        tampered_id.vault_id[0] ^= 0xFF;
        assert!(matches!(
            tampered_id.unwrap_keys(b"old-passphrase"),
            Err(Error::WrongPassphrase)
        ));
        let mut tampered_mem = header.clone();
        tampered_mem.memory = ARGON2_MEMORY_MIN + 1;
        assert!(matches!(
            tampered_mem.unwrap_keys(b"old-passphrase"),
            Err(Error::WrongPassphrase)
        ));

        // Simulate passphrase + salt rotation keeping static vault_id and root_key:
        // VaultKeys remain identical and RollbackAnchor still accepts the rotated header!
        let old_kek = header.derive_kek(b"old-passphrase").unwrap();
        let root_key_bytes = open_bytes(
            &old_kek,
            &root_key_wrap_aad(&header),
            &header.wrapped_root_key,
        )
        .unwrap();
        let mut rotated = header.clone();
        rotated.salt = vec![0x99; 16];
        rotated.revision = 2;
        let new_kek = rotated.derive_kek(b"new-passphrase").unwrap();
        rotated.wrapped_root_key = try_seal_bytes(
            &new_kek,
            &root_key_wrap_aad(&rotated),
            root_key_bytes.as_slice(),
        )
        .unwrap();

        let rotated_keys = rotated.unwrap_keys(b"new-passphrase").unwrap();
        assert_eq!(rotated_keys.state_key, keys.state_key);
        assert_eq!(rotated_keys.record_key, keys.record_key);
        assert_eq!(rotated_keys.idb_mac_key, keys.idb_mac_key);

        let anchor = RollbackAnchor::for_v4_header(&header);
        assert!(check_unlock_against_anchor(Some(&anchor), &rotated).is_ok());
    }

    #[test]
    fn state_v4_aad_and_checked_header_detect_tampering() {
        let (header, keys) = test_header_and_keys(b"passphrase");
        let state = AppState {
            name: "Alice".to_string(),
            server: "https://chat.example.com".to_string(),
            record_epoch: 7,
            ..AppState::default()
        };
        let header_bytes = header.encode_to_vec();
        let aad = state_v4_aad(&header_bytes);
        assert!(aad.starts_with(b"state/v4\0"));
        let sealed = seal_bytes(&keys.state_key, &aad, &state.encode_to_vec());

        // Opens with exact header; fails on any header mutation or wrong subkey.
        let opened = open_bytes(&keys.state_key, &aad, &sealed).unwrap();
        assert_eq!(AppState::decode(opened.as_slice()).unwrap(), state);
        assert!(open_bytes(&keys.record_key, &aad, &sealed).is_none());

        let mut rev_changed = header.clone();
        rev_changed.revision = 2;
        assert!(
            open_bytes(
                &keys.state_key,
                &state_v4_aad(&rev_changed.encode_to_vec()),
                &sealed
            )
            .is_none()
        );

        assert_eq!(
            verify_checked_header(&header, &header.encode_to_vec()).unwrap(),
            header
        );
        for field in 0..8 {
            let mut changed = header.clone();
            match field {
                0 => changed.salt[0] ^= 1,
                1 => changed.memory += 1,
                2 => changed.iterations += 1,
                3 => changed.parallelism += 1,
                4 => changed.vault_id[0] ^= 1,
                5 => changed.wrapped_root_key[0] ^= 1,
                6 => changed.revision += 1,
                _ => changed.version = 2,
            }
            let error = verify_checked_header(&header, &changed.encode_to_vec()).unwrap_err();
            if field < 6 {
                assert!(matches!(error, Error::Corrupt(_)));
            } else {
                assert!(matches!(error, Error::Conflict { .. }));
            }
        }
    }

    #[test]
    fn upload_revisions_authenticate_state_at_each_commit() {
        let (mut current, keys) = test_header_and_keys(b"passphrase");
        let mut sealed = seal_bytes(
            &keys.state_key,
            &state_v4_aad(&current.encode_to_vec()),
            b"state",
        );
        for _ in 0..2 {
            let (next, header, updated) =
                reseal_state_for_next_revision(&keys.state_key, &current, &sealed).unwrap();
            assert_eq!(next.revision, current.revision + 1);
            assert_eq!(next.encode_to_vec(), header);
            assert_eq!(
                &**open_bytes(&keys.state_key, &state_v4_aad(&header), &updated).unwrap(),
                b"state"
            );
            assert!(
                open_bytes(
                    &keys.state_key,
                    &state_v4_aad(&current.encode_to_vec()),
                    &updated
                )
                .is_none()
            );
            current = next;
            sealed = updated;
        }
        sealed[0] ^= 1;
        assert!(matches!(
            reseal_state_for_next_revision(&keys.state_key, &current, &sealed),
            Err(Error::Corrupt(_))
        ));
    }

    #[test]
    fn sensitive_records_implement_zeroize_on_drop_and_redacted_debug() {
        fn requires_wipe_on_drop<T: ZeroizeOnDrop>(_: &T) {}
        let mut upload = PendingUpload::default();
        upload.name = "top-secret-filename.pdf".to_string();
        upload.token.extend([1; 16]);
        upload.key.extend([2; 32]);
        upload.prefix_hash.extend([3; 32]);
        upload.sealed_chunk_hash.extend([4; 32]);
        requires_wipe_on_drop(&upload);
        let udbg = format!("{upload:?}");
        assert!(!udbg.contains("top-secret-filename"));
        assert!(!udbg.contains("[1, 1, 1"));
        upload.clear_secrets();
        assert!(upload.token.is_empty() && upload.key.is_empty());

        let legacy_root = LegacyIdentityRoot {
            bytes: vec![0xCA; ROOT_SECRET_KEY_LENGTH],
        };
        let ldbg = format!("{legacy_root:?}");
        assert!(!ldbg.contains("202")); // 0xCA
        assert!(ldbg.contains("bytes_len"));

        let file_rec = FileRecord {
            data: b"secret-file-payload-bytes".to_vec(),
        };
        requires_wipe_on_drop(&file_rec);
        let frdbg = format!("{file_rec:?}");
        assert!(!frdbg.contains("secret-file"));
        assert!(!frdbg.contains("115")); // 's'
        assert!(frdbg.contains("data_len: 25"));

        let cp = UploadCheckpoint {
            peer: vec![0xAB; 32],
            attempt_id: vec![0xBC; 16],
            uploaded: 1,
            encrypted: 2,
            prefix_hash: vec![0xCD; 32],
            sealed_chunk_hash: vec![0xDE; 32],
            phase: UPLOAD_PHASE_UPLOADING,
            revision: 3,
            history_index: 4,
            relay_id: vec![0xEF; 16],
            conversation_gen: 5,
        };
        let cpdbg = format!("{cp:?}");
        assert!(!cpdbg.contains("205")); // 0xCD
        assert!(!cpdbg.contains("222")); // 0xDE
        assert!(!cpdbg.contains("171")); // 0xAB

        let hist = HistoryEntry {
            outgoing: true,
            at: 1234,
            content: Some(Content {
                clock: 1,
                kind: Some(Kind::Text("classified-chat-message".to_string())),
                ..Content::default()
            }),
            delivery: Delivery::Sent.into(),
            place: 1,
            ..HistoryEntry::default()
        };
        let hdbg = format!("{hist:?}");
        assert!(!hdbg.contains("classified-chat-message"));
        assert!(hdbg.contains("has_content: true"));

        let mut app_state = AppState {
            sealed_identity_root: vec![0x99; 168],
            ..AppState::default()
        };
        app_state.zeroize_secrets();
        assert_eq!(app_state.sealed_identity_root, vec![0x99; 168]);

        let recipient = AccountId::from_bytes([0x55; 32]);
        let outgoing = OutgoingRecord {
            message: None,
            content: b"super-secret-plaintext".to_vec(),
            write_token: vec![0xAA; 32],
            carried_initial: vec![0xBB; 16],
            session_id: vec![0xCC; 16],
        };
        requires_wipe_on_drop(&outgoing);
        let dbg = format!("{outgoing:?}");
        assert!(!dbg.contains("super-secret"));
        assert!(!dbg.contains("170")); // 0xAA
        assert!(outgoing.to_sealed().is_none());
        assert!(outgoing.to_push_v3_request(&recipient).is_none());

        let sealed_rec = OutgoingRecord {
            message: Some(party::EncryptedMessage {
                header: Bytes::from_static(b"hdr"),
                content: Bytes::from_static(b"ct"),
            }),
            content: vec![],
            write_token: vec![0xAA; 32],
            carried_initial: vec![],
            session_id: vec![0xCC; 16],
        };
        let req = sealed_rec
            .to_push_v3_request(&recipient)
            .expect("valid sealed OutgoingRecord builds PushV3Request");
        assert_eq!(req.recipient_account_id.as_ref(), &[0x55; 32]);
        assert_eq!(req.write_token.as_ref(), &[0xAA; 32]);
        assert_eq!(req.client_message_id.len(), 16);
        assert!(sealed_rec.to_sealed().is_some());

        let farewell = Farewell {
            push_v3: vec![0xDD; 48],
        };
        requires_wipe_on_drop(&farewell);
        let fdbg = format!("{farewell:?}");
        assert!(!fdbg.contains("221")); // 0xDD

        let pending_del = PendingAttachmentDelete {
            id: vec![0x11; 16],
            key: vec![0xEE; 32],
            peer: vec![0x22; 32],
            conversation_gen: 7,
            history_index: Some(3),
            upload_token: vec![0xF0; 16],
            only_if_incomplete: false,
            expires: 0,
        };
        requires_wipe_on_drop(&pending_del);
        let pdbg = format!("{pending_del:?}");
        assert!(!pdbg.contains("238")); // 0xEE
        assert!(!pdbg.contains("240")); // 0xF0
        assert!(pdbg.contains("<redacted>"));
    }

    #[test]
    fn rollback_anchor_v4_rejects_stale_revision_and_vault_id_swap() {
        let (mut h, _) = test_header_and_keys(b"passphrase");
        h.revision = 5;
        let anchor = RollbackAnchor::for_v4_header(&h);
        let encoded = anchor.encode();
        assert!(encoded.starts_with("v4:5:"));
        assert_eq!(RollbackAnchor::parse(&encoded), Some(anchor.clone()));
        assert_eq!(RollbackAnchor::parse("v3:5:00"), None);
        assert_eq!(RollbackAnchor::parse("v1:1:5:00"), None);

        assert!(check_unlock_against_anchor(Some(&anchor), &h).is_ok());
        let mut newer = h.clone();
        newer.revision = 6;
        assert!(check_unlock_against_anchor(Some(&anchor), &newer).is_ok());

        let mut older = h.clone();
        older.revision = 4;
        assert!(matches!(
            check_unlock_against_anchor(Some(&anchor), &older),
            Err(Error::Corrupt(_))
        ));

        let mut swapped_id = h.clone();
        swapped_id.vault_id[0] ^= 0xFF;
        swapped_id.revision = 10;
        assert!(matches!(
            check_unlock_against_anchor(Some(&anchor), &swapped_id),
            Err(Error::Corrupt(_))
        ));

        // Structured localStorage anchor parsing distinguishes absent, valid, and malformed.
        assert_eq!(parse_anchor_storage_value(None), Ok(None));
        assert_eq!(
            parse_anchor_storage_value(Some(&encoded)),
            Ok(Some(anchor.clone()))
        );
        assert_eq!(
            parse_anchor_storage_value(Some("")),
            Err(AnchorError::Malformed)
        );
        assert_eq!(
            parse_anchor_storage_value(Some("v4:not-a-number:00")),
            Err(AnchorError::Malformed)
        );
        assert_eq!(
            parse_anchor_storage_value(Some("corrupted-entry")),
            Err(AnchorError::Malformed)
        );
    }

    #[test]
    fn dom_exception_classification_preserves_quota_exceeded() {
        assert!(matches!(
            classify_dom_exception_parts("QuotaExceededError", "disk full"),
            Error::QuotaExceeded(msg) if msg.contains("QuotaExceededError") && msg.contains("disk full")
        ));
        assert!(matches!(
            classify_dom_exception_parts("AbortError", "transaction aborted"),
            Error::Storage(msg) if msg.contains("AbortError")
        ));
    }

    #[test]
    fn validate_create_identity_requires_matching_root_public_key() {
        let pk = RootPublicKey::from_bytes([0x44; 64]);
        let wrong_pk = RootPublicKey::from_bytes([0x55; 64]);

        // Missing client fails pre-KDF.
        assert!(matches!(
            validate_create_identity(&AppState::default(), &pk),
            Err(Error::Corrupt(_))
        ));

        // Mismatched root_pk fails pre-KDF.
        let mut wrong_client = session::proto::ClientState::default();
        wrong_client.root_pk.extend_from_slice(wrong_pk.as_bytes());
        let bad_state = AppState {
            client: Some(wrong_client),
            ..AppState::default()
        };
        assert!(matches!(
            validate_create_identity(&bad_state, &pk),
            Err(Error::Corrupt(_))
        ));

        // Exact matching root_pk succeeds.
        let mut good_client = session::proto::ClientState::default();
        good_client.root_pk.extend_from_slice(pk.as_bytes());
        let good_state = AppState {
            client: Some(good_client),
            ..AppState::default()
        };
        assert!(validate_create_identity(&good_state, &pk).is_ok());
    }

    #[test]
    fn index_restoration_rejects_malformed_or_duplicate_entries_and_gen_overflow() {
        let peer = AccountId::from_bytes([0x11; 32]);

        // Outbox revisions: bad peer, revision 0, and duplicates rejected.
        assert!(matches!(
            outbox_revisions_from_proto(&[OutboxRevision {
                peer: vec![1, 2, 3],
                index: 0,
                revision: 1,
            }]),
            Err(Error::Corrupt(_))
        ));
        assert!(matches!(
            outbox_revisions_from_proto(&[OutboxRevision {
                peer: peer.as_bytes().to_vec(),
                index: 0,
                revision: 0,
            }]),
            Err(Error::Corrupt(_))
        ));
        assert!(matches!(
            outbox_revisions_from_proto(&[
                OutboxRevision {
                    peer: peer.as_bytes().to_vec(),
                    index: 0,
                    revision: 1,
                },
                OutboxRevision {
                    peer: peer.as_bytes().to_vec(),
                    index: 0,
                    revision: 2,
                },
            ]),
            Err(Error::Corrupt(_))
        ));

        // Peer storage: bad peer, duplicate peer, unsorted/duplicate file_indices, bad/duplicate kept_chunks.
        let valid_ps = PeerStorageIndex {
            peer: peer.as_bytes().to_vec(),
            max_history_len: 5,
            file_indices: vec![1, 3],
            kept_chunks: vec![AttachmentChunks {
                id: vec![0xAA; 16],
                chunks_bitmap: vec![0b101],
            }],
            conversation_gen: 1,
        };
        assert!(peer_storage_from_proto(std::slice::from_ref(&valid_ps)).is_ok());
        assert!(matches!(
            peer_storage_from_proto(&[valid_ps.clone(), valid_ps.clone()]),
            Err(Error::Corrupt(_))
        ));
        assert!(matches!(
            peer_storage_from_proto(&[PeerStorageIndex {
                file_indices: vec![3, 1],
                ..valid_ps.clone()
            }]),
            Err(Error::Corrupt(_))
        ));
        assert!(matches!(
            peer_storage_from_proto(&[PeerStorageIndex {
                file_indices: vec![2, 2],
                ..valid_ps.clone()
            }]),
            Err(Error::Corrupt(_))
        ));
        assert!(matches!(
            peer_storage_from_proto(&[PeerStorageIndex {
                kept_chunks: vec![AttachmentChunks {
                    id: vec![0xAA; 8],
                    chunks_bitmap: vec![1],
                }],
                ..valid_ps.clone()
            }]),
            Err(Error::Corrupt(_))
        ));
        assert!(matches!(
            peer_storage_from_proto(&[PeerStorageIndex {
                kept_chunks: vec![
                    AttachmentChunks {
                        id: vec![0xAA; 16],
                        chunks_bitmap: vec![1],
                    },
                    AttachmentChunks {
                        id: vec![0xAA; 16],
                        chunks_bitmap: vec![2],
                    },
                ],
                ..valid_ps.clone()
            }]),
            Err(Error::Corrupt(_))
        ));
        assert!(matches!(
            peer_storage_from_proto(&[PeerStorageIndex {
                kept_chunks: vec![AttachmentChunks {
                    id: vec![0xAA; 16],
                    chunks_bitmap: vec![0; MAX_CHUNK_BITMAP_BYTES + 1],
                }],
                ..valid_ps.clone()
            }]),
            Err(Error::Corrupt(_))
        ));
        assert!(matches!(
            peer_storage_from_proto(&[PeerStorageIndex {
                max_history_len: session::protocol::MAX_SAFE_INTEGER + 1,
                ..valid_ps
            }]),
            Err(Error::Corrupt(_))
        ));

        // Recording u64::MAX or MAX_SAFE_INTEGER index fails closed instead of saturating.
        let mut storage = BTreeMap::new();
        let mut gen_alloc = 1u64;
        assert!(matches!(
            record_peer_entry(&mut storage, &mut gen_alloc, &[], peer, u64::MAX, false),
            Err(Error::Corrupt(_))
        ));
        assert!(matches!(
            record_peer_entry(
                &mut storage,
                &mut gen_alloc,
                &[],
                peer,
                session::protocol::MAX_SAFE_INTEGER,
                false
            ),
            Err(Error::Corrupt(_))
        ));

        // Upload checkpoints: duplicate, revision 0, bad phase, uploaded > encrypted, bad relay_id.
        let valid_cp = UploadCheckpoint {
            peer: peer.as_bytes().to_vec(),
            attempt_id: vec![0x22; 16],
            uploaded: 1,
            encrypted: 2,
            prefix_hash: vec![],
            sealed_chunk_hash: vec![],
            phase: UPLOAD_PHASE_UPLOADING,
            revision: 3,
            history_index: 0,
            relay_id: vec![0x33; 16],
            conversation_gen: 1,
        };
        assert!(upload_checkpoints_from_proto(std::slice::from_ref(&valid_cp)).is_ok());
        assert!(matches!(
            upload_checkpoints_from_proto(&[valid_cp.clone(), valid_cp.clone()]),
            Err(Error::Corrupt(_))
        ));
        let mut zero_rev_cp = valid_cp.clone();
        zero_rev_cp.revision = 0;
        assert!(matches!(
            upload_checkpoints_from_proto(&[zero_rev_cp]),
            Err(Error::Corrupt(_))
        ));
        let mut inverted_cp = valid_cp.clone();
        inverted_cp.uploaded = 5;
        inverted_cp.encrypted = 2;
        assert!(matches!(
            upload_checkpoints_from_proto(&[inverted_cp]),
            Err(Error::Corrupt(_))
        ));
        // Writer path (`upsert_upload_checkpoint`) uses the exact same validator and rejects
        // malformed non-empty relay_id lengths before committing.
        let mut map = UploadCheckpointMap::new();
        let mut bad_upload = PendingUpload::default();
        bad_upload.attempt_id = vec![0x22; 16];
        bad_upload.phase = UPLOAD_PHASE_UPLOADING;
        bad_upload.relay_id = vec![0x33; 7];
        assert!(matches!(
            upsert_upload_checkpoint(&mut map, &peer, &bad_upload, 1),
            Err(Error::Corrupt(_))
        ));

        // Conversation generation counter overflow fails closed.
        assert!(matches!(checked_next_gen(u64::MAX), Err(Error::Corrupt(_))));
        let mut next_gen = u64::MAX;
        assert!(matches!(
            allocate_peer_conversation_gen(&mut next_gen, &[], &peer),
            Err(Error::Corrupt(_))
        ));
    }

    #[test]
    fn symmetric_record_size_bounds_check_exact_aead_overhead() {
        let max = MAX_STATE_RECORD_BYTES;
        let max_plain = max - (NONCE_LEN + TAG_LEN);
        assert!(check_sealed_size(max_plain - 1, max, "state").is_ok());
        assert!(check_sealed_size(max_plain, max, "state").is_ok());
        assert!(matches!(
            check_sealed_size(max_plain + 1, max, "state"),
            Err(Error::Storage(_))
        ));
        assert!(matches!(
            check_sealed_size(usize::MAX, max, "state"),
            Err(Error::Storage(_))
        ));
    }

    #[test]
    fn guarded_app_state_decodes_removes_contacts_and_transfers_cleanly() {
        let peer_a = AccountId::from_bytes([0x11; 32]);
        let peer_b = AccountId::from_bytes([0x22; 32]);
        let state = AppState {
            name: "Alice".to_string(),
            record_epoch: 9,
            preferred_audio_in: "mic-123".to_string(),
            contacts: vec![
                ContactState {
                    peer: peer_a.as_bytes().to_vec(),
                    name: "Peer A".into(),
                    ..ContactState::default()
                },
                ContactState {
                    peer: peer_b.as_bytes().to_vec(),
                    name: "Peer B".into(),
                    ..ContactState::default()
                },
            ],
            ..AppState::default()
        };
        let encoded = state.encode_to_vec();
        let mut guarded = GuardedAppState::decode(&encoded).expect("decode valid AppState");
        assert_eq!(guarded.name, "Alice");
        assert_eq!(guarded.record_epoch, 9);
        guarded.remove_contact(&peer_a);
        assert_eq!(guarded.contacts.len(), 1);
        assert_eq!(guarded.contacts[0].peer, peer_b.as_bytes());
        let owned = guarded.into_inner();
        assert_eq!(owned.preferred_audio_in, "mic-123");
    }

    #[test]
    fn opaque_keys_and_per_record_aads_isolate_domains_and_revisions() {
        let (_, keys) = test_header_and_keys(b"passphrase");
        let peer = AccountId::from_bytes([0x11u8; 32]);
        let id = [0x22u8; 16];
        let all_keys = [
            opaque_deferred_key(&keys.idb_mac_key),
            opaque_history_key(&keys.idb_mac_key, &peer, 0),
            opaque_file_key(&keys.idb_mac_key, &peer, 0),
            opaque_outbox_key(&keys.idb_mac_key, &peer, 0),
            opaque_upload_key(&keys.idb_mac_key, &peer, &id),
            opaque_chunk_key(&keys.idb_mac_key, &peer, &id, 0),
        ];
        for k in &all_keys {
            assert_eq!(k.len(), 64);
            assert!(k.bytes().all(|b| b.is_ascii_hexdigit()));
            assert!(!k.contains('/'));
            assert!(!k.contains(&hex(peer.as_bytes())));
        }
        let unique: std::collections::HashSet<&String> = all_keys.iter().collect();
        assert_eq!(unique.len(), all_keys.len());

        // Revision-bound outbox and upload AADs detect rollback.
        let sealed_out =
            try_seal_bytes(&keys.record_key, &outbox_aad(&peer, 7, 9, 5), b"msg-v5").unwrap();
        assert!(open_bytes(&keys.record_key, &outbox_aad(&peer, 7, 9, 5), &sealed_out).is_some());
        assert!(open_bytes(&keys.record_key, &outbox_aad(&peer, 7, 9, 6), &sealed_out).is_none());
        assert!(open_bytes(&keys.record_key, &outbox_aad(&peer, 7, 10, 5), &sealed_out).is_none());

        // History and file AADs bind conversation_gen so deleted-chat ciphertexts cannot splice
        // into a future chat with the same peer.
        let sealed_hist =
            try_seal_bytes(&keys.record_key, &history_aad(&peer, 0, 9, 0), b"old-msg").unwrap();
        assert!(open_bytes(&keys.record_key, &history_aad(&peer, 0, 9, 0), &sealed_hist).is_some());
        assert!(open_bytes(&keys.record_key, &history_aad(&peer, 0, 9, 1), &sealed_hist).is_none());
        let sealed_file =
            try_seal_bytes(&keys.record_key, &file_aad(&peer, 0, 9, 0), b"old-file").unwrap();
        assert!(open_bytes(&keys.record_key, &file_aad(&peer, 0, 9, 0), &sealed_file).is_some());
        assert!(open_bytes(&keys.record_key, &file_aad(&peer, 0, 9, 1), &sealed_file).is_none());

        // Content digest is domain-separated and detects tampering.
        let d1 = content_kind_digest(b"hello");
        let d2 = content_kind_digest(b"tampered");
        assert_eq!(d1.len(), 32);
        assert_ne!(d1, d2);

        let sealed_up =
            try_seal_bytes(&keys.record_key, &upload_aad(&peer, &id, 9, 5), b"up-v5").unwrap();
        assert!(open_bytes(&keys.record_key, &upload_aad(&peer, &id, 9, 5), &sealed_up).is_some());
        assert!(open_bytes(&keys.record_key, &upload_aad(&peer, &id, 9, 6), &sealed_up).is_none());

        // Strict deferred digest rejects empty expected digest and mismatched records.
        let empty = DeferredRecord::default();
        let non_empty = DeferredRecord {
            entries: vec![DeferredInitial {
                initial: None,
                deferred_at: 123,
            }],
            carried_timestamps: vec![],
            envelopes: vec![],
        };
        let empty_digest = deferred_record_digest(&empty);
        assert!(verify_deferred_record_digest(&empty_digest, &empty).is_ok());
        assert!(matches!(
            verify_deferred_record_digest(&empty_digest, &non_empty),
            Err(Error::Corrupt(_))
        ));
        assert!(matches!(
            verify_deferred_record_digest(&[], &empty),
            Err(Error::Corrupt(_))
        ));
    }

    #[test]
    fn attachment_chunks_bitmap_tracks_bits_and_counts() {
        let mut chunks = AttachmentChunks {
            id: vec![1; 16],
            chunks_bitmap: Vec::new(),
        };
        assert_eq!(chunks.count(), 0);
        assert!(!chunks.has_bit(0));
        assert!(chunks.set_bit(0).unwrap());
        assert!(!chunks.set_bit(0).unwrap()); // idempotent
        assert!(chunks.set_bit(7).unwrap());
        assert!(chunks.set_bit(8).unwrap());
        assert!(chunks.set_bit(100).unwrap());
        assert_eq!(chunks.count(), 4);
        assert!(chunks.has_bit(100));
        assert!(!chunks.has_bit(99));
        let indices: Vec<u32> = chunks.indices().collect();
        assert_eq!(indices, vec![0, 7, 8, 100]);
    }

    #[test]
    fn history_bounds_guards_zero_limit_and_empty_history() {
        assert_eq!(history_bounds(0, 0), None);
        assert_eq!(history_bounds(0, 50), None);
        assert_eq!(history_bounds(10, 0), None);
        assert_eq!(history_bounds(10, 1), Some((9, 9)));
        assert_eq!(history_bounds(10, 5), Some((5, 9)));
        assert_eq!(history_bounds(10, 500), Some((0, 9)));
    }

    #[test]
    fn allocate_peer_conversation_gen_uses_monotonic_counter_without_tombstones() {
        let peer_a = AccountId::from_bytes([0x11; 32]);
        let peer_b = AccountId::from_bytes([0x22; 32]);
        let mut next_gen = 1u64;
        // Unknown peer allocates from monotonic vault-wide counter without needing peer_storage tombstones.
        assert_eq!(
            allocate_peer_conversation_gen(&mut next_gen, &[], &peer_a).unwrap(),
            1
        );
        assert_eq!(next_gen, 2);
        // Existing contact with explicit conversation_gen preserves it and advances next_gen past it.
        let contacts = vec![ContactState {
            peer: peer_b.as_bytes().to_vec(),
            conversation_gen: 7,
            ..ContactState::default()
        }];
        assert_eq!(
            allocate_peer_conversation_gen(&mut next_gen, &contacts, &peer_b).unwrap(),
            7
        );
        assert_eq!(next_gen, 8);
        // Recreating previously forgotten peer_a receives fresh gen 8 (never collides with gen 1).
        assert_eq!(
            allocate_peer_conversation_gen(&mut next_gen, &contacts, &peer_a).unwrap(),
            8
        );
        assert_eq!(next_gen, 9);
    }

    #[test]
    fn vault_v4_phase2a_fields_backward_compatible_and_round_trip() {
        use crate::content::AttachmentPointer;
        use crate::state::CallLogOutcome;

        // Legacy AppState without tag 28 (`relay_only`) decodes with `relay_only == false`.
        let legacy_state = AppState {
            name: "Alice".into(),
            server: "https://chat.example".into(),
            ..AppState::default()
        };
        let legacy_bytes = legacy_state.encode_to_vec();
        let decoded_legacy_state = AppState::decode(legacy_bytes.as_slice()).unwrap();
        assert!(!decoded_legacy_state.relay_only);

        // New `relay_only: true` round-trips cleanly.
        let mut state_with_relay = legacy_state;
        state_with_relay.relay_only = true;
        let round_tripped_state =
            AppState::decode(state_with_relay.encode_to_vec().as_slice()).unwrap();
        assert!(round_tripped_state.relay_only);
        // Legacy AppState without tags 29-31 decodes preferred device fields as empty strings.
        assert!(decoded_legacy_state.preferred_audio_in.is_empty());
        assert!(decoded_legacy_state.preferred_video_in.is_empty());
        assert!(decoded_legacy_state.preferred_audio_out.is_empty());

        // Tags 29-31 (`preferred_audio_in`, `preferred_video_in`, `preferred_audio_out`) round-trip cleanly.
        let mut state_with_devices = round_tripped_state;
        state_with_devices.preferred_audio_in = "mic-usb-42".into();
        state_with_devices.preferred_video_in = "cam-brio-9".into();
        state_with_devices.preferred_audio_out = "spk-headphones-7".into();
        let mut decoded_devices =
            AppState::decode(state_with_devices.encode_to_vec().as_slice()).unwrap();
        assert_eq!(decoded_devices.preferred_audio_in, "mic-usb-42");
        assert_eq!(decoded_devices.preferred_video_in, "cam-brio-9");
        assert_eq!(decoded_devices.preferred_audio_out, "spk-headphones-7");
        assert!(decoded_devices.relay_only);
        // `AppState::zeroize_secrets` wipes persisted device identifiers (tags 29-31).
        decoded_devices.zeroize_secrets();
        assert!(decoded_devices.preferred_audio_in.is_empty());
        assert!(decoded_devices.preferred_video_in.is_empty());
        assert!(decoded_devices.preferred_audio_out.is_empty());

        // Legacy HistoryEntry without tag 13 (`call_log`) decodes with `call_log == None`.
        let legacy_entry = HistoryEntry {
            outgoing: true,
            at: 1_700_000_000_000,
            place: 3,
            content: Some(Content {
                clock: 3,
                events: None,
                kind: Some(Kind::Text("hello".into())),
                call_signal: None,
            }),
            ..HistoryEntry::default()
        };
        let decoded_legacy_entry =
            HistoryEntry::decode(legacy_entry.encode_to_vec().as_slice()).unwrap();
        assert_eq!(decoded_legacy_entry.call_log, None);
        assert_eq!(
            decoded_legacy_entry
                .content
                .as_ref()
                .and_then(|c| c.kind.as_ref()),
            Some(&Kind::Text("hello".into()))
        );

        // New CallLogEntry on HistoryEntry round-trips cleanly (with and without duration).
        let call_entry = HistoryEntry {
            outgoing: true,
            at: 1_700_000_001_000,
            place: 0,
            call_log: Some(CallLogEntry {
                video: true,
                outgoing: true,
                outcome: CallLogOutcome::Completed.into(),
                duration_secs: Some(252),
            }),
            ..HistoryEntry::default()
        };
        let decoded_call_entry =
            HistoryEntry::decode(call_entry.encode_to_vec().as_slice()).unwrap();
        assert_eq!(decoded_call_entry.call_log, call_entry.call_log);

        // Legacy PendingUpload without tags 18/19/20 decodes voice fields to defaults.
        let legacy_upload = PendingUpload {
            attempt_id: vec![0xAA; 16],
            token: vec![0xCC; 16],
            key: vec![0x11; 32],
            name: "photo.jpg".into(),
            mime: "image/jpeg".into(),
            size: 1024,
            uploaded: 0,
            encrypted: 0,
            prefix_hash: Vec::new(),
            history_index: 2,
            expires: 0,
            phase: UPLOAD_PHASE_UPLOADING,
            sealed_chunk_hash: Vec::new(),
            relay_id: vec![0xBB; 16],
            conversation_gen: 1,
            voice_note: false,
            duration_ms: 0,
            waveform: Vec::new(),
        };
        let decoded_legacy_upload =
            PendingUpload::decode(legacy_upload.encode_to_vec().as_slice()).unwrap();
        assert!(!decoded_legacy_upload.voice_note);
        assert_eq!(decoded_legacy_upload.duration_ms, 0);
        assert!(decoded_legacy_upload.waveform.is_empty());

        // PendingUpload with voice-note metadata round-trips cleanly.
        let mut voice_upload = legacy_upload;
        voice_upload.name = "voice-1.ogg".into();
        voice_upload.mime = "audio/ogg".into();
        voice_upload.voice_note = true;
        voice_upload.duration_ms = 14_200;
        voice_upload.waveform = vec![8, 64, 192, 32];
        let decoded_voice_upload =
            PendingUpload::decode(voice_upload.encode_to_vec().as_slice()).unwrap();
        assert!(decoded_voice_upload.voice_note);
        assert_eq!(decoded_voice_upload.duration_ms, 14_200);
        assert_eq!(decoded_voice_upload.waveform, vec![8, 64, 192, 32]);

        // `PendingUpload::clear_secrets` zeroes voice metadata alongside upload keys/tokens.
        voice_upload.clear_secrets();
        assert!(!voice_upload.voice_note);
        assert_eq!(voice_upload.duration_ms, 0);
        assert!(voice_upload.waveform.is_empty());
        assert!(voice_upload.key.is_empty());
        assert!(voice_upload.token.is_empty());

        // `HistoryEntry::zeroize_secrets` clears `call_log` and zeroizes `content.call_signal`.
        let mut call_secret_entry = HistoryEntry {
            outgoing: true,
            at: 1_700_000_002_000,
            content: Some(Content {
                call_signal: Some(crate::content::CallSignal {
                    call_id: vec![0xAB; crate::content::CALL_ID_LENGTH],
                    sent_at_ms: 1_700_000_002_000,
                    payload: Some(crate::content::CallPayload::Ringing(
                        crate::content::CallRinging { video: true },
                    )),
                }),
                ..Content::default()
            }),
            call_log: Some(CallLogEntry {
                video: true,
                outgoing: true,
                outcome: CallLogOutcome::Completed.into(),
                duration_secs: Some(90),
            }),
            ..HistoryEntry::default()
        };
        call_secret_entry.zeroize_secrets();
        assert!(call_secret_entry.call_log.is_none());
        assert!(
            call_secret_entry
                .content
                .as_ref()
                .and_then(|c| c.call_signal.as_ref())
                .is_none()
        );

        // `wipe_kind` zeroizes sensitive attachment & voice metadata fields.
        let mut kind = Kind::Attachment(AttachmentPointer {
            id: vec![0xAA; 16],
            key: vec![0x11; 32],
            size: 4096,
            name: "voice-1.ogg".into(),
            mime: "audio/ogg".into(),
            expires: 0,
            voice_note: true,
            duration_ms: 14_200,
            waveform: vec![10, 20, 30],
        });
        wipe_kind(&mut kind);
        match kind {
            Kind::Attachment(ptr) => {
                assert!(!ptr.voice_note);
                assert_eq!(ptr.duration_ms, 0);
                assert!(ptr.waveform.is_empty());
                assert!(ptr.key.is_empty());
            }
            _ => panic!("expected attachment kind"),
        }
    }

    #[test]
    fn vault_v4_theme_state_backward_compatible_and_round_trips_all_combinations() {
        use crate::theme::{DarkTheme, LightTheme, ResolvedTheme, ThemeMode, ThemePreference};

        // Legacy AppState without tag 32 (`theme`) decodes to `theme == None` and resolves to
        // System Auto Liquid Glass Light / Liquid Glass Dark.
        let legacy_state = AppState {
            name: "Alice".into(),
            server: "https://chat.example".into(),
            ..AppState::default()
        };
        let decoded_legacy = AppState::decode(legacy_state.encode_to_vec().as_slice()).unwrap();
        assert_eq!(decoded_legacy.theme, None);
        assert_eq!(
            decoded_legacy.theme_preference(),
            ThemePreference::default()
        );
        assert_eq!(
            decoded_legacy.theme_preference().resolve(false),
            ResolvedTheme::LiquidGlassLight
        );
        assert_eq!(
            decoded_legacy.theme_preference().resolve(true),
            ResolvedTheme::LiquidGlassDark
        );

        // Every combination of mode, fixed, auto_light, and auto_dark round-trips cleanly.
        for mode in [ThemeMode::Auto, ThemeMode::Fixed] {
            for fixed in ResolvedTheme::ALL {
                for auto_light in LightTheme::ALL {
                    for auto_dark in DarkTheme::ALL {
                        let pref = ThemePreference {
                            mode,
                            fixed,
                            auto_light,
                            auto_dark,
                        };
                        let mut state = AppState {
                            name: "Alice".into(),
                            ..AppState::default()
                        };
                        state.set_theme_preference(pref);
                        let decoded = AppState::decode(state.encode_to_vec().as_slice()).unwrap();
                        assert_eq!(decoded.theme_preference(), pref);
                    }
                }
            }
        }

        // Corrupt or mismatched polarity fields in ThemeState safely fall back to defaults.
        let corrupt = AppState {
            theme: Some(ThemeState {
                mode: "bogus".into(),
                fixed: "not-a-theme".into(),
                auto_light: "atom-one-dark".into(),
                auto_dark: "sakura-aqua-neko".into(),
            }),
            ..AppState::default()
        };
        let decoded_corrupt = AppState::decode(corrupt.encode_to_vec().as_slice()).unwrap();
        assert_eq!(
            decoded_corrupt.theme_preference(),
            ThemePreference::default()
        );
    }

    #[test]
    fn round8e2_h2_upload_source_key_and_aad_domain_separation() {
        let mac_key = [0x42u8; 32];
        let peer_a = AccountId::from_bytes([0x11u8; 32]);
        let peer_b = AccountId::from_bytes([0x22u8; 32]);
        let attempt_a = [0xAAu8; 16];
        let attempt_b = [0xBBu8; 16];

        let upload_key = opaque_upload_key(&mac_key, &peer_a, &attempt_a);
        let src_key = opaque_upload_source_key(&mac_key, &peer_a, &attempt_a);
        assert_ne!(
            upload_key, src_key,
            "upload source key must be disjoint from upload metadata key"
        );
        assert_ne!(
            src_key,
            opaque_upload_source_key(&mac_key, &peer_b, &attempt_a)
        );
        assert_ne!(
            src_key,
            opaque_upload_source_key(&mac_key, &peer_a, &attempt_b)
        );

        let aad_gen1 = upload_source_aad(&peer_a, &attempt_a, 7, 1);
        let aad_gen2 = upload_source_aad(&peer_a, &attempt_a, 7, 2);
        let meta_aad = upload_aad(&peer_a, &attempt_a, 7, 1);
        assert_ne!(aad_gen1, aad_gen2, "upload source AAD must bind conv_gen");
        assert_ne!(
            aad_gen1, meta_aad,
            "upload source AAD must be domain-separated from upload metadata AAD"
        );

        // Encrypt & authenticate round-trip fails if conversation_gen mismatches.
        let rec_key = [0x77u8; 32];
        let sealed = try_seal_bytes(&rec_key, &aad_gen1, b"voice-payload").expect("seal");
        assert_eq!(
            open_bytes(&rec_key, &aad_gen1, &sealed)
                .expect("open")
                .as_slice(),
            b"voice-payload"
        );
        assert!(
            open_bytes(&rec_key, &aad_gen2, &sealed).is_none(),
            "wrong conversation_gen must fail authentication"
        );
    }

    #[test]
    fn round8e2_m2_validate_occupied_peer_storage_gen_fails_closed() {
        let peer = AccountId::from_bytes([0x33u8; 32]);
        let ps = PeerStorageIndex {
            peer: peer.as_bytes().to_vec(),
            max_history_len: 3,
            file_indices: Vec::new(),
            kept_chunks: Vec::new(),
            conversation_gen: 1,
        };
        let matching = [ContactState {
            peer: peer.as_bytes().to_vec(),
            conversation_gen: 1,
            ..Default::default()
        }];
        validate_occupied_peer_storage_gen(&ps, &matching, &peer)
            .expect("matching conversation_gen must succeed");

        let mismatched = [ContactState {
            peer: peer.as_bytes().to_vec(),
            conversation_gen: 2,
            ..Default::default()
        }];
        let err = validate_occupied_peer_storage_gen(&ps, &mismatched, &peer)
            .expect_err("occupied peer_storage gen mismatch must fail closed");
        assert!(
            matches!(err, Error::Corrupt(ref msg) if msg.contains("does not match contact generation 2")),
            "expected Corrupt mismatch error, got {err:?}"
        );
    }

    #[test]
    fn round8e3_l1_rollback_anchor_rejects_revision_zero() {
        let (header, _) = test_header_and_keys(b"anchor-zero");
        let vid_hex = hex(&header.vault_id);
        assert!(
            RollbackAnchor::parse(&format!("v4:0:{vid_hex}")).is_none(),
            "Round 8e L1: RollbackAnchor::parse must reject impossible v4 revision 0"
        );
        assert_eq!(
            RollbackAnchor::parse(&format!("v4:1:{vid_hex}")),
            Some(RollbackAnchor {
                max_revision: 1,
                vault_id_hex: vid_hex.clone(),
            })
        );
        let fabricated_zero = RollbackAnchor {
            max_revision: 0,
            vault_id_hex: vid_hex,
        };
        assert!(
            matches!(
                check_unlock_against_anchor(Some(&fabricated_zero), &header),
                Err(Error::Corrupt(msg)) if msg.contains("revision 0")
            ),
            "Round 8e L1: structured anchor validation must reject revision 0"
        );
    }

    #[test]
    fn round8e3_l3_zeroizing_history_collections_expose_and_clean_entries() {
        let peer = AccountId::from_bytes([0x44u8; 32]);
        let make_entry = |msg: &str| HistoryEntry {
            outgoing: false,
            at: 123,
            content: Some(Content {
                clock: 1,
                kind: Some(Kind::Text(msg.to_string())),
                ..Default::default()
            }),
            ..Default::default()
        };

        let mut recs = ZeroizingHistoryRecords::new();
        recs.push((peer, 0, make_entry("secret-a")));
        assert_eq!(recs.len(), 1);
        recs[0].2.zeroize_secrets();
        match recs[0].2.content.as_ref().and_then(|c| c.kind.as_ref()) {
            Some(Kind::Text(t)) => assert!(t.is_empty(), "zeroize_secrets must clear Kind::Text"),
            other => panic!("unexpected kind {other:?}"),
        }
        let mut map = ZeroizingHistoryMap::new();
        map.entry(peer)
            .or_default()
            .push((1, make_entry("secret-b")));
        assert_eq!(map.get(&peer).unwrap().len(), 1);
        let mut tree = ZeroizingHistoryBTree::new();
        tree.insert(2, make_entry("secret-c"));
        let moved = tree.into_vec();
        assert_eq!(moved.len(), 1);
        drop(recs);
        drop(map);
    }
}

#[cfg(all(test, target_arch = "wasm32"))]
mod wasm_tests {
    use wasm_bindgen_test::*;

    use super::*;
    use session::protocol::content::File;

    struct LockReleaseGuard {
        previous: bool,
    }

    impl LockReleaseGuard {
        fn released() -> Self {
            let previous = crate::glue::set_lock_released_for_test(true);
            Self { previous }
        }
    }

    impl Drop for LockReleaseGuard {
        fn drop(&mut self) {
            crate::glue::set_lock_released_for_test(self.previous);
        }
    }

    async fn ensure_real_web_lock() {
        if crate::glue::owns_lock() {
            return;
        }
        let status = crate::glue::take_lock("e2ee-chat").await;
        assert_eq!(
            status,
            crate::glue::LockStatus::Acquired,
            "expected real browser Web Lock acquisition"
        );
        assert!(crate::glue::owns_lock());
    }

    fn raw_local_storage_anchor() -> Option<String> {
        web_sys::window()
            .expect("browser window")
            .local_storage()
            .expect("localStorage access")
            .expect("localStorage available")
            .get_item(ROLLBACK_ANCHOR_KEY)
            .expect("localStorage get_item")
    }

    fn set_raw_local_storage(key: &str, value: &str) {
        web_sys::window()
            .expect("browser window")
            .local_storage()
            .expect("localStorage access")
            .expect("localStorage available")
            .set_item(key, value)
            .expect("localStorage set_item");
    }

    async fn raw_idb_put(records: &[(&str, &[u8])]) {
        let db = open().await.expect("open IndexedDB");
        let tx = db
            .transaction(&[STORE], TransactionMode::ReadWrite)
            .expect("open RW tx");
        let store = tx.object_store(STORE).expect("open records store");
        for (name, data) in records {
            store
                .put(&bytes(data), Some(&(*name).into()))
                .expect("put raw record");
        }
        commit(tx).await.expect("commit raw IDB writes");
    }

    async fn raw_idb_keys() -> Vec<String> {
        let db = open().await.expect("open IndexedDB");
        let tx = db
            .transaction(&[STORE], TransactionMode::ReadOnly)
            .expect("open RO tx");
        let store = tx.object_store(STORE).expect("open records store");
        store
            .get_all_keys(None, None)
            .expect("get_all_keys request")
            .await
            .expect("get_all_keys await")
            .into_iter()
            .filter_map(|k| k.as_string())
            .collect()
    }

    async fn clean_browser_vault() {
        ensure_real_web_lock().await;
        Vault::destroy().await.expect("Vault::destroy");
        assert_eq!(
            Vault::inspect().await.expect("Vault::inspect"),
            VaultPresence::None
        );
        assert!(raw_local_storage_anchor().is_none());
        assert!(raw_idb_keys().await.is_empty());
    }

    #[wasm_bindgen_test]
    async fn vault_v4_create_save_opaque_keys_chunks_uploads_forget_and_destroy() {
        let _kdf = crate::kdf_worker::install_test_kdf_worker();
        let sk = pq_identity::RootSecretKey::from_seeds(&[1; 32], &[2; 32], &[3; 32]);
        let root = std::rc::Rc::new(crate::signer::RootCell::default()).handle(0);
        root.install_test_key(&sk);
        let open_root = std::rc::Rc::new(crate::signer::RootCell::default()).handle(0);
        let cancel = KdfCancelToken::new();
        clean_browser_vault().await;

        // Real browser Web Lock exclusivity: a second acquisition attempt while held fails closed.
        let contended = crate::glue::take_lock("e2ee-chat").await;
        assert_eq!(contended, crate::glue::LockStatus::HeldElsewhere);
        assert!(crate::glue::owns_lock());

        // Simulating `pagehide` lock release must fail closed on all vault mutations/unlocks.
        {
            let _released = LockReleaseGuard::released();
            assert!(!crate::glue::owns_lock());
            assert!(matches!(
                Vault::create(b"locked-out", &mut AppState::default(), &root, &cancel).await,
                Err(Error::Storage(_))
            ));
            assert!(matches!(
                Vault::unlock(b"locked-out", &open_root, &cancel).await,
                Err(Error::Storage(_))
            ));
            assert!(matches!(Vault::destroy().await, Err(Error::Storage(_))));
        }
        assert!(crate::glue::owns_lock());

        let mut identity = session::proto::ClientState::default();
        identity
            .root_pk
            .extend_from_slice(sk.public_key().as_bytes());
        let mut initial_state = AppState {
            client: Some(identity),
            name: "Alice".to_string(),
            server: "https://chat.example.com".to_string(),
            ..AppState::default()
        };
        let vault = Vault::create(b"correct-horse-battery", &mut initial_state, &root, &cancel)
            .await
            .expect("Vault::create");
        assert_eq!(
            Vault::inspect().await.expect("Vault::inspect"),
            VaultPresence::Compatible
        );

        let created_vault_id_hex = hex(&vault.header.borrow().vault_id);
        let anchor_after_create = RollbackAnchor::parse(
            &raw_local_storage_anchor().expect("v4 rollback anchor written on create"),
        )
        .expect("parse v4 rollback anchor");
        assert_eq!(
            anchor_after_create,
            RollbackAnchor {
                max_revision: 1,
                vault_id_hex: created_vault_id_hex.clone(),
            }
        );

        // Save state, deferred sidecar (including DeferredEnvelope), history (text + file), outbox.
        let peer = AccountId::from_bytes([0x42u8; 32]);
        let peer_hex = hex(peer.as_bytes());
        let updated_state = AppState {
            name: "Alice Updated".to_string(),
            server: "https://relay.example.com".to_string(),
            pending_inbox_acks: vec![7, 11],
            pending_revokes: vec![PendingRevoke {
                peer_slot_id: vec![0x99; 32],
                min_grant_version: 5,
            }],
            ..initial_state
        };
        let deferred = DeferredRecord {
            entries: vec![],
            carried_timestamps: vec![CarriedDeferredTimestamp {
                signed_prekey: vec![0x33; 64],
                deferred_at: 1_700_000_000_555,
            }],
            envelopes: vec![DeferredEnvelope {
                peer: peer.as_bytes().to_vec(),
                sequence: 42,
                message: None,
                initial_message: None,
                deferred_at: 1_700_000_000_600,
            }],
        };
        let text_entry = HistoryEntry {
            outgoing: true,
            at: 1_700_000_001_000,
            content: Some(Content {
                clock: 1,
                kind: Some(Kind::Text("hello real indexeddb v3".to_string())),
                ..Content::default()
            }),
            delivery: Delivery::Pending.into(),
            place: 1,
            ..HistoryEntry::default()
        };
        let file_bytes = b"encrypted file record payload".to_vec();
        let file_entry = HistoryEntry {
            outgoing: false,
            at: 1_700_000_002_000,
            content: Some(Content {
                clock: 2,
                kind: Some(Kind::File(File {
                    name: "note.txt".to_string(),
                    mime: "text/plain".to_string(),
                    data: file_bytes.clone(),
                })),
                ..Content::default()
            }),
            delivery: Delivery::Received.into(),
            place: 2,
            ..HistoryEntry::default()
        };
        let entries = [(peer, 0u64, text_entry), (peer, 1u64, file_entry)];
        let outgoing_rec = OutgoingRecord {
            message: None,
            content: b"pending outbox bytes".to_vec(),
            write_token: vec![0xAB; 32],
            carried_initial: vec![],
            session_id: vec![0xCD; 16],
        };
        let outgoing = [(peer, 0u64, Some(outgoing_rec.clone()))];
        vault
            .save(&updated_state, &deferred, &entries, &outgoing)
            .await
            .expect("vault.save");

        // Save an upload and chunks (verifying chunk bitmap + short-circuit on duplicate chunk).
        let attempt_id = [0x76u8; 16];
        let upload_id = [0x77u8; 16];
        let upload = PendingUpload {
            attempt_id: attempt_id.to_vec(),
            relay_id: upload_id.to_vec(),
            token: vec![1; 16],
            key: vec![2; 32],
            name: "clip.bin".into(),
            mime: "application/octet-stream".into(),
            size: 32,
            uploaded: 1,
            encrypted: 1,
            prefix_hash: vec![3; 32],
            history_index: 0,
            expires: 0,
            phase: UPLOAD_PHASE_UPLOADING,
            sealed_chunk_hash: vec![],
            conversation_gen: 1,
            voice_note: false,
            duration_ms: 0,
            waveform: Vec::new(),
        };
        vault
            .save_upload(&peer, &upload)
            .await
            .expect("vault.save_upload");
        let rev_before_chunk = vault.header.borrow().revision;
        vault
            .put_chunk(&peer, &upload_id, 0, b"chunk-0-ciphertext")
            .await
            .expect("put_chunk 0");
        assert_eq!(vault.header.borrow().revision, rev_before_chunk + 1);
        assert_eq!(vault.chunks_kept(&peer, &upload_id).await.unwrap(), 1);
        // Re-writing the same chunk index short-circuits STATE rewrite (revision unchanged!).
        vault
            .put_chunk(&peer, &upload_id, 0, b"chunk-0-ciphertext-repaired")
            .await
            .expect("put_chunk 0 repair");
        assert_eq!(vault.header.borrow().revision, rev_before_chunk + 1);
        assert_eq!(
            vault.chunk(&peer, &upload_id, 0).await.unwrap().as_deref(),
            Some(b"chunk-0-ciphertext-repaired".as_slice())
        );

        // Verify raw IndexedDB keys contain ONLY "vault", "state", and 64-hex opaque keys!
        let keys = raw_idb_keys().await;
        assert!(keys.len() >= 8);
        for k in &keys {
            if k == HEADER || k == STATE {
                continue;
            }
            assert_eq!(k.len(), 64, "expected 64-hex opaque IDB key, got {k:?}");
            assert!(
                k.bytes().all(|b| b.is_ascii_hexdigit()),
                "non-hex IDB key {k:?}"
            );
            assert!(!k.contains(&peer_hex), "peer hex leaked in key {k:?}");
            for forbidden in [
                "history/",
                "file/",
                "outbox/",
                "upload/",
                "attachment/",
                "deferred_initials",
            ] {
                assert!(
                    !k.contains(forbidden),
                    "forbidden cleartext prefix {forbidden} in key {k:?}"
                );
            }
        }
        drop(vault);

        // Wrong passphrase fails cleanly without disturbing stored records.
        assert!(matches!(
            Vault::unlock(b"wrong-passphrase", &open_root, &cancel).await,
            Err(Error::WrongPassphrase)
        ));

        // Reopen with correct passphrase and verify every record round-trips.
        let (reopened, restored_state, restored_deferred, migrated) =
            Vault::unlock(b"correct-horse-battery", &open_root, &cancel)
                .await
                .expect("Vault::unlock");
        assert!(!migrated);
        assert_eq!(
            restored_state.sealed_identity_root,
            updated_state.sealed_identity_root
        );
        assert_eq!(restored_state.name, "Alice Updated");
        assert_eq!(restored_state.pending_revokes.len(), 1);
        assert_ne!(restored_state.record_epoch, 0);
        assert_eq!(restored_deferred, deferred);
        let history = reopened.history(&peer, 2, 10).await.unwrap();
        assert_eq!(history.len(), 2);
        assert_eq!(reopened.file(&peer, 1).await.unwrap(), file_bytes);
        assert_eq!(reopened.outgoing(&peer, 0).await.unwrap(), outgoing_rec);
        assert_eq!(
            reopened
                .upload(&peer, &attempt_id)
                .await
                .unwrap()
                .unwrap()
                .name,
            "clip.bin"
        );
        assert_eq!(reopened.uploads(Some(&peer)).await.unwrap().len(), 1);
        assert_eq!(reopened.chunks_kept(&peer, &upload_id).await.unwrap(), 1);

        // Capture raw ciphertext of history[0] and file[1] before forget to verify splicing into
        // a recreated conversation fails authentication due to bumped `conversation_gen`.
        let old_hist_key = opaque_history_key(&reopened.keys.idb_mac_key, &peer, 0);
        let old_file_key = opaque_file_key(&reopened.keys.idb_mac_key, &peer, 1);
        let old_hist_raw = get(&reopened.database, &old_hist_key, MAX_RECORD_BYTES)
            .await
            .unwrap()
            .expect("old history[0] raw bytes");
        let old_file_raw = get(&reopened.database, &old_file_key, MAX_RECORD_BYTES)
            .await
            .unwrap()
            .expect("old file[1] raw bytes");

        // Forget peer: leaves ZERO orphan keys for peer in IndexedDB and bumps conversation_gen!
        let empty_deferred = DeferredRecord::default();
        reopened
            .forget(&restored_state, &empty_deferred, &peer, &[], &[])
            .await
            .expect("vault.forget");
        let keys_after_forget = raw_idb_keys().await;
        assert_eq!(
            keys_after_forget.len(),
            2,
            "expected only vault & state after forget, got {keys_after_forget:?}"
        );
        assert!(keys_after_forget.contains(&HEADER.to_string()));
        assert!(keys_after_forget.contains(&STATE.to_string()));
        assert!(
            !reopened.peer_storage.borrow().contains_key(&peer),
            "Vault::forget must leave zero residual peer_storage tombstone for forgotten peer"
        );
        assert!(
            reopened.next_conversation_gen.get() >= 2,
            "Vault::forget must advance vault-wide next_conversation_gen"
        );
        assert_eq!(reopened.chunks_kept(&peer, &upload_id).await.unwrap(), 0);
        assert!(reopened.uploads(None).await.unwrap().is_empty());

        // Splicing deleted history[0] / file[1] ciphertexts back under the same opaque keys MUST
        // fail decryption after `forget` bumped `conversation_gen`.
        raw_idb_put(&[
            (&old_hist_key, &old_hist_raw),
            (&old_file_key, &old_file_raw),
        ])
        .await;
        assert!(matches!(
            reopened.entry(&peer, 0).await,
            Err(Error::Corrupt(_))
        ));
        assert!(matches!(
            reopened.file(&peer, 1).await,
            Err(Error::Corrupt(_))
        ));

        // Bumping lock_generation (as pagehide does before releasing Web Lock) aborts reads & writes
        // on an already-opened Vault handle even while `owns_lock()` is still true!
        crate::glue::bump_lock_generation_for_test();
        assert!(matches!(
            reopened
                .save(&restored_state, &empty_deferred, &[], &[])
                .await,
            Err(Error::Storage(_))
        ));
        assert!(matches!(
            reopened.entry(&peer, 0).await,
            Err(Error::Storage(_))
        ));

        // Destroy clears the v4 rollback anchor.
        drop(reopened);
        clean_browser_vault().await;
    }

    #[wasm_bindgen_test]
    async fn vault_v4_rejects_incompatible_version_pre_kdf_and_rollback_anchor() {
        let _kdf = crate::kdf_worker::install_test_kdf_worker();
        let sk = pq_identity::RootSecretKey::from_seeds(&[1; 32], &[2; 32], &[3; 32]);
        let root = std::rc::Rc::new(crate::signer::RootCell::default()).handle(0);
        root.install_test_key(&sk);
        let open_root = std::rc::Rc::new(crate::signer::RootCell::default()).handle(0);
        let cancel = KdfCancelToken::new();
        clean_browser_vault().await;

        // Legacy v3 header with absurd Argon2 memory fails pre-KDF with IncompatibleVersion(3).
        let legacy_v3 = VaultHeader {
            salt: vec![0x11; 16],
            memory: u32::MAX,
            iterations: ARGON2_DEFAULT_ITERATIONS,
            parallelism: ARGON2_DEFAULT_PARALLELISM,
            version: 3,
            revision: 1,
            vault_id: vec![],
            wrapped_root_key: vec![],
        };
        raw_idb_put(&[
            (HEADER, &legacy_v3.encode_to_vec()),
            (STATE, b"unauthenticated-placeholder"),
        ])
        .await;
        assert_eq!(
            Vault::inspect().await.expect("inspect v3"),
            VaultPresence::IncompatibleVersion(3)
        );
        assert!(matches!(
            Vault::unlock(b"any", &open_root, &cancel).await,
            Err(Error::IncompatibleVersion(3))
        ));

        // Creating a vault without a matching client identity public key fails pre-KDF.
        clean_browser_vault().await;
        assert!(matches!(
            Vault::create(
                b"passphrase-missing-id",
                &mut AppState::default(),
                &root,
                &cancel,
            )
            .await,
            Err(Error::Corrupt(_))
        ));

        // Create a real v4 vault, then tamper anchor to test rejection in both inspect & unlock.
        let mut identity = session::proto::ClientState::default();
        identity
            .root_pk
            .extend_from_slice(sk.public_key().as_bytes());
        let mut valid_state = AppState {
            client: Some(identity),
            ..AppState::default()
        };
        let vault = Vault::create(b"passphrase-rollback", &mut valid_state, &root, &cancel)
            .await
            .expect("create");
        let vault_id_hex = hex(&vault.header.borrow().vault_id);
        drop(vault);

        set_raw_local_storage(ROLLBACK_ANCHOR_KEY, "malformed-anchor");
        assert!(matches!(Vault::inspect().await, Err(Error::Corrupt(_))));
        assert!(matches!(
            Vault::unlock(b"passphrase-rollback", &open_root, &cancel).await,
            Err(Error::Corrupt(msg)) if msg.contains("malformed")
        ));

        set_raw_local_storage(ROLLBACK_ANCHOR_KEY, &format!("v4:9:{vault_id_hex}"));
        assert!(matches!(
            Vault::unlock(b"passphrase-rollback", &open_root, &cancel).await,
            Err(Error::Corrupt(msg)) if msg.contains("behind anchor 9")
        ));

        set_raw_local_storage(ROLLBACK_ANCHOR_KEY, &format!("v4:1:{}", "ff".repeat(16)));
        assert!(matches!(
            Vault::unlock(b"passphrase-rollback", &open_root, &cancel).await,
            Err(Error::Corrupt(msg)) if msg.contains("vault_id does not match")
        ));

        // Partial vault with missing HEADER + surviving STATE/anchor must report Corrupt (NOT None)
        // and Vault::create must refuse to overwrite without explicit Vault::destroy().
        let db = open().await.expect("open idb");
        let tx = db
            .transaction(&[STORE], TransactionMode::ReadWrite)
            .expect("rw tx");
        tx.object_store(STORE)
            .expect("store")
            .delete(JsValue::from_str(HEADER))
            .expect("delete header");
        commit(tx).await.expect("commit header delete");
        db.close();
        assert!(matches!(Vault::inspect().await, Err(Error::Corrupt(_))));
        let mut retry_identity = session::proto::ClientState::default();
        retry_identity
            .root_pk
            .extend_from_slice(sk.public_key().as_bytes());
        let mut retry_state = AppState {
            client: Some(retry_identity),
            ..AppState::default()
        };
        assert!(matches!(
            Vault::create(b"new-pass", &mut retry_state, &root, &cancel).await,
            Err(Error::Corrupt(_))
        ));

        clean_browser_vault().await;
    }

    #[wasm_bindgen_test]
    async fn round8e_dr14_idb_v4_voice_source_and_coalesced_chunk_checkpoint_atomicity() {
        let _kdf = crate::kdf_worker::install_test_kdf_worker();
        let sk = pq_identity::RootSecretKey::from_seeds(&[7; 32], &[8; 32], &[9; 32]);
        let root = std::rc::Rc::new(crate::signer::RootCell::default()).handle(0);
        root.install_test_key(&sk);
        let open_root = std::rc::Rc::new(crate::signer::RootCell::default()).handle(0);
        let cancel = KdfCancelToken::new();
        clean_browser_vault().await;

        let peer = AccountId::from_bytes([0x61u8; 32]);
        let mut identity = session::proto::ClientState::default();
        identity
            .root_pk
            .extend_from_slice(sk.public_key().as_bytes());
        let mut state = AppState {
            client: Some(identity),
            name: "Alice".to_string(),
            server: "https://chat.example.com".to_string(),
            contacts: vec![ContactState {
                peer: peer.as_bytes().to_vec(),
                root_pk: vec![0x62u8; 64],
                name: "Bob".to_string(),
                conversation_gen: 1,
                ..Default::default()
            }],
            next_conversation_gen: 2,
            ..Default::default()
        };
        let vault = Vault::create(b"round8e-dr14-pass", &mut state, &root, &cancel)
            .await
            .expect("Vault::create");
        let attempt_id = [0xA1u8; 16];
        let relay_id = [0xB2u8; 16];
        let two_chunks_len = (session::attachment::CHUNK_SIZE + 64) as u64;
        let voice_src = vec![0x4Fu8; 128];

        // 1. Atomic `UpsertWithSource` stores both PendingUpload and encrypted voice source.
        let mut pending = PendingUpload::default();
        pending.attempt_id = attempt_id.to_vec();
        pending.relay_id = relay_id.to_vec();
        pending.token = vec![0x11u8; 16];
        pending.key = vec![0x22u8; 32];
        pending.name = "voice.ogg".into();
        pending.mime = "audio/ogg".into();
        pending.size = two_chunks_len;
        pending.phase = UPLOAD_PHASE_UPLOADING;
        pending.conversation_gen = 1;
        pending.voice_note = true;
        pending.encrypted = 1;
        pending.prefix_hash = vec![0x33u8; 32];
        pending.sealed_chunk_hash = vec![0x44u8; 32];
        vault
            .commit_upload_tx(
                &state,
                &DeferredRecord::default(),
                UploadMutation::UpsertWithSource {
                    peer,
                    upload: &pending,
                    source_bytes: &voice_src,
                },
                std::iter::empty(),
                std::iter::empty(),
            )
            .await
            .expect("UpsertWithSource");
        assert!(
            vault
                .has_upload_source(&peer, &attempt_id)
                .await
                .expect("has_upload_source")
        );
        assert_eq!(
            vault
                .upload_source(&peer, &attempt_id, 1)
                .await
                .expect("upload_source")
                .expect("present")
                .as_slice(),
            voice_src.as_slice()
        );

        // 2. Intermediate `put_chunk_and_write_upload` advances revision by EXACTLY 1 while
        //    persisting chunk 0, its bitmap bit, and updated checkpoint atomically.
        let rev_before = vault.header.borrow().revision;
        pending.uploaded = 1;
        pending.sealed_chunk_hash.clear();
        vault
            .put_chunk_and_write_upload(
                &peer,
                &relay_id,
                0,
                b"encrypted-chunk-0",
                &attempt_id,
                Some(&pending),
            )
            .await
            .expect("intermediate put_chunk_and_write_upload");
        assert_eq!(
            vault.header.borrow().revision,
            rev_before + 1,
            "combined chunk+checkpoint commit must increment revision exactly once"
        );

        // 3. Reopen vault and validate chunk bitmap, sealed metadata, and voice source survive.
        drop(vault);
        let (reopened, _, _, _) = Vault::unlock(b"round8e-dr14-pass", &open_root, &cancel)
            .await
            .expect("reopen vault");
        assert_eq!(
            reopened
                .chunks_kept(&peer, &relay_id)
                .await
                .expect("chunks_kept"),
            1
        );
        assert_eq!(
            reopened
                .chunk(&peer, &relay_id, 0)
                .await
                .expect("chunk 0")
                .as_deref(),
            Some(&b"encrypted-chunk-0"[..])
        );
        let loaded = reopened
            .upload(&peer, &attempt_id)
            .await
            .expect("upload")
            .expect("present");
        assert_eq!(loaded.uploaded, 1);
        assert!(
            reopened
                .has_upload_source(&peer, &attempt_id)
                .await
                .expect("has source")
        );

        // 4. Final `put_chunk_and_write_upload(..., None)` caches chunk 1 AND deletes both
        //    PendingUpload and persisted voice source in ONE revision increment.
        let rev_final = reopened.header.borrow().revision;
        reopened
            .put_chunk_and_write_upload(
                &peer,
                &relay_id,
                1,
                b"encrypted-chunk-1",
                &attempt_id,
                None,
            )
            .await
            .expect("final put_chunk_and_write_upload");
        assert_eq!(reopened.header.borrow().revision, rev_final + 1);
        assert_eq!(
            reopened
                .chunks_kept(&peer, &relay_id)
                .await
                .expect("chunks_kept"),
            2
        );
        assert!(
            reopened
                .upload(&peer, &attempt_id)
                .await
                .expect("upload gone")
                .is_none()
        );
        assert!(
            !reopened
                .has_upload_source(&peer, &attempt_id)
                .await
                .expect("source deleted")
        );

        drop(reopened);
        clean_browser_vault().await;
    }
}
