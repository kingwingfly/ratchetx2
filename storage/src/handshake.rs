//! Pure-PQC v3 handshake, delegation certificate, RFC 9162 Merkle OPK batch, and inbox storage
//! records and traits aligned with `IdentityV3` (`SCHEMA_V7`).

use core::fmt;

use bytes::Bytes;
use pq_identity::{
    AccountId, DelegationCert, MAX_OPK_BATCH_SIZE, MERKLE_HASH_LENGTH, ML_KEM_1024_EK_LENGTH,
    OpPublicKey, OpSignature, OpkMerkleProof, PREKEY_ID_LENGTH, RootPublicKey,
    spk_id as compute_spk_id,
};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    ACCOUNT_ID_LENGTH, CertBodyDigest, ErrorKind, HandshakeId, INBOX_TTL_MS,
    MANIFEST_DIGEST_LENGTH, MAX_INITIAL_MESSAGE_SIZE, MAX_LIST_INITIAL_BYTES, MAX_SAFE_INTEGER,
    ManifestDigest, MerkleHash, NOTIFY_KEY_LENGTH, PrekeyId, Result, SUPERSEDED_CERT_RETENTION_MS,
    V3_PROTOCOL_VERSION,
};

/// Exact length in bytes of an `ML-KEM-1024` ciphertext.
pub const ML_KEM_1024_CT_LENGTH: usize = 1_568;

/// Domain separator for deterministic v3 handshake IDs:
/// `SHA-512(b"pqake.v3/hid\0" || ct_spk[1568] || has_opk_u8 || ct_opk)[..32]`.
pub const HANDSHAKE_ID_DOMAIN: &[u8] = b"pqake.v3/hid\0";

/// Compute the deterministic 32-byte v3 handshake ID:
/// `SHA-512(b"pqake.v3/hid\0" || ct_spk[1568] || has_opk_u8 || ct_opk)[..32]`.
pub fn compute_handshake_id(ct_spk: &[u8], ct_opk: Option<&[u8]>) -> Result<HandshakeId> {
    if ct_spk.len() != ML_KEM_1024_CT_LENGTH {
        return Err(ErrorKind::InvalidArgument.into());
    }
    let mut h = Sha512::new();
    h.update(HANDSHAKE_ID_DOMAIN);
    h.update(ct_spk);
    match ct_opk {
        Some(ct) => {
            if ct.len() != ML_KEM_1024_CT_LENGTH {
                return Err(ErrorKind::InvalidArgument.into());
            }
            h.update([1u8]);
            h.update(ct);
        }
        None => {
            h.update([0u8]);
        }
    }
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..32]);
    Ok(out)
}

/// Compute the canonical 64-byte `SHA-512` payload digest of a [`StoredInitialMessageV3`]
/// (excluding store-assigned `id`, `enqueued_at`, and `byte_len`) for bounded-memory idempotency
/// and ACK-tombstone equality checks on `(sender_account_id, handshake_id)`.
#[must_use]
pub fn initial_v3_payload_hash(msg: &StoredInitialMessageV3) -> [u8; 64] {
    use prost::Message;
    Sha512::new()
        .chain_update(b"handshake.v3/initial-digest\0")
        .chain_update(msg.body().encode_to_vec())
        .finalize()
        .into()
}

/// Active identity certificate row stored in `identity_cert` (`SCHEMA_V7`).
///
/// Holds private [`notify_key`](Self::notify_key) material for `/notifications` WebSocket auth;
/// this record MUST NEVER be returned directly in public manifest or bundle responses, and its
/// [`Debug`](core::fmt::Debug) implementation redacts `notify_key`.
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct IdentityCertRecord {
    /// Root `SLH-DSA-SHA2-256f` public key (`64` bytes).
    pub root_pk: RootPublicKey,
    /// Strictly monotonic delegation certificate sequence number (`1..=MAX_SAFE_INTEGER`).
    pub cert_seq: u64,
    /// Active operational `ML-DSA-87` verifying key (`2,592` bytes).
    pub op_pk: OpPublicKey,
    /// Certificate issuance timestamp in ms since Unix epoch (`1..=MAX_SAFE_INTEGER`).
    pub issued_at: u64,
    /// Certificate expiration timestamp in ms since Unix epoch (`issued_at < expires_at <= MAX_SAFE_INTEGER`).
    pub expires_at: u64,
    /// `SHA-512(cert_body_bytes)` (`64` bytes) pinned for full-field anti-equivocation.
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_helpers::bytes_64"))]
    pub cert_body_digest: CertBodyDigest,
    /// Full verified v3 delegation certificate.
    pub cert: DelegationCert,
    /// Monotonic compromise-revocation floor (`cert_seq < revoked_before_seq` is revoked; `0` if none).
    pub revoked_before_seq: u64,
    /// Private 32-byte `HMAC-SHA512` key rotated on every `PublishV3` (NEVER returned publicly).
    pub notify_key: [u8; NOTIFY_KEY_LENGTH],
    /// Monotonic generation counter incremented on every `PublishV3` (`>= 1`).
    pub notify_key_gen: u64,
    /// Persistent highest OPK `batch_id` ever accepted (survives exhaustion/deletion of all batch rows).
    pub max_batch_id: u64,
}

impl IdentityCertRecord {
    /// Construct a consistent [`IdentityCertRecord`] directly from a [`DelegationCert`] and its
    /// associated persistent metadata.
    #[must_use]
    pub fn from_cert(
        cert: DelegationCert,
        revoked_before_seq: u64,
        notify_key: [u8; NOTIFY_KEY_LENGTH],
        notify_key_gen: u64,
        max_batch_id: u64,
    ) -> Self {
        Self {
            root_pk: cert.root_pk(),
            cert_seq: cert.cert_seq(),
            op_pk: cert.op_public_key(),
            issued_at: cert.issued_at(),
            expires_at: cert.expires_at(),
            cert_body_digest: cert.cert_body_digest(),
            cert,
            revoked_before_seq,
            notify_key,
            notify_key_gen,
            max_batch_id,
        }
    }

    /// Explicitly overwrite [`notify_key`](Self::notify_key) with zeroes.
    pub fn zeroize_notify_key(&mut self) {
        self.notify_key.zeroize();
    }
}

impl Drop for IdentityCertRecord {
    fn drop(&mut self) {
        self.zeroize_notify_key();
    }
}

impl ZeroizeOnDrop for IdentityCertRecord {}

impl fmt::Debug for IdentityCertRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityCertRecord")
            .field("root_pk", &self.root_pk)
            .field("cert_seq", &self.cert_seq)
            .field("op_pk", &self.op_pk)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .field("cert_body_digest", &self.cert_body_digest)
            .field("cert", &self.cert)
            .field("revoked_before_seq", &self.revoked_before_seq)
            .field("notify_key", &"[REDACTED]")
            .field("notify_key_gen", &self.notify_key_gen)
            .field("max_batch_id", &self.max_batch_id)
            .finish()
    }
}

/// Gracefully superseded delegation certificate retained in `superseded_certs` for
/// [`SUPERSEDED_CERT_RETENTION_MS`] (`35` days) so peers can verify pre-rotation in-flight
/// `InitialMessageV3` greetings.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SupersededCertRecord {
    /// Sequence number of the superseded certificate.
    pub cert_seq: u64,
    /// The superseded v3 delegation certificate.
    pub cert: DelegationCert,
    /// Server timestamp (ms since Unix epoch) when this certificate was superseded.
    pub superseded_at: u64,
    /// Original expiration timestamp of the certificate (`cert.expires_at()`).
    pub expires_at: u64,
}

impl SupersededCertRecord {
    /// Returns `true` if this superseded certificate has passed its 35-day retention window at
    /// `now_ms`.
    #[must_use]
    pub const fn is_expired_at(&self, now_ms: u64) -> bool {
        now_ms
            >= self
                .superseded_at
                .saturating_add(SUPERSEDED_CERT_RETENTION_MS)
    }
}

/// Active Pure-PQC v3 capability manifest stored in the `manifest` table (`SCHEMA_V7`).
///
/// Decouples `cert_seq`, `manifest_seq`, and SPK `generation` so delegation certs, manifests, and
/// signed prekeys rotate independently.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct StoredCapabilityManifestV3 {
    /// Protocol version (must equal [`V3_PROTOCOL_VERSION`] = `3`).
    pub version: u32,
    /// Canonical relay audience / server identifier bound into the manifest signature.
    pub audience: String,
    /// Account routing handle (`SHA-512(b"ratchetx2.account.v3\0" || root_pk)[..32]`).
    pub account_id: AccountId,
    /// Delegation certificate sequence number whose `op_pk` signed this manifest.
    pub cert_seq: u64,
    /// Strictly increasing manifest sequence number per account (`1..=MAX_SAFE_INTEGER`).
    pub manifest_seq: u64,
    /// Active SPK generation identifier (`1..=MAX_SAFE_INTEGER`), decoupled from `cert_seq` and
    /// `manifest_seq`.
    pub generation: u64,
    /// Issuance timestamp in ms since Unix epoch (`1..=MAX_SAFE_INTEGER`).
    pub issued_at: u64,
    /// Expiration timestamp in ms since Unix epoch (`issued_at < expires_at <= MAX_SAFE_INTEGER`).
    pub expires_at: u64,
    /// Deterministic 64-byte identifier of the active ML-KEM-1024 signed prekey.
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_helpers::bytes_64"))]
    pub spk_id: PrekeyId,
    /// `ML-DSA-87` signature by the active `op_pk` over the canonical manifest signing input.
    pub signature: OpSignature,
    /// Canonical serialized manifest blob persisted verbatim in `manifest.manifest_blob`.
    pub manifest_blob: Bytes,
}

/// Active `ML-KEM-1024` signed prekey stored alongside the capability manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct StoredSpkV3 {
    /// SPK generation identifier (`1..=MAX_SAFE_INTEGER`, matching `manifest.generation`).
    pub generation: u64,
    /// Deterministic 64-byte SPK identifier: `SHA-512(b"pqake.v3/spk-id\0" || spk_ek[1568])`.
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_helpers::bytes_64"))]
    pub spk_id: PrekeyId,
    /// Raw 1,568-byte `ML-KEM-1024` encapsulation key.
    pub spk_ek: Bytes,
    /// `ML-DSA-87` signature (`ctx = b"pqake.v3/spk"`) over
    /// `account_id || u64be(generation) || spk_id || spk_ek`.
    pub spk_sig: OpSignature,
}

impl StoredSpkV3 {
    /// Validate exact `ML-KEM-1024` encapsulation key length, `generation` bounds, and
    /// `spk_id == SHA-512(b"pqake.v3/spk-id\0" || spk_ek)`.
    pub fn validate(&self) -> Result<()> {
        if self.generation == 0 || self.generation > MAX_SAFE_INTEGER {
            return Err(ErrorKind::InvalidArgument.into());
        }
        if self.spk_ek.len() != ML_KEM_1024_EK_LENGTH {
            return Err(ErrorKind::InvalidArgument.into());
        }
        let expected_id = compute_spk_id(&self.spk_ek).map_err(|_| ErrorKind::InvalidArgument)?;
        if !bool::from(expected_id.as_slice().ct_eq(self.spk_id.as_slice())) {
            return Err(ErrorKind::InvalidArgument.into());
        }
        Ok(())
    }
}

/// A single `ML-KEM-1024` one-time prekey leaf inside an [`OpkBatchInputV3`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct OpkLeafInputV3 {
    /// Deterministic 64-byte OPK identifier: `SHA-512(b"pqake.v3/opk-id\0" || opk_ek[1568])`.
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_helpers::bytes_64"))]
    pub opk_id: PrekeyId,
    /// Raw 1,568-byte `ML-KEM-1024` encapsulation key.
    pub opk_ek: Bytes,
}

/// Signed RFC 9162 Merkle-batched set of `1..=64` `ML-KEM-1024` one-time prekeys.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct OpkBatchInputV3 {
    /// Strictly increasing batch identifier (`> max_batch_id`, `1..=MAX_SAFE_INTEGER`).
    pub batch_id: u64,
    /// SPK generation this batch belongs to (must match active `manifest.generation`).
    pub generation: u64,
    /// 64-byte RFC 9162 Merkle root over `leaves` (`SHA-512`, unbalanced, zero padding).
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_helpers::bytes_64"))]
    pub merkle_root: MerkleHash,
    /// `ML-DSA-87` signature (`ctx = b"pqake.v3/opk-batch"`) over
    /// `account_id || u64be(generation) || u64be(batch_id) || u32be(leaf_count) || merkle_root`.
    pub batch_sig: OpSignature,
    /// Ordered OPK leaves (`1 <= leaves.len() <= MAX_OPK_BATCH_SIZE`).
    #[cfg_attr(
        feature = "serde",
        serde(with = "crate::serde_helpers::bounded_opk_leaves")
    )]
    pub leaves: Vec<OpkLeafInputV3>,
}

/// Re-signature for an existing outstanding OPK batch during [`SpkPublishV3::KeepAndResign`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct OpkBatchResignV3 {
    /// Signed SPK generation.
    pub generation: u64,
    /// Original signed leaf count.
    pub leaf_count: u32,
    /// Batch identifier of the live OPK batch being re-signed (`1..=max_batch_id`).
    pub batch_id: u64,
    /// Expected 64-byte RFC 9162 Merkle root (verified equal to the stored batch's `merkle_root`).
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_helpers::bytes_64"))]
    pub merkle_root: MerkleHash,
    /// New `ML-DSA-87` batch signature under the active `cert.op_pk`.
    pub batch_sig: OpSignature,
}

impl OpkBatchResignV3 {
    /// Immutable descriptor covered by the signature.
    pub fn descriptor(&self) -> pq_identity::BatchDescriptor {
        pq_identity::BatchDescriptor {
            generation: self.generation,
            batch_id: self.batch_id,
            leaf_count: self.leaf_count,
            merkle_root: self.merkle_root,
        }
    }
}

/// SPK and OPK batch transition carried by [`PublishV3Record`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum SpkPublishV3 {
    /// Install the initial SPK (first publish) or rotate to a strictly newer SPK `generation`,
    /// replacing any previous generation's OPK batches with an optional initial OPK batch.
    Install {
        /// New `ML-KEM-1024` signed prekey (`spk.generation == manifest.generation`,
        /// `spk.spk_id == manifest.spk_id`).
        spk: StoredSpkV3,
        /// Optional initial OPK batch for this generation (`batch.generation == manifest.generation`,
        /// `batch.batch_id > max_batch_id`).
        initial_opk_batch: Option<OpkBatchInputV3>,
    },
    /// Keep the existing active SPK (`generation`, `spk_id`, `spk_ek`) unchanged while atomically
    /// replacing `spk_sig` and re-signing every currently live OPK batch (for example, during
    /// `DelegationCert` rotation or manifest refresh).
    KeepAndResign {
        /// Re-signed `ML-DSA-87` signature over the unchanged active SPK under `cert.op_pk`.
        spk_sig: OpSignature,
        /// Re-signatures for outstanding OPK batches (`batch_id -> new batch_sig`, verifying
        /// the full immutable descriptor). Every live batch must be covered on a certificate
        /// change. A matching descriptor for a concurrently exhausted batch is accepted.
        #[cfg_attr(
            feature = "serde",
            serde(with = "crate::serde_helpers::bounded_batch_resigns")
        )]
        batch_resignatures: Vec<OpkBatchResignV3>,
    },
}

impl SpkPublishV3 {
    /// Re-signatures whose descriptors must be matched against the active generation.
    pub fn batch_resignatures(&self) -> &[OpkBatchResignV3] {
        match self {
            Self::Install { .. } => &[],
            Self::KeepAndResign {
                batch_resignatures, ..
            } => batch_resignatures,
        }
    }
}

/// Atomic v3 identity, manifest, SPK/OPK, and private `notify_key` publish payload passed to
/// [`LocalHandshakeStoreV3::publish_v3`].
///
/// Redacts [`notify_key`](Self::notify_key) in [`Debug`](core::fmt::Debug) output.
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct PublishV3Record {
    /// Signed logical operation and predecessor.
    pub mutation: crate::owner::MutationStamp,
    /// Verified v3 delegation certificate binding `root_pk` to `op_pk` at `cert_seq`.
    pub cert: DelegationCert,
    /// Verified v3 capability manifest signed by `cert.op_pk`.
    pub manifest: StoredCapabilityManifestV3,
    /// Either install a new SPK generation (with optional initial OPK batch) or keep the active
    /// SPK generation and atomically re-sign `spk_sig` + every live OPK batch.
    pub spk_update: SpkPublishV3,
    /// When `true`, advances `revoked_before_seq = cert.cert_seq()` and immediately drops all
    /// prior `superseded_certs` (requires `cert.cert_seq()` to strictly advance on existing
    /// accounts). When `false` and `cert.cert_seq()` advances, moves the prior cert into
    /// `superseded_certs` with `superseded_at = now_ms`.
    pub compromise_revoke: bool,
    /// Fresh private 32-byte `HMAC-SHA512` key for `/notifications` WebSocket authentication.
    pub notify_key: zeroize::Zeroizing<[u8; NOTIFY_KEY_LENGTH]>,
    /// Signed request timestamp in ms since Unix epoch (`1..=MAX_SAFE_INTEGER`).
    pub timestamp: u64,
}

impl PublishV3Record {
    /// Explicitly overwrite [`notify_key`](Self::notify_key) with zeroes.
    pub fn zeroize_notify_key(&mut self) {
        self.notify_key.zeroize();
    }
}

impl fmt::Debug for PublishV3Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishV3Record")
            .field("cert", &self.cert)
            .field("manifest", &self.manifest)
            .field("spk_update", &self.spk_update)
            .field("compromise_revoke", &self.compromise_revoke)
            .field("notify_key", &"[REDACTED]")
            .field("timestamp", &self.timestamp)
            .finish()
    }
}

/// Outcome of [`LocalHandshakeStoreV3::publish_v3`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum PublishV3Status {
    /// Committed atomically; returns the new strictly increasing `notify_key_gen`.
    Stored(Box<crate::owner::MutationReceipt>),
    /// Notify credential was reused on a new publish.
    ReusedNotifyKey,
    /// Rejected because `cert.cert_seq()` is strictly less than the stored `cert_seq`.
    CertRollback,
    /// Rejected because `cert.cert_seq()` equals the stored `cert_seq` with a different
    /// `cert_body_digest`, or `cert.root_pk()` differs from the pinned root key.
    CertEquivocation,
    /// Rejected because the certificate is expired or not yet valid at `now_ms`.
    CertExpired,
    /// The proposed manifest is outside its validity window.
    ManifestExpired,
    /// Rejected because `manifest.manifest_seq` was not 1 at genesis or the exact successor afterward.
    StaleManifestSeq,
    /// Rejected because `compromise_revoke == true` was supplied without advancing `cert_seq`.
    InvalidRevocation,
    /// Rejected because `spk_update` was incompatible with the account's current SPK state
    /// (e.g., `KeepAndResign` on initial publish or with mismatched `generation`/`spk_id`, or
    /// `Install` with non-increasing `generation`).
    InvalidSpkTransition,
    /// Rejected because `cert_seq` rotated with `KeepAndResign` without covering every live OPK
    /// batch in `batch_resignatures`.
    MissingBatchResign,
    /// Rejected because a batch re-signature had an unknown, duplicate, or mismatched descriptor.
    BatchResignMismatch,
    /// Rejected because the optional initial OPK batch had `batch_id <= max_batch_id`.
    StaleBatchId,
    /// Rejected because the optional initial OPK batch failed leaf/root/uniqueness validation.
    InvalidOpkBatch,
}

/// Prekey batch replenishment payload passed to [`LocalHandshakeStoreV3::refill_prekeys_v3`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RefillPrekeysV3Record {
    /// Signed logical operation and predecessor.
    pub mutation: crate::owner::MutationStamp,
    /// Certificate sequence authenticated by the relay.
    pub cert_seq: u64,
    /// Account routing handle (`32` bytes).
    pub account_id: AccountId,
    /// Signed RFC 9162 OPK batch (`1..=64` leaves) to append to the active SPK generation.
    pub batch: OpkBatchInputV3,
    /// Maximum total live OPK leaves permitted across all live batches for this account.
    pub max_live_opks: usize,
    /// Signed request timestamp in ms since Unix epoch (`1..=MAX_SAFE_INTEGER`).
    pub timestamp: u64,
}

/// Outcome of [`LocalHandshakeStoreV3::refill_prekeys_v3`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum RefillV3Status {
    /// Batch validated and stored atomically; persistent `max_batch_id` updated.
    Stored(Box<crate::owner::MutationReceipt>),
    /// No identity cert / manifest exists for this account.
    NotFound,
    /// The authenticating certificate is no longer active.
    StaleCertSeq,
    /// `batch.generation` does not match the active manifest's `generation`.
    StaleGeneration,
    /// `batch.batch_id` is not strictly greater than the persistent `max_batch_id`.
    StaleBatchId,
    /// One or more `opk_id`s collided within the batch, with a live batch, or with active `spk_id`.
    DuplicatePrekey,
    /// Appending this batch would exceed `record.max_live_opks`.
    LimitExceeded,
    /// Batch failed structural validation (`leaves.len()` outside `1..=64`, bad `opk_ek` length,
    /// `opk_id` mismatch, or `merkle_root` mismatch).
    InvalidBatch,
}

/// A certificate returned for an explicit `requested_cert_seq` query in
/// [`LocalHandshakeStoreV3::get_manifest_v3`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RequestedCertV3 {
    /// The requested delegation certificate (either currently active or an unexpired superseded
    /// certificate).
    pub cert: DelegationCert,
    /// Server timestamp (ms since Unix epoch) when this certificate was superseded, or `None` if
    /// it is the currently active certificate.
    pub superseded_at: Option<u64>,
}

/// Public manifest and certificate view returned by [`LocalHandshakeStoreV3::get_manifest_v3`].
///
/// NEVER contains private notification material (`notify_key` or `notify_key_gen`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ManifestV3View {
    /// Active signed capability manifest.
    pub manifest: StoredCapabilityManifestV3,
    /// Active certificate sequence number (always returned even when `cert` is omitted).
    pub cert_seq: u64,
    /// Monotonic compromise-revocation floor (`cert_seq < revoked_before_seq` is revoked).
    pub revoked_before_seq: u64,
    /// Active delegation certificate, omitted (`None`) when `known_cert_seq == Some(active.cert_seq)`.
    pub cert: Option<DelegationCert>,
    /// Explicitly requested certificate (`requested_cert_seq`), if found among the active cert or
    /// unexpired `superseded_certs` (with its `superseded_at` timestamp).
    pub requested_cert: Option<RequestedCertV3>,
}

/// A claimed one-time `ML-KEM-1024` prekey and its RFC 9162 Merkle inclusion proof.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ClaimedOpkV3 {
    /// Batch identifier containing this OPK (`1..=MAX_SAFE_INTEGER`).
    pub batch_id: u64,
    /// Deterministic 64-byte OPK identifier: `SHA-512(b"pqake.v3/opk-id\0" || opk_ek[1568])`.
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_helpers::bytes_64"))]
    pub opk_id: PrekeyId,
    /// Raw 1,568-byte `ML-KEM-1024` encapsulation key.
    pub opk_ek: Bytes,
    /// Exact RFC 9162 Merkle inclusion proof computed from the batch's immutable `leaf_hashes`.
    pub merkle_proof: OpkMerkleProof,
    /// 64-byte RFC 9162 Merkle root of the batch.
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_helpers::bytes_64"))]
    pub merkle_root: MerkleHash,
    /// `ML-DSA-87` signature by `cert.op_pk` over the canonical OPK batch signing input.
    pub batch_sig: OpSignature,
}

/// Public prekey bundle returned by [`LocalHandshakeStoreV3::claim_bundle_v3`].
///
/// NEVER contains private notification material (`notify_key` or `notify_key_gen`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ClaimedBundleV3 {
    /// Peer's 32-byte account routing handle.
    pub account_id: AccountId,
    /// Active delegation certificate, omitted (`None`) when `known_cert_seq == Some(active.cert_seq)`.
    pub cert: Option<DelegationCert>,
    /// Active certificate sequence number (always returned even when `cert` is omitted).
    pub cert_seq: u64,
    /// Monotonic compromise-revocation floor (`cert_seq < revoked_before_seq` is revoked).
    pub revoked_before_seq: u64,
    /// Active signed capability manifest.
    pub manifest: StoredCapabilityManifestV3,
    /// Active `ML-KEM-1024` signed prekey (`spk.generation == manifest.generation`).
    pub spk: StoredSpkV3,
    /// Claimed one-time `ML-KEM-1024` prekey with RFC 9162 Merkle proof, if one remained and the
    /// hourly claim budget (`32/hr`) allowed consumption.
    pub opk: Option<ClaimedOpkV3>,
}

/// A Pure-PQC v3 initial message stored in a recipient's inbox (`inbox_v3`) with a stable
/// monotonic ID, server-assigned `enqueued_at`, and encoded `byte_len`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct StoredInitialMessageV3 {
    /// Stable monotonic inbox ID assigned by the store (`0` on insert, positive when listed).
    pub id: u64,
    /// Server-assigned enqueue timestamp in ms since Unix epoch (`0` on insert, populated by store
    /// on commit and preserved across idempotent retries).
    pub enqueued_at: u64,
    /// Protocol version (must equal [`V3_PROTOCOL_VERSION`] = `3`).
    pub version: u32,
    /// Sender's 32-byte account routing handle.
    pub sender_account_id: AccountId,
    /// Recipient's 32-byte account routing handle.
    pub recipient_account_id: AccountId,
    /// Deterministic 32-byte handshake ID:
    /// `SHA-512(b"pqake.v3/hid\0" || ct_spk[1568] || has_opk_u8 || ct_opk)[..32]`.
    pub handshake_id: HandshakeId,
    /// SHA-512 digest of the recipient's verified capability manifest (`64` bytes).
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_helpers::bytes_64"))]
    pub manifest_digest: ManifestDigest,
    /// Deterministic 64-byte ID of the recipient's `ML-KEM-1024` signed prekey used.
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_helpers::bytes_64"))]
    pub spk_id: PrekeyId,
    /// `ML-KEM-1024` ciphertext encapsulated to `spk_ek` (`1,568` bytes).
    pub ct_spk: Bytes,
    /// Optional 64-byte ID of the recipient's `ML-KEM-1024` one-time prekey used.
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_helpers::opt_bytes_64"))]
    pub opk_id: Option<PrekeyId>,
    /// Optional `ML-KEM-1024` ciphertext encapsulated to `opk_ek` (`1,568` bytes; `Some` iff
    /// `opk_id` is `Some`).
    pub ct_opk: Option<Bytes>,
    /// Sender's Turn-1 receiving `ML-KEM-1024` encapsulation key (`1,568` bytes).
    pub ek_a1: Bytes,
    /// Encrypted header of Turn-1 message #0 carrying `InitialInnerPayload`.
    pub first_header: Bytes,
    /// Encrypted content of Turn-1 message #0 carrying `InitialInnerPayload`.
    pub first_content: Bytes,
    /// Encoded byte length of this initial message:
    /// - On insertion (`id == 0`, `enqueued_at == 0`), callers supply either `0` or the exact
    ///   [`body_encoded_len`](Self::body_encoded_len) (`<= MAX_INITIAL_MESSAGE_SIZE` = 24 KiB).
    /// - On committed/listed rows (`id > 0`, `enqueued_at > 0`), the store records the framed
    ///   [`listed_encoded_len`](Self::listed_encoded_len) including relay ID, enqueue timestamp,
    ///   and repeated-field protobuf framing charged against `list_initial_messages_v3` budgets.
    pub byte_len: u32,
}

impl StoredInitialMessageV3 {
    fn body(&self) -> crate::initial_wire::v3::InitialBodyV3 {
        crate::initial_wire::v3::InitialBodyV3 {
            version: self.version,
            sender_account_id: Bytes::copy_from_slice(self.sender_account_id.as_bytes()),
            manifest_digest: Bytes::copy_from_slice(&self.manifest_digest),
            spk_id: Bytes::copy_from_slice(&self.spk_id),
            ct_spk: self.ct_spk.clone(),
            opk_id: self
                .opk_id
                .as_ref()
                .map_or_else(Bytes::new, |id| Bytes::copy_from_slice(id)),
            ct_opk: self.ct_opk.clone().unwrap_or_default(),
            ek_a1: self.ek_a1.clone(),
            first_message: Some(crate::party::v3::EncryptedMessage {
                header: self.first_header.clone(),
                content: self.first_content.clone(),
            }),
        }
    }

    /// Exact protobuf-encoded length of the unstamped `InitialBodyV3` payload (subject to
    /// [`MAX_INITIAL_MESSAGE_SIZE`]).
    #[must_use]
    pub fn body_encoded_len(&self) -> usize {
        prost::Message::encoded_len(&self.body())
    }

    /// Exact repeated-message entry cost after the relay assigns `id` and `enqueued_at`.
    #[must_use]
    pub fn listed_len(&self, id: u64, enqueued_at: u64) -> u32 {
        prost::encoding::message::encoded_len(
            1,
            &crate::initial_wire::v3::ListedInitialV3 {
                id,
                enqueued_at,
                body: Some(self.body()),
            },
        ) as u32
    }

    /// Exact repeated-message entry cost using this committed row's `id` and `enqueued_at`.
    #[must_use]
    pub fn listed_encoded_len(&self) -> u32 {
        self.listed_len(self.id, self.enqueued_at)
    }

    /// Minimum raw payload byte length across the wire fields of an `InitialMessageV3`
    /// (`sender_account_id[32] + manifest_digest[64] + spk_id[64]` plus variable ciphertext,
    /// encapsulation key, optional OPK, and encrypted first-message fields).
    ///
    /// Neither `recipient_account_id` (carried on `SendInitialV3Request`) nor `handshake_id`
    /// (derived from `ct_spk` and optional `ct_opk`) is serialized inside `InitialMessageV3`.
    #[must_use]
    pub fn raw_byte_len(&self) -> usize {
        (ACCOUNT_ID_LENGTH + MANIFEST_DIGEST_LENGTH + PREKEY_ID_LENGTH)
            .saturating_add(self.ct_spk.len())
            .saturating_add(self.opk_id.map_or(0, |_| PREKEY_ID_LENGTH))
            .saturating_add(self.ct_opk.as_ref().map_or(0, Bytes::len))
            .saturating_add(self.ek_a1.len())
            .saturating_add(self.first_header.len())
            .saturating_add(self.first_content.len())
    }

    fn validate_body_structure(&self) -> Result<usize> {
        if self.version != V3_PROTOCOL_VERSION {
            return Err(ErrorKind::InvalidArgument.into());
        }
        if self.opk_id.is_some() != self.ct_opk.is_some() {
            return Err(ErrorKind::InvalidArgument.into());
        }
        if self.ek_a1.len() != ML_KEM_1024_EK_LENGTH {
            return Err(ErrorKind::InvalidArgument.into());
        }
        if self.first_header.is_empty()
            || self.first_content.is_empty()
            || self.first_header.len() > crate::MAX_HEADER_SIZE
        {
            return Err(ErrorKind::InvalidArgument.into());
        }
        let expected_hid = compute_handshake_id(&self.ct_spk, self.ct_opk.as_deref())?;
        if !bool::from(expected_hid.as_slice().ct_eq(self.handshake_id.as_slice())) {
            return Err(ErrorKind::InvalidArgument.into());
        }
        let body_len = self.body_encoded_len();
        if body_len > MAX_INITIAL_MESSAGE_SIZE {
            return Err(ErrorKind::InvalidArgument.into());
        }
        Ok(body_len)
    }

    /// Validate insertion-time structural invariants, exact ML-KEM-1024 lengths, 8 KiB header cap,
    /// deterministic `handshake_id`, and `body_encoded_len() <= MAX_INITIAL_MESSAGE_SIZE` (24 KiB),
    /// returning the validated body length.
    pub fn validate_and_resolve_byte_len(&self) -> Result<u32> {
        let resolved = self.validate_body_structure()?;
        if self.byte_len != 0 && self.byte_len as usize != resolved {
            return Err(ErrorKind::InvalidArgument.into());
        }
        u32::try_from(resolved).map_err(|_| ErrorKind::InvalidArgument.into())
    }

    /// Validate a committed/listed row returned from storage, verifying body structure, header and
    /// body bounds, positive safe `id` and `enqueued_at`, and `byte_len == listed_encoded_len()`.
    pub fn validate_committed(&self) -> Result<()> {
        if self.id == 0
            || self.id > MAX_SAFE_INTEGER
            || self.enqueued_at == 0
            || self.enqueued_at > MAX_SAFE_INTEGER
        {
            return Err(ErrorKind::InvalidArgument.into());
        }
        self.validate_body_structure()?;
        if self.byte_len != self.listed_encoded_len() {
            return Err(ErrorKind::InvalidArgument.into());
        }
        Ok(())
    }
}

/// Outcome of [`LocalHandshakeStoreV3::store_initial_v3`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum InitialDispositionV3 {
    /// Stored or matched idempotently against an unexpired live row or ACK tombstone.
    Added {
        /// Stable monotonic inbox ID.
        id: u64,
        /// Server-assigned enqueue timestamp (ms since Unix epoch).
        enqueued_at: u64,
    },
    /// Rejected because the inbox is at capacity (or an unexpired ACK tombstone was evicted).
    InboxFull,
}

/// A byte-budgeted page of pending initial messages returned by
/// [`LocalHandshakeStoreV3::list_initial_messages_v3`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct InitialMessagePageV3 {
    /// Pending initial messages fitting strictly within `min(max_bytes, MAX_LIST_INITIAL_BYTES)`
    /// (only these returned messages are marked `listed = true`).
    pub messages: Vec<StoredInitialMessageV3>,
    /// Exact first-entry budget when the first entry cannot fit.
    pub required_bytes: u32,
    /// Whether additional unexpired initial messages remain strictly after the last returned item.
    pub has_more: bool,
}

/// Non-consuming diagnostic snapshot of an account's v3 handshake storage state.
///
/// NEVER contains private notification material (`notify_key` or `notify_key_gen`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct HandshakeSnapshotV3 {
    /// Active capability manifest, if published.
    pub manifest: Option<StoredCapabilityManifestV3>,
    /// Active delegation certificate sequence number (`0` if unpublished).
    pub cert_seq: u64,
    /// Compromise-revocation floor (`0` if none).
    pub revoked_before_seq: u64,
    /// Number of unexpired superseded certificates currently retained.
    pub superseded_cert_count: usize,
    /// Persistent highest OPK `batch_id` ever accepted (survives batch exhaustion/deletion).
    pub max_batch_id: u64,
    /// Number of currently live (unexhausted) OPK batches.
    pub live_batch_count: usize,
    /// Total remaining live OPK leaves across all live batches.
    pub remaining_opk_count: usize,
    /// Total unexpired pending initial messages in `inbox_v3`.
    pub pending_initial_messages: usize,
}

/// Storage for the Pure-PQC v3 handshake, delegation certificate, OPK batch, and inbox service.
/// Every method is atomic.
#[trait_variant::make(HandshakeStoreV3: Send)]
pub trait LocalHandshakeStoreV3 {
    /// Atomically publish or rotate an account's [`DelegationCert`], capability manifest, SPK
    /// (new generation or re-signed active generation + live OPK batches), and private
    /// `notify_key`.
    async fn publish_v3(&self, record: PublishV3Record, now_ms: u64) -> Result<PublishV3Status>;

    /// Atomically append a signed RFC 9162 OPK batch (`1..=64` leaves) to the current SPK
    /// generation, requiring `batch.batch_id > max_batch_id`, persisting `max_batch_id` across
    /// future exhaustion/deletion, validating `merkle_root` against `leaf_hashes`, and rejecting
    /// duplicate `opk_id`s across live batches.
    async fn refill_prekeys_v3(
        &self,
        record: RefillPrekeysV3Record,
        now_ms: u64,
    ) -> Result<RefillV3Status>;

    /// Read one consistent snapshot, rechecking the authenticated active certificate sequence.
    async fn get_own_state_v3(
        &self,
        account_id: &AccountId,
        cert_seq: u64,
        operation_id: Option<[u8; 16]>,
    ) -> Result<crate::owner::OwnerSnapshot>;

    /// Internal lookup of an account's active [`IdentityCertRecord`] (for authenticated server/DO
    /// RPC verification). Must not allocate storage for unknown accounts. NEVER expose
    /// `notify_key` in public responses.
    async fn get_identity_cert(&self, account_id: &AccountId)
    -> Result<Option<IdentityCertRecord>>;

    /// Public non-consuming read of an account's active manifest, `revoked_before_seq`, optional
    /// active cert (omitted when `known_cert_seq == Some(active.cert_seq)`), and optional
    /// requested cert (`requested_cert_seq`, from the active cert or unexpired `superseded_certs`
    /// including `superseded_at`). NEVER leaks `notify_key` and never allocates for unknown
    /// accounts.
    async fn get_manifest_v3(
        &self,
        account_id: &AccountId,
        known_cert_seq: Option<u64>,
        requested_cert_seq: Option<u64>,
        now_ms: u64,
    ) -> Result<Option<ManifestV3View>>;

    /// Atomically claim a peer's v3 prekey bundle: omits `cert` when
    /// `known_cert_seq == Some(active.cert_seq)`, consumes at most one remaining OPK leaf subject
    /// to the 32/hour per-recipient claim budget while computing its exact RFC 9162
    /// [`OpkMerkleProof`] from immutable `leaf_hashes`, and deletes exhausted batch rows while
    /// preserving `max_batch_id`. NEVER leaks `notify_key`.
    async fn claim_bundle_v3(
        &self,
        account_id: &AccountId,
        known_cert_seq: Option<u64>,
        now_ms: u64,
    ) -> Result<Option<ClaimedBundleV3>>;

    /// Insert a v3 initial message into its recipient's inbox (`inbox_v3`), recording server
    /// `enqueued_at = now_ms` and `byte_len`, enforcing `<= MAX_INITIAL_MESSAGE_SIZE` (`24 KiB`),
    /// inbox capacity `limit`, 30-day TTL ([`INBOX_TTL_MS`]), 2-generation SPK retention, and
    /// `(sender_account_id, handshake_id)` idempotency. Returns `Err(ErrorKind::NotFound)` without
    /// allocating if the recipient does not exist.
    async fn store_initial_v3(
        &self,
        initial_message: StoredInitialMessageV3,
        limit: usize,
        now_ms: u64,
    ) -> Result<InitialDispositionV3>;

    /// Non-destructively list pending unexpired initial messages strictly after `after_id`,
    /// selecting rows strictly within `min(max_bytes, MAX_LIST_INITIAL_BYTES)` (`1 MiB`) encoded
    /// response bytes BEFORE marking ONLY the returned rows `listed = true`. Must not allocate for
    /// unknown accounts.
    async fn list_initial_messages_v3(
        &self,
        account_id: &AccountId,
        after_id: u64,
        max_bytes: usize,
        now_ms: u64,
    ) -> Result<InitialMessagePageV3>;

    /// Explicitly delete only the inbox initial messages with IDs in `ids` for `account_id`,
    /// recording bounded-TTL ACK tombstones so retried initials remain idempotent. Returns the
    /// number of messages deleted. Must not allocate for unknown accounts.
    async fn ack_initial_messages_v3(
        &self,
        account_id: &AccountId,
        ids: &[u64],
        now_ms: u64,
    ) -> Result<usize>;

    /// Non-consuming diagnostic snapshot of an account's v3 handshake storage state.
    async fn handshake_snapshot_v3(
        &self,
        account_id: &AccountId,
        now_ms: u64,
    ) -> Result<HandshakeSnapshotV3>;
}

const _: () = {
    const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<IdentityCertRecord>();
    assert!(MAX_OPK_BATCH_SIZE == 64);
    assert!(MERKLE_HASH_LENGTH == 64);
    assert!(PREKEY_ID_LENGTH == 64);
    assert!(ML_KEM_1024_CT_LENGTH == ML_KEM_1024_EK_LENGTH);
    assert!(MAX_INITIAL_MESSAGE_SIZE == 24 * 1024);
    assert!(MAX_LIST_INITIAL_BYTES == 1024 * 1024);
    assert!(INBOX_TTL_MS == 30 * 86_400_000);
};
