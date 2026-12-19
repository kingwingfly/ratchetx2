//! Pure post-quantum two-tier identity, delegation certificates, and RFC 9162 `SHA-512` Merkle
//! trees for `ratchetx2` v3.
//!
//! # Suite Overview (NIST Category-5 Pure-PQC)
//!
//! - **Root Identity**: `SLH-DSA-SHA2-256f` (FIPS 205, 64-byte [`RootPublicKey`], 128-byte
//!   [`RootSecretKey`], 49,856-byte [`RootSignature`]), hedged signing with FIPS 205 `ctx`.
//! - **Operational Signing**: `ML-DSA-87` (FIPS 204, 2,592-byte [`OpPublicKey`], 32-byte seed
//!   [`OpSecretKey`], 4,627-byte [`OpSignature`]), hedged signing with FIPS 204 `ctx`.
//! - **Account Routing Handle**: [`AccountId`] (`32 B`) derived as
//!   `SHA-512(b"ratchetx2.account.v3\0" || root_pk[64])[..32]`.
//! - **Delegation Certificate**: [`DelegationCert`] (version `3`), binding `root_pk` to a rotating
//!   `op_pk` and certified `ML-KEM-1024` deniable identity key (`ik_kem_pk`) with strictly
//!   monotonic `cert_seq`, bounded validity (`<= 95` days, default `90` days), canonical
//!   `cert_body_bytes` (`4,252 B`), full-field anti-equivocation pinning ([`CertPin`]), and cheap
//!   structural/freshness checks executed strictly before `SLH-DSA` verification.
//! - **OPK Batch Merkle Tree**: Exact RFC 9162 Merkle Tree Hash (`SHA-512`, unbalanced, zero
//!   padding, `0x00` leaf prefix, `0x01` internal node prefix) in [`OpkMerkleTree`] and
//!   [`OpkMerkleProof`], plus canonical `spk_id` / `opk_id` and signing-input helpers.
//!
//! This crate contains zero elliptic-curve or RSA cryptography.

#![forbid(unsafe_code)]
#![deny(
    missing_docs,
    rustdoc::broken_intra_doc_links,
    elided_lifetimes_in_paths
)]

mod cert;
mod keys;
pub mod manifest;
mod merkle;
mod secret;

pub use secret::SecretBytes;

#[cfg(feature = "serde")]
mod serde_helpers;

pub use cert::{
    CERT_BODY_DIGEST_LENGTH, CERT_BODY_LENGTH, CERT_DIGEST_DOMAIN, CERT_DIGEST_LENGTH,
    CERT_RENEWAL_AGE_MS, CertPin, CertPinOutcome, DEFAULT_CERT_TTL_MS, DELEGATION_CERT_CONTEXT,
    DELEGATION_CERT_VERSION, DelegationCert, DelegationCertBody, MAX_CERT_TTL_MS,
    MAX_CLOCK_SKEW_MS, MAX_SAFE_INTEGER, MIN_INITIAL_RUNWAY_MS, MS_PER_DAY,
    SUPERSEDED_CERT_RETENTION_MS, validate_cert_body_bytes, validate_cert_body_bytes_for_root,
};
pub use keys::{
    ACCOUNT_ID_DOMAIN, ACCOUNT_ID_LENGTH, AccountId, IK_KEM_CIPHERTEXT_LENGTH,
    IK_KEM_PUBLIC_KEY_LENGTH, IK_KEM_SECRET_KEY_SEED_LENGTH, IK_KEM_SHARED_SECRET_LENGTH,
    IkKemPublicKey, IkKemSecretKey, MAX_CONTEXT_LENGTH, OP_PUBLIC_KEY_LENGTH,
    OP_SECRET_KEY_SEED_LENGTH, OP_SIGNATURE_LENGTH, OpPublicKey, OpSecretKey, OpSignature,
    PEER_SLOT_KEY_INFO, PEER_SLOT_KEY_LENGTH, ROOT_PUBLIC_KEY_LENGTH, ROOT_SECRET_KEY_LENGTH,
    ROOT_SIGNATURE_LENGTH, RootPublicKey, RootSecretKey, RootSignature, SLH_RANDOMIZER_LENGTH,
    derive_peer_slot_key,
};
pub use merkle::{
    BatchDescriptor, KemFingerprint, MAX_OPK_BATCH_SIZE, MAX_OPK_MERKLE_DEPTH, MERKLE_HASH_LENGTH,
    MERKLE_LEAF_PREFIX, MERKLE_NODE_PREFIX, ML_KEM_1024_EK_LENGTH, OPK_BATCH_SIGN_CONTEXT,
    OPK_BATCH_SIGNING_BYTES_LENGTH, OPK_ID_DOMAIN, OpkMerkleProof, OpkMerkleTree, PREKEY_ID_LENGTH,
    SPK_ID_DOMAIN, SPK_SIGN_CONTEXT, SPK_SIGNING_BYTES_LENGTH, expected_proof_len,
    merkle_node_hash, mth_from_leaf_hashes, opk_batch_signing_bytes, opk_id, opk_leaf_hash,
    opk_leaf_hash_from_ek, spk_id, spk_signing_bytes, verify_opk_batch_claim,
};

use thiserror::Error;

/// Errors returned by `pq_identity` key, certificate, and Merkle-tree operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Error {
    /// The root `SLH-DSA-SHA2-256f` public key did not have exact length [`ROOT_PUBLIC_KEY_LENGTH`].
    #[error("invalid SLH-DSA-SHA2-256f root public key")]
    InvalidRootPublicKey,
    /// The root `SLH-DSA-SHA2-256f` secret key had invalid length or an inconsistent `pk_root`.
    #[error("invalid SLH-DSA-SHA2-256f root secret key")]
    InvalidRootSecretKey,
    /// The operational `ML-DSA-87` public key did not have exact length [`OP_PUBLIC_KEY_LENGTH`].
    #[error("invalid ML-DSA-87 operational public key")]
    InvalidOpPublicKey,
    /// The operational `ML-DSA-87` secret key seed did not have exact length
    /// [`OP_SECRET_KEY_SEED_LENGTH`].
    #[error("invalid ML-DSA-87 operational secret key seed")]
    InvalidOpSecretKey,
    /// The identity `ML-KEM-1024` secret key seed did not have exact length
    /// [`IK_KEM_SECRET_KEY_SEED_LENGTH`].
    #[error("invalid ML-KEM-1024 identity secret key seed")]
    InvalidIkKemSecretKey,
    /// An `ML-KEM-1024` ciphertext did not have exact length [`IK_KEM_CIPHERTEXT_LENGTH`].
    #[error("invalid ML-KEM-1024 ciphertext")]
    InvalidKemCiphertext,
    /// The [`AccountId`] did not have exact length [`ACCOUNT_ID_LENGTH`].
    #[error("invalid account id length")]
    InvalidAccountId,
    /// Input secret material (e.g., vault identity secret) was empty.
    #[error("invalid empty secret input")]
    EmptySecret,
    /// The FIPS 204 / FIPS 205 context string exceeded [`MAX_CONTEXT_LENGTH`] (255) bytes.
    #[error("FIPS 204/205 context string exceeds 255 bytes")]
    ContextTooLong,
    /// Signature bytes were malformed or had the wrong length.
    #[error("malformed signature encoding")]
    InvalidSignature,
    /// Cryptographic signature verification failed.
    #[error("signature verification failed")]
    Signature,
    /// Signing failed internally (e.g., rejection-sampling exhaustion).
    #[error("signature generation failed")]
    SigningFailed,
    /// The system random number generator failed.
    #[error("random number generator failed")]
    Rng,
    /// Delegation certificate body bytes did not have exact length [`CERT_BODY_LENGTH`].
    #[error("invalid delegation certificate body length")]
    InvalidCertBodyLength,
    /// Delegation certificate version did not equal [`DELEGATION_CERT_VERSION`] (`3`).
    #[error("unsupported delegation certificate version {0}")]
    UnsupportedCertVersion(u32),
    /// Delegation certificate `cert_seq` was outside `1..=MAX_SAFE_INTEGER`.
    #[error("invalid delegation certificate sequence number")]
    InvalidCertSeq,
    /// Delegation certificate `issued_at` / `expires_at` violated `1 <= issued_at < expires_at <= MAX_SAFE_INTEGER`.
    #[error("invalid delegation certificate validity timestamps")]
    InvalidCertValidity,
    /// Delegation certificate TTL exceeded [`MAX_CERT_TTL_MS`] (95 days).
    #[error("delegation certificate TTL exceeds 95 days")]
    CertTtlTooLong,
    /// A verification timestamp (`server_now`, `enqueued_at`, or `superseded_at`) was outside
    /// `1..=MAX_SAFE_INTEGER`.
    #[error("timestamp outside allowed 1..=MAX_SAFE_INTEGER range")]
    InvalidTimestamp,
    /// `revoked_before_seq` exceeded [`MAX_SAFE_INTEGER`].
    #[error("revoked_before_seq exceeds MAX_SAFE_INTEGER")]
    InvalidRevocationSeq,
    /// Certificate `root_pk` did not derive the expected [`AccountId`].
    #[error("delegation certificate root key does not match expected account id")]
    AccountIdMismatch,
    /// Certificate `root_pk` did not match the pinned [`RootPublicKey`].
    #[error("delegation certificate root key does not match pinned root key")]
    RootKeyMismatch,
    /// Certificate is not yet valid at the checked timestamp (beyond clock skew).
    #[error("delegation certificate is not yet valid")]
    CertNotYetValid,
    /// Certificate has expired at the checked timestamp (beyond clock skew).
    #[error("delegation certificate has expired")]
    CertExpired,
    /// Certificate `cert_seq` is strictly below `revoked_before_seq`.
    #[error("delegation certificate has been revoked")]
    CertRevoked,
    /// Superseded certificate was used after `superseded_at + MAX_CLOCK_SKEW`.
    #[error("delegation certificate was superseded before enqueue time")]
    CertSuperseded,
    /// Certificate attempted to roll back `cert_seq` below the pinned `highest_cert_seq`.
    #[error("delegation certificate rollback: seen seq {seen} < pinned seq {pinned}")]
    CertRollback {
        /// The sequence number carried by the rejected certificate.
        seen: u64,
        /// The highest sequence number already pinned for the account.
        pinned: u64,
    },
    /// Certificate reused `highest_cert_seq` with a different `cert_body_digest`.
    #[error("delegation certificate equivocation at cert_seq {cert_seq}")]
    CertEquivocation {
        /// The conflicting sequence number.
        cert_seq: u64,
    },
    /// Manifest fields, counters or validity interval were malformed.
    #[error("invalid capability manifest")]
    InvalidManifest,
    /// The signed manifest names a different relay audience.
    #[error("capability manifest audience mismatch")]
    ManifestAudienceMismatch,
    /// The manifest names a different delegation certificate sequence.
    #[error("capability manifest certificate sequence mismatch")]
    ManifestCertMismatch,
    /// The manifest is outside its live validity window.
    #[error("capability manifest outside validity window")]
    ManifestExpired,
    /// An ML-KEM-1024 encapsulation key did not have exact length [`ML_KEM_1024_EK_LENGTH`].
    #[error("invalid ML-KEM-1024 encapsulation key length")]
    InvalidKemPublicKey,
    /// An OPK batch leaf count was outside `1..=MAX_OPK_BATCH_SIZE` (`64`).
    #[error("invalid OPK Merkle batch size {0} (must be 1..=64)")]
    InvalidMerkleBatchSize(usize),
    /// A Merkle leaf index was not strictly less than `leaf_count`.
    #[error("Merkle leaf index {leaf_index} out of range for leaf count {leaf_count}")]
    InvalidMerkleLeafIndex {
        /// Supplied 0-based leaf index.
        leaf_index: u32,
        /// Declared number of leaves in the batch.
        leaf_count: u32,
    },
    /// A Merkle inclusion proof did not have the exact RFC 9162 depth for `(leaf_index, leaf_count)`.
    #[error("invalid Merkle proof length {actual} (expected {expected})")]
    InvalidMerkleProofLength {
        /// Exact RFC 9162 sibling count required for `(leaf_index, leaf_count)`.
        expected: usize,
        /// Actual sibling count supplied in the proof.
        actual: usize,
    },
    /// Recomputed `opk_id` did not match the declared `opk_id`.
    #[error("OPK id does not match SHA-512(pqake.v3/opk-id\\0 || opk_ek)")]
    OpkIdMismatch,
    /// Recomputed RFC 9162 Merkle root did not match the expected batch root.
    #[error("OPK Merkle inclusion proof failed verification")]
    InvalidMerkleProof,
}

/// Crate result alias using [`Error`](enum@Error).
pub type Result<T> = core::result::Result<T, Error>;
