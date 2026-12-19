//! Error types for pure post-quantum v3 key agreement (`x3dh`).
//!
//! Like [`std::io::Error`]: an [`Error`] has an [`ErrorKind`] to match on, and may carry the
//! underlying error as its [`source`](std::error::Error::source).

use std::error::Error as StdError;

/// The error type of this crate.
#[derive(Debug, thiserror::Error)]
#[error("{kind}")]
pub struct Error {
    kind: ErrorKind,
    #[source]
    source: Option<Box<dyn StdError + Send + Sync>>,
}

impl Error {
    /// Construct an error of `kind`, caused by `source`.
    pub fn new(kind: ErrorKind, source: impl Into<Box<dyn StdError + Send + Sync>>) -> Self {
        Self {
            kind,
            source: Some(source.into()),
        }
    }

    /// The kind of this error.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }
}

impl From<ErrorKind> for Error {
    fn from(kind: ErrorKind) -> Self {
        Self { kind, source: None }
    }
}

impl From<pq_identity::Error> for Error {
    fn from(error: pq_identity::Error) -> Self {
        let kind = match error {
            pq_identity::Error::InvalidRootPublicKey
            | pq_identity::Error::InvalidOpPublicKey
            | pq_identity::Error::InvalidKemPublicKey
            | pq_identity::Error::InvalidAccountId => ErrorKind::InvalidPublicKey,
            pq_identity::Error::Signature
            | pq_identity::Error::InvalidSignature
            | pq_identity::Error::ContextTooLong
            | pq_identity::Error::SigningFailed => ErrorKind::InvalidSignature,
            pq_identity::Error::InvalidMerkleBatchSize(_) => ErrorKind::InvalidBatchSize,
            pq_identity::Error::InvalidMerkleLeafIndex { .. }
            | pq_identity::Error::InvalidMerkleProofLength { .. }
            | pq_identity::Error::OpkIdMismatch
            | pq_identity::Error::InvalidMerkleProof => ErrorKind::InvalidMerkleProof,
            pq_identity::Error::AccountIdMismatch | pq_identity::Error::RootKeyMismatch => {
                ErrorKind::UnexpectedIdentity
            }
            pq_identity::Error::UnsupportedCertVersion(_) => ErrorKind::UnsupportedVersion,
            pq_identity::Error::Rng => ErrorKind::Rng,
            _ => ErrorKind::MalformedState,
        };
        Self::new(kind, error)
    }
}

/// The kinds of [`Error`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum ErrorKind {
    /// A peer's root key, operational key, or `ML-KEM-1024` encapsulation key is invalid.
    #[error("invalid public key")]
    InvalidPublicKey,
    /// An `ML-DSA-87` signature on a prekey or OPK batch failed.
    #[error("invalid signature")]
    InvalidSignature,
    /// Deniable implicit-KEM key confirmation failed (`confirm_tag_B` or `confirm_tag_A` mismatch).
    #[error("handshake key confirmation failed")]
    AuthenticationFailed,
    /// An RFC 9162 OPK Merkle inclusion proof failed structural or root verification.
    #[error("invalid OPK Merkle inclusion proof")]
    InvalidMerkleProof,
    /// A peer identity, account ID, or delegation certificate did not match expectations.
    #[error("unexpected peer identity")]
    UnexpectedIdentity,
    /// The initial message references a signed prekey Bob does not hold.
    #[error("signed prekey not found")]
    PrekeyNotFound,
    /// The initial message references a one-time prekey Bob does not hold (e.g. already consumed).
    #[error("one-time prekey not found")]
    OneTimePrekeyNotFound,
    /// An SPK-only initial message's `SHA-512(ct_spk)` was already confirmed in this generation.
    #[error("initial message replayed")]
    Replayed,
    /// The generation's SPK-only replay cache has reached [`crate::MAX_CONFIRMED_PER_GENERATION`].
    #[error("SPK-only replay cache is full for this generation")]
    ReplayCacheFull,
    /// Adding another OPK batch would exceed per-generation batch or OPK headroom caps.
    #[error("OPK batch capacity reached for this generation")]
    BatchLimitReached,
    /// Requested or received OPK batch size is outside `1..=64` (or `0..=64` for generation mint).
    #[error("invalid OPK batch size")]
    InvalidBatchSize,
    /// The relay audience string is empty or exceeds [`crate::MAX_AUDIENCE_LENGTH`].
    #[error("invalid handshake audience")]
    InvalidAudience,
    /// An `ML-KEM-1024` ciphertext has an invalid length or inconsistent OPK pairing.
    #[error("invalid ML-KEM-1024 ciphertext")]
    InvalidCiphertext,
    /// `InitialInnerPayload`, `HandshakeChallenge`, or `HandshakeConfirm` is malformed,
    /// truncated, has trailing bytes, or exceeds bounds (`user_payload <= 8 KiB`).
    #[error("invalid handshake payload")]
    InvalidPayload,
    /// The handshake message carries an unsupported protocol version (expected `3`).
    #[error("unsupported handshake version")]
    UnsupportedVersion,
    /// Serialized prekey state or counter bounds (`1..=MAX_SAFE_INTEGER`) are malformed.
    #[error("malformed prekey state")]
    MalformedState,
    /// The system random number generator failed.
    #[error("random number generator failed")]
    Rng,
}

/// Result type with [`Error`](struct@Error).
pub type Result<T> = core::result::Result<T, Error>;
