//! Error types.
//!
//! Like [`std::io::Error`]: an [`Error`] has an [`ErrorKind`] to match on, and may carry the
//! underlying error as its [`source`](std::error::Error::source).
use std::error::Error as StdError;

use ratchetx2::error::{CryptoError, RatchetError};

/// The error type of this crate.
#[derive(Debug, thiserror::Error)]
#[error("{kind}")]
pub struct Error {
    kind: ErrorKind,
    source: Option<Box<dyn StdError + Send + Sync>>,
}

impl Error {
    /// New an error of `kind`, caused by `source`.
    pub fn new(kind: ErrorKind, source: impl Into<Box<dyn StdError + Send + Sync>>) -> Self {
        Self {
            kind,
            source: Some(source.into()),
        }
    }

    /// The kind of this error.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }
}

impl From<ErrorKind> for Error {
    fn from(kind: ErrorKind) -> Self {
        Self { kind, source: None }
    }
}

impl From<CryptoError> for Error {
    fn from(error: CryptoError) -> Self {
        Self::new(ErrorKind::Crypto, error)
    }
}

impl From<RatchetError> for Error {
    fn from(error: RatchetError) -> Self {
        let kind = match error {
            RatchetError::Crypto(_) => ErrorKind::Crypto,
            RatchetError::CounterOverflow => ErrorKind::CounterOverflow,
            RatchetError::TooManySkipped => ErrorKind::TooManySkipped,
            RatchetError::OutOfOrderMessage => ErrorKind::DuplicateMessage,
            RatchetError::InvalidHeader
            | RatchetError::NoReceivingChain
            | RatchetError::UnexpectedTurnTransition
            | RatchetError::UnknownTargetKey => ErrorKind::InvalidHeader,
        };
        Self::new(kind, error)
    }
}

/// The kinds of [`Error`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum ErrorKind {
    /// No known header key opens the message, or its content failed authentication.
    #[error("cannot decrypt the message")]
    Undecryptable,
    /// The message was received already.
    #[error("duplicate message")]
    DuplicateMessage,
    /// The message's skipped key was evicted before it arrived (or conservatively falls below the
    /// compacted eviction watermark after more than 128 disjoint skipped-key eviction ranges).
    #[error("message key was evicted")]
    EvictedMessage,
    /// The message header does not parse, exceeds `MAX_HEADER_SIZE`, or violates epoch pinning.
    #[error("invalid message header")]
    InvalidHeader,
    /// A `u32` message counter would overflow `u32::MAX`.
    #[error("message counter overflow")]
    CounterOverflow,
    /// Receiving the message would skip more than [`MAX_SKIP`](crate::party::MAX_SKIP) message keys.
    #[error("too many skipped messages")]
    TooManySkipped,
    /// The peer's `ML-KEM-1024` encapsulation key is invalid.
    #[error("invalid public key")]
    InvalidPublicKey,
    /// Session associated data exceeds the 4 KiB limit.
    #[error("session associated data exceeds 4 KiB")]
    AssociatedDataTooLong,
    /// Another cryptographic operation failed.
    #[error("crypto error")]
    Crypto,
    /// A party's persisted state (`serde` or `prost`) is malformed.
    #[error("malformed party state")]
    MalformedState,
}

/// Result type with [`Error`].
pub type Result<T> = core::result::Result<T, Error>;
