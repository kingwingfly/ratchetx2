//! Error types.
//!
//! Like [`std::io::Error`]: an [`Error`] has an [`ErrorKind`] to match on, and may carry the
//! underlying error as its [`source`](std::error::Error::source).
use std::error::Error as StdError;

/// The error type of this crate.
#[derive(Debug, thiserror::Error)]
#[error("{kind}")]
pub struct Error {
    kind: ErrorKind,
    source: Option<Box<dyn StdError + Send + Sync>>,
    origin: ErrorOrigin,
    retry_after_ms: Option<u64>,
}

#[derive(Debug, PartialEq, Eq)]
enum ErrorOrigin {
    Protocol,
    #[cfg(feature = "connect")]
    HttpStatus,
    Transport,
}

impl Error {
    /// New an error of `kind`, caused by `source`.
    pub fn new(kind: ErrorKind, source: impl Into<Box<dyn StdError + Send + Sync>>) -> Self {
        Self {
            source: Some(source.into()),
            ..kind.into()
        }
    }

    /// A failure reading the response, after the server may already have committed the request.
    pub fn ambiguous_response(
        kind: ErrorKind,
        source: impl Into<Box<dyn StdError + Send + Sync>>,
    ) -> Self {
        Self {
            origin: ErrorOrigin::Transport,
            ..Self::new(kind, source)
        }
    }

    #[cfg(feature = "connect")]
    pub(crate) fn from_http_status(
        kind: ErrorKind,
        source: impl Into<Box<dyn StdError + Send + Sync>>,
    ) -> Self {
        Self {
            origin: ErrorOrigin::HttpStatus,
            ..Self::new(kind, source)
        }
    }

    /// Whether the error came directly from the protocol handler or from a decoded Connect
    /// error body. Transport failures and errors inferred from a bare HTTP status return false.
    pub fn is_connect_error(&self) -> bool {
        self.origin == ErrorOrigin::Protocol
    }

    /// Whether the server definitively refused the request (directly from a protocol handler or
    /// via a decoded Connect error body), so locally prepared keys can be rolled back. Transport,
    /// response-decoding, bare HTTP status (e.g. proxy 404), and internal server errors leave
    /// this unknown.
    pub fn is_server_refusal(&self) -> bool {
        self.origin == ErrorOrigin::Protocol
            && matches!(
                self.kind,
                ErrorKind::SignInRequired
                    | ErrorKind::LimitExceeded
                    | ErrorKind::MailboxFull
                    | ErrorKind::Unimplemented
                    | ErrorKind::NotFound
                    | ErrorKind::Malformed
                    | ErrorKind::InvalidSignature
                    | ErrorKind::StaleTimestamp
                    | ErrorKind::StaleVersion
                    | ErrorKind::WriteTokenRejected
                    | ErrorKind::CertExpired
                    | ErrorKind::StaleCertSeq
                    | ErrorKind::CertEquivocation
            )
    }

    /// Whether the account's delegation certificate must be renewed (published with a fresh
    /// `cert_seq`) before signed calls can succeed again.
    pub fn needs_cert_renewal(&self) -> bool {
        self.kind == ErrorKind::CertExpired
    }

    /// Whether the call was signed under a `cert_seq` the relay no longer considers active, so
    /// the client should reconcile (e.g. with `GetManifestV3`) and re-sign with its active key.
    pub fn needs_resign(&self) -> bool {
        self.kind == ErrorKind::StaleCertSeq
    }

    /// Attach bounded HTTP `Retry-After` guidance (in milliseconds) learned from the server's
    /// response headers.
    pub fn with_retry_after_ms(mut self, retry_after_ms: Option<u64>) -> Self {
        self.retry_after_ms = retry_after_ms;
        self
    }

    /// Bounded HTTP `Retry-After` delay (in milliseconds) supplied by the server, if any.
    pub fn retry_after_ms(&self) -> Option<u64> {
        self.retry_after_ms
    }

    /// The kind of this error.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }
}

impl From<ErrorKind> for Error {
    fn from(kind: ErrorKind) -> Self {
        Self {
            kind,
            source: None,
            origin: match kind {
                ErrorKind::Connect | ErrorKind::InvalidResponse => ErrorOrigin::Transport,
                _ => ErrorOrigin::Protocol,
            },
            retry_after_ms: None,
        }
    }
}

impl From<pq_identity::Error> for Error {
    fn from(error: pq_identity::Error) -> Self {
        use pq_identity::Error as E;
        let kind = match &error {
            E::ManifestExpired => ErrorKind::StaleTimestamp,
            E::ManifestCertMismatch => ErrorKind::StaleCertSeq,
            E::ManifestAudienceMismatch
            | E::Signature
            | E::InvalidMerkleProof
            | E::OpkIdMismatch => ErrorKind::InvalidSignature,
            E::CertExpired | E::CertNotYetValid => ErrorKind::CertExpired,
            E::CertRollback { .. } | E::CertEquivocation { .. } => ErrorKind::CertEquivocation,
            E::Rng | E::SigningFailed => ErrorKind::Server,
            _ => ErrorKind::Malformed,
        };
        Self::new(kind, error)
    }
}

impl From<x3dh::Error> for Error {
    fn from(error: x3dh::Error) -> Self {
        let kind = match error.kind() {
            x3dh::ErrorKind::InvalidSignature | x3dh::ErrorKind::InvalidMerkleProof => {
                ErrorKind::InvalidSignature
            }
            x3dh::ErrorKind::Rng => ErrorKind::Server,
            _ => ErrorKind::Malformed,
        };
        Self::new(kind, error)
    }
}

#[cfg(feature = "server")]
impl From<storage::Error> for Error {
    fn from(error: storage::Error) -> Self {
        let kind = match error.kind() {
            storage::ErrorKind::LimitExceeded => ErrorKind::LimitExceeded,
            storage::ErrorKind::MailboxFull => ErrorKind::MailboxFull,
            storage::ErrorKind::InvalidArgument => ErrorKind::Malformed,
            storage::ErrorKind::NotFound => ErrorKind::NotFound,
            storage::ErrorKind::WriteTokenRejected => ErrorKind::WriteTokenRejected,
            storage::ErrorKind::StaleVersion => ErrorKind::StaleVersion,
            storage::ErrorKind::StaleTimestamp => ErrorKind::StaleTimestamp,
            storage::ErrorKind::CertExpired => ErrorKind::CertExpired,
            storage::ErrorKind::PeerCertExpired => ErrorKind::PeerCertExpired,
            storage::ErrorKind::PeerManifestExpired => ErrorKind::PeerManifestExpired,
            storage::ErrorKind::StaleCertSeq => ErrorKind::StaleCertSeq,
            storage::ErrorKind::CertEquivocation => ErrorKind::CertEquivocation,
            _ => ErrorKind::Storage,
        };
        Self::new(kind, error)
    }
}

/// The kinds of [`Error`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum ErrorKind {
    /// Failed to connect to the server.
    #[error("failed to connect")]
    Connect,
    /// The client could not read or decode the response. The server may have committed the request.
    #[error("invalid response")]
    InvalidResponse,
    /// A request or response is malformed, e.g. a key of the wrong length.
    #[error("malformed message")]
    Malformed,
    /// A request's, manifest's or prekey's signature, or a subscription's MAC, does not verify.
    #[error("invalid signature")]
    InvalidSignature,
    /// The account's active delegation certificate has expired (or is not yet valid): the client
    /// must renew it (publish a new certificate) before signing again.
    #[error("delegation certificate expired")]
    CertExpired,
    /// The claimed peer's delegation certificate is outside its validity interval.
    #[error("peer certificate expired")]
    PeerCertExpired,
    /// The claimed peer's manifest is outside its validity interval.
    #[error("peer manifest expired")]
    PeerManifestExpired,
    /// The request was signed under a `cert_seq` that is not the account's active one: the client
    /// should reconcile with `GetManifestV3` and re-sign with its active operational key.
    #[error("stale certificate sequence")]
    StaleCertSeq,
    /// A published delegation certificate rolls back or equivocates the pinned `cert_seq`.
    #[error("delegation certificate equivocation")]
    CertEquivocation,
    /// A signed request's timestamp is too far from the server's clock, or a manifest or
    /// sequence is not newer than the stored one.
    #[error("stale timestamp")]
    StaleTimestamp,
    /// A write-token grant version does not exceed the revoked floor, or a prekey batch or
    /// generation is not newer than the stored one.
    #[error("stale version")]
    StaleVersion,
    /// The mailbox write token is unknown or has been revoked by the recipient.
    #[error("write token rejected")]
    WriteTokenRejected,
    /// Nobody published keys for this account, or there is no such attachment or chunk.
    #[error("not found")]
    NotFound,
    /// Too many one-time prekeys, initial messages or chunks, or a message or chunk too large.
    #[error("limit exceeded")]
    LimitExceeded,
    /// The recipient's mailbox backlog quota is temporarily full; callers should retry later.
    #[error("recipient mailbox full")]
    MailboxFull,
    /// The server stores this only for clients signed in to it, e.g. with its password: a large
    /// message, or an attachment, which cost it storage.
    #[error("sign-in required")]
    SignInRequired,
    /// The server's storage failed.
    #[error("storage error")]
    Storage,
    /// The server does not implement or has disabled this procedure.
    #[error("unimplemented")]
    Unimplemented,
    /// Another server or network failure.
    #[error("server error")]
    Server,
}

/// Result type with [`Error`].
pub type Result<T> = core::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_errors_map_to_typed_kinds() {
        for (error, kind) in [
            (pq_identity::Error::CertExpired, ErrorKind::CertExpired),
            (pq_identity::Error::CertNotYetValid, ErrorKind::CertExpired),
            (
                pq_identity::Error::CertEquivocation { cert_seq: 2 },
                ErrorKind::CertEquivocation,
            ),
            (
                pq_identity::Error::CertRollback { seen: 1, pinned: 2 },
                ErrorKind::CertEquivocation,
            ),
            (pq_identity::Error::Signature, ErrorKind::InvalidSignature),
            (pq_identity::Error::InvalidSignature, ErrorKind::Malformed),
            (pq_identity::Error::AccountIdMismatch, ErrorKind::Malformed),
        ] {
            let error = Error::from(error);
            assert_eq!(error.kind(), kind);
            assert!(error.is_server_refusal());
        }
        assert!(Error::from(ErrorKind::CertExpired).needs_cert_renewal());
        assert!(!Error::from(ErrorKind::CertExpired).needs_resign());
        assert!(Error::from(ErrorKind::StaleCertSeq).needs_resign());
        assert!(!Error::from(ErrorKind::StaleCertSeq).needs_cert_renewal());
        assert!(!Error::from(ErrorKind::Connect).is_server_refusal());
    }
}
