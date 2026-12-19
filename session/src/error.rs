//! Error types for Pure-PQC v3 client session operations.
//!
//! Like [`std::io::Error`]: an [`Error`] has an [`ErrorKind`] to match on, and carries the
//! underlying error from the lower crates as its [`source`](std::error::Error::source).
use std::error::Error as StdError;

/// The error type of this crate.
#[derive(Debug, thiserror::Error)]
#[error("{kind}")]
pub struct Error {
    kind: ErrorKind,
    source: Option<Box<dyn StdError + Send + Sync>>,
    server_refusal: bool,
    connect_error: bool,
    ambiguous_transport: bool,
    initial_revocation_floor: Option<u64>,
    retry_after_ms: Option<u64>,
}

impl Error {
    /// Create an error of `kind`, caused by `source`.
    pub fn new(kind: ErrorKind, source: impl Into<Box<dyn StdError + Send + Sync>>) -> Self {
        Self {
            source: Some(source.into()),
            ..kind.into()
        }
    }

    /// The kind of this error.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// The revocation floor that rejected an incoming initial, for comparison with the live pin.
    pub fn initial_revocation_floor(&self) -> Option<u64> {
        self.initial_revocation_floor
    }

    pub(crate) fn revoked_initial(floor: u64) -> Self {
        Self {
            initial_revocation_floor: Some(floor),
            ..ErrorKind::CertRevoked.into()
        }
    }

    /// Whether the relay refused this transmission. An earlier transmission may have committed.
    pub fn is_server_refusal(&self) -> bool {
        self.server_refusal
    }

    /// Whether the underlying protocol handler returned an error directly or the relay sent
    /// a decodable Connect error body.
    pub fn is_connect_error(&self) -> bool {
        self.connect_error
    }

    /// Bounded HTTP `Retry-After` delay (in milliseconds) propagated from the transport, if any.
    pub fn retry_after_ms(&self) -> Option<u64> {
        self.retry_after_ms
    }

    /// Whether this error originated from [`x3dh::ErrorKind::Replayed`] (the SPK-only initial
    /// message's `SHA-512(ct_spk)` was already confirmed in a retained local prekey generation).
    pub fn is_replayed(&self) -> bool {
        self.source
            .as_deref()
            .and_then(|src| src.downcast_ref::<x3dh::Error>())
            .is_some_and(|err| err.kind() == x3dh::ErrorKind::Replayed)
    }

    /// Whether this error originated from a server [`protocol::ErrorKind::Malformed`]
    /// (`Connect` `InvalidArgument`) refusal, as opposed to transient `StaleTimestamp`
    /// (`FailedPrecondition`) or `InvalidSignature` (`Unauthenticated`).
    pub fn is_protocol_malformed(&self) -> bool {
        self.source
            .as_deref()
            .and_then(|src| src.downcast_ref::<protocol::Error>())
            .is_some_and(|err| err.kind() == protocol::ErrorKind::Malformed)
    }

    /// Whether the client's active delegation certificate must be renewed (published with a
    /// fresh `cert_seq`) before signed calls or new initial messages can succeed.
    pub fn needs_cert_renewal(&self) -> bool {
        matches!(
            self.kind,
            ErrorKind::CertExpired | ErrorKind::CertRenewalRequired
        )
    }

    /// Whether a signed call failed because its `cert_seq` did not match the relay's active
    /// certificate, so the client should reconcile via `GetManifestV3` and re-sign once with
    /// its promoted active operational key.
    pub fn needs_resign(&self) -> bool {
        self.kind == ErrorKind::StaleCertSeq
    }

    /// Whether this error is a transient transport/server/clock failure during inbox processing
    /// (meaning the inbox item MUST NOT be acknowledged/deleted yet and should be retried later).
    ///
    /// Includes ambiguous non-Connect HTTP statuses (such as a proxy/gateway bare HTTP 401 or 404
    /// without a decodable Connect JSON error body) and transport/response-decoding failures so
    /// transient infrastructure errors during `GetManifestV3` never permanently discard valid
    /// inbox items.
    pub fn is_transient_inbox_error(&self) -> bool {
        self.ambiguous_transport
            || matches!(
                self.kind,
                ErrorKind::Server
                    | ErrorKind::InvalidResponse
                    | ErrorKind::SignInRequired
                    | ErrorKind::ClockSkew
                    | ErrorKind::LimitExceeded
                    | ErrorKind::StaleVersion
            )
    }

    pub(crate) fn from_protocol_with_kind(kind: ErrorKind, error: protocol::Error) -> Self {
        Self {
            server_refusal: error.is_server_refusal(),
            connect_error: error.is_connect_error(),
            ambiguous_transport: !error.is_connect_error(),
            retry_after_ms: error.retry_after_ms(),
            ..Self::new(kind, error)
        }
    }
}

impl From<ErrorKind> for Error {
    fn from(kind: ErrorKind) -> Self {
        Self {
            kind,
            source: None,
            server_refusal: false,
            connect_error: false,
            ambiguous_transport: false,
            initial_revocation_floor: None,
            retry_after_ms: None,
        }
    }
}

impl From<protocol::Error> for Error {
    fn from(error: protocol::Error) -> Self {
        use protocol::ErrorKind as Kind;
        let kind = match error.kind() {
            Kind::InvalidResponse => ErrorKind::InvalidResponse,
            Kind::NotFound => ErrorKind::NotFound,
            Kind::LimitExceeded => ErrorKind::LimitExceeded,
            Kind::MailboxFull => ErrorKind::MailboxFull,
            Kind::SignInRequired => ErrorKind::SignInRequired,
            Kind::WriteTokenRejected => ErrorKind::WriteTokenRejected,
            Kind::StaleVersion => ErrorKind::StaleVersion,
            Kind::CertExpired => ErrorKind::CertExpired,
            Kind::PeerCertExpired => ErrorKind::PeerCertExpired,
            Kind::PeerManifestExpired => ErrorKind::PeerManifestExpired,
            Kind::StaleCertSeq => ErrorKind::StaleCertSeq,
            Kind::CertEquivocation => ErrorKind::CertEquivocation,
            Kind::Unimplemented => ErrorKind::Unimplemented,
            Kind::Malformed | Kind::InvalidSignature | Kind::StaleTimestamp => ErrorKind::Protocol,
            _ => ErrorKind::Server,
        };
        Self::from_protocol_with_kind(kind, error)
    }
}

impl From<pq_identity::Error> for Error {
    fn from(error: pq_identity::Error) -> Self {
        use pq_identity::Error as E;
        let kind = match &error {
            E::Rng => ErrorKind::RandomnessUnavailable,
            E::CertExpired | E::CertNotYetValid => ErrorKind::CertExpired,
            E::CertRevoked => ErrorKind::CertRevoked,
            E::CertSuperseded => ErrorKind::CertSuperseded,
            E::CertRollback { .. } | E::CertEquivocation { .. } => ErrorKind::CertEquivocation,
            E::RootKeyMismatch | E::AccountIdMismatch => ErrorKind::UnexpectedPeer,
            E::Signature
            | E::InvalidSignature
            | E::InvalidRootPublicKey
            | E::InvalidOpPublicKey
            | E::InvalidKemPublicKey
            | E::InvalidMerkleProof
            | E::InvalidMerkleProofLength { .. }
            | E::InvalidMerkleLeafIndex { .. }
            | E::InvalidMerkleBatchSize(_)
            | E::OpkIdMismatch => ErrorKind::InvalidKeys,
            _ => ErrorKind::Protocol,
        };
        Self::new(kind, error)
    }
}

impl From<x3dh::Error> for Error {
    fn from(error: x3dh::Error) -> Self {
        use x3dh::ErrorKind as Kind;
        let kind = match error.kind() {
            Kind::Rng => ErrorKind::RandomnessUnavailable,
            Kind::InvalidPublicKey | Kind::InvalidSignature | Kind::InvalidMerkleProof => {
                ErrorKind::InvalidKeys
            }
            Kind::UnexpectedIdentity => ErrorKind::UnexpectedPeer,
            Kind::MalformedState => ErrorKind::MalformedState,
            Kind::InvalidBatchSize | Kind::BatchLimitReached => ErrorKind::LimitExceeded,
            _ => ErrorKind::InvalidInitialMessage,
        };
        Self::new(kind, error)
    }
}

impl From<party::error::Error> for Error {
    fn from(error: party::error::Error) -> Self {
        use party::error::ErrorKind as Kind;
        let kind = match error.kind() {
            Kind::Undecryptable => ErrorKind::Undecryptable,
            Kind::DuplicateMessage => ErrorKind::DuplicateMessage,
            Kind::EvictedMessage => ErrorKind::EvictedMessage,
            Kind::CounterOverflow => ErrorKind::CounterExhausted,
            Kind::InvalidPublicKey => ErrorKind::InvalidKeys,
            Kind::MalformedState => ErrorKind::MalformedState,
            _ => ErrorKind::InvalidMessage,
        };
        Self::new(kind, error)
    }
}

impl From<ratchetx2::error::CryptoError> for Error {
    fn from(error: ratchetx2::error::CryptoError) -> Self {
        Self::new(ErrorKind::InvalidKeys, error)
    }
}

/// The kinds of [`Error`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The server cannot be reached, or failed.
    #[error("server error")]
    Server,
    /// The client could not read or decode the server's response.
    #[error("invalid server response")]
    InvalidResponse,
    /// Nobody published keys for this account, or an attachment is gone.
    #[error("not found")]
    NotFound,
    /// The peer's inbox is full, or a message, carried initial, or attachment exceeds its limit.
    #[error("limit exceeded")]
    LimitExceeded,
    /// The recipient's mailbox backlog quota is temporarily full; callers should retry later.
    #[error("recipient mailbox full")]
    MailboxFull,
    /// The server stores this only for clients signed in to it, e.g. with its password.
    #[error("sign-in required")]
    SignInRequired,
    /// The recipient's mailbox rejected the write token (not yet approved or revoked).
    #[error("write token rejected")]
    WriteTokenRejected,
    /// A grant version, manifest sequence, generation, or OPK batch ID is stale.
    #[error("stale version")]
    StaleVersion,
    /// A delegation certificate has expired or is not yet valid.
    #[error("delegation certificate expired")]
    CertExpired,
    /// A signed request used a `cert_seq` that does not match the relay's active certificate;
    /// reconcile with `GetManifestV3` and re-sign once with the promoted active key.
    #[error("stale certificate sequence")]
    StaleCertSeq,
    /// A delegation certificate rolled back `cert_seq` or equivocated at an equal `cert_seq`.
    #[error("delegation certificate equivocation or rollback")]
    CertEquivocation,
    /// A peer's delegation certificate was revoked by compromise revocation (`cert_seq < revoked_before_seq`).
    #[error("delegation certificate revoked")]
    CertRevoked,
    /// A peer's superseded delegation certificate was used after `superseded_at + clock_skew` or
    /// is no longer retained on the relay.
    #[error("delegation certificate superseded")]
    CertSuperseded,
    /// This client's active delegation certificate has fewer than 31 days of remaining runway;
    /// renew it before originating a new `InitialBodyV3`.
    #[error("delegation certificate renewal required before initiating")]
    CertRenewalRequired,
    /// The server rejected a request, or a local protocol precondition failed.
    #[error("protocol error")]
    Protocol,
    /// The peer's keys, delegation certificate, signed prekey, or OPK Merkle proof is invalid.
    #[error("invalid keys")]
    InvalidKeys,
    /// The initial message cannot be accepted: malformed, first message undecryptable, Stage-2
    /// sender auth failed, replayed, or prekeys are gone.
    #[error("invalid initial message")]
    InvalidInitialMessage,
    /// The initial message, certificate, or session does not belong to the expected peer.
    #[error("not the expected peer")]
    UnexpectedPeer,
    /// The session has none to send on, as the peers kept missing each other or it was retired:
    /// start a new one, see [`Session::needs_new_session`](crate::Session::needs_new_session).
    #[error("no session to send on, start a new one")]
    NoSession,
    /// The initiator's deniable 1.5-RTT handshake is awaiting the peer's Flight-2 challenge
    /// before application messages can be encrypted on the mutually authenticated ratchet.
    #[error("handshake awaiting peer challenge")]
    HandshakePending,
    /// A received message cannot be decrypted.
    #[error("cannot decrypt the message")]
    Undecryptable,
    /// A received message was received already.
    #[error("duplicate message")]
    DuplicateMessage,
    /// A received message's skipped decryption key was evicted before it arrived (or conservatively
    /// falls below the compacted eviction watermark after more than 128 disjoint skipped-key
    /// eviction ranges).
    #[error("message skipped key was evicted")]
    EvictedMessage,
    /// A received message is malformed.
    #[error("invalid message")]
    InvalidMessage,
    /// A saved client or session state is malformed.
    #[error("malformed saved state")]
    MalformedState,
    /// The server does not implement this v3 procedure.
    #[error("procedure not implemented by server")]
    Unimplemented,
    /// A peer-initiated session was rejected because its `Hello.session_seq` was stale.
    #[error("stale peer-initiated session rejected")]
    StaleSession,
    /// An attachment chunk was requested to be encrypted again with different data or below the
    /// resumed sealed-chunk watermark, which would reuse an AES-GCM nonce.
    #[error("attachment chunk nonce reuse refused")]
    NonceReuse,
    /// An argument to a local operation was out of range or malformed.
    #[error("invalid argument")]
    InvalidArgument,
    /// A manifest rollback, equivocation, audience/server mismatch, or unknown manifest digest
    /// was detected.
    #[error("downgrade or manifest tampering detected")]
    DowngradeDetected,
    /// A peer's signed capability manifest has expired or lies outside clock skew.
    #[error("peer capability manifest has expired")]
    PeerManifestExpired,
    /// The peer's certificate is outside its claim validity interval.
    #[error("peer certificate expired")]
    PeerCertExpired,
    /// The local device clock is invalid or disagrees with the server clock by more than the
    /// trusted drift threshold ([`crate::DEFAULT_MAX_TRUSTED_DRIFT_MS`]).
    #[error("device clock disagrees with server clock")]
    ClockSkew,
    /// The operating system or runtime random number generator failed.
    #[error("random number generator unavailable")]
    RandomnessUnavailable,
    /// A monotonic cryptographic frame or message counter reached its maximum value.
    #[error("monotonic counter exhausted")]
    CounterExhausted,
}

/// Result type with [`Error`].
pub type Result<T> = core::result::Result<T, Error>;
