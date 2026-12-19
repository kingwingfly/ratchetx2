//! The Durable Objects that keep the server's state: an [`IdentityV3`] per 32-byte `account_id`,
//! and an [`AttachmentV2`] per attachment, each with its own SQLite database. Synchronous SQLite
//! transactions inside an object execute atomically without interleaving, whereas async operations
//! (such as R2 bucket awaits in [`AttachmentV2`]) can interleave with incoming requests and rely
//! on explicit state transitions (`deleting`, `ON CONFLICT DO NOTHING`) for consistency. Each
//! identity's data lives in its own object so the server scales horizontally across accounts.

mod attachment;
mod identity;
pub(super) mod sql;

use std::fmt;

use protocol::connect::{self, ProcedureV3};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use worker::{
    Env, Error, Method, ObjectNamespace, Request, RequestInit, Response, Result, ScheduledTime,
    Stub, console_error,
    js_sys::{self, Uint8Array},
};

pub use attachment::{AttachmentV2, DEFAULT_FILE_RETENTION_DAYS};
pub use identity::{
    HEADER_DEPLOYMENT_AUTH, HEADER_EXPECTED_ACCOUNT, HEADER_EXPECTED_AUDIENCE,
    HEADER_SESSION_EXPIRES, HEADER_WS_SUBPROTOCOL, HEADER_WS_SUBSCRIBE_B64, IdentityV3,
    WS_SUBPROTOCOL_V3, WS_SUBPROTOCOL_V3_ALT,
};
use sql::{SqlExec, params};

/// The binding of the identities' namespace.
const IDENTITIES: &str = "IDENTITIES";
/// The binding of the attachments' namespace.
const ATTACHMENTS: &str = "ATTACHMENTS";
/// The latest an alarm may be set for, in milliseconds since the Unix epoch: 2189-01-01, as the
/// runtime refuses alarms after 2189.
const LATEST: u64 = 6_911_049_600_000;
/// How long, in milliseconds, after an alarm that failed (e.g. R2 unreachable during attachment
/// cleanup), the next tries again: the runtime retries one only for a few minutes, and nothing
/// else would set it again.
const RETRY_ALARM: u64 = 60 * 60 * 1000;

/// The [`IdentityV3`] Durable Object for a 32-byte `account_id`.
pub fn identity(env: &Env, account_id: &[u8; 32]) -> Result<Stub> {
    stub(&env.durable_object(IDENTITIES)?, account_id)
}

/// The [`AttachmentV2`] Durable Object for attachment `id`.
pub fn attachment(env: &Env, id: &[u8]) -> Result<Stub> {
    stub(&env.durable_object(ATTACHMENTS)?, id)
}

fn stub(namespace: &ObjectNamespace, key: &[u8]) -> Result<Stub> {
    namespace.id_from_name(&crate::hex(key))?.get_stub()
}

/// Maximum serialized postcard byte size for `AttachmentV2` internal DO RPC requests & replies.
pub(crate) const MAX_ATTACHMENT_RPC_BYTES: usize = 4 * 1024;
/// Maximum serialized postcard byte size for `IdentityV3` internal DO RPC requests
/// (`PublishV3`/`RefillPrekeysV3` max body is 256 KiB plus postcard framing).
pub(crate) const MAX_IDENTITY_RPC_REQUEST_BYTES: usize = 512 * 1024;
/// Maximum serialized postcard byte size for `IdentityV3` internal DO RPC replies
/// (`FetchSignedV3`/`ListInitialMessagesV3` max page is 1 MiB plus framing).
pub(crate) const MAX_IDENTITY_RPC_REPLY_BYTES: usize = 2 * 1024 * 1024;
/// Maximum non-200 DO RPC error body bytes read for diagnostics logging.
const MAX_RPC_ERROR_BODY_BYTES: usize = 1024;
/// Slab size used when coalescing multi-chunk internal DO RPC replies.
const RPC_REPLY_SLAB_BYTES: usize = 64 * 1024;

/// Typed Durable Object RPC binding each request type to its exact reply type and maximum
/// serialized reply size so postcard deserialization can never silently decode the wrong reply
/// schema or materialize unbounded bodies.
pub trait RpcCall: Sized {
    type Reply: Serialize + DeserializeOwned;

    /// Maximum accepted serialized reply size in bytes (including postcard framing).
    const MAX_REPLY_BYTES: usize;

    fn encode(self) -> Result<Vec<u8>>;
}

/// Marker for RPCs routed to an [`IdentityV3`] Durable Object (conformance storage bridges).
#[cfg(any(test, feature = "conformance"))]
pub trait IdentityRpc: RpcCall {}

/// Marker for RPCs routed to an [`AttachmentV2`] Durable Object.
pub trait AttachmentRpc: RpcCall {}

/// Serializable subset of [`ProcedureV3`] methods routed to an [`IdentityV3`] Durable Object.
///
/// **Wire compatibility contract:** serialized positionally via Postcard (`0..=12`). NEVER reorder
/// or insert variants before existing entries — strictly append new variants at the end so rolling
/// Cloudflare Durable Object deployments never misdispatch procedures across versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectV3Method {
    /// Tag `0`
    GetManifestV3,
    /// Tag `1`
    ClaimBundleV3,
    /// Tag `2`
    GetOwnStateV3,
    /// Tag `3`
    ListInitialMessagesV3,
    /// Tag `4`
    AckInitialMessagesV3,
    /// Tag `5`
    SendInitialV3,
    /// Tag `6`
    PublishV3,
    /// Tag `7`
    RefillPrekeysV3,
    /// Tag `8`
    FetchSignedV3,
    /// Tag `9`
    AckMessagesV3,
    /// Tag `10`
    RegisterWriteTokenV3,
    /// Tag `11`
    RevokeWriteTokenV3,
    /// Tag `12`
    PushV3,
}

impl TryFrom<ProcedureV3> for ConnectV3Method {
    type Error = ();

    fn try_from(procedure: ProcedureV3) -> std::result::Result<Self, ()> {
        match procedure {
            ProcedureV3::GetServerInfoV3 => Err(()),
            ProcedureV3::GetManifestV3 => Ok(Self::GetManifestV3),
            ProcedureV3::ClaimBundleV3 => Ok(Self::ClaimBundleV3),
            ProcedureV3::GetOwnStateV3 => Ok(Self::GetOwnStateV3),
            ProcedureV3::ListInitialMessagesV3 => Ok(Self::ListInitialMessagesV3),
            ProcedureV3::AckInitialMessagesV3 => Ok(Self::AckInitialMessagesV3),
            ProcedureV3::SendInitialV3 => Ok(Self::SendInitialV3),
            ProcedureV3::PublishV3 => Ok(Self::PublishV3),
            ProcedureV3::RefillPrekeysV3 => Ok(Self::RefillPrekeysV3),
            ProcedureV3::FetchSignedV3 => Ok(Self::FetchSignedV3),
            ProcedureV3::AckMessagesV3 => Ok(Self::AckMessagesV3),
            ProcedureV3::RegisterWriteTokenV3 => Ok(Self::RegisterWriteTokenV3),
            ProcedureV3::RevokeWriteTokenV3 => Ok(Self::RevokeWriteTokenV3),
            ProcedureV3::PushV3 => Ok(Self::PushV3),
        }
    }
}

impl From<ConnectV3Method> for ProcedureV3 {
    fn from(method: ConnectV3Method) -> Self {
        match method {
            ConnectV3Method::GetManifestV3 => Self::GetManifestV3,
            ConnectV3Method::ClaimBundleV3 => Self::ClaimBundleV3,
            ConnectV3Method::GetOwnStateV3 => Self::GetOwnStateV3,
            ConnectV3Method::ListInitialMessagesV3 => Self::ListInitialMessagesV3,
            ConnectV3Method::AckInitialMessagesV3 => Self::AckInitialMessagesV3,
            ConnectV3Method::SendInitialV3 => Self::SendInitialV3,
            ConnectV3Method::PublishV3 => Self::PublishV3,
            ConnectV3Method::RefillPrekeysV3 => Self::RefillPrekeysV3,
            ConnectV3Method::FetchSignedV3 => Self::FetchSignedV3,
            ConnectV3Method::AckMessagesV3 => Self::AckMessagesV3,
            ConnectV3Method::RegisterWriteTokenV3 => Self::RegisterWriteTokenV3,
            ConnectV3Method::RevokeWriteTokenV3 => Self::RevokeWriteTokenV3,
            ConnectV3Method::PushV3 => Self::PushV3,
        }
    }
}

/// Typed Durable Object RPC error distinguishing transient transport/HTTP failures from corrupt
/// or schema-mismatched internal replies.
#[derive(Debug)]
pub enum RpcError {
    Transport(Error),
    MalformedReply(String),
}

impl From<RpcError> for Error {
    fn from(err: RpcError) -> Self {
        match err {
            RpcError::Transport(e) => e,
            RpcError::MalformedReply(msg) => Error::RustError(msg),
        }
    }
}

/// Serialized Connect HTTP reply returned by [`IdentityV3`] for a verified v3 RPC.
///
/// [`fmt::Debug`] redacts `body` bytes (printing only `body_len`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectReply {
    pub status: u16,
    pub is_json: bool,
    #[serde(with = "serde_bytes")]
    pub body: Vec<u8>,
}

impl fmt::Debug for ConnectReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectReply")
            .field("status", &self.status)
            .field("is_json", &self.is_json)
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl Drop for ConnectReply {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.body);
    }
}

/// Typed reply of [`rpc::AddAttachment`] distinguishing metadata validation failure from duplicate
/// ID rejection.
///
/// Discriminant order (`0 = AlreadyExists`, `1 = Added`) is intentionally wire-compatible with
/// legacy `bool` (`false = 0`, `true = 1`) during mixed-version rolling Durable Object deploys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AddAttachmentReply {
    AlreadyExists,
    Added,
    InvalidArgument,
}

/// Typed reply of [`rpc::NoteChunk`] distinguishing missing/deleted attachments from out-of-range
/// chunk indices.
///
/// Discriminant order (`0 = NotFound`, `1 = Recorded`) is intentionally wire-compatible with
/// legacy `bool` (`false = 0`, `true = 1`) during mixed-version rolling Durable Object deploys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NoteChunkReply {
    NotFound,
    Recorded,
    InvalidIndex,
}

impl From<connect::Response> for ConnectReply {
    fn from(response: connect::Response) -> Self {
        Self {
            status: response.status,
            is_json: response.content_type == connect::ERROR_CONTENT_TYPE,
            body: response.body,
        }
    }
}

impl From<ConnectReply> for connect::Response {
    fn from(mut reply: ConnectReply) -> Self {
        Self {
            status: reply.status,
            content_type: if reply.is_json {
                connect::ERROR_CONTENT_TYPE
            } else {
                connect::CONTENT_TYPE
            },
            body: std::mem::take(&mut reply.body),
        }
    }
}

/// Serializable storage-error kind used by conformance storage RPCs.
#[cfg(any(test, feature = "conformance"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StorageErrorCode {
    Unavailable,
    Corrupt,
    LimitExceeded,
    MailboxFull,
    InvalidArgument,
    NotFound,
    WriteTokenRejected,
    StaleVersion,
    StaleTimestamp,
    CertExpired,
    PeerCertExpired,
    PeerManifestExpired,
    StaleCertSeq,
    CertEquivocation,
    Other,
}

#[cfg(any(test, feature = "conformance"))]
impl From<storage::ErrorKind> for StorageErrorCode {
    fn from(kind: storage::ErrorKind) -> Self {
        match kind {
            storage::ErrorKind::Unavailable => Self::Unavailable,
            storage::ErrorKind::Corrupt => Self::Corrupt,
            storage::ErrorKind::LimitExceeded => Self::LimitExceeded,
            storage::ErrorKind::MailboxFull => Self::MailboxFull,
            storage::ErrorKind::InvalidArgument => Self::InvalidArgument,
            storage::ErrorKind::NotFound => Self::NotFound,
            storage::ErrorKind::WriteTokenRejected => Self::WriteTokenRejected,
            storage::ErrorKind::StaleVersion => Self::StaleVersion,
            storage::ErrorKind::StaleTimestamp => Self::StaleTimestamp,
            storage::ErrorKind::CertExpired => Self::CertExpired,
            storage::ErrorKind::PeerCertExpired => Self::PeerCertExpired,
            storage::ErrorKind::PeerManifestExpired => Self::PeerManifestExpired,
            storage::ErrorKind::StaleCertSeq => Self::StaleCertSeq,
            storage::ErrorKind::CertEquivocation => Self::CertEquivocation,
            _ => Self::Other,
        }
    }
}

#[cfg(any(test, feature = "conformance"))]
impl From<StorageErrorCode> for storage::ErrorKind {
    fn from(code: StorageErrorCode) -> Self {
        match code {
            StorageErrorCode::Unavailable => Self::Unavailable,
            StorageErrorCode::Corrupt => Self::Corrupt,
            StorageErrorCode::LimitExceeded => Self::LimitExceeded,
            StorageErrorCode::MailboxFull => Self::MailboxFull,
            StorageErrorCode::InvalidArgument => Self::InvalidArgument,
            StorageErrorCode::NotFound => Self::NotFound,
            StorageErrorCode::WriteTokenRejected => Self::WriteTokenRejected,
            StorageErrorCode::StaleVersion => Self::StaleVersion,
            StorageErrorCode::StaleTimestamp => Self::StaleTimestamp,
            StorageErrorCode::CertExpired => Self::CertExpired,
            StorageErrorCode::PeerCertExpired => Self::PeerCertExpired,
            StorageErrorCode::PeerManifestExpired => Self::PeerManifestExpired,
            StorageErrorCode::StaleCertSeq => Self::StaleCertSeq,
            StorageErrorCode::CertEquivocation => Self::CertEquivocation,
            StorageErrorCode::Other => Self::Other,
        }
    }
}

#[cfg(any(test, feature = "conformance"))]
pub type StorageReply<T> = std::result::Result<T, StorageErrorCode>;

/// Typed request payloads for [`IdentityCall`] and [`AttachmentCall`].
pub mod rpc {
    use std::fmt;

    use serde::{Deserialize, Serialize};
    use storage::StoredAttachment;
    #[cfg(any(test, feature = "conformance"))]
    use storage::{
        AccountId, Bytes, ClaimedBundleV3, HandshakeSnapshotV3 as StorageHandshakeSnapshotV3,
        IdentityCertRecord, InitialDispositionV3, InitialMessagePageV3, MailboxPageV3,
        ManifestV3View, NotifyAuthRecord, PublishV3Record, PublishV3Status, RefillPrekeysV3Record,
        RefillV3Status, RegisterWriteTokenV3Record, RevokeWriteTokenV3Record,
        StoredInitialMessageV3, WriteTokenHash, WsNonceOutcome, WsReplayKey,
    };
    use worker::{Error, Result};

    use super::{
        AddAttachmentReply, AttachmentCall, AttachmentRpc, ConnectReply, ConnectV3Method,
        IdentityCall, NoteChunkReply, RpcCall,
    };
    #[cfg(any(test, feature = "conformance"))]
    use super::{IdentityRpc, StorageReply};

    fn encode_wire(value: &impl Serialize) -> Result<Vec<u8>> {
        postcard::to_allocvec(value).map_err(|e| Error::RustError(e.to_string()))
    }

    macro_rules! impl_identity_rpc {
        ($req:ident => $variant:ident, Reply = $reply:ty) => {
            impl RpcCall for $req {
                type Reply = $reply;
                const MAX_REPLY_BYTES: usize = super::MAX_IDENTITY_RPC_REPLY_BYTES;

                fn encode(self) -> Result<Vec<u8>> {
                    encode_wire(&IdentityCall::$variant(self))
                }
            }

            #[cfg(any(test, feature = "conformance"))]
            impl IdentityRpc for $req {}
        };
    }

    macro_rules! impl_attachment_rpc {
        ($req:ident => $variant:ident, Reply = $reply:ty) => {
            impl RpcCall for $req {
                type Reply = $reply;
                const MAX_REPLY_BYTES: usize = super::MAX_ATTACHMENT_RPC_BYTES;

                fn encode(self) -> Result<Vec<u8>> {
                    encode_wire(&AttachmentCall::$variant(self))
                }
            }

            impl AttachmentRpc for $req {}
        };
    }

    /// Production Connect v3 call executed (including all SLH-DSA / ML-DSA verification) inside
    /// the target account's [`IdentityV3`] Durable Object.
    #[derive(Serialize, Deserialize)]
    pub struct ConnectV3 {
        pub method: ConnectV3Method,
        pub server_id: protocol::NormalizedAudience,
        pub account_id: [u8; 32],
        #[serde(with = "serde_bytes")]
        pub body: Vec<u8>,
    }

    impl fmt::Debug for ConnectV3 {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("ConnectV3")
                .field("method", &self.method)
                .field("server_id", &self.server_id)
                .field("body_len", &self.body.len())
                .finish_non_exhaustive()
        }
    }

    impl Drop for ConnectV3 {
        fn drop(&mut self) {
            zeroize::Zeroize::zeroize(&mut self.body);
        }
    }

    impl_identity_rpc!(ConnectV3 => ConnectV3, Reply = ConnectReply);

    #[cfg(any(test, feature = "conformance"))]
    #[derive(Serialize, Deserialize)]
    pub struct PublishV3 {
        pub record: Box<PublishV3Record>,
        pub now_ms: u64,
    }
    #[cfg(any(test, feature = "conformance"))]
    impl fmt::Debug for PublishV3 {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("PublishV3")
                .field("now_ms", &self.now_ms)
                .finish_non_exhaustive()
        }
    }
    #[cfg(any(test, feature = "conformance"))]
    impl_identity_rpc!(PublishV3 => PublishV3, Reply = StorageReply<PublishV3Status>);

    #[cfg(any(test, feature = "conformance"))]
    #[derive(Debug, Serialize, Deserialize)]
    pub struct RefillPrekeysV3 {
        pub record: RefillPrekeysV3Record,
        pub now_ms: u64,
    }
    #[cfg(any(test, feature = "conformance"))]
    impl_identity_rpc!(RefillPrekeysV3 => RefillPrekeysV3, Reply = StorageReply<RefillV3Status>);

    #[cfg(any(test, feature = "conformance"))]
    #[derive(Debug, Serialize, Deserialize)]
    pub struct GetOwnStateV3 {
        pub cert_seq: u64,
        pub operation_id: Option<[u8; 16]>,
    }
    #[cfg(any(test, feature = "conformance"))]
    impl_identity_rpc!(GetOwnStateV3 => GetOwnStateV3, Reply = StorageReply<storage::owner::OwnerSnapshot>);

    #[cfg(any(test, feature = "conformance"))]
    #[derive(Debug, Serialize, Deserialize)]
    pub struct GetIdentityCert;
    #[cfg(any(test, feature = "conformance"))]
    impl_identity_rpc!(GetIdentityCert => GetIdentityCert, Reply = StorageReply<Option<IdentityCertRecord>>);

    #[cfg(any(test, feature = "conformance"))]
    #[derive(Debug, Serialize, Deserialize)]
    pub struct GetManifestV3 {
        pub known_cert_seq: Option<u64>,
        pub requested_cert_seq: Option<u64>,
        pub now_ms: u64,
    }
    #[cfg(any(test, feature = "conformance"))]
    impl_identity_rpc!(GetManifestV3 => GetManifestV3, Reply = StorageReply<Option<ManifestV3View>>);

    #[cfg(any(test, feature = "conformance"))]
    #[derive(Debug, Serialize, Deserialize)]
    pub struct ClaimBundleV3 {
        pub account_id: AccountId,
        pub known_cert_seq: Option<u64>,
        pub now_ms: u64,
    }
    #[cfg(any(test, feature = "conformance"))]
    impl_identity_rpc!(ClaimBundleV3 => ClaimBundleV3, Reply = StorageReply<Option<ClaimedBundleV3>>);

    #[cfg(any(test, feature = "conformance"))]
    #[derive(Debug, Serialize, Deserialize)]
    pub struct StoreInitialV3 {
        pub message: Box<StoredInitialMessageV3>,
        pub limit: u64,
        pub now_ms: u64,
    }
    #[cfg(any(test, feature = "conformance"))]
    impl_identity_rpc!(StoreInitialV3 => StoreInitialV3, Reply = StorageReply<InitialDispositionV3>);

    #[cfg(any(test, feature = "conformance"))]
    #[derive(Debug, Serialize, Deserialize)]
    pub struct ListInitialMessagesV3 {
        pub recipient: AccountId,
        pub after_id: u64,
        pub max_bytes: u64,
        pub now_ms: u64,
    }
    #[cfg(any(test, feature = "conformance"))]
    impl_identity_rpc!(ListInitialMessagesV3 => ListInitialMessagesV3, Reply = StorageReply<InitialMessagePageV3>);

    #[cfg(any(test, feature = "conformance"))]
    #[derive(Debug, Serialize, Deserialize)]
    pub struct AckInitialMessagesV3 {
        pub ids: Vec<u64>,
        pub now_ms: u64,
    }
    #[cfg(any(test, feature = "conformance"))]
    impl_identity_rpc!(AckInitialMessagesV3 => AckInitialMessagesV3, Reply = StorageReply<u64>);

    #[cfg(any(test, feature = "conformance"))]
    #[derive(Debug, Serialize, Deserialize)]
    pub struct HandshakeSnapshotV3 {
        pub now_ms: u64,
    }
    #[cfg(any(test, feature = "conformance"))]
    impl_identity_rpc!(HandshakeSnapshotV3 => HandshakeSnapshotV3, Reply = StorageReply<StorageHandshakeSnapshotV3>);

    #[cfg(any(test, feature = "conformance"))]
    #[derive(Debug, Serialize, Deserialize)]
    pub struct PushV3 {
        #[serde(with = "serde_bytes")]
        pub token_hash: Vec<u8>,
        pub header: Bytes,
        pub content: Bytes,
        pub carried_initial: Option<Bytes>,
        pub client_message_id: Option<[u8; 16]>,
        pub now_ms: u64,
    }
    #[cfg(any(test, feature = "conformance"))]
    impl PushV3 {
        pub fn new(
            token_hash: WriteTokenHash,
            header: Bytes,
            content: Bytes,
            carried_initial: Option<Bytes>,
            client_message_id: Option<[u8; 16]>,
            now_ms: u64,
        ) -> Self {
            Self {
                token_hash: token_hash.to_vec(),
                header,
                content,
                carried_initial,
                client_message_id,
                now_ms,
            }
        }
    }
    #[cfg(any(test, feature = "conformance"))]
    impl_identity_rpc!(PushV3 => PushV3, Reply = StorageReply<u64>);

    #[cfg(any(test, feature = "conformance"))]
    #[derive(Debug, Serialize, Deserialize)]
    pub struct FetchSignedV3 {
        pub after_sequence: u64,
        pub limit: u32,
        pub max_size: u64,
        pub ack_up_to_sequence: u64,
    }
    #[cfg(any(test, feature = "conformance"))]
    impl_identity_rpc!(FetchSignedV3 => FetchSignedV3, Reply = StorageReply<MailboxPageV3>);

    #[cfg(any(test, feature = "conformance"))]
    #[derive(Debug, Serialize, Deserialize)]
    pub struct AckMessagesV3 {
        pub up_to_sequence: u64,
    }
    #[cfg(any(test, feature = "conformance"))]
    impl_identity_rpc!(AckMessagesV3 => AckMessagesV3, Reply = StorageReply<u64>);

    #[cfg(any(test, feature = "conformance"))]
    #[derive(Debug, Serialize, Deserialize)]
    pub struct RegisterWriteTokenV3 {
        pub record: RegisterWriteTokenV3Record,
        pub now_ms: u64,
    }
    #[cfg(any(test, feature = "conformance"))]
    impl_identity_rpc!(RegisterWriteTokenV3 => RegisterWriteTokenV3, Reply = StorageReply<()>);

    #[cfg(any(test, feature = "conformance"))]
    #[derive(Debug, Serialize, Deserialize)]
    pub struct RevokeWriteTokenV3 {
        pub record: RevokeWriteTokenV3Record,
        pub now_ms: u64,
    }
    #[cfg(any(test, feature = "conformance"))]
    impl_identity_rpc!(RevokeWriteTokenV3 => RevokeWriteTokenV3, Reply = StorageReply<u32>);

    #[cfg(any(test, feature = "conformance"))]
    #[derive(Debug, Serialize, Deserialize)]
    pub struct GetNotifyAuth;
    #[cfg(any(test, feature = "conformance"))]
    impl_identity_rpc!(GetNotifyAuth => GetNotifyAuth, Reply = StorageReply<Option<NotifyAuthRecord>>);

    #[cfg(any(test, feature = "conformance"))]
    #[derive(Debug, Serialize, Deserialize)]
    pub struct CheckAndRecordWsNonce {
        #[serde(with = "serde_bytes")]
        pub replay_key: Vec<u8>,
        pub timestamp: u64,
        pub skew_ms: u64,
        pub now_ms: u64,
    }
    #[cfg(any(test, feature = "conformance"))]
    impl CheckAndRecordWsNonce {
        pub fn new(replay_key: WsReplayKey, timestamp: u64, skew_ms: u64, now_ms: u64) -> Self {
            Self {
                replay_key: replay_key.to_vec(),
                timestamp,
                skew_ms,
                now_ms,
            }
        }
    }
    #[cfg(any(test, feature = "conformance"))]
    impl_identity_rpc!(CheckAndRecordWsNonce => CheckAndRecordWsNonce, Reply = StorageReply<WsNonceOutcome>);

    #[derive(Debug, Serialize, Deserialize)]
    pub struct AddAttachment {
        pub attachment: StoredAttachment,
    }
    impl_attachment_rpc!(AddAttachment => Add, Reply = AddAttachmentReply);

    #[derive(Debug, Serialize, Deserialize)]
    pub struct GetAttachment;
    impl_attachment_rpc!(GetAttachment => Get, Reply = Option<StoredAttachment>);

    #[derive(Debug, Serialize, Deserialize)]
    pub struct NoteChunk {
        pub index: u32,
    }
    impl_attachment_rpc!(NoteChunk => Note, Reply = NoteChunkReply);

    #[derive(Debug, Serialize, Deserialize)]
    pub struct DeleteAttachment;
    impl_attachment_rpc!(DeleteAttachment => Delete, Reply = ());

    #[derive(Debug, Serialize, Deserialize)]
    pub struct DeleteAttachmentIfIncomplete;
    impl_attachment_rpc!(DeleteAttachmentIfIncomplete => DeleteIfIncomplete, Reply = bool);
}

/// What the Worker asks of an [`IdentityV3`] Durable Object.
///
/// In production builds (without `conformance`), only `ConnectV3` (tag `0`) exists, guaranteeing
/// that every state-mutating or authenticated operation passes full DO-internal cryptographic
/// verification (`SLH-DSA-SHA2-256f` / `ML-DSA-87` / `SHA-512` write-token auth).
#[derive(Debug, Serialize, Deserialize)]
pub enum IdentityCall {
    /// Tag `0`: execute a v3 Connect RPC (including all PQC verification) inside the DO.
    ConnectV3(rpc::ConnectV3),
    #[cfg(any(test, feature = "conformance"))]
    PublishV3(rpc::PublishV3),
    #[cfg(any(test, feature = "conformance"))]
    RefillPrekeysV3(rpc::RefillPrekeysV3),
    #[cfg(any(test, feature = "conformance"))]
    GetOwnStateV3(rpc::GetOwnStateV3),
    #[cfg(any(test, feature = "conformance"))]
    GetIdentityCert(rpc::GetIdentityCert),
    #[cfg(any(test, feature = "conformance"))]
    GetManifestV3(rpc::GetManifestV3),
    #[cfg(any(test, feature = "conformance"))]
    ClaimBundleV3(rpc::ClaimBundleV3),
    #[cfg(any(test, feature = "conformance"))]
    StoreInitialV3(rpc::StoreInitialV3),
    #[cfg(any(test, feature = "conformance"))]
    ListInitialMessagesV3(rpc::ListInitialMessagesV3),
    #[cfg(any(test, feature = "conformance"))]
    AckInitialMessagesV3(rpc::AckInitialMessagesV3),
    #[cfg(any(test, feature = "conformance"))]
    HandshakeSnapshotV3(rpc::HandshakeSnapshotV3),
    #[cfg(any(test, feature = "conformance"))]
    PushV3(rpc::PushV3),
    #[cfg(any(test, feature = "conformance"))]
    FetchSignedV3(rpc::FetchSignedV3),
    #[cfg(any(test, feature = "conformance"))]
    AckMessagesV3(rpc::AckMessagesV3),
    #[cfg(any(test, feature = "conformance"))]
    RegisterWriteTokenV3(rpc::RegisterWriteTokenV3),
    #[cfg(any(test, feature = "conformance"))]
    RevokeWriteTokenV3(rpc::RevokeWriteTokenV3),
    #[cfg(any(test, feature = "conformance"))]
    GetNotifyAuth(rpc::GetNotifyAuth),
    #[cfg(any(test, feature = "conformance"))]
    CheckAndRecordWsNonce(rpc::CheckAndRecordWsNonce),
}

/// What the Worker asks of an [`AttachmentV2`].
#[derive(Debug, Serialize, Deserialize)]
pub enum AttachmentCall {
    /// Tag `0`: keep the attachment `id`, unless kept already, until it expires.
    Add(rpc::AddAttachment),
    /// Tag `1`: the attachment, if kept and not expired.
    Get(rpc::GetAttachment),
    /// Tag `2`: note that chunk `index` is in R2.
    Note(rpc::NoteChunk),
    /// Tag `3`: delete the attachment and its chunks.
    Delete(rpc::DeleteAttachment),
    /// Tag `4`: atomically delete the attachment and its chunks only if still incomplete.
    DeleteIfIncomplete(rpc::DeleteAttachmentIfIncomplete),
}

/// Decodes a postcard payload strictly, rejecting any unexpected trailing bytes.
fn decode_exact<T: DeserializeOwned>(bytes: &[u8]) -> std::result::Result<T, String> {
    let (value, trailing) = postcard::take_from_bytes(bytes).map_err(|e| e.to_string())?;
    if !trailing.is_empty() {
        return Err(format!(
            "unexpected {} trailing bytes in postcard payload",
            trailing.len()
        ));
    }
    Ok(value)
}

/// Make typed `call` of the object `stub`, preserving the distinction between transient
/// transport/HTTP errors and corrupt/schema-mismatched internal replies while enforcing per-RPC
/// reply byte budgets and abort-aware stream reading.
pub async fn call_rpc<R: RpcCall>(stub: &Stub, call: R) -> std::result::Result<R::Reply, RpcError> {
    let body = protocol::Zeroizing::new(call.encode().map_err(RpcError::Transport)?);
    let request = Request::new_with_init(
        "https://object/call",
        RequestInit::new()
            .with_method(Method::Post)
            .with_body(Some(Uint8Array::from(body.as_slice()).into())),
    )
    .map_err(RpcError::Transport)?;
    drop(body);
    let response = stub
        .fetch_with_request(request)
        .await
        .map_err(RpcError::Transport)?;
    let status = response.status_code();
    if status != 200 {
        let detail_trimmed = match crate::read_bounded_worker_response(
            response,
            MAX_RPC_ERROR_BODY_BYTES,
            MAX_RPC_ERROR_BODY_BYTES,
            false,
        )
        .await
        {
            Ok(bytes) => {
                let detail = String::from_utf8_lossy(&bytes);
                let cutoff = detail.floor_char_boundary(detail.len().min(256));
                detail[..cutoff].to_string()
            }
            Err(crate::BodyReadError::TooLarge) => "<error body exceeded 1 KiB cap>".to_string(),
            Err(_) => "<error body unreadable>".to_string(),
        };
        console_error!("durable object RPC returned HTTP {status}: {detail_trimmed}");
        return Err(RpcError::Transport(Error::RustError(
            "durable object call failed".into(),
        )));
    }
    let answer = crate::read_bounded_worker_response(
        response,
        R::MAX_REPLY_BYTES,
        RPC_REPLY_SLAB_BYTES,
        true,
    )
    .await
    .map_err(|err| match err {
        crate::BodyReadError::TooLarge => RpcError::Transport(Error::RustError(
            "durable object reply exceeded size cap".into(),
        )),
        crate::BodyReadError::Incomplete => RpcError::Transport(Error::RustError(
            "durable object reply stream aborted".into(),
        )),
        crate::BodyReadError::InvalidContentLength => RpcError::Transport(Error::RustError(
            "durable object reply had invalid content-length".into(),
        )),
        crate::BodyReadError::Transport(e) => RpcError::Transport(e),
    })?;
    decode_exact(&answer).map_err(|e| {
        console_error!("failed to decode durable object RPC reply: {e}");
        RpcError::MalformedReply("invalid durable object reply".into())
    })
}

/// Failure modes when reading and decoding an internal DO RPC request body.
pub(super) enum DecodeRpcError {
    TooLarge,
    Aborted,
    Malformed,
}

impl DecodeRpcError {
    pub(super) fn into_response(self) -> Result<Response> {
        match self {
            Self::TooLarge => Response::error("internal request too large", 413),
            Self::Aborted => Response::error("internal request aborted", 503),
            Self::Malformed => Response::error("malformed internal request", 400),
        }
    }
}

/// Read and decode an internal DO RPC call from `request` with a strict `max_bytes` cap and
/// abort-aware stream reading.
async fn decode<T: DeserializeOwned>(
    request: &mut Request,
    max_bytes: usize,
) -> std::result::Result<T, DecodeRpcError> {
    let body = crate::read_body(request, max_bytes)
        .await
        .map_err(|err| match err {
            crate::BodyReadError::TooLarge => DecodeRpcError::TooLarge,
            crate::BodyReadError::Incomplete | crate::BodyReadError::Transport(_) => {
                DecodeRpcError::Aborted
            }
            crate::BodyReadError::InvalidContentLength => DecodeRpcError::Malformed,
        })?;
    decode_exact(&body).map_err(|e| {
        console_error!("failed to decode durable object RPC request: {e}");
        DecodeRpcError::Malformed
    })
}

/// The response that answers a typed [`RpcCall`] with `answer`, logging internal errors without
/// returning raw SQL/R2/DO error strings in the HTTP body.
fn answer_rpc<R: RpcCall>(value: Result<R::Reply>) -> Result<Response> {
    answer(value)
}

fn answer<T: Serialize>(answer: Result<T>) -> Result<Response> {
    match answer.and_then(|answer| {
        postcard::to_allocvec(&answer)
            .map(protocol::Zeroizing::new)
            .map_err(|e| Error::RustError(e.to_string()))
    }) {
        Ok(body) => crate::zeroized_bytes_response(200, "application/octet-stream", body),
        Err(e) => {
            console_error!("durable object handler failed: {e}");
            Response::error("internal storage error", 500)
        }
    }
}

/// An alarm at `at`, in milliseconds since the Unix epoch, or as late as one may be: a retention
/// of more days than that keeps everything, rather than fails what it would keep.
fn alarm_at(at: u64) -> ScheduledTime {
    ScheduledTime::new(js_sys::Date::new(&(at.min(LATEST) as f64).into()))
}

/// Whether the object's table `name` is there. Only what keeps something creates its object's
/// tables, so that a read of an object nothing was kept in, or whose data was deleted, e.g. a
/// download of an attachment gone, which anyone may try, leaves no storage behind.
fn has_table<S: SqlExec + ?Sized>(sql: &S, name: &str) -> Result<bool> {
    let found: TablesRow = sql.query_one(
        "SELECT count(*) AS tables FROM sqlite_master WHERE type = 'table' AND name = ?",
        params![name]?,
    )?;
    Ok(found.tables > 0)
}

#[derive(Deserialize)]
struct TablesRow {
    tables: u64,
}

#[cfg(test)]
mod tests {
    use storage::StoredAttachment;

    use super::*;

    #[test]
    fn identity_call_connect_v3_and_attachment_tags_roundtrip() {
        let encoded = rpc::ConnectV3 {
            method: ConnectV3Method::PublishV3,
            server_id: protocol::NormalizedAudience::parse("relay.example").unwrap(),
            account_id: [0x11; 32],
            body: vec![1, 2, 3],
        }
        .encode()
        .unwrap();
        assert_eq!(encoded[0], 0);
        let decoded: IdentityCall = postcard::from_bytes(&encoded).expect("decode IdentityCall");
        assert!(matches!(decoded, IdentityCall::ConnectV3(_)));

        // Every DO-routed ProcedureV3 round-trips through ConnectV3Method; GetServerInfoV3 is edge-only.
        assert!(ConnectV3Method::try_from(ProcedureV3::GetServerInfoV3).is_err());
        for procedure in ProcedureV3::ALL {
            if procedure == ProcedureV3::GetServerInfoV3 {
                continue;
            }
            let method = ConnectV3Method::try_from(procedure).expect("DO-routed procedure");
            assert_eq!(ProcedureV3::from(method), procedure);
        }

        // Golden wire-tag freeze for `ConnectV3Method` (strictly append-only across rolling DO
        // deployments; never reorder or insert before existing variants).
        let frozen_connect_v3_tags: &[(ConnectV3Method, u8)] = &[
            (ConnectV3Method::GetManifestV3, 0),
            (ConnectV3Method::ClaimBundleV3, 1),
            (ConnectV3Method::GetOwnStateV3, 2),
            (ConnectV3Method::ListInitialMessagesV3, 3),
            (ConnectV3Method::AckInitialMessagesV3, 4),
            (ConnectV3Method::SendInitialV3, 5),
            (ConnectV3Method::PublishV3, 6),
            (ConnectV3Method::RefillPrekeysV3, 7),
            (ConnectV3Method::FetchSignedV3, 8),
            (ConnectV3Method::AckMessagesV3, 9),
            (ConnectV3Method::RegisterWriteTokenV3, 10),
            (ConnectV3Method::RevokeWriteTokenV3, 11),
            (ConnectV3Method::PushV3, 12),
        ];
        assert_eq!(frozen_connect_v3_tags.len(), ProcedureV3::ALL.len() - 1);
        for &(method, expected_tag) in frozen_connect_v3_tags {
            let bytes = postcard::to_allocvec(&method).expect("encode ConnectV3Method");
            assert_eq!(bytes, vec![expected_tag], "shifted wire tag for {method:?}");
            let decoded: ConnectV3Method =
                decode_exact(&bytes).expect("decode golden ConnectV3Method");
            assert_eq!(decoded, method);
        }
        // Unit `()` postcard reply encodes to 0 bytes and decodes strictly.
        let empty_unit = postcard::to_allocvec(&()).expect("encode unit");
        assert!(empty_unit.is_empty());
        let (): () = decode_exact(&empty_unit).expect("decode empty unit reply");

        // AttachmentCall postcard tags stay compacted from zero.
        assert_eq!(
            rpc::AddAttachment {
                attachment: StoredAttachment {
                    id: [1; 16],
                    chunks: 1,
                    token_hash: [2; 32],
                    delete_hash: [3; 32],
                    uploaded: 0,
                },
            }
            .encode()
            .unwrap()[0],
            0
        );
        assert_eq!(rpc::GetAttachment.encode().unwrap(), vec![1]);
        assert_eq!(rpc::NoteChunk { index: 0 }.encode().unwrap()[0], 2);
        assert_eq!(rpc::DeleteAttachment.encode().unwrap(), vec![3]);
        assert_eq!(rpc::DeleteAttachmentIfIncomplete.encode().unwrap(), vec![4]);

        // Mixed-version rolling-deploy compatibility: `AddAttachmentReply` and `NoteChunkReply`
        // preserve legacy `bool` postcard wire bytes (`false = [0]`, `true = [1]`).
        assert_eq!(
            postcard::to_allocvec(&AddAttachmentReply::AlreadyExists).unwrap(),
            postcard::to_allocvec(&false).unwrap()
        );
        assert_eq!(
            postcard::to_allocvec(&AddAttachmentReply::Added).unwrap(),
            postcard::to_allocvec(&true).unwrap()
        );
        assert_eq!(
            postcard::to_allocvec(&NoteChunkReply::NotFound).unwrap(),
            postcard::to_allocvec(&false).unwrap()
        );
        assert_eq!(
            postcard::to_allocvec(&NoteChunkReply::Recorded).unwrap(),
            postcard::to_allocvec(&true).unwrap()
        );

        // Strict postcard decode rejects trailing garbage bytes.
        let mut with_trailing = encoded.clone();
        with_trailing.push(0xAA);
        assert!(decode_exact::<IdentityCall>(&with_trailing).is_err());

        // Redacted Debug never prints raw RPC request/reply bodies.
        let req = rpc::ConnectV3 {
            method: ConnectV3Method::PublishV3,
            server_id: protocol::NormalizedAudience::parse("relay.example").unwrap(),
            account_id: [0x11; 32],
            body: b"SECRET_BODY_BYTES".to_vec(),
        };
        assert!(!format!("{req:?}").contains("SECRET_BODY"));
        let rep = ConnectReply {
            status: 200,
            is_json: false,
            body: b"SECRET_REPLY_TOKEN".to_vec(),
        };
        assert!(!format!("{rep:?}").contains("SECRET_REPLY"));
    }
}
