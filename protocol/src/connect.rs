//! The [Connect protocol](https://connectrpc.com/docs/protocol)'s unary calls: protobuf over
//! plain HTTP `POST`, for where gRPC cannot go, such as browsers and Cloudflare Workers.
//!
//! A call is a `POST` to its procedure's path, e.g. `/handshake.v3.HandshakeService/PublishV3`,
//! with `Content-Type: application/proto`, `Connect-Protocol-Version: 1` and the protobuf
//! request as the body. A success is `200 OK` with the protobuf response. An error has another
//! status and a JSON body such as `{"code":"not_found","message":"not found"}`, whose code maps
//! to an [`ErrorKind`] as gRPC's status codes do. Typed v3 refusals that share a code carry a
//! `handshake.v3.ErrorDetail` in the body's `details`, so [`ErrorKind::CertExpired`] ("renew the
//! certificate") and [`ErrorKind::StaleCertSeq`] ("re-sign with the active key"), both
//! `unauthenticated`, stay distinct. So any Connect client can call these services, and the
//! clients here can call any Connect server of them.
//!
//! This module does no I/O: [`ConnectClient`] runs on any HTTP client that implements
//! [`LocalPost`], [`handle_attachments`] answers attachment calls with [`LocalAttachments`], and
//! [`handle_v3`] answers `handshake.v3` and `mailbox.v3` calls, refusing bodies above their
//! route's [`ProcedureV3::max_body`].

use std::fmt;

use bytes::Buf;
use prost::Message;

use crate::{
    attachment::{
        DeleteAttachmentRequest, DeleteAttachmentResponse, GetChunkRequest, GetChunkResponse,
        LocalAttachments, PutChunkRequest, PutChunkResponse, StartUploadRequest,
        StartUploadResponse,
    },
    b64,
    error::{Error, ErrorKind, Result},
    handshake_v3::{
        AckInitialMessagesV3Request, AckInitialMessagesV3Response, ClaimBundleV3Request,
        ClaimBundleV3Response, ErrorDetail, ErrorReason, GetManifestV3Request,
        GetManifestV3Response, GetOwnStateV3Request, GetOwnStateV3Response, GetServerInfoV3Request,
        GetServerInfoV3Response, ListInitialMessagesV3Request, ListInitialMessagesV3Response,
        LocalHandshakeV3, PublishV3Request, PublishV3Response, RefillPrekeysV3Request,
        RefillPrekeysV3Response, SendInitialV3Request, SendInitialV3Response,
    },
    limits,
    mailbox_v3::{
        AckMessagesV3Request, AckMessagesV3Response, FetchSignedV3Request, FetchSignedV3Response,
        LocalMailboxV3, PushV3Request, PushV3Response, RegisterWriteTokenV3Request,
        RegisterWriteTokenV3Response, RevokeWriteTokenV3Request, RevokeWriteTokenV3Response,
    },
};

/// The content type of requests and successful responses: binary protobuf.
pub const CONTENT_TYPE: &str = "application/proto";
/// The content type of error responses.
pub const ERROR_CONTENT_TYPE: &str = "application/json";
/// The header naming the protocol's version, which clients send.
pub const PROTOCOL_VERSION_HEADER: &str = "connect-protocol-version";
/// The protocol's version.
pub const PROTOCOL_VERSION: &str = "1";
/// The Connect error detail type of typed v3 refusals.
pub const ERROR_DETAIL_TYPE: &str = "handshake.v3.ErrorDetail";

/// A Connect RPC procedure mapping a typed enum variant to its HTTP path.
trait ConnectProcedure: Copy {
    fn path(self) -> &'static str;
}

macro_rules! define_procedures {
    (
        $(#[$enum_meta:meta])*
        pub enum $name:ident {
            $(
                $(#[$var_meta:meta])*
                $variant:ident => $path:literal,
            )*
        }
    ) => {
        $(#[$enum_meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name {
            $(
                $(#[$var_meta])*
                $variant,
            )*
        }

        impl $name {
            /// Every procedure in this service set.
            pub const ALL: [Self; [$($path),*].len()] = [
                $(Self::$variant,)*
            ];

            /// The path of its calls: `/` ‖ the service's full name ‖ `/` ‖ the method's name.
            pub const fn path(self) -> &'static str {
                match self {
                    $(Self::$variant => $path,)*
                }
            }

            /// The procedure whose calls go to `path`, if any.
            pub fn from_path(path: &str) -> Option<Self> {
                match path {
                    $($path => Some(Self::$variant),)*
                    _ => None,
                }
            }
        }

        impl ConnectProcedure for $name {
            fn path(self) -> &'static str {
                Self::path(self)
            }
        }
    };
}

define_procedures! {
    /// A procedure of the attachment service (`/attachment.v1.AttachmentService/*`).
    pub enum AttachmentProcedure {
        /// [`LocalAttachments::start_upload`].
        StartUpload => "/attachment.v1.AttachmentService/StartUpload",
        /// [`LocalAttachments::put_chunk`].
        PutChunk => "/attachment.v1.AttachmentService/PutChunk",
        /// [`LocalAttachments::get_chunk`].
        GetChunk => "/attachment.v1.AttachmentService/GetChunk",
        /// [`LocalAttachments::delete_attachment`].
        DeleteAttachment => "/attachment.v1.AttachmentService/DeleteAttachment",
    }
}

define_procedures! {
    /// A v3 procedure: a method of `handshake.v3.HandshakeService` or `mailbox.v3.MailboxService`.
    pub enum ProcedureV3 {
        /// [`LocalHandshakeV3::get_server_info_v3`].
        GetServerInfoV3 => "/handshake.v3.HandshakeService/GetServerInfoV3",
        /// [`LocalHandshakeV3::get_manifest_v3`].
        GetManifestV3 => "/handshake.v3.HandshakeService/GetManifestV3",
        /// [`LocalHandshakeV3::claim_bundle_v3`].
        ClaimBundleV3 => "/handshake.v3.HandshakeService/ClaimBundleV3",
        /// [`LocalHandshakeV3::get_own_state_v3`].
        GetOwnStateV3 => "/handshake.v3.HandshakeService/GetOwnStateV3",
        /// [`LocalHandshakeV3::list_initial_messages_v3`].
        ListInitialMessagesV3 => "/handshake.v3.HandshakeService/ListInitialMessagesV3",
        /// [`LocalHandshakeV3::ack_initial_messages_v3`].
        AckInitialMessagesV3 => "/handshake.v3.HandshakeService/AckInitialMessagesV3",
        /// [`LocalHandshakeV3::send_initial_v3`].
        SendInitialV3 => "/handshake.v3.HandshakeService/SendInitialV3",
        /// [`LocalHandshakeV3::publish_v3`].
        PublishV3 => "/handshake.v3.HandshakeService/PublishV3",
        /// [`LocalHandshakeV3::refill_prekeys_v3`].
        RefillPrekeysV3 => "/handshake.v3.HandshakeService/RefillPrekeysV3",
        /// [`LocalMailboxV3::fetch_signed_v3`].
        FetchSignedV3 => "/mailbox.v3.MailboxService/FetchSignedV3",
        /// [`LocalMailboxV3::ack_messages_v3`].
        AckMessagesV3 => "/mailbox.v3.MailboxService/AckMessagesV3",
        /// [`LocalMailboxV3::register_write_token_v3`].
        RegisterWriteTokenV3 => "/mailbox.v3.MailboxService/RegisterWriteTokenV3",
        /// [`LocalMailboxV3::revoke_write_token_v3`].
        RevokeWriteTokenV3 => "/mailbox.v3.MailboxService/RevokeWriteTokenV3",
        /// [`LocalMailboxV3::push_v3`].
        PushV3 => "/mailbox.v3.MailboxService/PushV3",
    }
}

impl ProcedureV3 {
    /// The largest request body its route takes, from the single [`limits`] table (§6.1).
    pub const fn max_body(self) -> usize {
        match self {
            Self::GetServerInfoV3 => limits::GET_SERVER_INFO_V3_MAX_BODY,
            Self::GetManifestV3 => limits::GET_MANIFEST_V3_MAX_BODY,
            Self::ClaimBundleV3 => limits::CLAIM_BUNDLE_V3_MAX_BODY,
            Self::GetOwnStateV3 => limits::GET_OWN_STATE_V3_MAX_BODY,
            Self::ListInitialMessagesV3 => limits::LIST_INITIAL_MESSAGES_V3_MAX_BODY,
            Self::AckInitialMessagesV3 => limits::ACK_INITIAL_MESSAGES_V3_MAX_BODY,
            Self::SendInitialV3 => limits::SEND_INITIAL_V3_MAX_BODY,
            Self::PublishV3 => limits::PUBLISH_V3_MAX_BODY,
            Self::RefillPrekeysV3 => limits::REFILL_PREKEYS_V3_MAX_BODY,
            Self::FetchSignedV3 => limits::FETCH_SIGNED_V3_MAX_BODY,
            Self::AckMessagesV3 => limits::ACK_MESSAGES_V3_MAX_BODY,
            Self::RegisterWriteTokenV3 => limits::REGISTER_WRITE_TOKEN_V3_MAX_BODY,
            Self::RevokeWriteTokenV3 => limits::REVOKE_WRITE_TOKEN_V3_MAX_BODY,
            Self::PushV3 => limits::PUSH_V3_MAX_BODY,
        }
    }

    /// Whether its requests are signed with the account's operational key.
    pub const fn is_signed(self) -> bool {
        matches!(
            self,
            Self::GetOwnStateV3
                | Self::ListInitialMessagesV3
                | Self::AckInitialMessagesV3
                | Self::PublishV3
                | Self::RefillPrekeysV3
                | Self::FetchSignedV3
                | Self::AckMessagesV3
                | Self::RegisterWriteTokenV3
                | Self::RevokeWriteTokenV3
        )
    }
}

/// The HTTP response to a call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// The status code.
    pub status: u16,
    /// The `Content-Type`.
    pub content_type: &'static str,
    /// The body.
    pub body: Vec<u8>,
}

/// Validate the Connect request `Content-Type` header (`application/proto`), returning a
/// `415 Unsupported Media Type` error response before buffering the body if it does not match.
pub fn check_content_type(content_type: Option<&str>) -> Option<Response> {
    let essence = content_type.and_then(|content_type| content_type.split(';').next());
    if !essence.is_some_and(|essence| essence.trim().eq_ignore_ascii_case(CONTENT_TYPE)) {
        return Some(Response {
            status: 415,
            content_type: ERROR_CONTENT_TYPE,
            body: error_body(Code::InvalidArgument, "unsupported content type", None),
        });
    }
    None
}

fn finish_reply(reply: Result<Vec<u8>>) -> Response {
    match reply {
        Ok(body) => Response {
            status: 200,
            content_type: CONTENT_TYPE,
            body,
        },
        Err(error) => self::error(error.kind(), &error.to_string()),
    }
}

/// Answer a call to an attachment `procedure`, whose request has `content_type` and `body`, with
/// `attachments` (`/attachment.v1.AttachmentService/*`).
///
/// Accepting `impl Buf` allows callers with an owned [`bytes::Bytes`] buffer to slice fields
/// zero-copy and drop the raw outer buffer as soon as prost finishes decoding.
///
/// Routing and the method are up to the HTTP server: find the procedure with
/// [`AttachmentProcedure::from_path`], and only take `POST`. A body of another content type is
/// answered with `415 Unsupported Media Type`.
pub async fn handle_attachments(
    attachments: &impl LocalAttachments,
    procedure: AttachmentProcedure,
    content_type: Option<&str>,
    body: impl Buf,
) -> Response {
    if let Some(response) = check_content_type(content_type) {
        return response;
    }
    let reply = match procedure {
        AttachmentProcedure::StartUpload => {
            reply(decode(body).map(|r| attachments.start_upload(r))).await
        }
        AttachmentProcedure::PutChunk => {
            reply(decode(body).map(|r| attachments.put_chunk(r))).await
        }
        AttachmentProcedure::GetChunk => {
            reply(decode(body).map(|r| attachments.get_chunk(r))).await
        }
        AttachmentProcedure::DeleteAttachment => {
            reply(decode(body).map(|r| attachments.delete_attachment(r))).await
        }
    };
    finish_reply(reply)
}

/// Answer a call to a v3 `procedure`, whose request has `content_type` and `body`, with
/// `handshake` and `mailbox`.
///
/// A body above [`ProcedureV3::max_body`] is refused with [`ErrorKind::LimitExceeded`] before it
/// is decoded. Accepting `impl Buf` allows callers with an owned [`bytes::Bytes`] buffer to slice
/// fields zero-copy and drop the raw outer buffer as soon as prost finishes decoding.
pub async fn handle_v3(
    handshake: &impl LocalHandshakeV3,
    mailbox: &impl LocalMailboxV3,
    procedure: ProcedureV3,
    content_type: Option<&str>,
    body: impl Buf,
) -> Response {
    if let Some(response) = check_content_type(content_type) {
        return response;
    }
    if body.remaining() > procedure.max_body() {
        return error(ErrorKind::LimitExceeded, "request body too large");
    }
    let reply = match procedure {
        ProcedureV3::GetServerInfoV3 => {
            reply(decode(body).map(|r| handshake.get_server_info_v3(r))).await
        }
        ProcedureV3::GetManifestV3 => {
            reply(decode(body).map(|r| handshake.get_manifest_v3(r))).await
        }
        ProcedureV3::ClaimBundleV3 => {
            reply(decode(body).map(|r| handshake.claim_bundle_v3(r))).await
        }
        ProcedureV3::GetOwnStateV3 => {
            reply(decode(body).map(|r| handshake.get_own_state_v3(r))).await
        }
        ProcedureV3::ListInitialMessagesV3 => {
            reply(decode(body).map(|r| handshake.list_initial_messages_v3(r))).await
        }
        ProcedureV3::AckInitialMessagesV3 => {
            reply(decode(body).map(|r| handshake.ack_initial_messages_v3(r))).await
        }
        ProcedureV3::SendInitialV3 => {
            reply(decode(body).map(|r| handshake.send_initial_v3(r))).await
        }
        ProcedureV3::PublishV3 => reply(decode(body).map(|r| handshake.publish_v3(r))).await,
        ProcedureV3::RefillPrekeysV3 => {
            reply(decode(body).map(|r| handshake.refill_prekeys_v3(r))).await
        }
        ProcedureV3::FetchSignedV3 => reply(decode(body).map(|r| mailbox.fetch_signed_v3(r))).await,
        ProcedureV3::AckMessagesV3 => reply(decode(body).map(|r| mailbox.ack_messages_v3(r))).await,
        ProcedureV3::RegisterWriteTokenV3 => {
            reply(decode(body).map(|r| mailbox.register_write_token_v3(r))).await
        }
        ProcedureV3::RevokeWriteTokenV3 => {
            reply(decode(body).map(|r| mailbox.revoke_write_token_v3(r))).await
        }
        ProcedureV3::PushV3 => reply(decode(body).map(|r| mailbox.push_v3(r))).await,
    };
    finish_reply(reply)
}

/// The response to a call that fails with `kind`, e.g. before [`handle_v3`] or
/// [`handle_attachments`] could answer it as its body is too large to read. Typed v3 refusals
/// ([`ErrorKind::CertExpired`], [`ErrorKind::StaleCertSeq`], [`ErrorKind::CertEquivocation`])
/// carry a `handshake.v3.ErrorDetail`.
pub fn error(kind: ErrorKind, message: &str) -> Response {
    let code = Code::from(kind);
    Response {
        status: code.status(),
        content_type: ERROR_CONTENT_TYPE,
        body: error_body(code, message, reason(kind)),
    }
}

/// A request's body, decoded.
fn decode<T: Message + Default>(body: impl Buf) -> Result<T> {
    T::decode(body).map_err(|e| Error::new(ErrorKind::Malformed, e))
}

/// The response to a decoded request, encoded.
async fn reply<T: Message>(response: Result<impl Future<Output = Result<T>>>) -> Result<Vec<u8>> {
    Ok(response?.await?.encode_to_vec())
}

/// The typed refusal reason of `kind`, if it has one.
fn reason(kind: ErrorKind) -> Option<ErrorReason> {
    match kind {
        ErrorKind::CertExpired => Some(ErrorReason::CertExpired),
        ErrorKind::PeerCertExpired => Some(ErrorReason::PeerCertExpired),
        ErrorKind::PeerManifestExpired => Some(ErrorReason::PeerManifestExpired),
        ErrorKind::StaleCertSeq => Some(ErrorReason::StaleCertSeq),
        ErrorKind::CertEquivocation => Some(ErrorReason::CertEquivocation),
        _ => None,
    }
}

/// The JSON body of an error response.
fn error_body(code: Code, message: &str, reason: Option<ErrorReason>) -> Vec<u8> {
    let mut body = serde_json::json!({ "code": code.name(), "message": message });
    if let Some(reason) = reason {
        let detail = ErrorDetail {
            reason: reason.into(),
        };
        body["details"] = serde_json::json!([{
            "type": ERROR_DETAIL_TYPE,
            "value": b64::encode_standard(&detail.encode_to_vec()),
        }]);
    }
    serde_json::to_vec(&body).expect("strings serialize to JSON")
}

/// Posts calls: the HTTP client a [`ConnectClient`] runs on.
#[trait_variant::make(Post: Send)]
pub trait LocalPost {
    /// `POST` `body` to `path`, appended to the server's address, with the headers
    /// `Content-Type: application/proto` and `Connect-Protocol-Version: 1`. Returns the
    /// response's status and body.
    ///
    /// Fail with [`ErrorKind::Connect`] if the server cannot be reached.
    async fn post(&self, path: &str, body: Vec<u8>) -> Result<(u16, Vec<u8>)>;
}

/// A handshake, mailbox and attachment client over Connect, on the HTTP client `P`.
///
/// Its futures are not `Send`, which suits single-threaded runtimes, such as the browser's.
#[derive(Debug, Clone)]
pub struct ConnectClient<P>(P);

impl<P> ConnectClient<P> {
    /// A client posting with `post`.
    pub fn new(post: P) -> Self {
        Self(post)
    }
}

impl<P: LocalPost> ConnectClient<P> {
    /// Call `procedure` with `request`.
    async fn call<T: Message + Default>(
        &self,
        procedure: impl ConnectProcedure,
        request: impl Message,
    ) -> Result<T> {
        let (status, body) = self
            .0
            .post(procedure.path(), request.encode_to_vec())
            .await
            .map_err(|e| {
                if e.kind() == ErrorKind::Connect {
                    e
                } else {
                    Error::ambiguous_response(ErrorKind::InvalidResponse, e)
                }
            })?;
        if status == 200 {
            return T::decode(body.as_slice())
                .map_err(|e| Error::ambiguous_response(ErrorKind::InvalidResponse, e));
        }
        if let Ok(error) = serde_json::from_slice::<CallError>(&body) {
            let kind = error.kind();
            return Err(Error::new(kind, error));
        }
        // A proxy can generate 403 or 409 without a Connect JSON body. Only decoded Connect
        // JSON error bodies produce SignInRequired or WriteTokenRejected.
        let code = match Code::from_status(status) {
            Code::PermissionDenied => Code::Unknown,
            code => code,
        };
        Err(Error::from_http_status(
            code.into(),
            CallError {
                code: code.name().to_string(),
                message: format!("HTTP status {status}"),
                details: Vec::new(),
            },
        ))
    }
}

impl<P: LocalPost> LocalAttachments for ConnectClient<P> {
    async fn start_upload(&self, request: StartUploadRequest) -> Result<StartUploadResponse> {
        self.call(AttachmentProcedure::StartUpload, request).await
    }

    async fn put_chunk(&self, request: PutChunkRequest) -> Result<PutChunkResponse> {
        self.call(AttachmentProcedure::PutChunk, request).await
    }

    async fn get_chunk(&self, request: GetChunkRequest) -> Result<GetChunkResponse> {
        self.call(AttachmentProcedure::GetChunk, request).await
    }

    async fn delete_attachment(
        &self,
        request: DeleteAttachmentRequest,
    ) -> Result<DeleteAttachmentResponse> {
        self.call(AttachmentProcedure::DeleteAttachment, request)
            .await
    }
}

impl<P: LocalPost> LocalHandshakeV3 for ConnectClient<P> {
    async fn get_server_info_v3(
        &self,
        request: GetServerInfoV3Request,
    ) -> Result<GetServerInfoV3Response> {
        self.call(ProcedureV3::GetServerInfoV3, request).await
    }

    async fn get_own_state_v3(
        &self,
        request: GetOwnStateV3Request,
    ) -> Result<GetOwnStateV3Response> {
        self.call(ProcedureV3::GetOwnStateV3, request).await
    }
    async fn get_manifest_v3(
        &self,
        request: GetManifestV3Request,
    ) -> Result<GetManifestV3Response> {
        self.call(ProcedureV3::GetManifestV3, request).await
    }

    async fn claim_bundle_v3(
        &self,
        request: ClaimBundleV3Request,
    ) -> Result<ClaimBundleV3Response> {
        self.call(ProcedureV3::ClaimBundleV3, request).await
    }

    async fn list_initial_messages_v3(
        &self,
        request: ListInitialMessagesV3Request,
    ) -> Result<ListInitialMessagesV3Response> {
        self.call(ProcedureV3::ListInitialMessagesV3, request).await
    }

    async fn ack_initial_messages_v3(
        &self,
        request: AckInitialMessagesV3Request,
    ) -> Result<AckInitialMessagesV3Response> {
        self.call(ProcedureV3::AckInitialMessagesV3, request).await
    }

    async fn send_initial_v3(
        &self,
        request: SendInitialV3Request,
    ) -> Result<SendInitialV3Response> {
        self.call(ProcedureV3::SendInitialV3, request).await
    }

    async fn publish_v3(&self, request: PublishV3Request) -> Result<PublishV3Response> {
        self.call(ProcedureV3::PublishV3, request).await
    }

    async fn refill_prekeys_v3(
        &self,
        request: RefillPrekeysV3Request,
    ) -> Result<RefillPrekeysV3Response> {
        self.call(ProcedureV3::RefillPrekeysV3, request).await
    }
}

impl<P: LocalPost> LocalMailboxV3 for ConnectClient<P> {
    async fn push_v3(&self, request: PushV3Request) -> Result<PushV3Response> {
        self.call(ProcedureV3::PushV3, request).await
    }

    async fn fetch_signed_v3(
        &self,
        request: FetchSignedV3Request,
    ) -> Result<FetchSignedV3Response> {
        self.call(ProcedureV3::FetchSignedV3, request).await
    }

    async fn ack_messages_v3(
        &self,
        request: AckMessagesV3Request,
    ) -> Result<AckMessagesV3Response> {
        self.call(ProcedureV3::AckMessagesV3, request).await
    }

    async fn register_write_token_v3(
        &self,
        request: RegisterWriteTokenV3Request,
    ) -> Result<RegisterWriteTokenV3Response> {
        self.call(ProcedureV3::RegisterWriteTokenV3, request).await
    }

    async fn revoke_write_token_v3(
        &self,
        request: RevokeWriteTokenV3Request,
    ) -> Result<RevokeWriteTokenV3Response> {
        self.call(ProcedureV3::RevokeWriteTokenV3, request).await
    }
}

/// The error a server answered a call with.
#[derive(Debug, serde::Deserialize)]
struct CallError {
    code: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    details: Vec<CallErrorDetail>,
}

/// A Connect error detail: a protobuf message's type and its base64 encoding.
#[derive(Debug, serde::Deserialize)]
struct CallErrorDetail {
    #[serde(rename = "type")]
    type_name: String,
    #[serde(default)]
    value: String,
}

impl CallError {
    /// The kind of error: a typed v3 refusal from its `handshake.v3.ErrorDetail`, if it carries
    /// one with a known reason, else from its code.
    fn kind(&self) -> ErrorKind {
        let reason = self
            .details
            .iter()
            .filter(|detail| detail.type_name == ERROR_DETAIL_TYPE)
            .filter_map(|detail| b64::decode_standard(&detail.value).ok())
            .filter_map(|value| ErrorDetail::decode(value.as_slice()).ok())
            .find_map(|detail| ErrorReason::try_from(detail.reason).ok());
        match reason {
            Some(ErrorReason::CertExpired) => ErrorKind::CertExpired,
            Some(ErrorReason::PeerCertExpired) => ErrorKind::PeerCertExpired,
            Some(ErrorReason::PeerManifestExpired) => ErrorKind::PeerManifestExpired,
            Some(ErrorReason::StaleCertSeq) => ErrorKind::StaleCertSeq,
            Some(ErrorReason::CertEquivocation) => ErrorKind::CertEquivocation,
            Some(ErrorReason::Unspecified) | None => {
                Code::from_name(&self.code).map_or(ErrorKind::Server, ErrorKind::from)
            }
        }
    }
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for CallError {}

/// The Connect error codes that the servers answer with or that clients infer from a status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Code {
    InvalidArgument,
    Unauthenticated,
    FailedPrecondition,
    OutOfRange,
    Aborted,
    NotFound,
    ResourceExhausted,
    Unavailable,
    Internal,
    PermissionDenied,
    Unimplemented,
    Unknown,
}

impl Code {
    #[cfg(test)]
    const ALL: [Self; 12] = [
        Self::InvalidArgument,
        Self::Unauthenticated,
        Self::FailedPrecondition,
        Self::OutOfRange,
        Self::Aborted,
        Self::NotFound,
        Self::ResourceExhausted,
        Self::Unavailable,
        Self::Internal,
        Self::PermissionDenied,
        Self::Unimplemented,
        Self::Unknown,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::InvalidArgument => "invalid_argument",
            Self::Unauthenticated => "unauthenticated",
            Self::FailedPrecondition => "failed_precondition",
            Self::OutOfRange => "out_of_range",
            Self::Aborted => "aborted",
            Self::NotFound => "not_found",
            Self::ResourceExhausted => "resource_exhausted",
            Self::Unavailable => "unavailable",
            Self::Internal => "internal",
            Self::PermissionDenied => "permission_denied",
            Self::Unimplemented => "unimplemented",
            Self::Unknown => "unknown",
        }
    }

    /// The code named `name`, if it is one of these. Other codes are [`ErrorKind::Server`] errors
    /// to the clients.
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "invalid_argument" => Some(Self::InvalidArgument),
            "unauthenticated" => Some(Self::Unauthenticated),
            "failed_precondition" => Some(Self::FailedPrecondition),
            "out_of_range" => Some(Self::OutOfRange),
            "aborted" => Some(Self::Aborted),
            "not_found" => Some(Self::NotFound),
            "resource_exhausted" => Some(Self::ResourceExhausted),
            "unavailable" => Some(Self::Unavailable),
            "internal" => Some(Self::Internal),
            "permission_denied" => Some(Self::PermissionDenied),
            "unimplemented" => Some(Self::Unimplemented),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }

    /// The HTTP status of an error response with this code.
    fn status(self) -> u16 {
        match self {
            Self::InvalidArgument | Self::FailedPrecondition | Self::OutOfRange => 400,
            Self::Unauthenticated => 401,
            Self::PermissionDenied => 403,
            Self::NotFound => 404,
            Self::Aborted => 409,
            Self::ResourceExhausted => 429,
            Self::Unimplemented => 501,
            Self::Unavailable => 503,
            Self::Internal | Self::Unknown => 500,
        }
    }

    /// The code a client infers from the status of a response without a valid error body.
    ///
    /// Bare HTTP `409` intentionally maps to `Code::Unknown` (so only a decoded Connect JSON
    /// `"aborted"` body produces [`ErrorKind::WriteTokenRejected`]).
    fn from_status(status: u16) -> Self {
        match status {
            400 => Self::Internal,
            401 => Self::Unauthenticated,
            403 => Self::PermissionDenied,
            404 => Self::Unimplemented,
            429 | 502 | 503 | 504 => Self::Unavailable,
            _ => Self::Unknown,
        }
    }
}

impl From<ErrorKind> for Code {
    /// The code a server answers an error with; clients map it back.
    fn from(kind: ErrorKind) -> Self {
        match kind {
            ErrorKind::Malformed => Self::InvalidArgument,
            ErrorKind::InvalidSignature | ErrorKind::CertExpired | ErrorKind::StaleCertSeq => {
                Self::Unauthenticated
            }
            ErrorKind::StaleTimestamp | ErrorKind::CertEquivocation => Self::FailedPrecondition,
            ErrorKind::PeerCertExpired | ErrorKind::PeerManifestExpired => Self::FailedPrecondition,
            ErrorKind::StaleVersion => Self::OutOfRange,
            ErrorKind::WriteTokenRejected => Self::Aborted,
            ErrorKind::NotFound => Self::NotFound,
            ErrorKind::LimitExceeded => Self::ResourceExhausted,
            ErrorKind::MailboxFull | ErrorKind::Storage => Self::Unavailable,
            ErrorKind::SignInRequired => Self::PermissionDenied,
            ErrorKind::Unimplemented => Self::Unimplemented,
            _ => Self::Internal,
        }
    }
}

impl From<Code> for ErrorKind {
    fn from(code: Code) -> Self {
        match code {
            Code::InvalidArgument => Self::Malformed,
            Code::Unauthenticated => Self::InvalidSignature,
            Code::FailedPrecondition => Self::StaleTimestamp,
            Code::OutOfRange => Self::StaleVersion,
            Code::Aborted => Self::WriteTokenRejected,
            Code::NotFound => Self::NotFound,
            Code::ResourceExhausted => Self::LimitExceeded,
            Code::PermissionDenied => Self::SignInRequired,
            Code::Unimplemented => Self::Unimplemented,
            _ => Self::Server,
        }
    }
}

#[cfg(test)]
mod test {
    #[cfg(feature = "server")]
    use bytes::Bytes;

    use super::*;

    /// Answers every call with `status` and `body`, as something in front of a server may.
    struct Answering(u16, &'static [u8]);

    impl LocalPost for Answering {
        async fn post(&self, _path: &str, _body: Vec<u8>) -> Result<(u16, Vec<u8>)> {
            Ok((self.0, self.1.to_vec()))
        }
    }

    /// Answers every call with the server-side error response of a kind.
    struct Refusing(ErrorKind);

    impl LocalPost for Refusing {
        async fn post(&self, _path: &str, _body: Vec<u8>) -> Result<(u16, Vec<u8>)> {
            let response = error(self.0, &self.0.to_string());
            Ok((response.status, response.body))
        }
    }

    #[tokio::test]
    async fn typed_auth_refusals_roundtrip_with_details() {
        for kind in [
            ErrorKind::CertExpired,
            ErrorKind::StaleCertSeq,
            ErrorKind::CertEquivocation,
            ErrorKind::InvalidSignature,
            ErrorKind::StaleTimestamp,
        ] {
            let response = error(kind, "refused");
            let body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
            match kind {
                ErrorKind::CertExpired | ErrorKind::StaleCertSeq | ErrorKind::InvalidSignature => {
                    assert_eq!(response.status, 401);
                    assert_eq!(body["code"], "unauthenticated");
                }
                _ => {
                    assert_eq!(response.status, 400);
                    assert_eq!(body["code"], "failed_precondition");
                }
            }
            assert_eq!(body.get("details").is_some(), reason(kind).is_some());
            let client = ConnectClient::new(Refusing(kind));
            let err = client
                .fetch_signed_v3(FetchSignedV3Request::default())
                .await
                .unwrap_err();
            assert_eq!(err.kind(), kind);
            assert!(err.is_server_refusal());
            assert!(err.is_connect_error());
            assert_eq!(err.needs_cert_renewal(), kind == ErrorKind::CertExpired);
            assert_eq!(err.needs_resign(), kind == ErrorKind::StaleCertSeq);
        }
        // The detail of a CertExpired refusal is a base64 `handshake.v3.ErrorDetail`.
        let response = error(ErrorKind::CertExpired, "expired");
        let body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(body["details"][0]["type"], ERROR_DETAIL_TYPE);
        let value = b64::decode_standard(body["details"][0]["value"].as_str().unwrap()).unwrap();
        assert_eq!(
            ErrorDetail::decode(value.as_slice()).unwrap().reason(),
            ErrorReason::CertExpired
        );
        // Unknown or garbled details fall back to the code.
        for body in [
            &br#"{"code":"unauthenticated","details":[{"type":"other.Detail","value":"CAE"}]}"#[..],
            br#"{"code":"unauthenticated","details":[{"type":"handshake.v3.ErrorDetail","value":"!!"}]}"#,
            br#"{"code":"unauthenticated","details":[{"type":"handshake.v3.ErrorDetail","value":"CGM"}]}"#,
        ] {
            let err = ConnectClient::new(Answering(401, body))
                .ack_messages_v3(AckMessagesV3Request::default())
                .await
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidSignature);
        }
        // A bare 401 from a proxy is not a typed refusal.
        let err = ConnectClient::new(Answering(401, b""))
            .ack_messages_v3(AckMessagesV3Request::default())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidSignature);
        assert!(!err.is_server_refusal());
    }

    #[tokio::test]
    async fn unimplemented_distinguishes_connect_errors_from_proxy_statuses() {
        for (body, is_connect) in [
            (&b"<html>404 Not Found</html>"[..], false),
            (
                &br#"{"code":"unimplemented","message":"upgrade required"}"#[..],
                true,
            ),
        ] {
            let error = ConnectClient::new(Answering(404, body))
                .get_server_info_v3(GetServerInfoV3Request {})
                .await
                .unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Unimplemented);
            assert_eq!(error.is_server_refusal(), is_connect);
            assert_eq!(error.is_connect_error(), is_connect);
        }
    }

    #[tokio::test]
    async fn only_the_servers_own_refusal_asks_to_sign_in_or_rejects_write_token() {
        let sign_in = br#"{"code":"permission_denied","message":"sign in"}"#;
        let aborted = br#"{"code":"aborted","message":"write token rejected"}"#;
        for (status, body, kind, is_refusal) in [
            (403, &sign_in[..], ErrorKind::SignInRequired, true),
            (403, b"<html>blocked</html>", ErrorKind::Server, false),
            (403, b"", ErrorKind::Server, false),
            (429, b"", ErrorKind::Server, false),
            (409, &aborted[..], ErrorKind::WriteTokenRejected, true),
            (409, b"<html>conflict</html>", ErrorKind::Server, false),
            (409, b"", ErrorKind::Server, false),
        ] {
            let client = ConnectClient::new(Answering(status, body));
            let err = client.push_v3(PushV3Request::default()).await.unwrap_err();
            assert_eq!(err.kind(), kind, "status={status}");
            assert_eq!(err.is_server_refusal(), is_refusal, "status={status}");
            assert_eq!(err.is_connect_error(), is_refusal, "status={status}");
        }
        let resp = error(ErrorKind::WriteTokenRejected, "write token rejected");
        assert_eq!(resp.status, 409);
        assert_eq!(resp.content_type, ERROR_CONTENT_TYPE);
        let parsed: CallError = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(parsed.code, "aborted");
    }

    #[tokio::test]
    async fn refusals_and_ambiguous_responses_remain_distinct() {
        struct ResponseError(ErrorKind);
        impl LocalPost for ResponseError {
            async fn post(&self, _: &str, _: Vec<u8>) -> Result<(u16, Vec<u8>)> {
                Err(self.0.into())
            }
        }
        struct Reply(Code);
        impl LocalPost for Reply {
            async fn post(&self, _: &str, _: Vec<u8>) -> Result<(u16, Vec<u8>)> {
                Ok((self.0.status(), error_body(self.0, "failure", None)))
            }
        }
        for code in Code::ALL {
            let error = ConnectClient::new(Reply(code))
                .push_v3(PushV3Request::default())
                .await
                .unwrap_err();
            assert_eq!(error.kind(), ErrorKind::from(code));
            assert_eq!(
                error.is_server_refusal(),
                !matches!(code, Code::Internal | Code::Unavailable | Code::Unknown)
            );
        }
        for kind in [
            ErrorKind::LimitExceeded,
            ErrorKind::Malformed,
            ErrorKind::Connect,
        ] {
            let error = ConnectClient::new(ResponseError(kind))
                .push_v3(PushV3Request::default())
                .await
                .unwrap_err();
            assert_eq!(
                error.kind(),
                if kind == ErrorKind::Connect {
                    kind
                } else {
                    ErrorKind::InvalidResponse
                }
            );
            assert!(!error.is_server_refusal());
            assert!(!error.is_connect_error());
            assert!(!Error::ambiguous_response(kind, "response read failed").is_server_refusal());
        }
        let error = ConnectClient::new(Answering(200, &[0xff]))
            .push_v3(PushV3Request::default())
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidResponse);
        assert!(!error.is_server_refusal());
    }

    fn descriptor_paths(protos: &[&str]) -> Vec<String> {
        let files = protox::compile(protos, ["proto", "../party/proto"]).unwrap();
        let mut paths: Vec<_> = files
            .file
            .iter()
            .flat_map(|file| {
                file.service.iter().flat_map(move |service| {
                    service.method.iter().map(move |method| {
                        format!("/{}.{}/{}", file.package(), service.name(), method.name())
                    })
                })
            })
            .collect();
        paths.sort();
        paths
    }

    #[test]
    fn v3_paths_follow_the_compiled_services() {
        assert_eq!(ProcedureV3::ALL.len(), 14);
        let services = descriptor_paths(&["proto/handshake_v3.proto", "proto/mailbox_v3.proto"]);
        let mut paths = ProcedureV3::ALL.map(|procedure| procedure.path().to_string());
        paths.sort();
        assert_eq!(services, paths);
        for procedure in ProcedureV3::ALL {
            assert_eq!(ProcedureV3::from_path(procedure.path()), Some(procedure));
            assert!(procedure.max_body() >= limits::KIB);
        }
        for legacy in [
            "/handshake.v2.HandshakeService/PublishV2",
            "/mailbox.v2.MailboxService/PushV2",
            "/handshake.v3.HandshakeService/GetServerInfo",
        ] {
            assert_eq!(ProcedureV3::from_path(legacy), None);
        }
        // The notify package defines no RPC service: subscriptions ride WebSockets.
        assert!(descriptor_paths(&["proto/notify_v3.proto"]).is_empty());
    }

    #[test]
    fn route_caps_match_the_specification_table() {
        use ProcedureV3::*;
        const K: usize = 1024;
        for (procedure, max_body) in [
            (GetServerInfoV3, K),
            (GetManifestV3, 4 * K),
            (ClaimBundleV3, 4 * K),
            (GetOwnStateV3, 12 * K),
            (ListInitialMessagesV3, 12 * K),
            (AckInitialMessagesV3, 16 * K),
            (SendInitialV3, 32 * K),
            (PublishV3, 256 * K),
            (RefillPrekeysV3, 256 * K),
            (FetchSignedV3, 12 * K),
            (AckMessagesV3, 12 * K),
            (RegisterWriteTokenV3, 12 * K),
            (RevokeWriteTokenV3, 12 * K),
            (PushV3, 96 * K),
        ] {
            assert_eq!(procedure.max_body(), max_body, "{procedure:?}");
        }
        assert_eq!(limits::MAX_INITIAL_MESSAGE_SIZE, 24 * K);
        assert_eq!(limits::MAX_INLINE_MESSAGE_SIZE, 64 * K);
        assert_eq!(limits::NOTIFICATIONS_MAX_HEADER_BYTES, 2560);
        assert_eq!(limits::NOTIFICATIONS_MAX_DECODED_BYTES, 1536);
        assert!(!GetServerInfoV3.is_signed() && !PushV3.is_signed() && !SendInitialV3.is_signed());
        assert!(PublishV3.is_signed() && FetchSignedV3.is_signed());
    }

    #[test]
    fn attachment_paths_follow_the_service() {
        let services = descriptor_paths(&["proto/attachment.proto"]);
        let mut paths = AttachmentProcedure::ALL.map(|procedure| procedure.path().to_string());
        paths.sort();
        assert_eq!(services, paths);
        for procedure in AttachmentProcedure::ALL {
            assert_eq!(
                AttachmentProcedure::from_path(procedure.path()),
                Some(procedure)
            );
        }
        assert_eq!(
            AttachmentProcedure::from_path("/handshake.v3.HandshakeService/PublishV3"),
            None
        );
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn rejects_other_content_types_and_oversized_bodies() {
        use storage::MemoryStore;

        use crate::{handshake_v3::HandshakeV3Server, mailbox_v3::MailboxV3Server};

        let handshake = HandshakeV3Server::new(
            MemoryStore::default(),
            crate::NormalizedAudience::parse("connect.test").unwrap(),
        );
        let mailbox = MailboxV3Server::new(
            MemoryStore::default(),
            crate::NormalizedAudience::parse("connect.test").unwrap(),
        );
        let response = handle_v3(
            &handshake,
            &mailbox,
            ProcedureV3::FetchSignedV3,
            Some("application/json"),
            &b"{}"[..],
        )
        .await;
        assert_eq!(response.status, 415);
        let response = handle_v3(
            &handshake,
            &mailbox,
            ProcedureV3::FetchSignedV3,
            Some("Application/Proto; charset=binary"),
            Bytes::new(),
        )
        .await;
        assert_eq!(response.status, 400);
        for procedure in ProcedureV3::ALL {
            let response = handle_v3(
                &handshake,
                &mailbox,
                procedure,
                Some(CONTENT_TYPE),
                Bytes::from(vec![0; procedure.max_body() + 1]),
            )
            .await;
            assert_eq!(response.status, 429, "{procedure:?}");
        }
        let info = handle_v3(
            &handshake,
            &mailbox,
            ProcedureV3::GetServerInfoV3,
            Some(CONTENT_TYPE),
            Bytes::new(),
        )
        .await;
        assert_eq!(info.status, 200);
        let info = GetServerInfoV3Response::decode(info.body.as_slice()).unwrap();
        assert_eq!(info.server_id, "connect.test");
        assert_eq!(info.protocol_version, 3);
        assert!(info.server_time > 0);
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn attachments_over_connect_roundtrip() {
        use sha2::{Digest, Sha256};
        use storage::MemoryStore;

        use crate::attachment::AttachmentServer;

        struct AttachmentsOnly(AttachmentServer<MemoryStore>);

        impl LocalPost for AttachmentsOnly {
            async fn post(&self, path: &str, body: Vec<u8>) -> Result<(u16, Vec<u8>)> {
                let Some(procedure) = AttachmentProcedure::from_path(path) else {
                    return Ok((404, b"no such procedure".to_vec()));
                };
                let response =
                    handle_attachments(&self.0, procedure, Some(CONTENT_TYPE), Bytes::from(body))
                        .await;
                Ok((response.status, response.body))
            }
        }

        let server = AttachmentServer::new(MemoryStore::default());
        let bad_ct = handle_attachments(
            &server,
            AttachmentProcedure::StartUpload,
            Some("application/json"),
            &b"{}"[..],
        )
        .await;
        assert_eq!(bad_ct.status, 415);

        let client = ConnectClient::new(AttachmentsOnly(server));
        let delete_token = Bytes::from_static(&[0x5A; crate::attachment::TOKEN_LENGTH]);
        let started = client
            .start_upload(StartUploadRequest {
                chunks: 1,
                delete_hash: Bytes::from(Sha256::digest(&delete_token).to_vec()),
            })
            .await
            .unwrap();
        let chunk_payload = b"encrypted-chunk-0";
        client
            .put_chunk(PutChunkRequest {
                id: started.id.clone(),
                upload_token: started.upload_token.clone(),
                index: 0,
                data: Bytes::from_static(chunk_payload),
            })
            .await
            .unwrap();
        let got = client
            .get_chunk(GetChunkRequest {
                id: started.id.clone(),
                index: 0,
            })
            .await
            .unwrap();
        assert!(got.uploaded);
        assert_eq!(got.data, Bytes::from_static(chunk_payload));
        client
            .delete_attachment(DeleteAttachmentRequest {
                id: started.id.clone(),
                token: delete_token,
                only_if_incomplete: false,
            })
            .await
            .unwrap();
    }
}
