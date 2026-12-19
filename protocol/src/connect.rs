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

use bytes::{Buf, Bytes};
use prost::Message;

use crate::{
    MAX_SAFE_INTEGER,
    attachment::{
        DeleteAttachmentRequest, DeleteAttachmentResponse, GetChunkRequest, GetChunkResponse,
        ID_LENGTH, LocalAttachments, MAX_CHUNK_SIZE, MIN_CHUNK_SIZE, PutChunkRequest,
        PutChunkResponse, StartUploadRequest, StartUploadResponse, TOKEN_LENGTH,
    },
    b64,
    error::{Error, ErrorKind, Result},
    handshake_v3::{
        AckInitialMessagesV3Request, AckInitialMessagesV3Response, ClaimBundleV3Request,
        ClaimBundleV3Response, ErrorDetail, ErrorReason, GetManifestV3Request,
        GetManifestV3Response, GetOwnStateV3Request, GetOwnStateV3Response, GetServerInfoV3Request,
        GetServerInfoV3Response, ListInitialMessagesV3Request, ListInitialMessagesV3Response,
        LocalHandshakeV3, MANIFEST_DIGEST_LENGTH, PublishV3Request, PublishV3Response,
        RefillPrekeysV3Request, RefillPrekeysV3Response, SendInitialV3Request,
        SendInitialV3Response,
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

/// RFC 9110 §5.6.2 HTTP token character (`tchar`).
fn is_http_token_byte(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.'
            | b'^' | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
    )
}

fn is_http_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(is_http_token_byte)
}

/// Strictly parse a single RFC 9110 §8.3.1 `media-type` header (`type/subtype *( OWS ";" OWS [param] )`),
/// returning its `type/subtype` essence. Rejects combined multi-value headers (e.g.,
/// `application/proto; charset=binary, text/html`), unclosed quoted strings, and malformed parameters.
fn parse_media_type_essence(header: &str) -> Option<&str> {
    let (raw_essence, rest) = match header.split_once(';') {
        Some((essence, params)) => (essence, Some(params)),
        None => (header, None),
    };
    let essence = raw_essence.trim();
    let (media_type, subtype) = essence.split_once('/')?;
    if !is_http_token(media_type) || !is_http_token(subtype) {
        return None;
    }
    if let Some(params) = rest {
        let bytes = params.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                i += 1;
            }
            if i == bytes.len() {
                break;
            }
            if bytes[i] == b';' {
                i += 1;
                continue;
            }
            let name_start = i;
            while i < bytes.len() && is_http_token_byte(bytes[i]) {
                i += 1;
            }
            if i == name_start || i >= bytes.len() || bytes[i] != b'=' {
                return None;
            }
            i += 1; // '='
            if i >= bytes.len() {
                return None;
            }
            if bytes[i] == b'"' {
                i += 1; // opening '"'
                let mut closed = false;
                while i < bytes.len() {
                    match bytes[i] {
                        b'\\' => {
                            i += 1;
                            if i >= bytes.len() {
                                return None;
                            }
                            let escaped = bytes[i];
                            if escaped != b'\t'
                                && !(0x20..=0x7e).contains(&escaped)
                                && escaped < 0x80
                            {
                                return None;
                            }
                            i += 1;
                        }
                        b'"' => {
                            i += 1;
                            closed = true;
                            break;
                        }
                        b => {
                            if b != b'\t' && !(0x20..=0x7e).contains(&b) && b < 0x80 {
                                return None;
                            }
                            i += 1;
                        }
                    }
                }
                if !closed {
                    return None;
                }
            } else {
                let val_start = i;
                while i < bytes.len() && is_http_token_byte(bytes[i]) {
                    i += 1;
                }
                if i == val_start {
                    return None;
                }
            }
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                i += 1;
            }
            if i < bytes.len() {
                if bytes[i] == b';' {
                    i += 1;
                } else {
                    return None;
                }
            }
        }
    }
    Some(essence)
}

/// Extract the validated MIME type essence (`type/subtype`) from a single HTTP `Content-Type`
/// header value, or `""` if the header is malformed or combines multiple media types.
pub fn content_type_essence(header: &str) -> &str {
    parse_media_type_essence(header).unwrap_or("")
}

/// Whether `header` carries a single Connect binary protobuf response media type (`application/proto`).
pub fn is_proto_content_type(header: &str) -> bool {
    content_type_essence(header).eq_ignore_ascii_case(CONTENT_TYPE)
}

/// Whether `header` carries a single Connect JSON error response media type (`application/json`).
pub fn is_json_content_type(header: &str) -> bool {
    content_type_essence(header).eq_ignore_ascii_case(ERROR_CONTENT_TYPE)
}

/// Whether an HTTP transport inspected a response header (distinguishing an observed missing header
/// from an in-process test transport that does not supply HTTP headers).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ObservedHeader {
    /// Transport does not supply HTTP headers (e.g. an in-process test mock).
    #[default]
    Unavailable,
    /// Transport inspected HTTP response headers and observed this value (`None` if absent).
    Observed(Option<String>),
}

/// Raw HTTP response returned by [`LocalPost::post_with_meta`].
///
/// [`Debug`](fmt::Debug) redacts the raw `body` bytes (printing only `body_len`) so responses
/// carrying secret tokens (such as `StartUploadResponse::upload_token`) are never formatted in logs.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PostResponse {
    /// HTTP status code.
    pub status: u16,
    /// Response payload bytes.
    pub body: Vec<u8>,
    /// Observed `Content-Type` header value, if supplied by the transport.
    pub content_type: ObservedHeader,
    /// Bounded retry delay in milliseconds parsed from HTTP `Retry-After`, if present.
    pub retry_after_ms: Option<u64>,
    /// Opaque per-call tag echoed back to [`LocalPost::on_connect_error`] (e.g. auth epoch).
    pub transport_tag: u64,
}

impl fmt::Debug for PostResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PostResponse")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .field("content_type", &self.content_type)
            .field("retry_after_ms", &self.retry_after_ms)
            .field("transport_tag", &self.transport_tag)
            .finish()
    }
}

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

impl AttachmentProcedure {
    /// The largest request body its route takes, from the single [`limits`] table.
    pub const fn max_body(self) -> usize {
        match self {
            Self::StartUpload => limits::START_UPLOAD_MAX_BODY,
            Self::PutChunk => limits::PUT_CHUNK_MAX_BODY,
            Self::GetChunk => limits::GET_CHUNK_MAX_BODY,
            Self::DeleteAttachment => limits::DELETE_ATTACHMENT_MAX_BODY,
        }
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
///
/// [`Debug`](fmt::Debug) redacts the raw body bytes (printing only `body_len`) so serialized
/// responses carrying secret material such as `StartUploadResponse::upload_token` are never
/// formatted in logs.
#[derive(Clone, PartialEq, Eq)]
pub struct Response {
    /// The status code.
    pub status: u16,
    /// The `Content-Type`.
    pub content_type: &'static str,
    /// The body.
    pub body: Vec<u8>,
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response")
            .field("status", &self.status)
            .field("content_type", &self.content_type)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Validate the Connect request `Content-Type` header (`application/proto`), returning a
/// `415 Unsupported Media Type` error response before buffering the body if it does not match.
pub fn check_content_type(content_type: Option<&str>) -> Option<Response> {
    if !content_type.is_some_and(is_proto_content_type) {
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
    if body.remaining() > procedure.max_body() {
        return error(ErrorKind::LimitExceeded, "request body too large");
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
#[allow(async_fn_in_trait)]
pub trait LocalPost {
    /// `POST` `body` to `path`, appended to the server's address, with the headers
    /// `Content-Type: application/proto` and `Connect-Protocol-Version: 1`. Returns the
    /// response's status and body.
    ///
    /// Fail with [`ErrorKind::Connect`] if the server cannot be reached.
    async fn post(&self, path: &str, body: Vec<u8>) -> Result<(u16, Vec<u8>)>;

    /// `POST` `body` to `path` and return full response metadata (`Content-Type`, bounded
    /// `Retry-After`, and per-call `transport_tag`). Defaults to [`Self::post`] with unavailable
    /// header metadata for in-process transports.
    async fn post_with_meta(&self, path: &str, body: Vec<u8>) -> Result<PostResponse> {
        let (status, body) = self.post(path, body).await?;
        Ok(PostResponse {
            status,
            body,
            content_type: ObservedHeader::Unavailable,
            retry_after_ms: None,
            transport_tag: 0,
        })
    }

    /// Invoked once when [`ConnectClient`] decodes an authoritative Connect JSON error response
    /// (with `error.is_connect_error() == true`), allowing transports to drive side effects such
    /// as sign-in prompts from the single validated decoder rather than re-parsing error bodies.
    fn on_connect_error(&self, _error: &Error, _transport_tag: u64) {}
}

/// Thread-safe (`Send`) variant of [`LocalPost`].
pub trait Post: Send {
    /// `POST` `body` to `path`, appended to the server's address, with the headers
    /// `Content-Type: application/proto` and `Connect-Protocol-Version: 1`. Returns the
    /// response's status and body.
    fn post(
        &self,
        path: &str,
        body: Vec<u8>,
    ) -> impl core::future::Future<Output = Result<(u16, Vec<u8>)>> + Send;

    /// `POST` `body` to `path` and return full response metadata (`Content-Type`, bounded
    /// `Retry-After`, and per-call `transport_tag`).
    fn post_with_meta(
        &self,
        path: &str,
        body: Vec<u8>,
    ) -> impl core::future::Future<Output = Result<PostResponse>> + Send {
        let fut = self.post(path, body);
        async move {
            let (status, body) = fut.await?;
            Ok(PostResponse {
                status,
                body,
                content_type: ObservedHeader::Unavailable,
                retry_after_ms: None,
                transport_tag: 0,
            })
        }
    }

    /// Invoked once when [`ConnectClient`] decodes an authoritative Connect JSON error response.
    fn on_connect_error(&self, _error: &Error, _transport_tag: u64) {}
}

impl<T: Post> LocalPost for T {
    async fn post(&self, path: &str, body: Vec<u8>) -> Result<(u16, Vec<u8>)> {
        <Self as Post>::post(self, path, body).await
    }

    async fn post_with_meta(&self, path: &str, body: Vec<u8>) -> Result<PostResponse> {
        <Self as Post>::post_with_meta(self, path, body).await
    }

    fn on_connect_error(&self, error: &Error, transport_tag: u64) {
        <Self as Post>::on_connect_error(self, error, transport_tag);
    }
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

fn invalid_ok_response(msg: &'static str) -> Error {
    Error::ambiguous_response(ErrorKind::InvalidResponse, msg)
}

fn check_positive_safe(value: u64, msg: &'static str) -> Result<()> {
    if value == 0 || value > MAX_SAFE_INTEGER {
        return Err(invalid_ok_response(msg));
    }
    Ok(())
}

fn check_safe(value: u64, msg: &'static str) -> Result<()> {
    if value > MAX_SAFE_INTEGER {
        return Err(invalid_ok_response(msg));
    }
    Ok(())
}

fn validate_batch_descriptor(batch: &crate::handshake_v3::BatchDescriptor) -> Result<()> {
    check_positive_safe(batch.generation, "batch descriptor generation out of range")?;
    check_positive_safe(batch.batch_id, "batch descriptor batch_id out of range")?;
    if batch.leaf_count == 0
        || batch.leaf_count > 64
        || batch.merkle_root.len() != pq_identity::MERKLE_HASH_LENGTH
    {
        return Err(invalid_ok_response(
            "batch descriptor leaf_count or merkle_root invalid",
        ));
    }
    Ok(())
}

fn validate_mutation_receipt(receipt: &crate::handshake_v3::MutationReceipt) -> Result<()> {
    if receipt.operation_id.len() != 16
        || receipt.effect_digest.len() != 64
        || receipt.cert_digest.len() != pq_identity::CERT_DIGEST_LENGTH
        || receipt.manifest_digest.len() != MANIFEST_DIGEST_LENGTH
    {
        return Err(invalid_ok_response(
            "mutation receipt missing required digests",
        ));
    }
    check_positive_safe(receipt.cert_seq, "mutation receipt cert_seq out of range")?;
    check_positive_safe(
        receipt.manifest_seq,
        "mutation receipt manifest_seq out of range",
    )?;
    check_safe(
        receipt.max_batch_id,
        "mutation receipt max_batch_id out of range",
    )?;
    check_safe(
        receipt.revoked_before_seq,
        "mutation receipt revoked_before_seq out of range",
    )?;
    if receipt.revoked_before_seq > receipt.cert_seq {
        return Err(invalid_ok_response(
            "mutation receipt revoked_before_seq exceeds cert_seq",
        ));
    }
    check_positive_safe(
        receipt.notify_key_gen,
        "mutation receipt notify_key_gen out of range",
    )?;
    if let Some(batch) = receipt.batch.as_ref() {
        validate_batch_descriptor(batch)?;
        if batch.batch_id > receipt.max_batch_id {
            return Err(invalid_ok_response(
                "mutation receipt batch_id exceeds max_batch_id",
            ));
        }
    }
    Ok(())
}

impl<P: LocalPost> ConnectClient<P> {
    /// Call `procedure` with `request`, dropping the typed request before awaiting the transport,
    /// decoding the HTTP 200 payload zero-copy (and zeroizing secret-bearing response buffers),
    /// and validating procedure-specific response invariants.
    async fn call_validated<T: Message + Default>(
        &self,
        procedure: impl ConnectProcedure,
        request: impl Message,
        secret_response: bool,
        validate: impl FnOnce(&T) -> Result<()>,
    ) -> Result<T> {
        self.call_validated_with_max_body(procedure, request, secret_response, None, validate)
            .await
    }

    /// Variant of [`Self::call_validated`] that also bounds the raw HTTP 200 wire response size
    /// BEFORE protobuf decoding (catching unknown fields or non-canonical encodings that shrink
    /// on re-encode).
    async fn call_validated_with_max_body<T: Message + Default>(
        &self,
        procedure: impl ConnectProcedure,
        request: impl Message,
        secret_response: bool,
        max_ok_body_bytes: Option<usize>,
        validate: impl FnOnce(&T) -> Result<()>,
    ) -> Result<T> {
        let encoded = request.encode_to_vec();
        drop(request);
        let PostResponse {
            status,
            body,
            content_type,
            retry_after_ms,
            transport_tag,
        } = self
            .0
            .post_with_meta(procedure.path(), encoded)
            .await
            .map_err(|e| {
                if e.kind() == ErrorKind::Connect {
                    e
                } else {
                    let retry = e.retry_after_ms();
                    Error::ambiguous_response(ErrorKind::InvalidResponse, e)
                        .with_retry_after_ms(retry)
                }
            })?;
        // Establish zeroizing ownership immediately for secret-bearing RPC responses (such as
        // `StartUploadResponse::upload_token`) BEFORE status, MIME, or error checks so rejected
        // or malformed responses are wiped on every exit path.
        let body = if secret_response {
            crate::zeroizing_bytes(body)
        } else {
            Bytes::from(body)
        };
        if status == 200 {
            if let ObservedHeader::Observed(ref header) = content_type
                && !header.as_deref().is_some_and(is_proto_content_type)
            {
                return Err(Error::ambiguous_response(
                    ErrorKind::InvalidResponse,
                    format!(
                        "unexpected Connect response content-type {:?}",
                        header.as_deref().unwrap_or("")
                    ),
                ));
            }
            if let Some(limit) = max_ok_body_bytes
                && body.len() > limit
            {
                return Err(Error::ambiguous_response(
                    ErrorKind::InvalidResponse,
                    "Connect response body exceeded requested byte budget",
                ));
            }
            let decoded = T::decode(body)
                .map_err(|e| Error::ambiguous_response(ErrorKind::InvalidResponse, e))?;
            validate(&decoded)?;
            return Ok(decoded);
        }
        let allows_connect_json = match &content_type {
            ObservedHeader::Unavailable => true,
            ObservedHeader::Observed(header) => header.as_deref().is_some_and(is_json_content_type),
        };
        if allows_connect_json && let Ok(error) = serde_json::from_slice::<CallError>(&body) {
            return match error.resolve(status) {
                Ok(kind) => {
                    let err = Error::new(kind, error).with_retry_after_ms(retry_after_ms);
                    self.0.on_connect_error(&err, transport_tag);
                    Err(err)
                }
                Err(ambiguous) => Err(ambiguous.with_retry_after_ms(retry_after_ms)),
            };
        }
        // A proxy can generate 403 or 409 without a valid Connect JSON error body. Only decoded
        // Connect JSON error bodies (with `application/json` when headers are observed) produce
        // SignInRequired or WriteTokenRejected.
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
        )
        .with_retry_after_ms(retry_after_ms))
    }
}

impl<P: LocalPost> LocalAttachments for ConnectClient<P> {
    async fn start_upload(&self, request: StartUploadRequest) -> Result<StartUploadResponse> {
        let mut resp = self
            .call_validated(
                AttachmentProcedure::StartUpload,
                request,
                true,
                |resp: &StartUploadResponse| {
                    if resp.id.len() != ID_LENGTH || resp.upload_token.len() != TOKEN_LENGTH {
                        return Err(invalid_ok_response(
                            "StartUploadResponse missing valid id or upload_token",
                        ));
                    }
                    check_safe(resp.expires, "StartUploadResponse expires out of range")
                },
            )
            .await?;
        // Detach the public attachment ID from the zeroizing response backing buffer so cloning or
        // storing `resp.id` can never keep `resp.upload_token` alive after `resp` drops.
        resp.id = Bytes::copy_from_slice(&resp.id);
        Ok(resp)
    }

    async fn put_chunk(&self, request: PutChunkRequest) -> Result<PutChunkResponse> {
        self.call_validated(AttachmentProcedure::PutChunk, request, false, |_| Ok(()))
            .await
    }

    async fn get_chunk(&self, request: GetChunkRequest) -> Result<GetChunkResponse> {
        self.call_validated(
            AttachmentProcedure::GetChunk,
            request,
            false,
            |resp: &GetChunkResponse| {
                if resp.uploaded {
                    if resp.data.len() < MIN_CHUNK_SIZE || resp.data.len() > MAX_CHUNK_SIZE {
                        return Err(invalid_ok_response(
                            "GetChunkResponse uploaded chunk size out of bounds",
                        ));
                    }
                } else if !resp.data.is_empty() {
                    return Err(invalid_ok_response(
                        "GetChunkResponse carried data while uploaded=false",
                    ));
                }
                Ok(())
            },
        )
        .await
    }

    async fn delete_attachment(
        &self,
        request: DeleteAttachmentRequest,
    ) -> Result<DeleteAttachmentResponse> {
        let unconditional = !request.only_if_incomplete;
        self.call_validated(
            AttachmentProcedure::DeleteAttachment,
            request,
            false,
            |resp: &DeleteAttachmentResponse| {
                if unconditional && !resp.deleted {
                    return Err(invalid_ok_response(
                        "unconditional DeleteAttachmentResponse reported deleted=false",
                    ));
                }
                Ok(())
            },
        )
        .await
    }
}

impl<P: LocalPost> LocalHandshakeV3 for ConnectClient<P> {
    async fn get_server_info_v3(
        &self,
        request: GetServerInfoV3Request,
    ) -> Result<GetServerInfoV3Response> {
        self.call_validated(
            ProcedureV3::GetServerInfoV3,
            request,
            false,
            |resp: &GetServerInfoV3Response| {
                if resp.server_id.is_empty() || resp.protocol_version == 0 {
                    return Err(invalid_ok_response(
                        "GetServerInfoV3Response missing server_id or protocol_version",
                    ));
                }
                check_positive_safe(
                    resp.server_time,
                    "GetServerInfoV3Response server_time out of range",
                )
            },
        )
        .await
    }

    async fn get_own_state_v3(
        &self,
        request: GetOwnStateV3Request,
    ) -> Result<GetOwnStateV3Response> {
        let req_cert_seq = request.cert_seq;
        let req_op_id: Option<[u8; 16]> = request.operation_id.as_ref().try_into().ok();
        self.call_validated(
            ProcedureV3::GetOwnStateV3,
            request,
            false,
            |resp: &GetOwnStateV3Response| {
                if resp.cert_digest.len() != pq_identity::CERT_DIGEST_LENGTH
                    || resp.cert_body_digest.len() != pq_identity::CERT_BODY_DIGEST_LENGTH
                    || resp.manifest_digest.len() != MANIFEST_DIGEST_LENGTH
                    || resp.spk_id.len() != pq_identity::PREKEY_ID_LENGTH
                    || resp.notify_key_commitment.len() != 64
                {
                    return Err(invalid_ok_response(
                        "GetOwnStateV3Response missing required digests",
                    ));
                }
                check_positive_safe(resp.cert_seq, "GetOwnStateV3Response cert_seq out of range")?;
                if req_cert_seq > 0 && resp.cert_seq != req_cert_seq {
                    return Err(invalid_ok_response(
                        "GetOwnStateV3Response cert_seq does not match request",
                    ));
                }
                check_positive_safe(
                    resp.manifest_seq,
                    "GetOwnStateV3Response manifest_seq out of range",
                )?;
                check_positive_safe(
                    resp.generation,
                    "GetOwnStateV3Response generation out of range",
                )?;
                check_safe(
                    resp.max_batch_id,
                    "GetOwnStateV3Response max_batch_id out of range",
                )?;
                check_safe(
                    resp.revoked_before_seq,
                    "GetOwnStateV3Response revoked_before_seq out of range",
                )?;
                if resp.revoked_before_seq > resp.cert_seq {
                    return Err(invalid_ok_response(
                        "GetOwnStateV3Response revoked_before_seq exceeds cert_seq",
                    ));
                }
                check_positive_safe(
                    resp.notify_key_gen,
                    "GetOwnStateV3Response notify_key_gen out of range",
                )?;
                for live in &resp.batches {
                    let desc = live.descriptor.as_ref().ok_or_else(|| {
                        invalid_ok_response("GetOwnStateV3Response live batch missing descriptor")
                    })?;
                    validate_batch_descriptor(desc)?;
                    if desc.generation != resp.generation || desc.batch_id > resp.max_batch_id {
                        return Err(invalid_ok_response(
                            "GetOwnStateV3Response live batch inconsistent with snapshot",
                        ));
                    }
                    if desc.leaf_count < 64 && (live.remaining_leaves >> desc.leaf_count) != 0 {
                        return Err(invalid_ok_response(
                            "GetOwnStateV3Response remaining_leaves mask exceeds leaf_count",
                        ));
                    }
                }
                if let Some(receipt) = resp.receipt.as_ref() {
                    let Some(expected_op) = req_op_id else {
                        return Err(invalid_ok_response(
                            "GetOwnStateV3Response carried receipt without requested operation_id",
                        ));
                    };
                    validate_mutation_receipt(receipt)?;
                    if receipt.operation_id.as_ref() != expected_op.as_slice() {
                        return Err(invalid_ok_response(
                            "GetOwnStateV3Response receipt operation_id mismatch",
                        ));
                    }
                }
                Ok(())
            },
        )
        .await
    }

    async fn get_manifest_v3(
        &self,
        request: GetManifestV3Request,
    ) -> Result<GetManifestV3Response> {
        let known_cert_seq = request.known_cert_seq;
        let requested_cert_seq = request.requested_cert_seq;
        self.call_validated(
            ProcedureV3::GetManifestV3,
            request,
            false,
            |resp: &GetManifestV3Response| {
                let manifest = resp
                    .manifest
                    .as_ref()
                    .ok_or_else(|| invalid_ok_response("GetManifestV3Response missing manifest"))?;
                check_positive_safe(resp.cert_seq, "GetManifestV3Response cert_seq out of range")?;
                check_safe(
                    resp.revoked_before_seq,
                    "GetManifestV3Response revoked_before_seq out of range",
                )?;
                if resp.revoked_before_seq > resp.cert_seq {
                    return Err(invalid_ok_response(
                        "GetManifestV3Response revoked_before_seq exceeds cert_seq",
                    ));
                }
                if manifest.cert_seq != resp.cert_seq {
                    return Err(invalid_ok_response(
                        "GetManifestV3Response manifest cert_seq mismatch",
                    ));
                }
                if (known_cert_seq == 0 || resp.cert_seq != known_cert_seq) && resp.cert.is_none() {
                    return Err(invalid_ok_response(
                        "GetManifestV3Response omitted uncached active certificate",
                    ));
                }
                if let Some(cert) = resp.cert.as_ref()
                    && cert.cert_seq != resp.cert_seq
                {
                    return Err(invalid_ok_response(
                        "GetManifestV3Response active cert_seq mismatch",
                    ));
                }
                resp.active_cert().map_err(|_| {
                    invalid_ok_response("GetManifestV3Response active certificate malformed")
                })?;
                if let Some(requested) = resp.requested_cert.as_ref() {
                    if requested_cert_seq == 0 {
                        return Err(invalid_ok_response(
                            "GetManifestV3Response carried unexpected requested_cert",
                        ));
                    }
                    let rcert = requested.cert.as_ref().ok_or_else(|| {
                        invalid_ok_response("GetManifestV3Response requested_cert missing cert")
                    })?;
                    if rcert.cert_seq != requested_cert_seq {
                        return Err(invalid_ok_response(
                            "GetManifestV3Response requested_cert cert_seq mismatch",
                        ));
                    }
                    check_safe(
                        requested.superseded_at,
                        "GetManifestV3Response requested_cert superseded_at out of range",
                    )?;
                }
                resp.requested().map_err(|_| {
                    invalid_ok_response("GetManifestV3Response requested certificate malformed")
                })?;
                Ok(())
            },
        )
        .await
    }

    async fn claim_bundle_v3(
        &self,
        request: ClaimBundleV3Request,
    ) -> Result<ClaimBundleV3Response> {
        let known_cert_seq = request.known_cert_seq;
        self.call_validated(
            ProcedureV3::ClaimBundleV3,
            request,
            false,
            |resp: &ClaimBundleV3Response| {
                let manifest = resp
                    .manifest
                    .as_ref()
                    .ok_or_else(|| invalid_ok_response("ClaimBundleV3Response missing manifest"))?;
                let spk = resp
                    .spk
                    .as_ref()
                    .ok_or_else(|| invalid_ok_response("ClaimBundleV3Response missing spk"))?;
                check_positive_safe(resp.cert_seq, "ClaimBundleV3Response cert_seq out of range")?;
                check_safe(
                    resp.revoked_before_seq,
                    "ClaimBundleV3Response revoked_before_seq out of range",
                )?;
                if resp.revoked_before_seq > resp.cert_seq {
                    return Err(invalid_ok_response(
                        "ClaimBundleV3Response revoked_before_seq exceeds cert_seq",
                    ));
                }
                if manifest.cert_seq != resp.cert_seq {
                    return Err(invalid_ok_response(
                        "ClaimBundleV3Response manifest cert_seq mismatch",
                    ));
                }
                if (known_cert_seq == 0 || resp.cert_seq != known_cert_seq) && resp.cert.is_none() {
                    return Err(invalid_ok_response(
                        "ClaimBundleV3Response omitted uncached active certificate",
                    ));
                }
                if let Some(cert) = resp.cert.as_ref()
                    && cert.cert_seq != resp.cert_seq
                {
                    return Err(invalid_ok_response(
                        "ClaimBundleV3Response active cert_seq mismatch",
                    ));
                }
                check_positive_safe(
                    spk.generation,
                    "ClaimBundleV3Response spk generation out of range",
                )?;
                if spk.generation != manifest.generation || spk.spk_id != manifest.spk_id {
                    return Err(invalid_ok_response(
                        "ClaimBundleV3Response spk inconsistent with manifest",
                    ));
                }
                if let Some(opk) = resp.opk.as_ref() {
                    check_positive_safe(
                        opk.batch_id,
                        "ClaimBundleV3Response opk batch_id out of range",
                    )?;
                    if opk.generation != spk.generation
                        || opk.leaf_count == 0
                        || opk.leaf_count > 64
                        || opk.leaf_index >= opk.leaf_count
                        || opk.opk_id.len() != pq_identity::PREKEY_ID_LENGTH
                        || opk.opk_ek.len() != pq_identity::ML_KEM_1024_EK_LENGTH
                        || opk.merkle_root.len() != pq_identity::MERKLE_HASH_LENGTH
                    {
                        return Err(invalid_ok_response(
                            "ClaimBundleV3Response claimed OPK fields invalid",
                        ));
                    }
                }
                Ok(())
            },
        )
        .await
    }

    async fn list_initial_messages_v3(
        &self,
        request: ListInitialMessagesV3Request,
    ) -> Result<ListInitialMessagesV3Response> {
        let after_id = request.after_id;
        let effective_max_bytes = if request.max_bytes == 0 {
            limits::MAX_LIST_INITIAL_BYTES
        } else {
            (request.max_bytes as usize).min(limits::MAX_LIST_INITIAL_BYTES)
        };
        self.call_validated_with_max_body(
            ProcedureV3::ListInitialMessagesV3,
            request,
            false,
            Some(effective_max_bytes),
            |resp: &ListInitialMessagesV3Response| {
                if resp.encoded_len() > effective_max_bytes {
                    return Err(invalid_ok_response(
                        "ListInitialMessagesV3Response exceeded requested byte budget",
                    ));
                }
                if resp.has_more && resp.messages.is_empty() {
                    let req_bytes = resp.required_bytes as usize;
                    if req_bytes == 0
                        || req_bytes <= effective_max_bytes
                        || req_bytes > limits::MAX_LIST_INITIAL_BYTES
                    {
                        return Err(invalid_ok_response(
                            "empty ListInitialMessagesV3Response with has_more=true has contradictory required_bytes",
                        ));
                    }
                } else if resp.required_bytes != 0 {
                    return Err(invalid_ok_response(
                        "ListInitialMessagesV3Response carried required_bytes on non-blocked page",
                    ));
                }
                let mut prev_id = after_id;
                for msg in &resp.messages {
                    check_positive_safe(msg.id, "ListedInitialV3 id out of range")?;
                    if msg.id <= prev_id {
                        return Err(invalid_ok_response(
                            "ListedInitialV3 IDs are not strictly ascending above cursor",
                        ));
                    }
                    prev_id = msg.id;
                    check_positive_safe(
                        msg.enqueued_at,
                        "ListedInitialV3 enqueued_at out of range",
                    )?;
                    let body = msg
                        .body
                        .as_ref()
                        .ok_or_else(|| invalid_ok_response("ListedInitialV3 missing body"))?;
                    let first = body.first_message.as_ref().ok_or_else(|| {
                        invalid_ok_response("ListedInitialV3 body missing first_message")
                    })?;
                    if first.header.is_empty() || first.content.is_empty() {
                        return Err(invalid_ok_response(
                            "ListedInitialV3 first_message missing encrypted header or content",
                        ));
                    }
                }
                Ok(())
            },
        )
        .await
    }

    async fn ack_initial_messages_v3(
        &self,
        request: AckInitialMessagesV3Request,
    ) -> Result<AckInitialMessagesV3Response> {
        let req_ids = request.ids.len();
        self.call_validated(
            ProcedureV3::AckInitialMessagesV3,
            request,
            false,
            |resp: &AckInitialMessagesV3Response| {
                if (resp.deleted as usize) > req_ids {
                    return Err(invalid_ok_response(
                        "AckInitialMessagesV3Response deleted more IDs than requested",
                    ));
                }
                Ok(())
            },
        )
        .await
    }

    async fn send_initial_v3(
        &self,
        request: SendInitialV3Request,
    ) -> Result<SendInitialV3Response> {
        self.call_validated(
            ProcedureV3::SendInitialV3,
            request,
            false,
            |resp: &SendInitialV3Response| {
                check_positive_safe(resp.id, "SendInitialV3Response id out of range")?;
                check_positive_safe(
                    resp.enqueued_at,
                    "SendInitialV3Response enqueued_at out of range",
                )
            },
        )
        .await
    }

    async fn publish_v3(&self, request: PublishV3Request) -> Result<PublishV3Response> {
        let req_op_id: Option<[u8; 16]> = request.operation_id.as_ref().try_into().ok();
        let req_cert_seq = request.cert_seq;
        let req_manifest_seq = request.manifest.as_ref().map(|m| m.manifest_seq);
        let req_install_batch_id = match request.spk_update.as_ref() {
            Some(crate::handshake_v3::SpkUpdate::Install(install)) => install
                .initial_opk_batch
                .as_ref()
                .map(|batch| batch.batch_id)
                .filter(|&id| id > 0),
            _ => None,
        };
        self.call_validated(
            ProcedureV3::PublishV3,
            request,
            false,
            |resp: &PublishV3Response| {
                validate_mutation_receipt(resp)?;
                if let Some(expected_op) = req_op_id
                    && resp.operation_id.as_ref() != expected_op.as_slice()
                {
                    return Err(invalid_ok_response(
                        "PublishV3Response operation_id mismatch",
                    ));
                }
                if req_cert_seq > 0 && resp.cert_seq != req_cert_seq {
                    return Err(invalid_ok_response("PublishV3Response cert_seq mismatch"));
                }
                if let Some(expected_mseq) = req_manifest_seq
                    && expected_mseq > 0
                    && resp.manifest_seq != expected_mseq
                {
                    return Err(invalid_ok_response(
                        "PublishV3Response manifest_seq mismatch",
                    ));
                }
                if let Some(expected_bid) = req_install_batch_id {
                    let batch = resp.batch.as_ref().ok_or_else(|| {
                        invalid_ok_response("PublishV3Response missing installed batch descriptor")
                    })?;
                    if batch.batch_id != expected_bid {
                        return Err(invalid_ok_response("PublishV3Response batch_id mismatch"));
                    }
                }
                Ok(())
            },
        )
        .await
    }

    async fn refill_prekeys_v3(
        &self,
        request: RefillPrekeysV3Request,
    ) -> Result<RefillPrekeysV3Response> {
        let req_op_id: Option<[u8; 16]> = request.operation_id.as_ref().try_into().ok();
        let req_cert_seq = request.cert_seq;
        let req_batch_id = request
            .batch
            .as_ref()
            .map(|b| b.batch_id)
            .filter(|&id| id > 0);
        self.call_validated(
            ProcedureV3::RefillPrekeysV3,
            request,
            false,
            |resp: &RefillPrekeysV3Response| {
                validate_mutation_receipt(resp)?;
                let batch = resp
                    .batch
                    .as_ref()
                    .ok_or_else(|| invalid_ok_response("RefillPrekeysV3Response missing batch"))?;
                if let Some(expected_op) = req_op_id
                    && resp.operation_id.as_ref() != expected_op.as_slice()
                {
                    return Err(invalid_ok_response(
                        "RefillPrekeysV3Response operation_id mismatch",
                    ));
                }
                if req_cert_seq > 0 && resp.cert_seq != req_cert_seq {
                    return Err(invalid_ok_response(
                        "RefillPrekeysV3Response cert_seq mismatch",
                    ));
                }
                if let Some(expected_bid) = req_batch_id
                    && batch.batch_id != expected_bid
                {
                    return Err(invalid_ok_response(
                        "RefillPrekeysV3Response batch_id mismatch",
                    ));
                }
                Ok(())
            },
        )
        .await
    }
}

impl<P: LocalPost> LocalMailboxV3 for ConnectClient<P> {
    async fn push_v3(&self, request: PushV3Request) -> Result<PushV3Response> {
        self.call_validated(
            ProcedureV3::PushV3,
            request,
            false,
            |resp: &PushV3Response| {
                check_positive_safe(resp.sequence, "PushV3Response sequence out of range")
            },
        )
        .await
    }

    async fn fetch_signed_v3(
        &self,
        request: FetchSignedV3Request,
    ) -> Result<FetchSignedV3Response> {
        let after_sequence = request.after_sequence;
        let ack_up_to_sequence = request.ack_up_to_sequence;
        let req_limit = request.limit;
        let req_max_bytes = request.max_bytes;
        let max_body = crate::mailbox_v3::effective_fetch_max_bytes(req_max_bytes);
        self.call_validated_with_max_body(
            ProcedureV3::FetchSignedV3,
            request,
            false,
            Some(max_body),
            |resp: &FetchSignedV3Response| {
                crate::mailbox_v3::validate_fetch_signed_v3_response(
                    after_sequence,
                    ack_up_to_sequence,
                    req_limit,
                    req_max_bytes,
                    resp,
                )
            },
        )
        .await
    }

    async fn ack_messages_v3(
        &self,
        request: AckMessagesV3Request,
    ) -> Result<AckMessagesV3Response> {
        self.call_validated(
            ProcedureV3::AckMessagesV3,
            request,
            false,
            |resp: &AckMessagesV3Response| {
                check_safe(resp.deleted, "AckMessagesV3Response deleted out of range")
            },
        )
        .await
    }

    async fn register_write_token_v3(
        &self,
        request: RegisterWriteTokenV3Request,
    ) -> Result<RegisterWriteTokenV3Response> {
        self.call_validated(
            ProcedureV3::RegisterWriteTokenV3,
            request,
            false,
            |_| Ok(()),
        )
        .await
    }

    async fn revoke_write_token_v3(
        &self,
        request: RevokeWriteTokenV3Request,
    ) -> Result<RevokeWriteTokenV3Response> {
        self.call_validated(ProcedureV3::RevokeWriteTokenV3, request, false, |_| Ok(()))
            .await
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
    /// Resolve the error kind while validating compatibility between the Connect `code`, HTTP
    /// `status`, and any typed `handshake.v3.ErrorDetail` reasons. Contradictory combinations
    /// (such as a 503 `unavailable` body carrying a `CertExpired` detail, or conflicting multiple
    /// details) return an ambiguous `InvalidResponse` error rather than a definitive refusal.
    fn resolve(&self, status: u16) -> Result<ErrorKind> {
        let code = Code::from_name(&self.code);
        let mut matched_kind: Option<ErrorKind> = None;
        for detail in self
            .details
            .iter()
            .filter(|detail| detail.type_name == ERROR_DETAIL_TYPE)
        {
            let Ok(value) = b64::decode_standard(&detail.value) else {
                continue;
            };
            let Ok(parsed) = ErrorDetail::decode(value.as_slice()) else {
                continue;
            };
            let Ok(reason) = ErrorReason::try_from(parsed.reason) else {
                continue;
            };
            let detail_kind = match reason {
                ErrorReason::Unspecified => continue,
                ErrorReason::CertExpired => ErrorKind::CertExpired,
                ErrorReason::PeerCertExpired => ErrorKind::PeerCertExpired,
                ErrorReason::PeerManifestExpired => ErrorKind::PeerManifestExpired,
                ErrorReason::StaleCertSeq => ErrorKind::StaleCertSeq,
                ErrorReason::CertEquivocation => ErrorKind::CertEquivocation,
            };
            if let Some(prev) = matched_kind {
                if prev != detail_kind {
                    return Err(Error::ambiguous_response(
                        ErrorKind::InvalidResponse,
                        format!("conflicting Connect error details ({prev} vs {detail_kind})"),
                    ));
                }
            } else {
                matched_kind = Some(detail_kind);
            }
        }
        if let Some(code) = code {
            if !code.accepts_status(status) {
                return Err(Error::ambiguous_response(
                    ErrorKind::InvalidResponse,
                    format!(
                        "contradictory Connect error code {:?} for HTTP {status}",
                        self.code
                    ),
                ));
            }
            if let Some(detail_kind) = matched_kind {
                let expected_code = Code::from(detail_kind);
                if code != expected_code {
                    return Err(Error::ambiguous_response(
                        ErrorKind::InvalidResponse,
                        format!(
                            "contradictory Connect error code {:?} (HTTP {status}) for detail {detail_kind}",
                            self.code
                        ),
                    ));
                }
                return Ok(detail_kind);
            }
            return Ok(ErrorKind::from(code));
        }
        if matched_kind.is_some() || status < 400 {
            return Err(Error::ambiguous_response(
                ErrorKind::InvalidResponse,
                format!(
                    "unrecognized Connect error code {:?} (HTTP {status})",
                    self.code
                ),
            ));
        }
        Ok(ErrorKind::Server)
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

    /// Whether `status` is a valid HTTP status for a Connect error body carrying this code.
    ///
    /// Preserves intentional Connect protocol exceptions: HTTP `415 Unsupported Media Type` for
    /// `invalid_argument`, HTTP `404 Not Found` for `unimplemented`, and `502`/`503`/`504` for
    /// `unavailable`. Contradictory combinations (such as HTTP 503 with `code: "aborted"`) are
    /// rejected as ambiguous `InvalidResponse`.
    fn accepts_status(self, status: u16) -> bool {
        match self {
            Self::InvalidArgument => matches!(status, 400 | 415),
            Self::FailedPrecondition | Self::OutOfRange => status == 400,
            Self::Unauthenticated => status == 401,
            Self::PermissionDenied => status == 403,
            Self::NotFound => status == 404,
            Self::Aborted => status == 409,
            Self::ResourceExhausted => status == 429,
            Self::Unimplemented => matches!(status, 501 | 404),
            Self::Unavailable => matches!(status, 502..=504),
            Self::Internal => status == 500,
            Self::Unknown => status >= 400,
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

    #[tokio::test]
    async fn empty_200_responses_are_rejected_for_non_empty_rpcs_and_allowed_where_valid() {
        let client = ConnectClient::new(Answering(200, b""));

        // Non-empty delivery/mutation/read responses MUST reject empty HTTP 200 as ambiguous
        // `InvalidResponse` (never `is_server_refusal`).
        let must_reject = [
            client.push_v3(PushV3Request::default()).await.unwrap_err(),
            client
                .send_initial_v3(SendInitialV3Request::default())
                .await
                .unwrap_err(),
            client
                .start_upload(StartUploadRequest::default())
                .await
                .unwrap_err(),
            client
                .delete_attachment(DeleteAttachmentRequest {
                    id: Bytes::new(),
                    token: Bytes::new(),
                    only_if_incomplete: false,
                })
                .await
                .unwrap_err(),
            client
                .publish_v3(PublishV3Request::default())
                .await
                .unwrap_err(),
            client
                .refill_prekeys_v3(RefillPrekeysV3Request::default())
                .await
                .unwrap_err(),
            client
                .get_own_state_v3(GetOwnStateV3Request::default())
                .await
                .unwrap_err(),
            client
                .get_manifest_v3(GetManifestV3Request::default())
                .await
                .unwrap_err(),
            client
                .claim_bundle_v3(ClaimBundleV3Request::default())
                .await
                .unwrap_err(),
            client
                .get_server_info_v3(GetServerInfoV3Request {})
                .await
                .unwrap_err(),
        ];
        for err in must_reject {
            assert_eq!(err.kind(), ErrorKind::InvalidResponse);
            assert!(!err.is_server_refusal());
            assert!(!err.is_connect_error());
        }

        // Legitimate empty responses succeed.
        assert!(client.put_chunk(PutChunkRequest::default()).await.is_ok());
        assert!(
            !client
                .get_chunk(GetChunkRequest::default())
                .await
                .unwrap()
                .uploaded
        );
        assert!(
            !client
                .delete_attachment(DeleteAttachmentRequest {
                    id: Bytes::new(),
                    token: Bytes::new(),
                    only_if_incomplete: true,
                })
                .await
                .unwrap()
                .deleted
        );
        assert!(
            client
                .fetch_signed_v3(FetchSignedV3Request::default())
                .await
                .unwrap()
                .messages
                .is_empty()
        );
        assert!(
            client
                .list_initial_messages_v3(ListInitialMessagesV3Request::default())
                .await
                .unwrap()
                .messages
                .is_empty()
        );
        assert_eq!(
            client
                .ack_initial_messages_v3(AckInitialMessagesV3Request::default())
                .await
                .unwrap()
                .deleted,
            0
        );
        assert_eq!(
            client
                .ack_messages_v3(AckMessagesV3Request::default())
                .await
                .unwrap()
                .deleted,
            0
        );
        assert!(
            client
                .register_write_token_v3(RegisterWriteTokenV3Request::default())
                .await
                .is_ok()
        );
        assert_eq!(
            client
                .revoke_write_token_v3(RevokeWriteTokenV3Request::default())
                .await
                .unwrap()
                .revoked,
            0
        );
    }

    #[tokio::test]
    async fn contradictory_connect_error_details_are_ambiguous_and_response_debug_redacts_body() {
        // HTTP 503 with `code: "unavailable"` + CertExpired detail ("CAE") is contradictory:
        // must be treated as ambiguous `InvalidResponse`, never as a definitive CertExpired refusal.
        let contradictory = br#"{"code":"unavailable","details":[{"type":"handshake.v3.ErrorDetail","value":"CAE"}]}"#;
        let err = ConnectClient::new(Answering(503, contradictory))
            .push_v3(PushV3Request::default())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidResponse);
        assert!(!err.is_server_refusal());
        assert!(!err.needs_cert_renewal());

        // Multiple conflicting details (CertExpired + StaleCertSeq) are ambiguous.
        let cert_expired_b64 = b64::encode_standard(
            &ErrorDetail {
                reason: ErrorReason::CertExpired.into(),
            }
            .encode_to_vec(),
        );
        let stale_seq_b64 = b64::encode_standard(
            &ErrorDetail {
                reason: ErrorReason::StaleCertSeq.into(),
            }
            .encode_to_vec(),
        );
        let unspecified_b64 = b64::encode_standard(
            &ErrorDetail {
                reason: ErrorReason::Unspecified.into(),
            }
            .encode_to_vec(),
        );

        let conflicting: &'static [u8] = Box::leak(
            format!(
                r#"{{"code":"unauthenticated","details":[{{"type":"handshake.v3.ErrorDetail","value":"{cert_expired_b64}"}},{{"type":"handshake.v3.ErrorDetail","value":"{stale_seq_b64}"}}]}}"#
            )
            .into_bytes()
            .into_boxed_slice(),
        );
        let err = ConnectClient::new(Answering(401, conflicting))
            .fetch_signed_v3(FetchSignedV3Request::default())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidResponse);
        assert!(!err.is_server_refusal());

        // `Unspecified` detail followed by `CertExpired` on matching `unauthenticated` code resolves cleanly.
        let with_unspec: &'static [u8] = Box::leak(
            format!(
                r#"{{"code":"unauthenticated","details":[{{"type":"handshake.v3.ErrorDetail","value":"{unspecified_b64}"}},{{"type":"handshake.v3.ErrorDetail","value":"{cert_expired_b64}"}}]}}"#
            )
            .into_bytes()
            .into_boxed_slice(),
        );
        let err = ConnectClient::new(Answering(401, with_unspec))
            .fetch_signed_v3(FetchSignedV3Request::default())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::CertExpired);
        assert!(err.is_server_refusal());

        // `Response::Debug` redacts raw body bytes (including secret upload tokens).
        let resp = Response {
            status: 200,
            content_type: CONTENT_TYPE,
            body: b"SECRET_UPLOAD_TOKEN_BYTES".to_vec(),
        };
        let dbg = format!("{resp:?}");
        assert!(dbg.contains("body_len: 25"), "{dbg}");
        assert!(!dbg.contains("SECRET_UPLOAD_TOKEN"), "{dbg}");

        // HTTP 503 with `code: "aborted"` (contradictory status/code) MUST NOT produce
        // `WriteTokenRejected` (`is_server_refusal() == true`) — must be ambiguous InvalidResponse.
        let err = ConnectClient::new(Answering(503, br#"{"code":"aborted","message":"oops"}"#))
            .push_v3(PushV3Request::default())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidResponse);
        assert!(!err.is_server_refusal());

        // Intentional HTTP 415 with `code: "invalid_argument"` remains valid.
        let err = ConnectClient::new(Answering(
            415,
            br#"{"code":"invalid_argument","message":"unsupported content type"}"#,
        ))
        .push_v3(PushV3Request::default())
        .await
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Malformed);
        assert!(err.is_server_refusal());
    }

    #[tokio::test]
    async fn connect_client_validates_request_correlation_and_detaches_start_upload_id() {
        use crate::handshake_v3::{CapabilityManifestV3, ListedInitialV3, MutationReceipt};
        use crate::mailbox_v3::{EnvelopeV3, WRITE_TOKEN_HASH_LENGTH};

        struct AnsweringVec(u16, Vec<u8>);
        impl LocalPost for AnsweringVec {
            async fn post(&self, _: &str, _: Vec<u8>) -> Result<(u16, Vec<u8>)> {
                Ok((self.0, self.1.clone()))
            }
        }

        // 1. `start_upload` detaches `resp.id` so retaining `resp.id` does not share memory with
        //    `resp.upload_token`.
        let wire_start = StartUploadResponse {
            id: Bytes::from_static(&[0x11; ID_LENGTH]),
            upload_token: Bytes::from_static(&[0x22; TOKEN_LENGTH]),
            expires: 1_700_000_000_000,
        }
        .encode_to_vec();
        let started = ConnectClient::new(AnsweringVec(200, wire_start))
            .start_upload(StartUploadRequest {
                chunks: 1,
                delete_hash: Bytes::from_static(&[0x33; 32]),
            })
            .await
            .unwrap();
        let retained_id = started.id.clone();
        // `upload_token` is owned by `ZeroizingBuffer` while `id` was copied into its own buffer.
        assert_ne!(
            started.id.as_ptr() as usize / 64,
            started.upload_token.as_ptr() as usize / 64
        );
        drop(started);
        assert_eq!(retained_id.as_ref(), &[0x11; ID_LENGTH]);

        // 2. Wrong `operation_id` on `publish_v3` receipt is rejected as ambiguous InvalidResponse.
        let bad_receipt = MutationReceipt {
            notify_key_gen: 1,
            cert_seq: 1,
            cert_digest: Bytes::from_static(&[0xAA; pq_identity::CERT_DIGEST_LENGTH]),
            manifest_seq: 1,
            manifest_digest: Bytes::from_static(&[0xBB; MANIFEST_DIGEST_LENGTH]),
            max_batch_id: 0,
            revoked_before_seq: 0,
            operation_id: Bytes::from_static(&[0x99; 16]),
            effect_digest: Bytes::from_static(&[0xCC; 64]),
            batch: None,
            remaining_opks: 0,
            live_batches: 0,
        }
        .encode_to_vec();
        let mut pub_req = PublishV3Request::default();
        pub_req.cert_seq = 1;
        pub_req.operation_id = Bytes::from_static(&[0x11; 16]);
        let err = ConnectClient::new(AnsweringVec(200, bad_receipt))
            .publish_v3(pub_req)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidResponse);
        assert!(!err.is_server_refusal());

        // 3. `get_manifest_v3` omitting uncached active cert is rejected.
        let uncached_no_cert = GetManifestV3Response {
            manifest: Some(CapabilityManifestV3 {
                cert_seq: 2,
                ..Default::default()
            }),
            cert_seq: 2,
            revoked_before_seq: 0,
            cert: None,
            requested_cert: None,
        }
        .encode_to_vec();
        let err = ConnectClient::new(AnsweringVec(200, uncached_no_cert))
            .get_manifest_v3(GetManifestV3Request {
                known_cert_seq: 1,
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidResponse);

        // 4. `fetch_signed_v3` rejects non-ascending sequences and over-limit pages.
        let make_env = |seq: u64| EnvelopeV3 {
            sequence: seq,
            enqueued_at: 1_700_000_000_000,
            token_hash: Bytes::from_static(&[0xAA; WRITE_TOKEN_HASH_LENGTH]),
            message: Some(party::EncryptedMessage {
                header: Bytes::from_static(b"h"),
                content: Bytes::from_static(b"c"),
            }),
            initial_message: None,
        };
        let descending = FetchSignedV3Response {
            messages: vec![make_env(5), make_env(5)],
            has_more: false,
        }
        .encode_to_vec();
        assert_eq!(
            ConnectClient::new(AnsweringVec(200, descending))
                .fetch_signed_v3(FetchSignedV3Request {
                    after_sequence: 1,
                    limit: 10,
                    ..Default::default()
                })
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidResponse
        );
        let over_limit = FetchSignedV3Response {
            messages: vec![make_env(2), make_env(3)],
            has_more: false,
        }
        .encode_to_vec();
        assert_eq!(
            ConnectClient::new(AnsweringVec(200, over_limit))
                .fetch_signed_v3(FetchSignedV3Request {
                    after_sequence: 1,
                    limit: 1,
                    ..Default::default()
                })
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidResponse
        );

        // 4b. `fetch_signed_v3` enforces default 1 MiB ceiling when `max_bytes == 0`, exact
        //     budget boundary, and per-envelope header/inline/carried-initial limits.
        let valid_page = FetchSignedV3Response {
            messages: vec![make_env(2)],
            has_more: false,
        };
        let exact_len = valid_page.encoded_len() as u32;
        assert!(
            ConnectClient::new(AnsweringVec(200, valid_page.encode_to_vec()))
                .fetch_signed_v3(FetchSignedV3Request {
                    after_sequence: 1,
                    limit: 10,
                    max_bytes: exact_len,
                    ..Default::default()
                })
                .await
                .is_ok()
        );
        assert_eq!(
            ConnectClient::new(AnsweringVec(200, valid_page.encode_to_vec()))
                .fetch_signed_v3(FetchSignedV3Request {
                    after_sequence: 1,
                    limit: 10,
                    max_bytes: exact_len - 1,
                    ..Default::default()
                })
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidResponse
        );
        // Oversized header (> 8 KiB), oversized inline (> 64 KiB), and oversized carried initial (> 24 KiB).
        let mut bad_hdr_env = make_env(2);
        bad_hdr_env.message.as_mut().unwrap().header =
            Bytes::from(vec![0x11; limits::MAX_HEADER_SIZE + 1]);
        assert_eq!(
            ConnectClient::new(AnsweringVec(
                200,
                FetchSignedV3Response {
                    messages: vec![bad_hdr_env],
                    has_more: false,
                }
                .encode_to_vec()
            ))
            .fetch_signed_v3(FetchSignedV3Request {
                after_sequence: 1,
                ..Default::default()
            })
            .await
            .unwrap_err()
            .kind(),
            ErrorKind::InvalidResponse
        );
        let mut bad_inline_env = make_env(2);
        bad_inline_env.message.as_mut().unwrap().content =
            Bytes::from(vec![0x22; limits::MAX_INLINE_MESSAGE_SIZE]);
        assert_eq!(
            ConnectClient::new(AnsweringVec(
                200,
                FetchSignedV3Response {
                    messages: vec![bad_inline_env],
                    has_more: false,
                }
                .encode_to_vec()
            ))
            .fetch_signed_v3(FetchSignedV3Request {
                after_sequence: 1,
                ..Default::default()
            })
            .await
            .unwrap_err()
            .kind(),
            ErrorKind::InvalidResponse
        );
        let mut bad_carried_env = make_env(2);
        bad_carried_env.initial_message = Some(crate::handshake_v3::InitialBodyV3 {
            first_message: Some(party::EncryptedMessage {
                header: Bytes::from_static(b"h"),
                content: Bytes::from(vec![0x33; limits::MAX_INITIAL_MESSAGE_SIZE + 1]),
            }),
            ..Default::default()
        });
        assert_eq!(
            ConnectClient::new(AnsweringVec(
                200,
                FetchSignedV3Response {
                    messages: vec![bad_carried_env],
                    has_more: false,
                }
                .encode_to_vec()
            ))
            .fetch_signed_v3(FetchSignedV3Request {
                after_sequence: 1,
                ..Default::default()
            })
            .await
            .unwrap_err()
            .kind(),
            ErrorKind::InvalidResponse
        );
        // `max_bytes == 0` still enforces the 1 MiB `MAX_FETCH_BYTES` ceiling.
        let mut big_msgs = Vec::new();
        for seq in 2..=20u64 {
            let mut env = make_env(seq);
            env.message.as_mut().unwrap().content =
                Bytes::from(vec![0x44; limits::MAX_INLINE_MESSAGE_SIZE - 1]);
            big_msgs.push(env);
        }
        let over_mib = FetchSignedV3Response {
            messages: big_msgs,
            has_more: false,
        };
        assert!(over_mib.encoded_len() > limits::MAX_FETCH_BYTES);
        assert_eq!(
            ConnectClient::new(AnsweringVec(200, over_mib.encode_to_vec()))
                .fetch_signed_v3(FetchSignedV3Request {
                    after_sequence: 1,
                    max_bytes: 0,
                    ..Default::default()
                })
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidResponse
        );
        // Raw wire response inflated with unknown trailing fields exceeding `max_bytes` MUST be
        // rejected before decoding even though re-encoded `resp.encoded_len() <= max_bytes`.
        let mut padded_wire = valid_page.encode_to_vec();
        prost::encoding::bytes::encode(999, &vec![0xEF; 16], &mut padded_wire);
        assert!(padded_wire.len() > exact_len as usize);
        assert_eq!(
            ConnectClient::new(AnsweringVec(200, padded_wire))
                .fetch_signed_v3(FetchSignedV3Request {
                    after_sequence: 1,
                    limit: 10,
                    max_bytes: exact_len,
                    ..Default::default()
                })
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidResponse
        );
        // Piggybacked `ack_up_to_sequence` raises the effective sequence lower bound above
        // `after_sequence`: a response containing sequence <= ack_up_to_sequence MUST be rejected.
        let acked_seq_page = FetchSignedV3Response {
            messages: vec![make_env(6)],
            has_more: false,
        }
        .encode_to_vec();
        assert_eq!(
            ConnectClient::new(AnsweringVec(200, acked_seq_page))
                .fetch_signed_v3(FetchSignedV3Request {
                    after_sequence: 5,
                    ack_up_to_sequence: 7,
                    limit: 10,
                    ..Default::default()
                })
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidResponse
        );
        // Structurally malformed carried initial (`InitialBodyV3::default()`) MUST be rejected.
        let mut malformed_carried_env = make_env(2);
        malformed_carried_env.initial_message = Some(crate::handshake_v3::InitialBodyV3::default());
        assert_eq!(
            ConnectClient::new(AnsweringVec(
                200,
                FetchSignedV3Response {
                    messages: vec![malformed_carried_env],
                    has_more: false,
                }
                .encode_to_vec()
            ))
            .fetch_signed_v3(FetchSignedV3Request {
                after_sequence: 1,
                ..Default::default()
            })
            .await
            .unwrap_err()
            .kind(),
            ErrorKind::InvalidResponse
        );

        // 5. `list_initial_messages_v3` rejects contradictory `required_bytes` <= requested budget
        //    and non-zero `required_bytes` on a non-blocked page.
        let bad_req_bytes = ListInitialMessagesV3Response {
            messages: Vec::new(),
            has_more: true,
            required_bytes: 50,
        }
        .encode_to_vec();
        assert_eq!(
            ConnectClient::new(AnsweringVec(200, bad_req_bytes))
                .list_initial_messages_v3(ListInitialMessagesV3Request {
                    max_bytes: 100,
                    ..Default::default()
                })
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidResponse
        );
        let non_blocked_req_bytes = ListInitialMessagesV3Response {
            messages: vec![ListedInitialV3 {
                id: 1,
                enqueued_at: 1_700_000_000_000,
                body: Some(crate::handshake_v3::InitialBodyV3 {
                    first_message: Some(party::EncryptedMessage {
                        header: Bytes::from_static(b"h"),
                        content: Bytes::from_static(b"c"),
                    }),
                    ..Default::default()
                }),
            }],
            has_more: false,
            required_bytes: 99,
        }
        .encode_to_vec();
        assert_eq!(
            ConnectClient::new(AnsweringVec(200, non_blocked_req_bytes))
                .list_initial_messages_v3(ListInitialMessagesV3Request::default())
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidResponse
        );
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn handle_attachments_enforces_route_max_body_before_decode() {
        use storage::MemoryStore;

        use crate::attachment::AttachmentServer;

        let server = AttachmentServer::new(MemoryStore::default());
        for procedure in AttachmentProcedure::ALL {
            let response = handle_attachments(
                &server,
                procedure,
                Some(CONTENT_TYPE),
                Bytes::from(vec![0; procedure.max_body() + 1]),
            )
            .await;
            assert_eq!(response.status, 429, "{procedure:?}");
        }
    }

    #[tokio::test]
    async fn connect_client_validates_content_type_retry_after_and_error_hook() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        struct MetaTransport {
            response: PostResponse,
            hook_calls: Arc<AtomicUsize>,
            last_tag: Arc<std::sync::atomic::AtomicU64>,
        }

        impl LocalPost for MetaTransport {
            async fn post(&self, _path: &str, _body: Vec<u8>) -> Result<(u16, Vec<u8>)> {
                Ok((self.response.status, self.response.body.clone()))
            }

            async fn post_with_meta(&self, _path: &str, _body: Vec<u8>) -> Result<PostResponse> {
                Ok(self.response.clone())
            }

            fn on_connect_error(&self, error: &Error, transport_tag: u64) {
                assert!(error.is_connect_error());
                self.hook_calls.fetch_add(1, Ordering::SeqCst);
                self.last_tag.store(transport_tag, Ordering::SeqCst);
            }
        }

        // 1. Empty HTTP 200 with wrong or missing Content-Type MUST NOT succeed PutChunkResponse.
        for bad_ct in [
            None,
            Some("text/html; charset=utf-8".to_string()),
            Some("application/json".to_string()),
            Some("text/plain".to_string()),
        ] {
            let calls = Arc::new(AtomicUsize::new(0));
            let transport = MetaTransport {
                response: PostResponse {
                    status: 200,
                    body: Vec::new(),
                    content_type: ObservedHeader::Observed(bad_ct.clone()),
                    retry_after_ms: None,
                    transport_tag: 1,
                },
                hook_calls: calls.clone(),
                last_tag: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            };
            let err = ConnectClient::new(transport)
                .put_chunk(PutChunkRequest::default())
                .await
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidResponse, "ct={bad_ct:?}");
            assert!(
                !err.is_server_refusal(),
                "must remain ambiguous: {bad_ct:?}"
            );
            assert_eq!(calls.load(Ordering::SeqCst), 0);
        }

        // 2. Empty HTTP 200 with `application/proto` (including parameters/case) succeeds.
        for good_ct in ["application/proto", "Application/Proto; charset=binary"] {
            let transport = MetaTransport {
                response: PostResponse {
                    status: 200,
                    body: Vec::new(),
                    content_type: ObservedHeader::Observed(Some(good_ct.to_string())),
                    retry_after_ms: None,
                    transport_tag: 2,
                },
                hook_calls: Arc::new(AtomicUsize::new(0)),
                last_tag: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            };
            ConnectClient::new(transport)
                .put_chunk(PutChunkRequest::default())
                .await
                .expect("valid application/proto response");
        }

        // 3. HTTP 403 with `{"code":"permission_denied","details":null}` fails CallError decode
        //    and MUST NOT produce SignInRequired or fire `on_connect_error`.
        let calls = Arc::new(AtomicUsize::new(0));
        let transport = MetaTransport {
            response: PostResponse {
                status: 403,
                body: br#"{"code":"permission_denied","details":null}"#.to_vec(),
                content_type: ObservedHeader::Observed(Some("application/json".to_string())),
                retry_after_ms: Some(15_000),
                transport_tag: 7,
            },
            hook_calls: calls.clone(),
            last_tag: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        };
        let err = ConnectClient::new(transport)
            .put_chunk(PutChunkRequest::default())
            .await
            .unwrap_err();
        assert_ne!(err.kind(), ErrorKind::SignInRequired);
        assert!(!err.is_connect_error());
        assert_eq!(err.retry_after_ms(), Some(15_000));
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // 4. HTTP 403 with non-JSON media type (e.g. proxy text/plain) ignores body JSON and does
        //    not produce SignInRequired or fire `on_connect_error`.
        let calls = Arc::new(AtomicUsize::new(0));
        let transport = MetaTransport {
            response: PostResponse {
                status: 403,
                body: br#"{"code":"permission_denied","message":"sign in"}"#.to_vec(),
                content_type: ObservedHeader::Observed(Some("text/plain".to_string())),
                retry_after_ms: None,
                transport_tag: 8,
            },
            hook_calls: calls.clone(),
            last_tag: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        };
        let err = ConnectClient::new(transport)
            .put_chunk(PutChunkRequest::default())
            .await
            .unwrap_err();
        assert_ne!(err.kind(), ErrorKind::SignInRequired);
        assert!(!err.is_connect_error());
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // 5. Valid Connect 403 `permission_denied` JSON with `application/json` produces
        //    `SignInRequired`, fires `on_connect_error` with `transport_tag`, and preserves Retry-After.
        let calls = Arc::new(AtomicUsize::new(0));
        let last_tag = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let transport = MetaTransport {
            response: PostResponse {
                status: 403,
                body: br#"{"code":"permission_denied","message":"sign in"}"#.to_vec(),
                content_type: ObservedHeader::Observed(Some(
                    "application/json; charset=utf-8".to_string(),
                )),
                retry_after_ms: Some(60_000),
                transport_tag: 42,
            },
            hook_calls: calls.clone(),
            last_tag: last_tag.clone(),
        };
        let err = ConnectClient::new(transport)
            .put_chunk(PutChunkRequest::default())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::SignInRequired);
        assert!(err.is_connect_error());
        assert_eq!(err.retry_after_ms(), Some(60_000));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(last_tag.load(Ordering::SeqCst), 42);

        // 6. Connect 401 `unauthenticated` stays `InvalidSignature`, distinct from `SignInRequired`.
        let transport = MetaTransport {
            response: PostResponse {
                status: 401,
                body: br#"{"code":"unauthenticated","message":"bad sig"}"#.to_vec(),
                content_type: ObservedHeader::Observed(Some("application/json".to_string())),
                retry_after_ms: None,
                transport_tag: 99,
            },
            hook_calls: Arc::new(AtomicUsize::new(0)),
            last_tag: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        };
        let err = ConnectClient::new(transport)
            .put_chunk(PutChunkRequest::default())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidSignature);
        assert!(err.is_connect_error());

        // 7. Combined or malformed Content-Type headers are rejected strictly, while valid quoted
        //    RFC 9110 parameters are accepted.
        for bad_ct in [
            "application/proto; charset=binary, text/html",
            "application/proto, text/html",
            "application/proto; foo=bar baz",
            "application/proto; foo=\"unclosed",
            "application/proto; =missing",
        ] {
            assert!(!is_proto_content_type(bad_ct), "should reject {bad_ct:?}");
        }
        assert!(!is_json_content_type(
            "application/json; charset=utf-8, text/html"
        ));
        assert!(is_proto_content_type(
            "application/proto; charset=\"binary\"; note=\"a, b\""
        ));
        assert!(is_json_content_type("application/json; charset=\"utf-8\""));

        // 8. `PostResponse` Debug redacts raw response body bytes.
        let secret_resp = PostResponse {
            status: 200,
            body: b"SECRET_UPLOAD_TOKEN_12345".to_vec(),
            content_type: ObservedHeader::Observed(Some("application/proto".into())),
            retry_after_ms: Some(1_000),
            transport_tag: 7,
        };
        let debug_str = format!("{secret_resp:?}");
        assert!(debug_str.contains("body_len: 25"));
        assert!(!debug_str.contains("SECRET_UPLOAD_TOKEN_12345"));
        assert!(!debug_str.contains("83, 69, 67"));

        // 9. `ListInitialMessagesV3` enforces raw wire-body budget BEFORE protobuf decoding
        //    (catching repeated default fields and unknown fields that shrink on re-encode).
        for oversized_raw in [
            // Four explicit `has_more = false` (8 bytes > 6-byte budget; decoded `encoded_len() == 0`).
            vec![0x10, 0x00, 0x10, 0x00, 0x10, 0x00, 0x10, 0x00],
            // Unknown field 99 carrying 5 bytes (7 bytes > 6-byte budget).
            vec![0x9a, 0x06, 0x05, 0xaa, 0xbb, 0xcc, 0xdd, 0xee],
        ] {
            let transport = MetaTransport {
                response: PostResponse {
                    status: 200,
                    body: oversized_raw,
                    content_type: ObservedHeader::Observed(Some("application/proto".into())),
                    retry_after_ms: None,
                    transport_tag: 1,
                },
                hook_calls: Arc::new(AtomicUsize::new(0)),
                last_tag: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            };
            let err = ConnectClient::new(transport)
                .list_initial_messages_v3(ListInitialMessagesV3Request {
                    max_bytes: 6,
                    ..Default::default()
                })
                .await
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidResponse);
        }

        // Exact 6-byte wire response at the 6-byte budget succeeds.
        let ok_transport = MetaTransport {
            response: PostResponse {
                status: 200,
                body: vec![0x10, 0x00, 0x10, 0x00, 0x10, 0x00],
                content_type: ObservedHeader::Observed(Some("application/proto".into())),
                retry_after_ms: None,
                transport_tag: 1,
            },
            hook_calls: Arc::new(AtomicUsize::new(0)),
            last_tag: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        };
        let resp = ConnectClient::new(ok_transport)
            .list_initial_messages_v3(ListInitialMessagesV3Request {
                max_bytes: 6,
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(resp.messages.is_empty());
        assert!(!resp.has_more);
    }
}
