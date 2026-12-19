//! The E2EE chat server as a Cloudflare Worker: Pure-PQC v3 (`handshake.v3`, `mailbox.v3`,
//! `notify.v3`) and `attachment.v1` services over the Connect protocol, backed by `IdentityV3` /
//! `AttachmentV2` Durable Objects and R2 (attachments only), plus `HMAC-SHA512`-authenticated
//! hibernating WebSockets.
//!
//! Trust boundary (§6.1–§6.2):
//! - This Front Worker stays sub-millisecond: cookie auth, Origin/CSRF checks, rate limiting,
//!   single-source `protocol` per-route `max_body` caps, cheap `AccountId` extraction, and routing
//!   to the target `IdentityV3` Durable Object.
//! - ALL `SLH-DSA-SHA2-256f`, `ML-DSA-87`, and `HMAC-SHA512` cryptographic verification runs
//!   inside `IdentityV3` DO (Workers Paid plan 30 s DO CPU budget).

#[cfg(all(feature = "conformance", not(debug_assertions)))]
compile_error!("e2ee_chat_worker feature `conformance` must never be enabled in release builds");

mod auth;
#[cfg(feature = "conformance")]
mod conformance_pqc;
mod ice;
mod objects;
mod store;

use protocol::NormalizedAudience;
use std::{cell::Cell, fmt, time::Duration};

use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
#[cfg(test)]
use futures_util::{Stream, StreamExt};
use pq_identity::{AccountId, MAX_SAFE_INTEGER};
use prost::Message as _;
use protocol::{
    ErrorKind, MAX_AUDIENCE_LENGTH, PROTOCOL_VERSION,
    attachment::{AttachmentLimits, AttachmentServer},
    connect::{self, AttachmentProcedure, PROTOCOL_VERSION_HEADER, ProcedureV3},
    handshake_v3::{GetServerInfoV3Request, GetServerInfoV3Response},
    limits::{NOTIFICATIONS_MAX_DECODED_BYTES, NOTIFICATIONS_MAX_HEADER_BYTES},
    mailbox_v3::MailboxV3Limits,
    notify_v3::{
        SUBSCRIBE_MAC_LENGTH, SUBSCRIBE_NONCE_LENGTH, SUBSCRIBE_PROTOCOL_PREFIX, SubscribeRequest,
    },
};
use wasm_bindgen::{JsCast, JsValue};
use worker::{
    Context, Cors, Date, Env, Headers, Method, Request, RequestInit, Response, Result,
    console_error, event, js_sys, wasm_bindgen_futures::JsFuture, web_sys,
};

pub use crate::objects::{AttachmentV2, IdentityV3};
use crate::objects::{ConnectV3Method, RpcError, rpc};
use crate::store::Store;
pub(crate) use crate::store::{decode_hex_fixed, hex};

/// Where a client opens the WebSocket of its notifications.
const NOTIFICATIONS_PATH: &str = "/notifications";
/// The binding of the R2 bucket (attachment chunks only).
pub(crate) const BUCKET: &str = "BUCKET";
/// Rate-limiter binding gating `GET /notifications` (`30 / 60s`).
const WS_RATE_LIMITER: &str = "WS_RATE_LIMITER";
/// Rate-limiter binding gating `ClaimBundleV3` and `SendInitialV3` (`30 / 60s`).
const HANDSHAKE_RATE_LIMITER: &str = "HANDSHAKE_RATE_LIMITER";
/// Rate-limiter binding gating `StartUpload` (`30 / 60s`).
const UPLOAD_RATE_LIMITER: &str = "UPLOAD_RATE_LIMITER";
/// Maximum concurrent large-body operations (`PutChunk`, `GetChunk`, `FetchSignedV3`,
/// `ListInitialMessagesV3`) per isolate.
const MAX_CONCURRENT_LARGE_OPS: usize = 4;

thread_local! {
    static IN_FLIGHT_LARGE_OPS: Cell<usize> = const { Cell::new(0) };
}

/// RAII concurrency guard limiting concurrent large-body RPCs (`PutChunk`, `GetChunk`,
/// `FetchSignedV3`, `ListInitialMessagesV3`) to [`MAX_CONCURRENT_LARGE_OPS`] per isolate,
/// acquired BEFORE reading the request body.
struct LargeBodyPermit;

impl LargeBodyPermit {
    fn try_acquire() -> Option<Self> {
        IN_FLIGHT_LARGE_OPS.with(|count| {
            let current = count.get();
            if current >= MAX_CONCURRENT_LARGE_OPS {
                None
            } else {
                count.set(current + 1);
                Some(Self)
            }
        })
    }
}

impl Drop for LargeBodyPermit {
    fn drop(&mut self) {
        IN_FLIGHT_LARGE_OPS.with(|count| {
            count.set(count.get().saturating_sub(1));
        });
    }
}

/// Unified Connect RPC procedure abstraction shared by [`ProcedureV3`] and [`AttachmentProcedure`].
trait Procedure: Copy {
    fn max_body(self) -> usize;
    fn requires_sign_in(self) -> bool;
    fn uses_large_body_permit(self) -> bool {
        false
    }
    fn rate_limit(self) -> Option<(&'static str, &'static str)> {
        None
    }
    async fn dispatch(
        self,
        env: &Env,
        request: &Request,
        content_type: Option<&str>,
        body: protocol::Zeroizing<Vec<u8>>,
    ) -> Result<connect::Response>;
}

impl Procedure for AttachmentProcedure {
    /// Single source of truth for per-route `max_body` caps from `protocol::limits`.
    fn max_body(self) -> usize {
        AttachmentProcedure::max_body(self)
    }

    fn requires_sign_in(self) -> bool {
        matches!(
            self,
            AttachmentProcedure::StartUpload | AttachmentProcedure::PutChunk
        )
    }

    fn uses_large_body_permit(self) -> bool {
        matches!(
            self,
            AttachmentProcedure::PutChunk | AttachmentProcedure::GetChunk
        )
    }

    fn rate_limit(self) -> Option<(&'static str, &'static str)> {
        match self {
            AttachmentProcedure::StartUpload => Some((UPLOAD_RATE_LIMITER, "upload")),
            _ => None,
        }
    }

    async fn dispatch(
        self,
        env: &Env,
        _request: &Request,
        content_type: Option<&str>,
        mut body: protocol::Zeroizing<Vec<u8>>,
    ) -> Result<connect::Response> {
        let limits = MailboxV3Limits::default();
        let store = Store::new(env, limits.max_fetch_bytes)?;
        let retention = period(
            env,
            "FILE_RETENTION_DAYS",
            objects::DEFAULT_FILE_RETENTION_DAYS,
        );
        let attachments = AttachmentServer::builder(store)
            .limits(AttachmentLimits {
                retention: Some(retention),
                ..AttachmentLimits::default()
            })
            .build()
            .map_err(|_| worker::Error::RustError("invalid attachment server limits".into()))?;
        let bytes = protocol::zeroizing_bytes(std::mem::take(&mut *body));
        Ok(connect::handle_attachments(&attachments, self, content_type, bytes).await)
    }
}

/// Minimal protobuf parser extracting field tag 1 (`bytes`) without decoding large nested fields.
#[derive(prost::Message)]
struct RouteTag1Account {
    #[prost(bytes = "vec", tag = "1")]
    account_id: Vec<u8>,
}

/// Minimal protobuf parser extracting field tag 2 (`bytes`) without decoding large nested fields.
#[derive(prost::Message)]
struct RouteTag2Account {
    #[prost(bytes = "vec", tag = "2")]
    account_id: Vec<u8>,
}

/// Cheaply extracts the target 32-byte `AccountId` for routing a DO-bound [`ProcedureV3`] request
/// without performing any cryptographic work or allocating full certificate/batch structures at
/// the Front Worker edge.
fn extract_route_account_id(method: ConnectV3Method, body: &[u8]) -> Option<AccountId> {
    let raw = match method {
        ConnectV3Method::GetManifestV3
        | ConnectV3Method::ClaimBundleV3
        | ConnectV3Method::SendInitialV3
        | ConnectV3Method::PushV3 => RouteTag1Account::decode(body).ok()?.account_id,
        ConnectV3Method::GetOwnStateV3
        | ConnectV3Method::ListInitialMessagesV3
        | ConnectV3Method::AckInitialMessagesV3
        | ConnectV3Method::PublishV3
        | ConnectV3Method::RefillPrekeysV3
        | ConnectV3Method::FetchSignedV3
        | ConnectV3Method::AckMessagesV3
        | ConnectV3Method::RegisterWriteTokenV3
        | ConnectV3Method::RevokeWriteTokenV3 => RouteTag2Account::decode(body).ok()?.account_id,
    };
    AccountId::from_slice(&raw).ok()
}

impl Procedure for ProcedureV3 {
    /// Single source of truth for per-route `max_body` caps from `protocol::limits` (§6.1).
    fn max_body(self) -> usize {
        ProcedureV3::max_body(self)
    }

    fn requires_sign_in(self) -> bool {
        matches!(
            self,
            ProcedureV3::PublishV3
                | ProcedureV3::RefillPrekeysV3
                | ProcedureV3::ClaimBundleV3
                | ProcedureV3::SendInitialV3
                | ProcedureV3::PushV3
        )
    }

    fn uses_large_body_permit(self) -> bool {
        matches!(
            self,
            ProcedureV3::FetchSignedV3 | ProcedureV3::ListInitialMessagesV3
        )
    }

    fn rate_limit(self) -> Option<(&'static str, &'static str)> {
        match self {
            ProcedureV3::ClaimBundleV3 => Some((HANDSHAKE_RATE_LIMITER, "claim")),
            ProcedureV3::SendInitialV3 => Some((HANDSHAKE_RATE_LIMITER, "init")),
            _ => None,
        }
    }

    async fn dispatch(
        self,
        env: &Env,
        request: &Request,
        _content_type: Option<&str>,
        mut body: protocol::Zeroizing<Vec<u8>>,
    ) -> Result<connect::Response> {
        let server_id = server_id(env, request)?;
        if self == ProcedureV3::GetServerInfoV3 {
            if GetServerInfoV3Request::decode(body.as_slice()).is_err() {
                return Ok(connect::error(
                    ErrorKind::Malformed,
                    "invalid protobuf request",
                ));
            }
            let reply = GetServerInfoV3Response {
                server_id: server_id.into_string(),
                protocol_version: PROTOCOL_VERSION,
                server_time: Date::now().as_millis(),
            };
            return Ok(connect::Response {
                status: 200,
                content_type: connect::CONTENT_TYPE,
                body: reply.encode_to_vec(),
            });
        }

        let method = ConnectV3Method::try_from(self)
            .expect("all ProcedureV3 variants except GetServerInfoV3 map to ConnectV3Method");
        let Some(account_id) = extract_route_account_id(method, body.as_slice()) else {
            return Ok(connect::error(ErrorKind::Malformed, "invalid account id"));
        };
        let stub = match objects::identity(env, account_id.as_bytes()) {
            Ok(stub) => stub,
            Err(err) => {
                console_error!("failed resolving IdentityV3 DO stub: {err}");
                return Ok(connect::error(
                    ErrorKind::Storage,
                    "service temporarily unavailable",
                ));
            }
        };
        let reply = match objects::call_rpc(
            &stub,
            rpc::ConnectV3 {
                method,
                server_id,
                account_id: account_id.to_bytes(),
                body: std::mem::take(&mut *body),
            },
        )
        .await
        {
            Ok(reply) => reply,
            Err(RpcError::Transport(err)) => {
                console_error!("IdentityV3 DO Connect RPC transport failed: {err}");
                return Ok(connect::error(
                    ErrorKind::Storage,
                    "service temporarily unavailable",
                ));
            }
            Err(RpcError::MalformedReply(msg)) => {
                console_error!("IdentityV3 DO Connect RPC returned corrupt reply: {msg}");
                return Ok(connect::error(ErrorKind::Storage, "internal storage error"));
            }
        };
        Ok(reply.into())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Route {
    V3(ProcedureV3),
    Attachment(AttachmentProcedure),
}

fn resolve_route(path: &str) -> Option<Route> {
    if let Some(procedure) = ProcedureV3::from_path(path) {
        Some(Route::V3(procedure))
    } else {
        AttachmentProcedure::from_path(path).map(Route::Attachment)
    }
}

#[cfg(any(test, feature = "conformance"))]
fn extract_conformance_token<'a>(
    authorization: Option<&'a str>,
    explicit_header: Option<&'a str>,
) -> Option<&'a str> {
    if let Some(token) = explicit_header.map(str::trim).filter(|t| !t.is_empty()) {
        return Some(token);
    }
    let auth = authorization?.trim();
    let (scheme, token) = auth.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        let token = token.trim();
        (!token.is_empty()).then_some(token)
    } else {
        None
    }
}

/// Strictly requires a matching `CONFORMANCE_TOKEN` secret (never bypassed by a sign-in cookie).
/// Fails closed if `CONFORMANCE_TOKEN` is unset/empty or does not match in constant time.
#[cfg(any(test, feature = "conformance"))]
fn conformance_authorized(expected_token: Option<&str>, presented_token: Option<&str>) -> bool {
    match (expected_token, presented_token) {
        (Some(expected), Some(presented)) => auth::constant_time_secret_eq(expected, presented),
        _ => false,
    }
}

#[cfg(feature = "conformance")]
fn request_conformance_authorized(request: &Request, env: &Env) -> Result<bool> {
    let expected_token = auth::secret(env, "CONFORMANCE_TOKEN");
    let auth_header = request
        .headers()
        .get("authorization")?
        .map(protocol::Zeroizing::new);
    let token_header = request
        .headers()
        .get("x-conformance-token")?
        .map(protocol::Zeroizing::new);
    let presented = extract_conformance_token(
        auth_header.as_deref().map(String::as_str),
        token_header.as_deref().map(String::as_str),
    );
    Ok(conformance_authorized(
        expected_token.as_deref().map(String::as_str),
        presented,
    ))
}

/// Answers the Connect calls; the web client's files are served before the Worker runs.
#[event(fetch)]
async fn fetch(request: Request, env: Env, _context: Context) -> Result<Response> {
    let path = request.path();

    #[cfg(feature = "conformance")]
    if request.method() == Method::Post && path == "/conformance" {
        if !request_conformance_authorized(&request, &env)? {
            return with_security_headers(Response::error("unauthorized", 403)?);
        }
        // A failure panics, which fails the request.
        let store = Store::new(&env, MailboxV3Limits::default().max_fetch_bytes)?;
        let now_ms = Date::now().as_millis();
        storage::testing::attachment_store(&store).await;
        storage::testing::handshake_store_v3_at(&store, now_ms).await;
        storage::testing::mailbox_store_v3_at(&store, now_ms).await;
        storage::testing::notify_store_v3_at(&store, now_ms).await;
        return with_security_headers(Response::ok("the v3 storage conformance suites passed")?);
    }
    #[cfg(feature = "conformance")]
    if request.method() == Method::Post && path == "/conformance/pqc" {
        if !request_conformance_authorized(&request, &env)? {
            return with_security_headers(Response::error("unauthorized", 403)?);
        }
        return with_security_headers(conformance_pqc::handle(request).await?);
    }

    if path == NOTIFICATIONS_PATH {
        return subscribe(request, &env).await;
    }
    if path == "/ice" {
        return with_metadata(ice::handle(request, &env).await?);
    }
    if path == "/auth" || path.starts_with("/auth/") {
        return with_metadata(auth::handle(request, &env).await?);
    }

    // Answer CORS preflights before procedure lookup so cross-origin clients cleanly decode
    // Connect errors.
    if request.method() == Method::Options {
        return with_cors(Response::empty()?);
    }

    let response = match resolve_route(&path) {
        Some(route) => match request.method() {
            Method::Post => match route {
                Route::V3(procedure) => call_connect(request, &env, procedure).await?,
                Route::Attachment(procedure) => call_connect(request, &env, procedure).await?,
            },
            _ => {
                let headers = Headers::new();
                headers.set("allow", "POST, OPTIONS")?;
                Response::error("method not allowed", 405)?.with_headers(headers)
            }
        },
        None => Response::error("not found", 404)?,
    };
    with_cors(response)
}

/// Validates optional Connect `Connect-Protocol-Version` (must be `"1"` when supplied) and
/// `Content-Encoding` (must be absent or `"identity"` before protobuf decoding).
fn check_connect_headers(
    protocol_version: Option<&str>,
    content_encoding: Option<&str>,
) -> Option<connect::Response> {
    if let Some(version) = protocol_version
        && version.trim() != "1"
    {
        return Some(connect::error(
            ErrorKind::Malformed,
            "unsupported Connect-Protocol-Version",
        ));
    }
    if let Some(encoding) = content_encoding
        && !encoding.trim().is_empty()
        && !encoding.trim().eq_ignore_ascii_case("identity")
    {
        return Some(connect::Response {
            status: 415,
            content_type: connect::ERROR_CONTENT_TYPE,
            body: serde_json::to_vec(&serde_json::json!({
                "code": "unimplemented",
                "message": "unsupported content encoding",
            }))
            .expect("JSON serializes"),
        });
    }
    None
}

async fn call_connect<P: Procedure>(
    mut request: Request,
    env: &Env,
    procedure: P,
) -> Result<Response> {
    // Lazily verify the session cookie ONLY for procedures that require sign-in or rate-limit
    // by cookie tag, avoiding `AUTH_KEY` extraction and SHA-256 hashing on public routes.
    let rate_limit = procedure.rate_limit();
    let tag_hash = if procedure.requires_sign_in() {
        if !auth::same_origin(&request, env)? {
            return respond(connect::error(
                ErrorKind::SignInRequired,
                "not from this server's page",
            ));
        }
        if rate_limit.is_some() {
            let Some((_, hash)) = auth::signed_in_with_tag(&request, env) else {
                return respond(connect::error(
                    ErrorKind::SignInRequired,
                    "sign in to this server to use it",
                ));
            };
            Some(hash)
        } else {
            if auth::signed_in(&request, env).is_none() {
                return respond(connect::error(
                    ErrorKind::SignInRequired,
                    "sign in to this server to use it",
                ));
            }
            None
        }
    } else if rate_limit.is_some() {
        auth::signed_in_with_tag(&request, env).map(|(_, hash)| hash)
    } else {
        None
    };

    let content_type = request.headers().get("content-type")?;
    if let Some(response) = connect::check_content_type(content_type.as_deref()) {
        return respond(response);
    }
    let protocol_version = request.headers().get(PROTOCOL_VERSION_HEADER)?;
    let content_encoding = request.headers().get("content-encoding")?;
    if let Some(response) =
        check_connect_headers(protocol_version.as_deref(), content_encoding.as_deref())
    {
        return respond(response);
    }
    // Enforce Connect RPC rate limiters BEFORE buffering the body or routing to DOs.
    // Returns Connect `Code::Unavailable` (HTTP 503 JSON + `Retry-After: 60`) — NEVER
    // `Code::ResourceExhausted` (`LimitExceeded`), which clients treat as permanent refusal.
    if let Some((binding, prefix)) = rate_limit {
        let ip_key = auth::client_ip_key(&request);
        if !auth::check_rate_limits(env, binding, prefix, &ip_key, tag_hash.as_ref()).await {
            let mut resp = respond(connect::error(
                ErrorKind::Storage,
                "rate limited; retry shortly",
            ))?;
            resp.headers_mut().set("retry-after", "60")?;
            return Ok(resp);
        }
    }
    // Acquire `LargeBodyPermit` BEFORE `read_body` so concurrent chunked uploads or large fetches
    // cannot OOM the isolate. Returns Connect `Code::Unavailable` (HTTP 503 JSON + `Retry-After: 1`).
    let _permit = if procedure.uses_large_body_permit() {
        match LargeBodyPermit::try_acquire() {
            Some(permit) => Some(permit),
            None => {
                let mut resp = respond(connect::error(
                    ErrorKind::Storage,
                    "server busy; retry shortly",
                ))?;
                resp.headers_mut().set("retry-after", "1")?;
                return Ok(resp);
            }
        }
    } else {
        None
    };

    let response = match read_body(&mut request, procedure.max_body()).await {
        Ok(body) => match procedure
            .dispatch(env, &request, content_type.as_deref(), body)
            .await
        {
            Ok(resp) => resp,
            Err(err) => {
                console_error!("Connect RPC dispatch failed: {err}");
                connect::error(ErrorKind::Storage, "service temporarily unavailable")
            }
        },
        Err(BodyReadError::TooLarge) => {
            connect::error(ErrorKind::LimitExceeded, "request too large")
        }
        Err(BodyReadError::InvalidContentLength) => {
            connect::error(ErrorKind::Malformed, "invalid content-length")
        }
        Err(BodyReadError::Incomplete) => {
            connect::error(ErrorKind::Malformed, "incomplete request body")
        }
        Err(BodyReadError::Transport(err)) => {
            console_error!("Connect RPC body read failed: {err}");
            connect::error(ErrorKind::Storage, "failed reading request body")
        }
    };
    respond(response)
}

/// Adds `Date`, security headers, and Connect CORS headers.
fn with_cors(response: Response) -> Result<Response> {
    with_metadata(response)?.with_cors(&cors_policy([Method::Post, Method::Options]))
}

/// Adds `Date`, security headers, and `/notifications` CORS headers.
fn with_notifications_cors(response: Response) -> Result<Response> {
    with_metadata(response)?.with_cors(&cors_policy([Method::Get, Method::Options]))
}

fn cors_policy(methods: impl IntoIterator<Item = Method>) -> Cors {
    Cors::new()
        .with_origins(["*"])
        .with_methods(methods)
        .with_allowed_headers(["content-type", PROTOCOL_VERSION_HEADER])
        .with_exposed_headers(["date", "retry-after"])
        .with_max_age(86400)
}

/// Adds defensive security headers to Worker-generated responses.
fn with_security_headers(mut response: Response) -> Result<Response> {
    let headers = response.headers_mut();
    headers.set("x-content-type-options", "nosniff")?;
    headers.set("cache-control", "no-store")?;
    headers.set("referrer-policy", "no-referrer")?;
    Ok(response)
}

/// Adds `Date` and defensive security response headers.
fn with_metadata(mut response: Response) -> Result<Response> {
    let now = worker::js_sys::Date::new_0().to_utc_string();
    response.headers_mut().set("date", &String::from(now))?;
    with_security_headers(response)
}

/// Copies sensitive bytes directly into a JS `Uint8Array` and wipes the Rust `Zeroizing<Vec<u8>>`
/// buffer immediately before returning the HTTP [`Response`].
///
/// Note: JavaScript runtime memory inside the returned `Response` is outside Rust's deterministic
/// zeroization reach.
pub(crate) fn zeroized_bytes_response(
    status: u16,
    content_type: &str,
    body: protocol::Zeroizing<Vec<u8>>,
) -> Result<Response> {
    let array = js_sys::Uint8Array::from(body.as_slice());
    drop(body);
    let init = web_sys::ResponseInit::new();
    init.set_status(status);
    let headers = Headers::new();
    headers.set("content-type", content_type)?;
    let raw = web_sys::Response::new_with_opt_buffer_source_and_init(
        Some(array.unchecked_ref::<js_sys::Object>()),
        &init,
    )
    .map_err(worker::Error::from)?;
    Ok(Response::from(raw).with_headers(headers))
}

/// The HTTP response of a Connect call's `response` (wiping Rust body memory after copying to JS
/// so sensitive payloads such as `StartUploadResponse::upload_token` do not linger on the heap).
fn respond(response: connect::Response) -> Result<Response> {
    let status = response.status;
    let mut http = zeroized_bytes_response(
        status,
        response.content_type,
        protocol::Zeroizing::new(response.body),
    )?;
    if status == 401 {
        http.headers_mut()
            .set("www-authenticate", "ConnectV3 realm=\"e2ee-chat\"")?;
    }
    Ok(http)
}

/// The configured relay audience, falling back to the request's origin.
pub(crate) fn server_id(env: &Env, request: &Request) -> Result<NormalizedAudience> {
    let configured = env.var("SERVER_ID").ok().map(|v| v.to_string());
    normalize_server_id(configured.as_deref(), &request.url()?)
}

fn normalize_server_id(
    configured: Option<&str>,
    request_url: &worker::Url,
) -> Result<NormalizedAudience> {
    if let Some(id) = configured.map(str::trim).filter(|id| !id.is_empty()) {
        return NormalizedAudience::parse(id)
            .map_err(|_| worker::Error::RustError("invalid SERVER_ID".into()));
    }
    if !matches!(request_url.scheme(), "http" | "https" | "ws" | "wss")
        || !request_url.username().is_empty()
        || request_url.password().is_some()
    {
        return Err(worker::Error::RustError(
            "invalid request URL audience".into(),
        ));
    }
    NormalizedAudience::parse(&request_url.origin().ascii_serialization())
        .map_err(|_| worker::Error::RustError("invalid request URL audience".into()))
}

/// Parsed v3 WebSocket subscription header: clean negotiated subprotocol token, decoded
/// [`SubscribeRequest`], and borrowed canonical unpadded base64url payload slice for forwarding
/// directly to `IdentityV3` without extra heap allocations.
///
/// [`fmt::Debug`] redacts credential material.
#[derive(PartialEq)]
struct ParsedWsSubprotocol<'a> {
    selected_protocol: &'static str,
    subscription: SubscribeRequest,
    canonical_b64: &'a str,
}

impl fmt::Debug for ParsedWsSubprotocol<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedWsSubprotocol")
            .field("selected_protocol", &self.selected_protocol)
            .field("canonical_b64_len", &self.canonical_b64.len())
            .finish_non_exhaustive()
    }
}

/// Parses the offered `Sec-WebSocket-Protocol` header for `notify.v3`:
/// `["e2ee-notify.v3" | "notify.v3", "notify.v3.<b64url_nopad>"]`.
///
/// - Total header length `<= NOTIFICATIONS_MAX_HEADER_BYTES` (2,560 bytes).
/// - Exactly 2 non-empty comma-separated tokens: one clean protocol token (`e2ee-notify.v3` or
///   `notify.v3`) and one `notify.v3.<b64url_nopad>` token.
/// - Strict canonical unpadded base64url decoding (no `=` padding, no non-canonical trailing bits)
///   using zeroizing stack storage with zero extra credential string copies.
/// - Decoded protobuf length `<= NOTIFICATIONS_MAX_DECODED_BYTES` (1,536 bytes).
///
/// NEVER logs or echoes the subscription credential token.
fn parse_ws_subprotocol<'a>(header: &'a str) -> Option<ParsedWsSubprotocol<'a>> {
    if header.len() > NOTIFICATIONS_MAX_HEADER_BYTES {
        return None;
    }
    let mut selected_protocol: Option<&'static str> = None;
    let mut sub_b64: Option<&'a str> = None;
    let mut token_count = 0usize;
    for raw_token in header.split(',') {
        let token = raw_token.trim();
        if token.is_empty() {
            return None;
        }
        token_count += 1;
        if token_count > 2 {
            return None;
        }
        if token == objects::WS_SUBPROTOCOL_V3 {
            if selected_protocol.is_some() {
                return None;
            }
            selected_protocol = Some(objects::WS_SUBPROTOCOL_V3);
        } else if token == objects::WS_SUBPROTOCOL_V3_ALT {
            if selected_protocol.is_some() {
                return None;
            }
            selected_protocol = Some(objects::WS_SUBPROTOCOL_V3_ALT);
        } else {
            let b64 = token.strip_prefix(SUBSCRIBE_PROTOCOL_PREFIX)?;
            if b64.is_empty() || sub_b64.is_some() {
                return None;
            }
            sub_b64 = Some(b64);
        }
    }
    if token_count != 2 {
        return None;
    }
    let selected_protocol = selected_protocol?;
    let b64 = sub_b64?;
    let raw = protocol::Zeroizing::new(BASE64_URL_SAFE_NO_PAD.decode(b64.as_bytes()).ok()?);
    if raw.len() > NOTIFICATIONS_MAX_DECODED_BYTES {
        return None;
    }
    // Enforce canonical unpadded base64url encoding using a stack-allocated zeroizing buffer so
    // no ordinary heap `String` copy of the subscription credential is created.
    let mut reencoded = protocol::Zeroizing::new([0u8; NOTIFICATIONS_MAX_HEADER_BYTES]);
    let written = BASE64_URL_SAFE_NO_PAD
        .encode_slice(raw.as_slice(), &mut *reencoded)
        .ok()?;
    if &reencoded[..written] != b64.as_bytes() {
        return None;
    }
    let subscription = SubscribeRequest::decode(raw.as_slice()).ok()?;
    Some(ParsedWsSubprotocol {
        selected_protocol,
        subscription,
        canonical_b64: b64,
    })
}

fn is_stripped_subscribe_header(name: &str) -> bool {
    [
        "cookie",
        "sec-websocket-protocol",
        objects::HEADER_DEPLOYMENT_AUTH,
        objects::HEADER_EXPECTED_ACCOUNT,
        objects::HEADER_EXPECTED_AUDIENCE,
        objects::HEADER_WS_SUBPROTOCOL,
        objects::HEADER_WS_SUBSCRIBE_B64,
        objects::HEADER_SESSION_EXPIRES,
    ]
    .iter()
    .any(|header| name.eq_ignore_ascii_case(header))
}

/// Strip incoming `Cookie`, `Sec-WebSocket-Protocol`, and all internal headers case-insensitively,
/// then append the trusted Worker-verified routing/deployment headers for `IdentityV3` DO.
#[cfg(test)]
fn forwarded_subscribe_headers<'a>(
    incoming: impl IntoIterator<Item = (&'a str, &'a str)>,
    account_id: &AccountId,
    audience: &str,
    selected_protocol: &'static str,
    subscribe_b64: &str,
    session_expires: Option<u64>,
) -> Vec<(String, String)> {
    let mut forwarded: Vec<(String, String)> = incoming
        .into_iter()
        .filter(|(name, _)| !is_stripped_subscribe_header(name))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
    forwarded.push((objects::HEADER_DEPLOYMENT_AUTH.to_owned(), "1".to_owned()));
    forwarded.push((
        objects::HEADER_EXPECTED_ACCOUNT.to_owned(),
        hex(account_id.as_bytes()),
    ));
    forwarded.push((
        objects::HEADER_EXPECTED_AUDIENCE.to_owned(),
        audience.to_owned(),
    ));
    forwarded.push((
        objects::HEADER_WS_SUBPROTOCOL.to_owned(),
        selected_protocol.to_owned(),
    ));
    forwarded.push((
        objects::HEADER_WS_SUBSCRIBE_B64.to_owned(),
        subscribe_b64.to_owned(),
    ));
    if let Some(expires) = session_expires {
        forwarded.push((
            objects::HEADER_SESSION_EXPIRES.to_owned(),
            expires.to_string(),
        ));
    }
    forwarded
}

/// Edge-side structural validation of a `notify.v3` WebSocket upgrade before routing to the
/// account's [`IdentityV3`] Durable Object for `HMAC-SHA512` MAC verification and replay checks
/// (§6.2).
///
/// Clients connect to `GET /notifications` offering
/// `Sec-WebSocket-Protocol: e2ee-notify.v3, notify.v3.<base64url_nopad(SubscribeRequest)>`
/// (or `notify.v3, notify.v3.<base64url_nopad(SubscribeRequest)>`).
async fn subscribe(request: Request, env: &Env) -> Result<Response> {
    if request.method() == Method::Options {
        return with_notifications_cors(Response::empty()?);
    }
    if request.method() != Method::Get {
        let headers = Headers::new();
        headers.set("allow", "GET, OPTIONS")?;
        return with_notifications_cors(
            Response::error("method not allowed", 405)?.with_headers(headers),
        );
    }
    let upgrade = request.headers().get("upgrade")?;
    if !upgrade.is_some_and(|upgrade| upgrade.eq_ignore_ascii_case("websocket")) {
        let mut resp = Response::error("expected a WebSocket", 426)?;
        resp.headers_mut().set("upgrade", "websocket")?;
        resp.headers_mut().set("connection", "Upgrade")?;
        return with_metadata(resp);
    }
    let url = request.url()?;
    // Validate Origin on WebSocket upgrades whenever a browser sends one (CSWSH defense).
    let origin = request.headers().get("origin")?;
    let sec_fetch_site = request.headers().get("sec-fetch-site")?;
    let configured_server_id = env.var("SERVER_ID").ok().map(|v| v.to_string());
    if !auth::ws_upgrade_origin_allowed(
        origin.as_deref(),
        sec_fetch_site.as_deref(),
        &url,
        configured_server_id.as_deref(),
    ) {
        return with_metadata(Response::error("cross-origin WebSocket refused", 403)?);
    }

    // Parse sign-in cookie (for both `WS_RATE_LIMITER` cookie-tag keying and auth enforcement).
    let auth_info = auth::signed_in_with_tag(&request, env);
    let ip_key = auth::client_ip_key(&request);
    let tag_hash = auth_info.as_ref().map(|(_, hash)| hash);
    if !auth::check_rate_limits(env, WS_RATE_LIMITER, "ws", &ip_key, tag_hash).await {
        let mut resp = Response::error("too many WebSocket upgrade attempts", 429)?;
        resp.headers_mut().set("retry-after", "60")?;
        return with_metadata(resp);
    }
    if auth_info.is_none() {
        return with_metadata(Response::error("sign in to this server to use it", 403)?);
    }

    // Parse and cheaply validate `SubscribeRequest` bounds/audience/timestamp at the Worker edge
    // BEFORE waking any Durable Object. Keep the raw header guarded in `Zeroizing` until copied
    // directly into the forwarded headers, NEVER logging or echoing it.
    let Some(protocol_header) = request
        .headers()
        .get("sec-websocket-protocol")?
        .map(protocol::Zeroizing::new)
    else {
        return with_metadata(Response::error("missing subscription subprotocol", 400)?);
    };
    let Some(parsed) = parse_ws_subprotocol(&protocol_header) else {
        return with_metadata(Response::error("malformed subscription", 400)?);
    };
    let sub = &parsed.subscription;
    let Ok(account_id) = sub.account() else {
        return with_metadata(Response::error("malformed subscription", 400)?);
    };
    if sub.notify_key_gen == 0
        || sub.notify_key_gen > MAX_SAFE_INTEGER
        || sub.timestamp == 0
        || sub.timestamp > MAX_SAFE_INTEGER
        || sub.nonce.len() != SUBSCRIBE_NONCE_LENGTH
        || sub.mac.len() != SUBSCRIBE_MAC_LENGTH
        || sub.audience.is_empty()
        || sub.audience.len() > MAX_AUDIENCE_LENGTH
    {
        return with_metadata(Response::error("malformed subscription", 400)?);
    }
    let expected_authority = server_id(env, &request)?;
    if sub.audience != expected_authority.as_str() {
        let mut resp = Response::error("invalid subscription", 401)?;
        resp.headers_mut()
            .set("www-authenticate", "NotifyV3 realm=\"e2ee-chat\"")?;
        return with_metadata(resp);
    }
    let now_ms = Date::now().as_millis();
    if sub.timestamp.abs_diff(now_ms) > protocol::MAX_CLOCK_SKEW {
        let mut resp = Response::error("invalid subscription", 401)?;
        resp.headers_mut()
            .set("www-authenticate", "NotifyV3 realm=\"e2ee-chat\"")?;
        return with_metadata(resp);
    }

    // Build outgoing headers directly without intermediate `Vec<(String, String)>` copies,
    // stripping `Cookie`, `Sec-WebSocket-Protocol`, and all internal headers case-insensitively.
    let forward_headers = Headers::new();
    for name in request.headers().keys() {
        if is_stripped_subscribe_header(&name) {
            continue;
        }
        if let Some(value) = request.headers().get(&name)? {
            forward_headers.set(&name, &value)?;
        }
    }
    forward_headers.set(objects::HEADER_DEPLOYMENT_AUTH, "1")?;
    forward_headers.set(
        objects::HEADER_EXPECTED_ACCOUNT,
        &hex(account_id.as_bytes()),
    )?;
    forward_headers.set(
        objects::HEADER_EXPECTED_AUDIENCE,
        expected_authority.as_str(),
    )?;
    forward_headers.set(objects::HEADER_WS_SUBPROTOCOL, parsed.selected_protocol)?;
    forward_headers.set(objects::HEADER_WS_SUBSCRIBE_B64, parsed.canonical_b64)?;
    if let Some((claims, _)) = auth_info {
        forward_headers.set(objects::HEADER_SESSION_EXPIRES, &claims.expires.to_string())?;
    }
    drop(parsed);
    drop(protocol_header);

    let forwarded = Request::new_with_init(
        url.as_str(),
        RequestInit::new()
            .with_method(Method::Get)
            .with_headers(forward_headers),
    )?;
    let response = objects::identity(env, account_id.as_bytes())?
        .fetch_with_request(forwarded)
        .await?;
    // Leave successful 101 WebSocket upgrades completely untouched; for non-upgrade error
    // responses from the DO, clone the immutable Headers into a fresh mutable Headers before
    // adding edge metadata and RFC 9110 `WWW-Authenticate` on 401.
    let status = response.status_code();
    if status == 101 {
        return Ok(response);
    }
    let headers = response.headers().clone();
    if status == 401 && headers.get("www-authenticate")?.is_none() {
        headers.set("www-authenticate", "NotifyV3 realm=\"e2ee-chat\"")?;
    }
    with_metadata(response.with_headers(headers))
}

/// Outcome of reading a bounded HTTP request or upstream response body.
#[derive(Debug)]
pub(crate) enum BodyReadError<E = worker::Error> {
    InvalidContentLength,
    TooLarge,
    Incomplete,
    Transport(E),
}

/// Strictly parses an optional `Content-Length` header (`Ok(None)` when absent, `Err(())` when
/// malformed, negative, or overflowing `u64`).
pub(crate) fn parse_strict_content_length(
    header: Option<&str>,
) -> std::result::Result<Option<u64>, ()> {
    let Some(raw) = header else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    trimmed.parse::<u64>().map(Some).map_err(|_| ())
}

const BODY_SLAB_BYTES: usize = 64 << 10;

fn push_into_slabs(
    slabs: &mut Vec<protocol::Zeroizing<Vec<u8>>>,
    chunk: protocol::Zeroizing<Vec<u8>>,
    slab_cap: usize,
) {
    let mut rem = chunk.as_slice();
    if let Some(last) = slabs.last_mut() {
        let spare = last.capacity().saturating_sub(last.len());
        if spare > 0 {
            let take = spare.min(rem.len());
            last.extend_from_slice(&rem[..take]);
            rem = &rem[take..];
        }
    }
    while !rem.is_empty() {
        let mut slab = protocol::Zeroizing::new(Vec::with_capacity(slab_cap));
        let take = slab_cap.min(rem.len());
        slab.extend_from_slice(&rem[..take]);
        slabs.push(slab);
        rem = &rem[take..];
    }
    drop(chunk);
}

struct SlabAccumulator {
    limit: usize,
    slab_cap: usize,
    first_chunk: Option<protocol::Zeroizing<Vec<u8>>>,
    slabs: Vec<protocol::Zeroizing<Vec<u8>>>,
    total_len: usize,
}

impl SlabAccumulator {
    fn new(limit: usize, slab_bytes: usize) -> Self {
        Self {
            limit,
            slab_cap: slab_bytes.min(limit).max(1),
            first_chunk: None,
            slabs: Vec::new(),
            total_len: 0,
        }
    }

    fn check_next_len(&self, chunk_len: usize) -> Option<usize> {
        let next = self.total_len.checked_add(chunk_len)?;
        (next <= self.limit).then_some(next)
    }

    fn push_checked<E>(
        &mut self,
        chunk: protocol::Zeroizing<Vec<u8>>,
    ) -> std::result::Result<(), BodyReadError<E>> {
        let Some(next_len) = self.check_next_len(chunk.len()) else {
            return Err(BodyReadError::TooLarge);
        };
        self.total_len = next_len;
        if chunk.is_empty() {
            return Ok(());
        }
        if self.slabs.is_empty() && self.first_chunk.is_none() {
            self.first_chunk = Some(chunk);
            return Ok(());
        }
        if let Some(first) = self.first_chunk.take() {
            push_into_slabs(&mut self.slabs, first, self.slab_cap);
        }
        push_into_slabs(&mut self.slabs, chunk, self.slab_cap);
        Ok(())
    }

    fn finish<E>(
        mut self,
        expected_len: Option<u64>,
    ) -> std::result::Result<protocol::Zeroizing<Vec<u8>>, BodyReadError<E>> {
        if expected_len.is_some_and(|expected| self.total_len as u64 != expected) {
            return Err(BodyReadError::Incomplete);
        }
        if self.total_len == 0 {
            return Ok(protocol::Zeroizing::new(Vec::new()));
        }
        if let Some(only) = self.first_chunk {
            return Ok(only);
        }
        if self.slabs.len() == 1 && self.slabs[0].capacity() <= self.total_len.saturating_mul(2) {
            return Ok(self.slabs.pop().expect("single slab"));
        }
        let mut body = protocol::Zeroizing::new(Vec::with_capacity(self.total_len));
        for slab in self.slabs.drain(..) {
            body.extend_from_slice(&slab);
            drop(slab);
        }
        Ok(body)
    }
}

/// Safely manages a [`web_sys::ReadableStreamDefaultReader`] across normal completion,
/// explicit cancellation, and asynchronous drop (for example, when an upstream request deadline
/// fires while `reader.read()` is still pending).
///
/// Tracks whether a `read()` or `cancel()` promise is currently in flight because `workerd` throws
/// `TypeError: Cannot call releaseLock() on a reader with outstanding read promises` if
/// `releaseLock()` is invoked synchronously while a read is pending; in that case `Drop` initiates
/// `reader.cancel()` instead of calling `releaseLock()`.
struct StreamReaderGuard {
    reader: Option<web_sys::ReadableStreamDefaultReader>,
    in_flight: bool,
}

impl StreamReaderGuard {
    fn new(reader: web_sys::ReadableStreamDefaultReader) -> Self {
        Self {
            reader: Some(reader),
            in_flight: false,
        }
    }

    async fn read_next(&mut self) -> std::result::Result<JsValue, JsValue> {
        let read_promise = self.reader.as_ref().expect("reader active").read();
        self.in_flight = true;
        let result = JsFuture::from(read_promise).await;
        self.in_flight = false;
        result
    }

    async fn cancel_and_release(mut self) {
        if let Some(reader) = self.reader.as_ref() {
            let cancel_promise = reader.cancel();
            self.in_flight = true;
            let _ = JsFuture::from(cancel_promise).await;
            self.in_flight = false;
        }
        self.release();
    }

    fn release(mut self) {
        if let Some(reader) = self.reader.take() {
            if self.in_flight {
                let _ = reader.cancel();
            } else {
                reader.release_lock();
            }
        }
    }
}

impl Drop for StreamReaderGuard {
    fn drop(&mut self) {
        if let Some(reader) = self.reader.take() {
            if self.in_flight {
                let _ = reader.cancel();
            } else {
                reader.release_lock();
            }
        }
    }
}

/// Reads a Fetch [`web_sys::ReadableStream`] directly through [`web_sys::ReadableStreamDefaultReader`]
/// into zeroizing memory capped at `limit` bytes:
/// - checks `Uint8Array::byte_length()` BEFORE copying into Rust linear memory so an oversized
///   chunk cannot spike WASM heap before rejection;
/// - propagates stream errors (including `"Error: aborted"`, which `worker::ByteStream` silently
///   maps to EOF) so aborted chunked bodies without `Content-Length` never dispatch partial data;
/// - verifies `expected_len` (when supplied by `Content-Length`) on EOF.
pub(crate) async fn read_bounded_readable_stream(
    stream: web_sys::ReadableStream,
    limit: usize,
    slab_bytes: usize,
    expected_len: Option<u64>,
) -> std::result::Result<protocol::Zeroizing<Vec<u8>>, BodyReadError> {
    if stream.locked() {
        return Err(BodyReadError::Transport(worker::Error::RustError(
            "body stream is already locked".into(),
        )));
    }
    let reader: web_sys::ReadableStreamDefaultReader =
        stream.get_reader().dyn_into().map_err(|_| {
            BodyReadError::Transport(worker::Error::RustError(
                "body stream did not yield a default reader".into(),
            ))
        })?;
    let mut guard = StreamReaderGuard::new(reader);
    let mut acc = SlabAccumulator::new(limit, slab_bytes);
    let done_key = JsValue::from_str("done");
    let value_key = JsValue::from_str("value");

    loop {
        let step = match guard.read_next().await {
            Ok(step) => step,
            Err(js_err) => {
                guard.release();
                let err = worker::Error::from(js_err);
                if err.to_string() == "Error: aborted" {
                    return Err(BodyReadError::Incomplete);
                }
                return Err(BodyReadError::Transport(err));
            }
        };
        let done = js_sys::Reflect::get(&step, &done_key)
            .ok()
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if done {
            guard.release();
            return acc.finish(expected_len);
        }
        let value = match js_sys::Reflect::get(&step, &value_key) {
            Ok(v) => v,
            Err(js_err) => {
                guard.cancel_and_release().await;
                return Err(BodyReadError::Transport(worker::Error::from(js_err)));
            }
        };
        if value.is_undefined() || value.is_null() {
            continue;
        }
        let chunk_u8 = match value.dyn_into::<js_sys::Uint8Array>() {
            Ok(arr) => arr,
            Err(other) => {
                if let Ok(buf) = other.dyn_into::<js_sys::ArrayBuffer>() {
                    js_sys::Uint8Array::new(&buf)
                } else {
                    guard.cancel_and_release().await;
                    return Err(BodyReadError::Transport(worker::Error::RustError(
                        "body stream yielded non-binary chunk".into(),
                    )));
                }
            }
        };
        let chunk_len = chunk_u8.byte_length() as usize;
        if acc.check_next_len(chunk_len).is_none() {
            guard.cancel_and_release().await;
            return Err(BodyReadError::TooLarge);
        }
        if chunk_len == 0 {
            continue;
        }
        let mut buf = protocol::Zeroizing::new(vec![0u8; chunk_len]);
        chunk_u8.copy_to(&mut buf);
        acc.push_checked(buf)?;
    }
}

/// Reads a Rust stream into zeroizing memory capped at `limit` bytes using [`SlabAccumulator`];
/// exercises the shared slab coalescing, limit checking, and `expected_len` verification on host.
#[cfg(test)]
pub(crate) async fn read_bounded_stream<S, E>(
    stream: S,
    limit: usize,
    slab_bytes: usize,
    expected_len: Option<u64>,
) -> std::result::Result<protocol::Zeroizing<Vec<u8>>, BodyReadError<E>>
where
    S: Stream<Item = std::result::Result<Vec<u8>, E>>,
{
    let mut stream = std::pin::pin!(stream);
    let mut acc = SlabAccumulator::new(limit, slab_bytes);
    while let Some(chunk) = stream.next().await {
        let chunk = protocol::Zeroizing::new(chunk.map_err(BodyReadError::Transport)?);
        acc.push_checked(chunk)?;
    }
    acc.finish(expected_len)
}

/// Reads the body of `request` up to `limit` bytes, validating `Content-Length` strictly and
/// reading the underlying `ReadableStream` directly so aborted/truncated bodies never dispatch.
pub(crate) async fn read_body(
    request: &mut Request,
    limit: usize,
) -> std::result::Result<protocol::Zeroizing<Vec<u8>>, BodyReadError> {
    let content_length = request
        .headers()
        .get("content-length")
        .map_err(BodyReadError::Transport)?;
    let expected_len = match parse_strict_content_length(content_length.as_deref()) {
        Ok(Some(len)) if len > limit as u64 => return Err(BodyReadError::TooLarge),
        Ok(len) => len,
        Err(()) => return Err(BodyReadError::InvalidContentLength),
    };
    let Some(stream) = request.inner().body() else {
        if expected_len.is_some_and(|len| len > 0) {
            return Err(BodyReadError::Incomplete);
        }
        return Ok(protocol::Zeroizing::new(vec![]));
    };
    read_bounded_readable_stream(stream, limit, BODY_SLAB_BYTES, expected_len).await
}

/// Reads a Worker [`Response`] body up to `limit` bytes through [`read_bounded_readable_stream`]
/// so internal Durable Object RPC replies and error bodies are strictly bounded and abort-aware
/// (preserving valid zero-byte replies such as Postcard unit `()`).
pub(crate) async fn read_bounded_worker_response(
    response: Response,
    limit: usize,
    slab_bytes: usize,
    check_content_length: bool,
) -> std::result::Result<protocol::Zeroizing<Vec<u8>>, BodyReadError> {
    let expected_len = if check_content_length {
        let content_length = response
            .headers()
            .get("content-length")
            .map_err(BodyReadError::Transport)?;
        match parse_strict_content_length(content_length.as_deref()) {
            Ok(Some(len)) if len > limit as u64 => return Err(BodyReadError::TooLarge),
            Ok(len) => len,
            Err(()) => return Err(BodyReadError::InvalidContentLength),
        }
    } else {
        None
    };
    let (_init, body) = response.into_parts();
    match body {
        worker::ResponseBody::Empty => {
            if expected_len.is_some_and(|n| n > 0) {
                return Err(BodyReadError::Incomplete);
            }
            Ok(protocol::Zeroizing::new(Vec::new()))
        }
        worker::ResponseBody::Body(bytes) => {
            let bytes = protocol::Zeroizing::new(bytes);
            if bytes.len() > limit {
                return Err(BodyReadError::TooLarge);
            }
            if expected_len.is_some_and(|n| bytes.len() as u64 != n) {
                return Err(BodyReadError::Incomplete);
            }
            Ok(bytes)
        }
        worker::ResponseBody::Stream(stream) => {
            read_bounded_readable_stream(stream, limit, slab_bytes, expected_len).await
        }
    }
}

fn period_from_str(raw: Option<&str>, default: u64) -> Duration {
    let days = raw
        .and_then(|days| days.trim().parse::<f64>().ok())
        .filter(|days| days.is_finite() && *days >= 0.0)
        .unwrap_or(default as f64);
    Duration::try_from_secs_f64(days * 24.0 * 60.0 * 60.0).unwrap_or(Duration::MAX)
}

/// How long the variable `name` says, in days, which may be a fraction, e.g. `0.5`; `default`
/// days unless it says a number that is not negative.
pub(crate) fn period(env: &Env, name: &str, default: u64) -> Duration {
    let raw = env.var(name).ok().map(|days| days.to_string());
    period_from_str(raw.as_deref(), default)
}

/// `period` in milliseconds, as the runtime's clock counts.
pub(crate) fn millis(period: Duration) -> u64 {
    u64::try_from(period.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::{
        future::Future,
        pin::pin,
        task::{Context as TaskContext, Poll, Waker},
    };

    use futures_util::stream;
    use prost::bytes::Bytes;
    use protocol::{
        NormalizedAudience,
        handshake_v3::{ClaimBundleV3Request, GetManifestV3Request, SendInitialV3Request},
        limits,
        mailbox_v3::{AckMessagesV3Request, FetchSignedV3Request, PushV3Request},
    };
    use worker::Url;

    use super::*;

    fn block_on<F: Future>(future: F) -> F::Output {
        let waker = Waker::noop();
        let mut cx = TaskContext::from_waker(waker);
        let mut future = pin!(future);
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("in-memory test future unexpectedly yielded Pending"),
        }
    }

    #[test]
    fn route_resolution_limits_permits_and_rate_limiters_match_v3_spec() {
        for legacy in [
            "/handshake.v1.HandshakeService/Publish",
            "/handshake.v1.HandshakeService/FetchBundle",
            "/mailbox.v1.MailboxService/Push",
            "/mailbox.v1.MailboxService/Fetch",
            "/handshake.v2.HandshakeService/GetServerInfo",
            "/handshake.v2.HandshakeService/PublishV2",
            "/handshake.v2.HandshakeService/ClaimBundle",
            "/mailbox.v2.MailboxService/PushV2",
            "/mailbox.v2.MailboxService/FetchSigned",
            "/unknown.v3.Service/Method",
        ] {
            assert_eq!(
                resolve_route(legacy),
                None,
                "legacy route must 404: {legacy}"
            );
        }

        for procedure in AttachmentProcedure::ALL {
            assert_eq!(
                resolve_route(procedure.path()),
                Some(Route::Attachment(procedure))
            );
            assert_eq!(
                <AttachmentProcedure as Procedure>::max_body(procedure),
                procedure.max_body()
            );
        }
        assert!(check_connect_headers(None, None).is_none());
        assert!(check_connect_headers(Some("1"), Some("identity")).is_none());
        assert!(check_connect_headers(Some("2"), None).is_some());
        assert_eq!(
            check_connect_headers(Some("1"), Some("gzip"))
                .unwrap()
                .status,
            415
        );
        assert_eq!(ProcedureV3::ALL.len(), 14);
        for procedure in ProcedureV3::ALL {
            assert_eq!(resolve_route(procedure.path()), Some(Route::V3(procedure)));
        }

        // Single-source per-route max_body caps (§6.1).
        assert_eq!(
            ProcedureV3::GetServerInfoV3.max_body(),
            limits::GET_SERVER_INFO_V3_MAX_BODY
        );
        assert_eq!(
            ProcedureV3::GetManifestV3.max_body(),
            limits::GET_MANIFEST_V3_MAX_BODY
        );
        assert_eq!(
            ProcedureV3::ClaimBundleV3.max_body(),
            limits::CLAIM_BUNDLE_V3_MAX_BODY
        );
        assert_eq!(
            ProcedureV3::ListInitialMessagesV3.max_body(),
            limits::LIST_INITIAL_MESSAGES_V3_MAX_BODY
        );
        assert_eq!(
            ProcedureV3::AckInitialMessagesV3.max_body(),
            limits::ACK_INITIAL_MESSAGES_V3_MAX_BODY
        );
        assert_eq!(
            ProcedureV3::SendInitialV3.max_body(),
            limits::SEND_INITIAL_V3_MAX_BODY
        );
        assert_eq!(
            ProcedureV3::PublishV3.max_body(),
            limits::PUBLISH_V3_MAX_BODY
        );
        assert_eq!(
            ProcedureV3::RefillPrekeysV3.max_body(),
            limits::REFILL_PREKEYS_V3_MAX_BODY
        );
        assert_eq!(
            ProcedureV3::FetchSignedV3.max_body(),
            limits::FETCH_SIGNED_V3_MAX_BODY
        );
        assert_eq!(
            ProcedureV3::AckMessagesV3.max_body(),
            limits::ACK_MESSAGES_V3_MAX_BODY
        );
        assert_eq!(
            ProcedureV3::RegisterWriteTokenV3.max_body(),
            limits::REGISTER_WRITE_TOKEN_V3_MAX_BODY
        );
        assert_eq!(
            ProcedureV3::RevokeWriteTokenV3.max_body(),
            limits::REVOKE_WRITE_TOKEN_V3_MAX_BODY
        );
        assert_eq!(ProcedureV3::PushV3.max_body(), limits::PUSH_V3_MAX_BODY);

        // Sign-in requirements.
        for proc in [
            ProcedureV3::PublishV3,
            ProcedureV3::RefillPrekeysV3,
            ProcedureV3::ClaimBundleV3,
            ProcedureV3::SendInitialV3,
            ProcedureV3::PushV3,
        ] {
            assert!(proc.requires_sign_in(), "{proc:?} must require sign-in");
        }
        for proc in [
            ProcedureV3::GetServerInfoV3,
            ProcedureV3::GetManifestV3,
            ProcedureV3::ListInitialMessagesV3,
            ProcedureV3::AckInitialMessagesV3,
            ProcedureV3::FetchSignedV3,
            ProcedureV3::AckMessagesV3,
            ProcedureV3::RegisterWriteTokenV3,
            ProcedureV3::RevokeWriteTokenV3,
        ] {
            assert!(
                !proc.requires_sign_in(),
                "{proc:?} must not require sign-in"
            );
        }

        // LargeBodyPermit procedures.
        assert!(AttachmentProcedure::PutChunk.uses_large_body_permit());
        assert!(AttachmentProcedure::GetChunk.uses_large_body_permit());
        assert!(!AttachmentProcedure::StartUpload.uses_large_body_permit());
        assert!(!AttachmentProcedure::DeleteAttachment.uses_large_body_permit());
        assert!(ProcedureV3::FetchSignedV3.uses_large_body_permit());
        assert!(ProcedureV3::ListInitialMessagesV3.uses_large_body_permit());
        assert!(!ProcedureV3::PushV3.uses_large_body_permit());

        // Rate-limited Connect procedures.
        assert_eq!(
            ProcedureV3::ClaimBundleV3.rate_limit(),
            Some((HANDSHAKE_RATE_LIMITER, "claim"))
        );
        assert_eq!(
            ProcedureV3::SendInitialV3.rate_limit(),
            Some((HANDSHAKE_RATE_LIMITER, "init"))
        );
        assert_eq!(
            AttachmentProcedure::StartUpload.rate_limit(),
            Some((UPLOAD_RATE_LIMITER, "upload"))
        );
        assert_eq!(ProcedureV3::PushV3.rate_limit(), None);
        assert_eq!(ProcedureV3::FetchSignedV3.rate_limit(), None);
    }

    #[test]
    fn extract_route_account_id_reads_tag1_and_tag2_requests_and_rejects_malformed() {
        let acct = AccountId::from_bytes([0xab; 32]);
        let acct_bytes = Bytes::copy_from_slice(acct.as_bytes());

        let get_manifest = GetManifestV3Request {
            account_id: acct_bytes.clone(),
            known_cert_seq: 1,
            requested_cert_seq: 0,
        };
        assert_eq!(
            extract_route_account_id(
                ConnectV3Method::GetManifestV3,
                &get_manifest.encode_to_vec()
            ),
            Some(acct)
        );

        let claim = ClaimBundleV3Request {
            account_id: acct_bytes.clone(),
            known_cert_seq: 0,
        };
        assert_eq!(
            extract_route_account_id(ConnectV3Method::ClaimBundleV3, &claim.encode_to_vec()),
            Some(acct)
        );

        let send = SendInitialV3Request {
            recipient_account_id: acct_bytes.clone(),
            message: None,
        };
        assert_eq!(
            extract_route_account_id(ConnectV3Method::SendInitialV3, &send.encode_to_vec()),
            Some(acct)
        );

        let push = PushV3Request {
            recipient_account_id: acct_bytes.clone(),
            message: None,
            initial_message: None,
            client_message_id: Bytes::new(),
            write_token: Bytes::from_static(&[0x22; 32]),
        };
        assert_eq!(
            extract_route_account_id(ConnectV3Method::PushV3, &push.encode_to_vec()),
            Some(acct)
        );

        let fetch = FetchSignedV3Request {
            audience: "relay.example".into(),
            account_id: acct_bytes.clone(),
            cert_seq: 1,
            timestamp: 1_000,
            after_sequence: 0,
            limit: 10,
            max_bytes: 0,
            ack_up_to_sequence: 0,
            signature: Bytes::new(),
        };
        assert_eq!(
            extract_route_account_id(ConnectV3Method::FetchSignedV3, &fetch.encode_to_vec()),
            Some(acct)
        );

        let ack = AckMessagesV3Request {
            audience: "relay.example".into(),
            account_id: acct_bytes,
            cert_seq: 1,
            timestamp: 1_000,
            up_to_sequence: 5,
            signature: Bytes::new(),
        };
        assert_eq!(
            extract_route_account_id(ConnectV3Method::AckMessagesV3, &ack.encode_to_vec()),
            Some(acct)
        );

        // Wrong length or invalid protobuf bytes rejected at edge without waking a DO.
        let short = GetManifestV3Request {
            account_id: Bytes::from_static(&[0xaa; 31]),
            known_cert_seq: 0,
            requested_cert_seq: 0,
        };
        assert_eq!(
            extract_route_account_id(ConnectV3Method::GetManifestV3, &short.encode_to_vec()),
            None
        );
        assert_eq!(
            extract_route_account_id(ConnectV3Method::PublishV3, &[0xff, 0xff, 0xff]),
            None
        );
    }

    #[test]
    fn large_body_permit_caps_concurrency_at_four_and_releases_on_drop() {
        let mut permits = Vec::new();
        for _ in 0..MAX_CONCURRENT_LARGE_OPS {
            permits.push(LargeBodyPermit::try_acquire().expect("permit available"));
        }
        assert!(LargeBodyPermit::try_acquire().is_none());
        permits.pop();
        let acquired = LargeBodyPermit::try_acquire().expect("slot freed on drop");
        assert!(LargeBodyPermit::try_acquire().is_none());
        drop(acquired);
        drop(permits);
        assert!(LargeBodyPermit::try_acquire().is_some());
    }

    #[test]
    fn parse_ws_subprotocol_enforces_exact_two_tokens_bounds_and_canonical_base64url() {
        let acct = AccountId::from_bytes([0x42; 32]);
        let notify_key = [0x99u8; 32];
        let aud = NormalizedAudience::parse("https://relay.example").unwrap();
        let sub = SubscribeRequest::sign(&notify_key, 1, &acct, &aud, 10_000).unwrap();
        let header_tok = sub.to_header_value();
        let encoded = header_tok
            .strip_prefix(SUBSCRIBE_PROTOCOL_PREFIX)
            .expect("notify.v3. prefix");

        // Both clean protocol names & both token orders accepted when exact 2 tokens match.
        for proto in [objects::WS_SUBPROTOCOL_V3, objects::WS_SUBPROTOCOL_V3_ALT] {
            let h1 = format!("{proto}, {header_tok}");
            let h2 = format!("{header_tok}, {proto}");
            let p1 = parse_ws_subprotocol(&h1).expect("order 1 valid");
            let p2 = parse_ws_subprotocol(&h2).expect("order 2 valid");
            assert_eq!(p1.selected_protocol, proto);
            assert_eq!(p2.selected_protocol, proto);
            assert_eq!(p1.subscription, sub);
            assert_eq!(p2.subscription, sub);
            assert_eq!(p1.canonical_b64, encoded);
        }

        // Legacy v2 tokens rejected.
        assert_eq!(
            parse_ws_subprotocol(&format!("e2ee-notify.v2, e2ee-sub.{encoded}")),
            None
        );
        assert_eq!(
            parse_ws_subprotocol(&format!("e2ee-notify.v2, {header_tok}")),
            None
        );

        // Missing token, extra token, duplicate token, wrong prefix, padding, oversized rejected.
        assert_eq!(parse_ws_subprotocol("e2ee-notify.v3"), None);
        assert_eq!(parse_ws_subprotocol(&header_tok), None);
        assert_eq!(
            parse_ws_subprotocol(&format!("e2ee-notify.v3, {header_tok}, extra")),
            None
        );
        assert_eq!(parse_ws_subprotocol("e2ee-notify.v3, notify.v3"), None);
        assert_eq!(
            parse_ws_subprotocol(&format!("{header_tok}, {header_tok}")),
            None
        );
        assert_eq!(parse_ws_subprotocol("e2ee-notify.v3, notify.v3."), None);
        // Padded base64url rejected.
        assert_eq!(
            parse_ws_subprotocol(&format!("e2ee-notify.v3, {header_tok}=")),
            None
        );
        // Oversized header (> 2,560 bytes) rejected.
        let huge = format!(
            "e2ee-notify.v3, notify.v3.{}",
            "A".repeat(NOTIFICATIONS_MAX_HEADER_BYTES)
        );
        assert!(huge.len() > NOTIFICATIONS_MAX_HEADER_BYTES);
        assert_eq!(parse_ws_subprotocol(&huge), None);
        // Oversized decoded protobuf (> 1,536 bytes) rejected even if header <= 2,560 bytes.
        let too_large_decoded =
            BASE64_URL_SAFE_NO_PAD.encode(vec![0u8; NOTIFICATIONS_MAX_DECODED_BYTES + 1]);
        let h_large = format!("e2ee-notify.v3, notify.v3.{too_large_decoded}");
        assert!(h_large.len() <= NOTIFICATIONS_MAX_HEADER_BYTES);
        assert_eq!(parse_ws_subprotocol(&h_large), None);
    }

    #[test]
    fn internal_and_subprotocol_headers_are_stripped_case_insensitively() {
        for header in [
            "cookie",
            "sec-websocket-protocol",
            objects::HEADER_DEPLOYMENT_AUTH,
            objects::HEADER_EXPECTED_ACCOUNT,
            objects::HEADER_EXPECTED_AUDIENCE,
            objects::HEADER_WS_SUBPROTOCOL,
            objects::HEADER_WS_SUBSCRIBE_B64,
            objects::HEADER_SESSION_EXPIRES,
        ] {
            assert!(is_stripped_subscribe_header(header));
            assert!(is_stripped_subscribe_header(&header.to_ascii_uppercase()));
        }
        assert!(!is_stripped_subscribe_header("upgrade"));

        let acct = AccountId::from_bytes([0x42u8; 32]);
        let forwarded = forwarded_subscribe_headers(
            [
                ("upgrade", "websocket"),
                ("Cookie", "e2ee_session=SECRET_COOKIE_TOKEN"),
                (
                    "Sec-WebSocket-Protocol",
                    "e2ee-notify.v3, notify.v3.SECRET_OLD",
                ),
                ("X-E2EE-Deployment-Auth", "0"),
                ("x-e2ee-expected-account", "00"),
                ("X-E2EE-Expected-Audience", "evil.example"),
                ("X-E2EE-Ws-Subprotocol", "evil"),
                ("X-E2EE-Ws-Subscribe", "evil"),
                ("X-E2EE-Session-Expires", "999999999999"),
            ],
            &acct,
            "relay.example:443",
            objects::WS_SUBPROTOCOL_V3,
            "CANONICAL_B64",
            Some(123_456),
        );
        assert!(forwarded.contains(&("upgrade".into(), "websocket".into())));
        assert!(
            !forwarded
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("cookie"))
        );
        assert!(
            !forwarded
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("sec-websocket-protocol"))
        );
        assert!(
            !forwarded
                .iter()
                .any(|(_, v)| v.contains("SECRET_COOKIE_TOKEN") || v.contains("SECRET_OLD"))
        );
        assert_eq!(
            forwarded
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(objects::HEADER_DEPLOYMENT_AUTH))
                .collect::<Vec<_>>(),
            vec![&(objects::HEADER_DEPLOYMENT_AUTH.to_string(), "1".to_string())]
        );
        assert_eq!(
            forwarded
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(objects::HEADER_EXPECTED_ACCOUNT))
                .collect::<Vec<_>>(),
            vec![&(
                objects::HEADER_EXPECTED_ACCOUNT.to_string(),
                hex(acct.as_bytes())
            )]
        );
        assert_eq!(
            forwarded
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(objects::HEADER_EXPECTED_AUDIENCE))
                .collect::<Vec<_>>(),
            vec![&(
                objects::HEADER_EXPECTED_AUDIENCE.to_string(),
                "relay.example:443".to_string()
            )]
        );
        assert_eq!(
            forwarded
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(objects::HEADER_WS_SUBPROTOCOL))
                .collect::<Vec<_>>(),
            vec![&(
                objects::HEADER_WS_SUBPROTOCOL.to_string(),
                objects::WS_SUBPROTOCOL_V3.to_string()
            )]
        );
        assert_eq!(
            forwarded
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(objects::HEADER_WS_SUBSCRIBE_B64))
                .collect::<Vec<_>>(),
            vec![&(
                objects::HEADER_WS_SUBSCRIBE_B64.to_string(),
                "CANONICAL_B64".to_string()
            )]
        );
        assert_eq!(
            forwarded
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(objects::HEADER_SESSION_EXPIRES))
                .collect::<Vec<_>>(),
            vec![&(
                objects::HEADER_SESSION_EXPIRES.to_string(),
                "123456".to_string()
            )]
        );
    }

    #[test]
    fn server_id_normalizes_configured_and_request_authorities() {
        for (url, expected) in [
            (
                "https://BÜCHER.example:443/path?q=a#f",
                "xn--bcher-kva.example",
            ),
            (
                "http://[2001:0DB8:0:0:0:0:0:1]:80/notifications",
                "[2001:db8::1]",
            ),
            ("wss://[2001:0DB8::1]:8443/ws", "[2001:db8::1]:8443"),
            ("https://Example.com:80", "example.com:80"),
            ("http://Example.com:443", "example.com:443"),
            ("ws://Example.com:80", "example.com"),
        ] {
            assert_eq!(
                normalize_server_id(Some("  "), &Url::parse(url).unwrap())
                    .unwrap()
                    .as_str(),
                expected
            );
            let other = Url::parse("https://other.example").unwrap();
            assert_eq!(
                normalize_server_id(Some(url), &other).unwrap().as_str(),
                expected
            );
        }
        let other = Url::parse("https://other.example").unwrap();
        assert_eq!(
            normalize_server_id(Some(" BÜCHER.example:443 "), &other)
                .unwrap()
                .as_str(),
            "xn--bcher-kva.example"
        );
        assert!(normalize_server_id(Some("https://user@relay.example"), &other).is_err());
        for url in [
            "data:text/plain,hello",
            "ftp://relay.example",
            "https://user@relay.example",
        ] {
            assert!(normalize_server_id(None, &Url::parse(url).unwrap()).is_err());
        }
    }

    #[test]
    fn subscriptions_preserve_nondefault_ports_across_forwarding() {
        let acct = AccountId::from_bytes([0x55; 32]);
        let notify_key = [0xaa; 32];
        let now = 1_000_000;
        let plain_aud = NormalizedAudience::parse("relay.example").unwrap();
        let plain_host = SubscribeRequest::sign(&notify_key, 1, &acct, &plain_aud, now).unwrap();
        for url in ["https://relay.example:80", "http://relay.example:443"] {
            let url_aud = NormalizedAudience::parse(url).unwrap();
            let signed = SubscribeRequest::sign(&notify_key, 1, &acct, &url_aud, now).unwrap();
            let authority = normalize_server_id(None, &Url::parse(url).unwrap()).unwrap();
            let verify_aud = NormalizedAudience::from_authority(authority.as_str()).unwrap();
            assert!(signed.verify(&notify_key, 1, &verify_aud, now).is_ok());
            assert_eq!(signed.audience, authority.as_str());
            assert!(plain_host.verify(&notify_key, 1, &verify_aud, now).is_err());
        }
    }

    #[test]
    fn read_body_limits_reject_oversized_content_length_and_streams() {
        assert_eq!(parse_strict_content_length(None), Ok(None));
        assert_eq!(parse_strict_content_length(Some("16")), Ok(Some(16)));
        assert_eq!(parse_strict_content_length(Some(" 0 ")), Ok(Some(0)));
        assert_eq!(parse_strict_content_length(Some("not-a-number")), Err(()));
        assert_eq!(parse_strict_content_length(Some("-1")), Err(()));
        assert_eq!(parse_strict_content_length(Some("17")), Ok(Some(17)));
        assert_eq!(
            parse_strict_content_length(Some("18446744073709551615")),
            Ok(Some(u64::MAX))
        );

        block_on(async {
            let empty = read_bounded_stream(
                stream::iter(Vec::<std::result::Result<Vec<u8>, ()>>::new()),
                8,
                BODY_SLAB_BYTES,
                None,
            )
            .await
            .unwrap();
            assert!(empty.is_empty());

            let exact = read_bounded_stream(
                stream::iter([Ok::<_, ()>(b"abcd".to_vec()), Ok(b"efgh".to_vec())]),
                8,
                BODY_SLAB_BYTES,
                Some(8),
            )
            .await
            .unwrap();
            assert_eq!(exact.as_slice(), &b"abcdefgh"[..]);

            let incomplete = read_bounded_stream(
                stream::iter([Ok::<_, ()>(b"abcd".to_vec())]),
                8,
                BODY_SLAB_BYTES,
                Some(8),
            )
            .await;
            assert!(matches!(incomplete, Err(BodyReadError::Incomplete)));

            let oversized = read_bounded_stream(
                stream::iter([
                    Ok::<_, &'static str>(b"12345".to_vec()),
                    Ok(b"6789".to_vec()),
                    Err("must not be polled after overflow"),
                ]),
                8,
                BODY_SLAB_BYTES,
                None,
            )
            .await;
            assert!(matches!(oversized, Err(BodyReadError::TooLarge)));

            let frag_len = BODY_SLAB_BYTES + 4096;
            let expected: Vec<u8> = (0..frag_len).map(|i| (i % 251) as u8).collect();
            let fragmented = read_bounded_stream(
                stream::iter(expected.iter().copied().map(|b| Ok::<_, ()>(vec![b]))),
                frag_len,
                BODY_SLAB_BYTES,
                Some(frag_len as u64),
            )
            .await
            .expect("within limit");
            assert_eq!(fragmented.as_slice(), expected.as_slice());

            let frag_over = read_bounded_stream(
                stream::iter((0..=frag_len).map(|i| Ok::<_, ()>(vec![(i % 251) as u8]))),
                frag_len,
                BODY_SLAB_BYTES,
                None,
            )
            .await;
            assert!(matches!(frag_over, Err(BodyReadError::TooLarge)));
        });
    }

    #[test]
    fn conformance_auth_is_strictly_conformance_token_only() {
        assert!(!conformance_authorized(None, None));
        assert!(!conformance_authorized(Some("secret"), None));
        assert!(!conformance_authorized(Some("secret"), Some("wrong")));
        assert!(!conformance_authorized(None, Some("secret")));
        assert!(conformance_authorized(Some("secret"), Some("secret")));

        assert_eq!(
            extract_conformance_token(Some("Bearer tok123"), None),
            Some("tok123")
        );
        assert_eq!(
            extract_conformance_token(Some("bearer   tok123 "), None),
            Some("tok123")
        );
        assert_eq!(extract_conformance_token(Some("Basic abc"), None), None);
        assert_eq!(
            extract_conformance_token(Some("Bearer a"), Some("b")),
            Some("b")
        );
    }

    #[test]
    fn period_parses_fractional_days_and_falls_back_on_invalid_values() {
        assert_eq!(
            period_from_str(Some("0.5"), 30),
            Duration::from_secs(12 * 3600)
        );
        assert_eq!(period_from_str(Some("0"), 30), Duration::ZERO);
        assert_eq!(period_from_str(None, 30), Duration::from_secs(30 * 86_400));
        assert_eq!(
            period_from_str(Some("-1"), 30),
            Duration::from_secs(30 * 86_400)
        );
        assert_eq!(
            period_from_str(Some("NaN"), 30),
            Duration::from_secs(30 * 86_400)
        );
        assert_eq!(
            period_from_str(Some("inf"), 30),
            Duration::from_secs(30 * 86_400)
        );
        assert_eq!(period_from_str(Some("1e300"), 30), Duration::MAX);
    }

    #[test]
    fn cloudflare_and_wrangler_production_config_invariants() {
        let cf_cfg = include_str!("../cloudflare.config.ts");
        for required in [
            "IdentityV3: exports.durableObject({ storage: \"sqlite\" })",
            "AttachmentV2: exports.durableObject({ storage: \"sqlite\" })",
            "IdentityV2: exports.durableObject({ state: \"deleted\" })",
            "name: isTest ? \"e2ee-chat-test\" : \"e2ee-chat\"",
            "exportName: \"IdentityV3\"",
            "exportName: \"AttachmentV2\"",
            "AUTH_RATE_LIMITER: bindings.rateLimit",
            "namespace: \"1001\"",
            "WS_RATE_LIMITER: bindings.rateLimit",
            "namespace: \"1002\"",
            "HANDSHAKE_RATE_LIMITER: bindings.rateLimit",
            "namespace: \"1003\"",
            "UPLOAD_RATE_LIMITER: bindings.rateLimit",
            "namespace: \"1004\"",
            "ICE_RATE_LIMITER: bindings.rateLimit",
            "namespace: \"1005\"",
            "RETENTION_DAYS: bindings.text(\"30\")",
            "FILE_RETENTION_DAYS: bindings.text(\"90\")",
            "SESSION_DAYS: bindings.text(\"30\")",
            "PASSWORD: bindings.secret()",
            "AUTH_KEY: bindings.secret()",
            "mode === \"turn-cloudflare\"",
            "mode === \"turn-coturn\"",
        ] {
            assert!(
                cf_cfg.contains(required),
                "cloudflare.config.ts missing production invariant: {required}"
            );
        }

        let wrangler_cfg = include_str!("../wrangler.config.ts");
        for required in [
            "assetsDirectory: \"../e2ee_chat_web/dist\"",
            "\"../e2ee_chat_signer/src\"",
            "\"../e2ee_chat_kdf/src\"",
            "\"../e2ee_chat_preview/src\"",
            "\"../e2ee_chat_web/Trunk.toml\"",
            "\"../e2ee_chat_web/init.js\"",
            "\"../e2ee_chat_web/scripts\"",
        ] {
            assert!(
                wrangler_cfg.contains(required),
                "wrangler.config.ts missing build/watch invariant: {required}"
            );
        }
    }
}
