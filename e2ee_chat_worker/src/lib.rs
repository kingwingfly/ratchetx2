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
use std::{cell::Cell, time::Duration};

use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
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
use worker::{
    Context, Cors, Date, Env, Headers, Method, Request, RequestInit, Response, Result, event,
};

pub use crate::objects::{AttachmentV2, IdentityV3};
use crate::objects::{ConnectV3Method, rpc};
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
    fn max_body(self) -> usize {
        match self {
            AttachmentProcedure::StartUpload
            | AttachmentProcedure::GetChunk
            | AttachmentProcedure::DeleteAttachment => 4 << 10,
            AttachmentProcedure::PutChunk => (2 << 20) + (4 << 10),
        }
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
        let stub = objects::identity(env, account_id.as_bytes())?;
        let reply = objects::call(
            &stub,
            rpc::ConnectV3 {
                method,
                server_id,
                account_id: account_id.to_bytes(),
                body: std::mem::take(&mut *body),
            },
        )
        .await?;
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
    #[cfg(feature = "conformance")]
    if request.method() == Method::Post && request.path() == "/conformance" {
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
    if request.method() == Method::Post && request.path() == "/conformance/pqc" {
        if !request_conformance_authorized(&request, &env)? {
            return with_security_headers(Response::error("unauthorized", 403)?);
        }
        return with_security_headers(conformance_pqc::handle(request).await?);
    }

    if request.path() == NOTIFICATIONS_PATH {
        return subscribe(request, &env).await;
    }
    if request.path() == "/ice" {
        return with_metadata(ice::handle(request, &env).await?);
    }
    if request.path() == "/auth" || request.path().starts_with("/auth/") {
        return with_metadata(auth::handle(request, &env).await?);
    }

    let path = request.path();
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

async fn call_connect<P: Procedure>(
    mut request: Request,
    env: &Env,
    procedure: P,
) -> Result<Response> {
    // Check sign-in BEFORE buffering the request body or invoking rate limiters / DOs.
    let auth_info = auth::signed_in_with_tag(&request, env);
    if procedure.requires_sign_in() && auth_info.is_none() {
        let message = "sign in to this server to use it";
        return respond(connect::error(ErrorKind::SignInRequired, message));
    }
    let content_type = request.headers().get("content-type")?;
    if let Some(response) = connect::check_content_type(content_type.as_deref()) {
        return respond(response);
    }
    // Enforce Connect RPC rate limiters BEFORE buffering the body or routing to DOs.
    // Returns Connect `Code::Unavailable` (HTTP 503 JSON + `Retry-After: 60`) — NEVER
    // `Code::ResourceExhausted` (`LimitExceeded`), which clients treat as permanent refusal.
    if let Some((binding, prefix)) = procedure.rate_limit() {
        let ip_key = auth::client_ip_key(&request);
        let tag_hash = auth_info.as_ref().map(|(_, hash)| hash);
        if !auth::check_rate_limits(env, binding, prefix, &ip_key, tag_hash).await {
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

    let response = match read_body(&mut request, procedure.max_body()).await? {
        Some(body) => {
            procedure
                .dispatch(env, &request, content_type.as_deref(), body)
                .await?
        }
        None => connect::error(ErrorKind::LimitExceeded, "request too large"),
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

/// The HTTP response of a Connect call's `response`.
fn respond(response: connect::Response) -> Result<Response> {
    let headers = Headers::new();
    headers.set("content-type", response.content_type)?;
    Ok(Response::from_bytes(response.body)?
        .with_status(response.status)
        .with_headers(headers))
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
/// [`SubscribeRequest`], and canonical unpadded base64url payload for forwarding to `IdentityV3`.
#[derive(Debug, PartialEq)]
struct ParsedWsSubprotocol {
    selected_protocol: &'static str,
    subscription: SubscribeRequest,
    canonical_b64: String,
}

/// Parses the offered `Sec-WebSocket-Protocol` header for `notify.v3`:
/// `["e2ee-notify.v3" | "notify.v3", "notify.v3.<b64url_nopad>"]`.
///
/// - Total header length `<= NOTIFICATIONS_MAX_HEADER_BYTES` (2,560 bytes).
/// - Exactly 2 non-empty comma-separated tokens: one clean protocol token (`e2ee-notify.v3` or
///   `notify.v3`) and one `notify.v3.<b64url_nopad>` token.
/// - Strict canonical unpadded base64url decoding (no `=` padding, no non-canonical trailing bits).
/// - Decoded protobuf length `<= NOTIFICATIONS_MAX_DECODED_BYTES` (1,536 bytes).
///
/// NEVER logs or echoes the subscription credential token.
fn parse_ws_subprotocol(header: &str) -> Option<ParsedWsSubprotocol> {
    if header.len() > NOTIFICATIONS_MAX_HEADER_BYTES {
        return None;
    }
    let mut selected_protocol: Option<&'static str> = None;
    let mut sub_b64: Option<&str> = None;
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
    // Enforce canonical unpadded base64url encoding (no non-canonical trailing bits or padding).
    if BASE64_URL_SAFE_NO_PAD.encode(raw.as_slice()) != b64 {
        return None;
    }
    let subscription = SubscribeRequest::decode(raw.as_slice()).ok()?;
    Some(ParsedWsSubprotocol {
        selected_protocol,
        subscription,
        canonical_b64: b64.to_owned(),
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
        return with_security_headers(Response::error("expected a WebSocket", 426)?);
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
        return with_security_headers(Response::error("cross-origin WebSocket refused", 403)?);
    }

    // Parse sign-in cookie (for both `WS_RATE_LIMITER` cookie-tag keying and auth enforcement).
    let auth_info = auth::signed_in_with_tag(&request, env);
    let ip_key = auth::client_ip_key(&request);
    let tag_hash = auth_info.as_ref().map(|(_, hash)| hash);
    if !auth::check_rate_limits(env, WS_RATE_LIMITER, "ws", &ip_key, tag_hash).await {
        let mut resp = Response::error("too many WebSocket upgrade attempts", 429)?;
        resp.headers_mut().set("retry-after", "60")?;
        return with_security_headers(resp);
    }
    if auth_info.is_none() {
        return with_security_headers(Response::error("sign in to this server to use it", 403)?);
    }

    // Parse and cheaply validate `SubscribeRequest` bounds/audience/timestamp at the Worker edge
    // BEFORE waking any Durable Object. NEVER log or echo the offered header value.
    let Some(protocol_header) = request
        .headers()
        .get("sec-websocket-protocol")?
        .map(protocol::Zeroizing::new)
    else {
        return with_security_headers(Response::error("missing subscription subprotocol", 400)?);
    };
    let Some(parsed) = parse_ws_subprotocol(&protocol_header) else {
        return with_security_headers(Response::error("malformed subscription", 400)?);
    };
    drop(protocol_header);
    let sub = &parsed.subscription;
    let Ok(account_id) = sub.account() else {
        return with_security_headers(Response::error("malformed subscription", 400)?);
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
        return with_security_headers(Response::error("malformed subscription", 400)?);
    }
    let expected_authority = server_id(env, &request)?;
    if sub.audience != expected_authority.as_str() {
        return with_security_headers(Response::error("invalid subscription", 401)?);
    }
    let now_ms = Date::now().as_millis();
    if sub.timestamp.abs_diff(now_ms) > protocol::MAX_CLOCK_SKEW {
        return with_security_headers(Response::error("invalid subscription", 401)?);
    }

    // Strip incoming `Cookie`, `Sec-WebSocket-Protocol`, and all internal headers BEFORE reading
    // header values so a client can never spoof trusted headers and the raw session cookie is
    // never re-materialized or forwarded to the Durable Object.
    let mut incoming_headers: Vec<(String, String)> = Vec::new();
    for name in request.headers().keys() {
        if is_stripped_subscribe_header(&name) {
            continue;
        }
        if let Some(value) = request.headers().get(&name)? {
            incoming_headers.push((name, value));
        }
    }
    let forward_headers = Headers::new();
    for (name, value) in forwarded_subscribe_headers(
        incoming_headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str())),
        &account_id,
        expected_authority.as_str(),
        parsed.selected_protocol,
        &parsed.canonical_b64,
        auth_info.map(|(claims, _)| claims.expires),
    ) {
        forward_headers.set(&name, &value)?;
    }

    let forwarded = Request::new_with_init(
        url.as_str(),
        RequestInit::new()
            .with_method(Method::Get)
            .with_headers(forward_headers),
    )?;
    objects::identity(env, account_id.as_bytes())?
        .fetch_with_request(forwarded)
        .await
}

fn parse_content_length(header: Option<&str>) -> Option<u64> {
    header?.trim().parse::<u64>().ok()
}

fn content_length_exceeds_limit(header: Option<&str>, limit: usize) -> bool {
    parse_content_length(header).is_some_and(|len| len > limit as u64)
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

async fn read_body_stream<S, E>(
    stream: S,
    limit: usize,
    _initial_capacity: usize,
) -> std::result::Result<Option<protocol::Zeroizing<Vec<u8>>>, E>
where
    S: Stream<Item = std::result::Result<Vec<u8>, E>>,
{
    let mut stream = std::pin::pin!(stream);
    // Hold every incoming chunk in `Zeroizing<Vec<u8>>` and coalesce multi-chunk streams into
    // bounded 64 KiB fixed-capacity `Zeroizing<Vec<u8>>` slabs so fragmented streams cannot
    // accumulate per-fragment heap allocations and neither growth reallocations nor stream/size
    // errors leave plaintext copies behind on the heap.
    let slab_cap = BODY_SLAB_BYTES.min(limit).max(1);
    let mut first_chunk: Option<protocol::Zeroizing<Vec<u8>>> = None;
    let mut slabs: Vec<protocol::Zeroizing<Vec<u8>>> = Vec::new();
    let mut total_len = 0usize;
    while let Some(chunk) = stream.next().await {
        let chunk = protocol::Zeroizing::new(chunk?);
        let Some(next_len) = total_len.checked_add(chunk.len()) else {
            return Ok(None);
        };
        if next_len > limit {
            return Ok(None);
        }
        total_len = next_len;
        if chunk.is_empty() {
            continue;
        }
        if slabs.is_empty() && first_chunk.is_none() {
            first_chunk = Some(chunk);
            continue;
        }
        if let Some(first) = first_chunk.take() {
            push_into_slabs(&mut slabs, first, slab_cap);
        }
        push_into_slabs(&mut slabs, chunk, slab_cap);
    }
    if total_len == 0 {
        return Ok(Some(protocol::Zeroizing::new(Vec::new())));
    }
    if let Some(only) = first_chunk {
        return Ok(Some(only));
    }
    if slabs.len() == 1 && slabs[0].capacity() <= total_len.saturating_mul(2) {
        return Ok(slabs.pop());
    }
    let mut body = protocol::Zeroizing::new(Vec::with_capacity(total_len));
    for slab in slabs.drain(..) {
        body.extend_from_slice(&slab);
        drop(slab);
    }
    Ok(Some(body))
}

/// The body of `request`; `None` if `Content-Length` or the streamed bytes exceed `limit`,
/// rejecting oversized bodies before buffering them in memory.
pub(crate) async fn read_body(
    request: &mut Request,
    limit: usize,
) -> Result<Option<protocol::Zeroizing<Vec<u8>>>> {
    let content_length = request.headers().get("content-length")?;
    if content_length_exceeds_limit(content_length.as_deref(), limit) {
        return Ok(None);
    }
    if request.inner().body().is_none() {
        return Ok(Some(protocol::Zeroizing::new(vec![])));
    }
    let hint = parse_content_length(content_length.as_deref())
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(0);
    let stream = request.stream()?;
    read_body_stream(stream, limit, hint).await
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
        }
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
        assert!(!content_length_exceeds_limit(None, 16));
        assert!(!content_length_exceeds_limit(Some("16"), 16));
        assert!(!content_length_exceeds_limit(Some(" 0 "), 16));
        assert!(!content_length_exceeds_limit(Some("not-a-number"), 16));
        assert!(content_length_exceeds_limit(Some("17"), 16));
        assert!(content_length_exceeds_limit(
            Some("18446744073709551615"),
            16
        ));

        block_on(async {
            let empty = read_body_stream(
                stream::iter(Vec::<std::result::Result<Vec<u8>, ()>>::new()),
                8,
                0,
            )
            .await
            .unwrap();
            assert_eq!(empty.as_deref().map(Vec::as_slice), Some(&[][..]));

            let exact = read_body_stream(
                stream::iter([Ok::<_, ()>(b"abcd".to_vec()), Ok(b"efgh".to_vec())]),
                8,
                8,
            )
            .await
            .unwrap();
            assert_eq!(exact.as_deref().map(Vec::as_slice), Some(&b"abcdefgh"[..]));

            let oversized = read_body_stream(
                stream::iter([
                    Ok::<_, &'static str>(b"12345".to_vec()),
                    Ok(b"6789".to_vec()),
                    Err("must not be polled after overflow"),
                ]),
                8,
                0,
            )
            .await
            .unwrap();
            assert_eq!(oversized, None);

            let frag_len = BODY_SLAB_BYTES + 4096;
            let expected: Vec<u8> = (0..frag_len).map(|i| (i % 251) as u8).collect();
            let fragmented = read_body_stream(
                stream::iter(expected.iter().copied().map(|b| Ok::<_, ()>(vec![b]))),
                frag_len,
                0,
            )
            .await
            .unwrap()
            .expect("within limit");
            assert_eq!(fragmented.as_slice(), expected.as_slice());

            let frag_over = read_body_stream(
                stream::iter((0..=frag_len).map(|i| Ok::<_, ()>(vec![(i % 251) as u8]))),
                frag_len,
                0,
            )
            .await
            .unwrap();
            assert_eq!(frag_over, None);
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
}
