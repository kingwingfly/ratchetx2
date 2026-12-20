//! Stateless, zero-knowledge `POST /ice` endpoint for WebRTC ICE (STUN/TURN) configuration.
//!
//! Trust & privacy properties:
//! - Strictly same-origin (`Sec-Fetch-Site` / `Origin` / `Referer`) and gated by the deployment's
//!   signed `__Host-e2ee-chat` session cookie and `ICE_RATE_LIMITER` (`20 / 60s`).
//! - Zero knowledge of calls: accepts no `account_id`, `peer`, or `call_id` parameters, touches no
//!   Durable Objects, and writes no storage.
//! - Every TURN/STUN variable and secret is optional so local development, E2E tests, and
//!   STUN-only deployments work without extra secrets.
//! - Resolution order:
//!   1. Cloudflare Realtime TURN (`TURN_KEY_ID` + `TURN_API_TOKEN`), bounded by an application-level
//!      timeout; if Cloudflare fails (or returns no usable TURN relay entries) and self-hosted
//!      coturn (`TURN_SECRET` + `TURN_URLS`) is also configured, falls back to coturn, otherwise
//!      fails closed with HTTP `502` on upstream error.
//!   2. Self-hosted coturn time-limited HMAC-SHA1 credentials (`TURN_SECRET` + `TURN_URLS`)
//!   3. Optional `STUN_URLS` (`stun:` / `stuns:`) included alongside TURN or standalone
//!   4. Empty `iceServers` with `relayAvailable: false` when unconfigured.

use std::{
    fmt,
    net::{Ipv4Addr, Ipv6Addr},
    pin::pin,
    time::Duration,
};

use base64::{Engine as _, prelude::BASE64_STANDARD};
use futures_util::future::{Either, select};
use serde::{Deserialize, Serialize};
use wasm_bindgen::JsValue;
use worker::{
    AbortController, AbortSignal, Date, Delay, Env, Fetch, Headers, Method, Request, RequestInit,
    Response, Result, console_error,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{BodyReadError, auth};

/// Rate-limiter binding gating `POST /ice` (`20 / 60s`).
pub(crate) const ICE_RATE_LIMITER: &str = "ICE_RATE_LIMITER";
/// Maximum accepted request body length on `POST /ice` (empty or `{}`).
pub(crate) const MAX_ICE_BODY_BYTES: usize = 1024;
/// Maximum accepted upstream Cloudflare Realtime TURN JSON response size (64 KiB).
const MAX_UPSTREAM_RESPONSE_BYTES: usize = 64 << 10;
/// Maximum final serialized `/ice` JSON response size (64 KiB).
const MAX_ICE_RESPONSE_BYTES: usize = 64 << 10;
/// Application-level deadline covering upstream Cloudflare TURN fetch + body consumption (10 s).
const CLOUDFLARE_TURN_TIMEOUT_MS: u64 = 10_000;
/// Fixed slab size used when coalescing multi-chunk upstream TURN responses into `Zeroizing` memory.
const UPSTREAM_SLAB_BYTES: usize = 4 << 10;
/// Maximum accepted length of a single STUN/TURN URI.
const MAX_ICE_URL_LEN: usize = 256;
/// Maximum number of validated URLs accepted from a single `STUN_URLS` or `TURN_URLS` variable.
const MAX_CONFIGURED_ICE_URLS: usize = 16;
/// Maximum number of ICE server entries accepted from an upstream provider response.
const MAX_UPSTREAM_ICE_SERVERS: usize = 16;
/// Default ephemeral TURN credential lifetime (1 hour).
pub(crate) const DEFAULT_TURN_TTL_SECONDS: u64 = 3600;
/// Minimum clamped TURN credential lifetime (1 minute).
pub(crate) const MIN_TURN_TTL_SECONDS: u64 = 60;
/// Maximum clamped TURN credential lifetime (24 hours).
pub(crate) const MAX_TURN_TTL_SECONDS: u64 = 86_400;
/// Maximum length of a Cloudflare Realtime TURN key identifier.
const MAX_TURN_KEY_ID_LEN: usize = 128;

const CLOUDFLARE_TURN_API_PREFIX: &str = "https://rtc.live.cloudflare.com/v1/turn/keys/";
const CLOUDFLARE_TURN_API_SUFFIX: &str = "/credentials/generate-ice-servers";

/// Normalized WebRTC `RTCIceServer` entry serialized by `POST /ice`.
///
/// Redacts `username` and `credential` in [`fmt::Debug`] and zeroizes both on drop.
#[derive(PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct IceServer {
    pub urls: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
}

impl Drop for IceServer {
    fn drop(&mut self) {
        if let Some(ref mut user) = self.username {
            user.zeroize();
        }
        if let Some(ref mut cred) = self.credential {
            cred.zeroize();
        }
    }
}

impl fmt::Debug for IceServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IceServer")
            .field("urls", &self.urls)
            .field("has_username", &self.username.is_some())
            .field("has_credential", &self.credential.is_some())
            .finish()
    }
}

/// JSON response payload of `POST /ice` (redacts credentials in [`fmt::Debug`]).
#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct IceResponse {
    pub ice_servers: Vec<IceServer>,
    pub relay_available: bool,
    pub ttl: u64,
}

impl fmt::Debug for IceResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IceResponse")
            .field("ice_servers", &self.ice_servers)
            .field("relay_available", &self.relay_available)
            .field("ttl", &self.ttl)
            .finish()
    }
}

#[derive(Serialize)]
struct CloudflareTurnRequest {
    ttl: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CloudflareTurnEnvelope {
    ice_servers: CloudflareIceServersField,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum CloudflareIceServersField {
    One(RawIceServer),
    Many(Vec<RawIceServer>),
}

#[derive(Deserialize)]
struct RawIceServer {
    urls: RawUrlsField,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    credential: Option<String>,
}

impl Drop for RawIceServer {
    fn drop(&mut self) {
        if let Some(ref mut user) = self.username {
            user.zeroize();
        }
        if let Some(ref mut cred) = self.credential {
            cred.zeroize();
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawUrlsField {
    One(String),
    Many(Vec<String>),
}

fn mint_configured_coturn(
    turn_secret: Zeroizing<String>,
    turn_urls_raw: &str,
    ttl: u64,
) -> std::result::Result<Option<IceServer>, &'static str> {
    let turn_urls = parse_ice_urls(turn_urls_raw, &["turn", "turns"]);
    if turn_urls.is_empty() {
        return Ok(None);
    }
    let mut nonce = Zeroizing::new([0u8; 16]);
    if getrandom::fill(&mut *nonce).is_err() {
        return Err("random number generator unavailable");
    }
    let now_secs = Date::now().as_millis() / 1000;
    let (username, credential) =
        mint_coturn_credentials(turn_secret.as_bytes(), now_secs, ttl, &nonce);
    drop(turn_secret);
    drop(nonce);
    Ok(Some(IceServer {
        urls: turn_urls,
        username: Some(username),
        credential: Some(credential),
    }))
}

/// Answer `POST /ice`: same-origin, cookie-authenticated, rate-limited, zero-knowledge ICE
/// configuration.
pub async fn handle(mut request: Request, env: &Env) -> Result<Response> {
    if request.method() != Method::Post {
        let headers = Headers::new();
        headers.set("allow", "POST")?;
        return with_no_cache(Response::error("method not allowed", 405)?.with_headers(headers));
    }

    if !auth::same_origin(&request, env)? {
        return with_no_cache(Response::error("not from this server's page", 403)?);
    }

    let Some((_claims, tag_hash)) = auth::signed_in_with_tag(&request, env) else {
        let mut resp = Response::error("sign in to this server to use it", 401)?;
        resp.headers_mut()
            .set("www-authenticate", "Cookie realm=\"e2ee-chat\"")?;
        return with_no_cache(resp);
    };

    let ip_key = auth::client_ip_key(&request);
    if !auth::check_rate_limits(env, ICE_RATE_LIMITER, "ice", &ip_key, Some(&tag_hash)).await {
        let mut resp = Response::error("too many ICE credential requests", 429)?;
        resp.headers_mut().set("retry-after", "60")?;
        return with_no_cache(resp);
    }

    // Drain/enforce body cap; contents are intentionally ignored (zero-knowledge).
    match crate::read_body(&mut request, MAX_ICE_BODY_BYTES).await {
        Ok(_body) => {}
        Err(BodyReadError::TooLarge) => {
            return with_no_cache(Response::error("request body too large", 413)?);
        }
        Err(BodyReadError::InvalidContentLength | BodyReadError::Incomplete) => {
            return with_no_cache(Response::error("malformed request body", 400)?);
        }
        Err(BodyReadError::Transport(err)) => {
            console_error!("ICE request body read failed: {err}");
            return with_no_cache(Response::error("failed reading request body", 503)?);
        }
    }

    let ttl = parse_ttl_seconds(read_var(env, "TURN_TTL_SECONDS").as_deref());
    let mut response_ttl = ttl;
    let stun_urls = read_var(env, "STUN_URLS")
        .map(|raw| parse_ice_urls(&raw, &["stun", "stuns"]))
        .unwrap_or_default();

    let mut ice_servers = Vec::new();
    let mut relay_available = false;

    if !stun_urls.is_empty() {
        ice_servers.push(IceServer {
            urls: stun_urls,
            username: None,
            credential: None,
        });
    }

    let cf_key_id = read_var(env, "TURN_KEY_ID");
    let cf_api_token = read_trimmed_secret(env, "TURN_API_TOKEN")
        .or_else(|| read_trimmed_secret(env, "TURN_KEY_API_TOKEN"));
    let coturn_secret = read_trimmed_secret(env, "TURN_SECRET");
    let coturn_urls = read_var(env, "TURN_URLS");
    let has_cf_key_id = cf_key_id.is_some();
    let has_cf_api_token = cf_api_token.is_some();
    let has_coturn_secret = coturn_secret.is_some();
    let has_coturn_urls = coturn_urls.is_some();

    if let (Some(key_id), Some(api_token)) = (cf_key_id.as_deref(), cf_api_token) {
        let started_ms = Date::now().as_millis();
        match fetch_cloudflare_turn_with_deadline(key_id, api_token, ttl).await {
            Ok(servers) => {
                let elapsed_secs = Date::now().as_millis().saturating_sub(started_ms) / 1000;
                response_ttl = ttl.saturating_sub(elapsed_secs).max(1);
                let has_relay = servers_have_relay(&servers);
                ice_servers.extend(servers);
                if has_relay {
                    drop(coturn_secret);
                    relay_available = true;
                } else if let (Some(turn_secret), Some(turn_urls_raw)) =
                    (coturn_secret, coturn_urls.as_deref())
                {
                    // Cloudflare returned STUN-only (e.g., stripped unusable TURN entries), while
                    // self-hosted coturn is explicitly configured: mint coturn relay credentials so
                    // relay-only clients still receive a working relay.
                    match mint_configured_coturn(turn_secret, turn_urls_raw, ttl) {
                        Ok(Some(server)) => {
                            ice_servers.push(server);
                            relay_available = true;
                            response_ttl = ttl;
                        }
                        Ok(None) => {
                            return with_no_cache(Response::error(
                                "TURN credential provider returned no relay servers",
                                502,
                            )?);
                        }
                        Err(msg) => return with_no_cache(Response::error(msg, 500)?),
                    }
                } else {
                    return with_no_cache(Response::error(
                        "TURN credential provider returned no relay servers",
                        502,
                    )?);
                }
            }
            Err(reason) => {
                console_error!("Cloudflare Realtime TURN fetch failed: {reason}");
                // Optional resilience fallback to explicitly configured coturn; otherwise fail
                // closed with 502 so relay-only clients know TURN is unavailable.
                if let (Some(turn_secret), Some(turn_urls_raw)) =
                    (coturn_secret, coturn_urls.as_deref())
                {
                    match mint_configured_coturn(turn_secret, turn_urls_raw, ttl) {
                        Ok(Some(server)) => {
                            ice_servers.push(server);
                            relay_available = true;
                        }
                        Ok(None) => {
                            return with_no_cache(Response::error(
                                "TURN credential provider unavailable",
                                502,
                            )?);
                        }
                        Err(msg) => return with_no_cache(Response::error(msg, 500)?),
                    }
                } else {
                    return with_no_cache(Response::error(
                        "TURN credential provider unavailable",
                        502,
                    )?);
                }
            }
        }
    } else if let (Some(turn_secret), Some(turn_urls_raw)) = (coturn_secret, coturn_urls.as_deref())
    {
        if let Some(warn_msg) =
            diagnose_partial_turn_config(has_cf_key_id, has_cf_api_token, false, false)
        {
            console_error!("{warn_msg}; falling back to coturn");
        }
        match mint_configured_coturn(turn_secret, turn_urls_raw, ttl) {
            Ok(Some(server)) => {
                ice_servers.push(server);
                relay_available = true;
            }
            Ok(None) => {
                return with_no_cache(Response::error(
                    "TURN_URLS has no valid turn/turns URLs",
                    500,
                )?);
            }
            Err(msg) => return with_no_cache(Response::error(msg, 500)?),
        }
    } else if let Some(err_msg) = diagnose_partial_turn_config(
        has_cf_key_id,
        has_cf_api_token,
        has_coturn_secret,
        has_coturn_urls,
    ) {
        console_error!("{err_msg}");
        return with_no_cache(Response::error(
            "TURN credential provider is misconfigured",
            500,
        )?);
    }

    let payload = IceResponse {
        ice_servers,
        relay_available,
        ttl: response_ttl,
    };
    let mut body = Zeroizing::new(Vec::with_capacity(512));
    serde_json::to_writer(&mut *body, &payload)?;
    drop(payload);
    if body.len() > MAX_ICE_RESPONSE_BYTES {
        drop(body);
        console_error!("serialized /ice response exceeded safety cap");
        return with_no_cache(Response::error(
            "TURN credential provider unavailable",
            502,
        )?);
    }
    let resp = crate::zeroized_bytes_response(200, "application/json", body)?;
    with_no_cache(resp)
}

fn with_no_cache(mut response: Response) -> Result<Response> {
    let headers = response.headers_mut();
    headers.set("cache-control", "no-store")?;
    headers.set("pragma", "no-cache")?;
    Ok(response)
}

fn read_var(env: &Env, name: &str) -> Option<String> {
    env.var(name)
        .ok()
        .or_else(|| env.secret(name).ok())
        .map(|v| v.to_string().trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn read_trimmed_secret(env: &Env, name: &str) -> Option<Zeroizing<String>> {
    let raw = auth::secret_or_var(env, name)?;
    if raw.trim().is_empty() {
        return None;
    }
    Some(raw)
}

/// Detects partially configured TURN credentials so half-configured deployments (for example,
/// `TURN_KEY_ID` added as a plain-text Dashboard variable and wiped on `cf deploy` while
/// `TURN_API_TOKEN` survived as a Secret) fail closed with HTTP `500` instead of silently
/// downgrading clients to `relayAvailable: false` / direct P2P.
pub(crate) fn diagnose_partial_turn_config(
    has_cf_key_id: bool,
    has_cf_api_token: bool,
    has_coturn_secret: bool,
    has_coturn_urls: bool,
) -> Option<&'static str> {
    match (has_cf_key_id, has_cf_api_token) {
        (true, false) => {
            return Some(
                "incomplete Cloudflare Realtime TURN configuration: TURN_KEY_ID is set, but \
                 TURN_API_TOKEN (or TURN_KEY_API_TOKEN) is missing; configure both as Cloudflare \
                 Secrets",
            );
        }
        (false, true) => {
            return Some(
                "incomplete Cloudflare Realtime TURN configuration: TURN_API_TOKEN is set, but \
                 TURN_KEY_ID is missing (configure both as Cloudflare Secrets, not plain-text \
                 Dashboard Variables which `cf deploy` removes)",
            );
        }
        _ => {}
    }
    match (has_coturn_secret, has_coturn_urls) {
        (true, false) => Some(
            "incomplete coturn configuration: TURN_SECRET is set, but TURN_URLS is missing \
             (configure both as Cloudflare Secrets, not plain-text Dashboard Variables)",
        ),
        (false, true) => Some(
            "incomplete coturn configuration: TURN_URLS is set, but TURN_SECRET is missing; \
             configure both as Cloudflare Secrets",
        ),
        _ => None,
    }
}

/// Parses `TURN_TTL_SECONDS`, defaulting to [`DEFAULT_TURN_TTL_SECONDS`] (3600) and clamping to
/// `60..=86400`.
pub(crate) fn parse_ttl_seconds(raw: Option<&str>) -> u64 {
    raw.and_then(|s| s.trim().parse::<u64>().ok())
        .map_or(DEFAULT_TURN_TTL_SECONDS, |ttl| {
            ttl.clamp(MIN_TURN_TTL_SECONDS, MAX_TURN_TTL_SECONDS)
        })
}

fn is_valid_turn_key_id(key_id: &str) -> bool {
    !key_id.is_empty()
        && key_id.len() <= MAX_TURN_KEY_ID_LEN
        && key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn is_compressed_content_encoding(header: Option<&str>) -> bool {
    header
        .map(str::trim)
        .is_some_and(|enc| !enc.is_empty() && !enc.eq_ignore_ascii_case("identity"))
}

async fn read_bounded_response(
    response: Response,
    limit: usize,
) -> std::result::Result<Zeroizing<Vec<u8>>, &'static str> {
    let content_encoding = response
        .headers()
        .get("content-encoding")
        .map_err(|_| "failed reading upstream TURN headers")?;
    // `workerd` transparently decompresses responses with a non-identity `Content-Encoding` while
    // leaving the original compressed `Content-Length` header intact; skip exact length matching
    // in that case while still enforcing `limit` on every decoded byte read.
    let check_content_length = !is_compressed_content_encoding(content_encoding.as_deref());
    crate::read_bounded_worker_response(response, limit, UPSTREAM_SLAB_BYTES, check_content_length)
        .await
        .map_err(|err| match err {
            BodyReadError::TooLarge => "upstream TURN response exceeded size cap",
            BodyReadError::Incomplete => "upstream TURN response truncated",
            BodyReadError::InvalidContentLength => "malformed upstream TURN content-length",
            BodyReadError::Transport(_) => "failed reading upstream TURN response",
        })
}

/// Aborts an upstream Fetch + response body stream on drop unless explicitly disarmed after the
/// response has been fully consumed.
struct AbortOnDrop(Option<AbortController>);

impl AbortOnDrop {
    fn abort_now(&mut self) {
        if let Some(controller) = self.0.take() {
            controller.abort();
        }
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.abort_now();
    }
}

async fn fetch_cloudflare_turn_with_deadline(
    key_id: &str,
    api_token: Zeroizing<String>,
    ttl: u64,
) -> std::result::Result<Vec<IceServer>, &'static str> {
    let controller = AbortController::default();
    let signal = controller.signal();
    let mut abort_guard = AbortOnDrop(Some(controller));
    let fetch_fut = pin!(fetch_cloudflare_turn(key_id, api_token, ttl, &signal));
    let timeout_fut = pin!(Delay::from(Duration::from_millis(
        CLOUDFLARE_TURN_TIMEOUT_MS
    )));
    match select(fetch_fut, timeout_fut).await {
        Either::Left((Ok(servers), _)) => {
            abort_guard.disarm();
            Ok(servers)
        }
        Either::Left((Err(reason), _)) => {
            abort_guard.abort_now();
            Err(reason)
        }
        Either::Right(((), _)) => {
            // Explicitly abort the upstream fetch & stream BEFORE `fetch_fut` drops.
            abort_guard.abort_now();
            Err("upstream TURN request timed out")
        }
    }
}

async fn fetch_cloudflare_turn(
    key_id: &str,
    api_token: Zeroizing<String>,
    ttl: u64,
    signal: &AbortSignal,
) -> std::result::Result<Vec<IceServer>, &'static str> {
    if !is_valid_turn_key_id(key_id) {
        return Err("invalid TURN_KEY_ID format");
    }
    let url = format!("{CLOUDFLARE_TURN_API_PREFIX}{key_id}{CLOUDFLARE_TURN_API_SUFFIX}");
    let headers = Headers::new();
    let bearer = Zeroizing::new(format!("Bearer {}", api_token.trim()));
    headers
        .set("authorization", bearer.as_str())
        .map_err(|_| "failed to set authorization header")?;
    drop(bearer);
    drop(api_token);
    headers
        .set("content-type", "application/json")
        .map_err(|_| "failed to set content-type header")?;

    let req_body = serde_json::to_string(&CloudflareTurnRequest { ttl })
        .map_err(|_| "failed to encode TURN request")?;
    let request = Request::new_with_init(
        &url,
        RequestInit::new()
            .with_method(Method::Post)
            .with_headers(headers)
            .with_body(Some(JsValue::from_str(&req_body))),
    )
    .map_err(|_| "failed to build TURN request")?;

    let response = Fetch::Request(request)
        .send_with_signal(signal)
        .await
        .map_err(|_| "upstream TURN request failed")?;
    if !(200..300).contains(&response.status_code()) {
        return Err("upstream TURN provider returned non-2xx status");
    }
    let bytes = read_bounded_response(response, MAX_UPSTREAM_RESPONSE_BYTES).await?;
    normalize_cloudflare_turn_response(&bytes)
}

fn is_turn_url(url: &str) -> bool {
    url.starts_with("turn:") || url.starts_with("turns:")
}

/// Normalizes a Cloudflare Realtime TURN JSON response (accepting both single-object and array
/// `iceServers`, and single-string or array `urls` per entry), validating every URI scheme and
/// requiring non-empty `username` AND `credential` for any retained `turn:`/`turns:` URL per
/// WebRTC `setConfiguration` requirements.
///
/// Evaluates credential completeness BEFORE applying [`MAX_CONFIGURED_ICE_URLS`] so:
/// - unusable TURN URLs lacking credentials never crowd out trailing STUN URLs;
/// - valid credentialed TURN URLs are preserved even when preceded by >= 16 STUN URLs;
/// - entries that end up STUN-only omit `username` and `credential`.
pub(crate) fn normalize_cloudflare_turn_response(
    bytes: &[u8],
) -> std::result::Result<Vec<IceServer>, &'static str> {
    let parsed: CloudflareTurnEnvelope =
        serde_json::from_slice(bytes).map_err(|_| "malformed upstream TURN JSON")?;
    let raw_list = match parsed.ice_servers {
        CloudflareIceServersField::One(single) => vec![single],
        CloudflareIceServersField::Many(many) => many,
    };
    if raw_list.len() > MAX_UPSTREAM_ICE_SERVERS {
        return Err("upstream TURN response returned too many server entries");
    }
    let mut normalized = Vec::with_capacity(raw_list.len());
    for mut entry in raw_list {
        let candidate_urls =
            match std::mem::replace(&mut entry.urls, RawUrlsField::Many(Vec::new())) {
                RawUrlsField::One(u) => vec![u],
                RawUrlsField::Many(list) => list,
            };
        // Move opaque credentials into `Zeroizing` guards without silently rewriting them via
        // `trim().to_owned()`; partial or whitespace-only credentials are wiped on drop.
        let mut username = entry.username.take().map(Zeroizing::new);
        let mut credential = entry.credential.take().map(Zeroizing::new);
        let has_complete_creds = username.as_deref().is_some_and(|u| !u.trim().is_empty())
            && credential.as_deref().is_some_and(|c| !c.trim().is_empty());

        if !has_complete_creds {
            drop(username);
            drop(credential);
            // TURN URLs without complete credentials fail WebRTC configuration; validate STUN URLs
            // directly so credential-less TURN entries cannot exhaust the URL cap.
            let mut stun_urls = Vec::new();
            for url in candidate_urls {
                if stun_urls.len() >= MAX_CONFIGURED_ICE_URLS {
                    break;
                }
                if let Some(clean) = normalize_ice_url(&url, &["stun", "stuns"])
                    && !stun_urls.contains(&clean)
                {
                    stun_urls.push(clean);
                }
            }
            if stun_urls.is_empty() {
                continue;
            }
            normalized.push(IceServer {
                urls: stun_urls,
                username: None,
                credential: None,
            });
            continue;
        }

        // With complete credentials, collect deduplicated valid STUN and TURN URLs in original
        // order while reserving capacity for usable TURN relays if combined entries exceed
        // `MAX_CONFIGURED_ICE_URLS`.
        let mut tagged_urls: Vec<(bool, String)> = Vec::new();
        let mut turn_count = 0usize;
        let mut stun_count = 0usize;
        for url in candidate_urls {
            let Some(clean) = normalize_ice_url(&url, &["stun", "stuns", "turn", "turns"]) else {
                continue;
            };
            let is_turn = is_turn_url(&clean);
            if (is_turn && turn_count >= MAX_CONFIGURED_ICE_URLS)
                || (!is_turn && stun_count >= MAX_CONFIGURED_ICE_URLS)
            {
                continue;
            }
            if tagged_urls.iter().any(|(_, existing)| existing == &clean) {
                continue;
            }
            if is_turn {
                turn_count += 1;
            } else {
                stun_count += 1;
            }
            tagged_urls.push((is_turn, clean));
        }
        if tagged_urls.is_empty() {
            drop(username);
            drop(credential);
            continue;
        }
        if turn_count == 0 {
            // STUN-only entry: omit credentials so unnecessary secrets are never forwarded.
            drop(username);
            drop(credential);
            normalized.push(IceServer {
                urls: tagged_urls.into_iter().map(|(_, u)| u).collect(),
                username: None,
                credential: None,
            });
            continue;
        }
        let stun_budget = MAX_CONFIGURED_ICE_URLS.saturating_sub(turn_count);
        let mut kept_stuns = 0usize;
        let mut valid_urls = Vec::with_capacity(tagged_urls.len().min(MAX_CONFIGURED_ICE_URLS));
        for (is_turn, url) in tagged_urls {
            if is_turn {
                valid_urls.push(url);
            } else if kept_stuns < stun_budget {
                kept_stuns += 1;
                valid_urls.push(url);
            }
        }
        normalized.push(IceServer {
            urls: valid_urls,
            username: username.take().map(|mut z| std::mem::take(&mut *z)),
            credential: credential.take().map(|mut z| std::mem::take(&mut *z)),
        });
    }
    if normalized.is_empty() {
        return Err("upstream TURN response contained no valid ICE servers");
    }
    Ok(normalized)
}

fn servers_have_relay(servers: &[IceServer]) -> bool {
    servers.iter().any(|server| {
        server.username.is_some()
            && server.credential.is_some()
            && server.urls.iter().any(|u| is_turn_url(u))
    })
}

/// Parses a comma-separated list of ICE URIs, keeping only entries matching `allowed_schemes` and
/// valid RFC 7064/7065 host/port/transport syntax (deduplicated, preserving order).
pub(crate) fn parse_ice_urls(raw: &str, allowed_schemes: &[&str]) -> Vec<String> {
    let mut urls = Vec::new();
    for part in raw.split(',') {
        if urls.len() >= MAX_CONFIGURED_ICE_URLS {
            break;
        }
        if let Some(clean) = normalize_ice_url(part, allowed_schemes)
            && !urls.contains(&clean)
        {
            urls.push(clean);
        }
    }
    urls
}

/// Validates and canonicalizes a single STUN/TURN URI per RFC 7064 / RFC 7065.
pub(crate) fn normalize_ice_url(raw: &str, allowed_schemes: &[&str]) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_ICE_URL_LEN
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return None;
    }
    let (scheme_raw, rest) = trimmed.split_once(':')?;
    let scheme = scheme_raw.to_ascii_lowercase();
    if !allowed_schemes.iter().any(|&allowed| allowed == scheme) {
        return None;
    }
    if rest.is_empty() || rest.starts_with("//") || rest.contains(['/', '@', '#']) {
        return None;
    }
    let is_turn = matches!(scheme.as_str(), "turn" | "turns");
    let (host_port, query_norm) = match rest.split_once('?') {
        Some((hp, q)) => {
            if !is_turn {
                return None;
            }
            let q_lower = q.to_ascii_lowercase();
            if q_lower != "transport=udp" && q_lower != "transport=tcp" {
                return None;
            }
            (hp, Some(q_lower))
        }
        None => (rest, None),
    };

    let canonical_hp = normalize_host_port(host_port)?;
    match query_norm {
        Some(q) => Some(format!("{scheme}:{canonical_hp}?{q}")),
        None => Some(format!("{scheme}:{canonical_hp}")),
    }
}

fn normalize_host_port(host_port: &str) -> Option<String> {
    if host_port.is_empty() {
        return None;
    }
    if let Some(after_open) = host_port.strip_prefix('[') {
        let (addr_str, after_close) = after_open.split_once(']')?;
        let addr: Ipv6Addr = addr_str.parse().ok()?;
        return match after_close {
            "" => Some(format!("[{addr}]")),
            port_part => {
                let port = parse_port(port_part.strip_prefix(':')?)?;
                Some(format!("[{addr}]:{port}"))
            }
        };
    }

    let (host_raw, port_opt) = match host_port.split_once(':') {
        Some((host, port_str)) => {
            // Unbracketed IPv6 or extra colons are invalid in STUN/TURN URIs.
            if port_str.contains(':') {
                return None;
            }
            (host, Some(parse_port(port_str)?))
        }
        None => (host_port, None),
    };

    let host = if let Ok(v4) = host_raw.parse::<Ipv4Addr>() {
        v4.to_string()
    } else if is_valid_hostname(host_raw) {
        host_raw.to_ascii_lowercase()
    } else {
        return None;
    };

    match port_opt {
        Some(port) => Some(format!("{host}:{port}")),
        None => Some(host),
    }
}

fn parse_port(raw: &str) -> Option<u16> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = raw.parse().ok()?;
    (port > 0).then_some(port)
}

fn is_valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Mints a time-limited coturn TURN REST API credential pair
/// (`username = "<expiry>:<16-byte-random-hex>"`, `credential = base64(HMAC-SHA1(secret, username))`).
pub(crate) fn mint_coturn_credentials(
    secret: &[u8],
    now_secs: u64,
    ttl_secs: u64,
    nonce: &[u8; 16],
) -> (String, String) {
    let expiry = now_secs.saturating_add(ttl_secs);
    let username = format!("{expiry}:{}", crate::hex(nonce));
    let mac = hmac_sha1(secret, username.as_bytes());
    let credential = BASE64_STANDARD.encode(mac.as_slice());
    (username, credential)
}

/// Self-contained FIPS 180-4 SHA-1 hasher (zero external dependencies; used strictly for RFC 2104
/// HMAC-SHA1 coturn TURN REST API credential minting).
#[derive(Zeroize, ZeroizeOnDrop)]
struct Sha1 {
    state: [u32; 5],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha1 {
    fn new() -> Self {
        Self {
            state: [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = Zeroizing::new(self.buf);
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: &[u8; 64] = data[..64].try_into().expect("slice len >= 64");
            self.compress(block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> Zeroizing<[u8; 20]> {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = Zeroizing::new(self.buf);
            self.compress(&block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let final_block = Zeroizing::new(self.buf);
        self.compress(&final_block);

        let mut out = Zeroizing::new([0u8; 20]);
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = Zeroizing::new([0u32; 80]);
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let [mut a, mut b, mut c, mut d, mut e] = self.state;
        for (i, &word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
    }
}

/// Self-contained RFC 2104 HMAC-SHA1 over FIPS 180-4 SHA-1.
pub(crate) fn hmac_sha1(key: &[u8], message: &[u8]) -> Zeroizing<[u8; 20]> {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = Zeroizing::new([0u8; BLOCK_SIZE]);
    if key.len() > BLOCK_SIZE {
        let mut hasher = Sha1::new();
        hasher.update(key);
        let hashed = hasher.finalize();
        key_block[..20].copy_from_slice(hashed.as_slice());
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; BLOCK_SIZE]);
    let mut opad = Zeroizing::new([0x5cu8; BLOCK_SIZE]);
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha1::new();
    inner.update(ipad.as_slice());
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha1::new();
    outer.update(opad.as_slice());
    outer.update(inner_digest.as_slice());
    outer.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha1_hex(input: &[u8]) -> String {
        let mut h = Sha1::new();
        h.update(input);
        crate::hex(h.finalize().as_slice())
    }

    fn hmac_sha1_hex(key: &[u8], msg: &[u8]) -> String {
        crate::hex(hmac_sha1(key, msg).as_slice())
    }

    #[test]
    fn fips_180_4_sha1_test_vectors() {
        assert_eq!(sha1_hex(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            sha1_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
        // Streaming chunked update across block boundaries matches single update.
        let long = vec![b'a'; 1_000_000];
        assert_eq!(sha1_hex(&long), "34aa973cd4c4daa4f61eeb2bdbad27316534016f");
        let mut streamed = Sha1::new();
        for chunk in long.chunks(73) {
            streamed.update(chunk);
        }
        assert_eq!(
            crate::hex(streamed.finalize().as_slice()),
            "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
        );
    }

    #[test]
    fn rfc_2202_hmac_sha1_test_vectors() {
        // Case 1
        assert_eq!(
            hmac_sha1_hex(&[0x0b; 20], b"Hi There"),
            "b617318655057264e28bc0b6fb378c8ef146be00"
        );
        // Case 2
        assert_eq!(
            hmac_sha1_hex(b"Jefe", b"what do ya want for nothing?"),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
        // Case 3
        assert_eq!(
            hmac_sha1_hex(&[0xaa; 20], &[0xdd; 50]),
            "125d7342b9ac11cd91a39af48aa17b4f63f175d3"
        );
        // Case 4
        let k4: Vec<u8> = (1u8..=25u8).collect();
        assert_eq!(
            hmac_sha1_hex(&k4, &[0xcd; 50]),
            "4c9007f4026250c6bc8414f9bf50c86c2d7235da"
        );
        // Case 5
        assert_eq!(
            hmac_sha1_hex(&[0x0c; 20], b"Test With Truncation"),
            "4c1a03424b55e07fe7f27be1d58bb9324a9a5a04"
        );
        // Case 6 (key > 64 bytes -> hashed first)
        assert_eq!(
            hmac_sha1_hex(
                &[0xaa; 80],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            ),
            "aa4ae5e15272d00e95705637ce8a3b55ed402112"
        );
        // Case 7 (key > 64 bytes and message > 64 bytes)
        assert_eq!(
            hmac_sha1_hex(
                &[0xaa; 80],
                b"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data"
            ),
            "e8e99d0f45237d786d6bbaa7965c7808bbff1a91"
        );
    }

    #[test]
    fn coturn_credential_format_and_hmac_match_spec() {
        let nonce = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ];
        let (username, credential) =
            mint_coturn_credentials(b"super-secret-coturn-key", 1_700_000_000, 3600, &nonce);
        assert_eq!(username, "1700003600:0123456789abcdeffedcba9876543210");
        let expected_mac = hmac_sha1(b"super-secret-coturn-key", username.as_bytes());
        assert_eq!(credential, BASE64_STANDARD.encode(expected_mac.as_slice()));
        assert_eq!(credential.len(), 28);
        assert!(credential.ends_with('='));
    }

    #[test]
    fn ttl_parsing_defaults_and_clamps_bounds() {
        assert_eq!(parse_ttl_seconds(None), 3600);
        assert_eq!(parse_ttl_seconds(Some("")), 3600);
        assert_eq!(parse_ttl_seconds(Some("   ")), 3600);
        assert_eq!(parse_ttl_seconds(Some("abc")), 3600);
        assert_eq!(parse_ttl_seconds(Some("-10")), 3600);
        assert_eq!(parse_ttl_seconds(Some("0")), 60);
        assert_eq!(parse_ttl_seconds(Some("59")), 60);
        assert_eq!(parse_ttl_seconds(Some("60")), 60);
        assert_eq!(parse_ttl_seconds(Some(" 600 ")), 600);
        assert_eq!(parse_ttl_seconds(Some("86400")), 86_400);
        assert_eq!(parse_ttl_seconds(Some("999999")), 86_400);
    }

    #[test]
    fn ice_url_validation_filters_schemes_and_normalizes_valid_uris() {
        assert_eq!(
            parse_ice_urls(
                " STUN:Stun.Example.COM:3478 , stuns:stun2.example.com , http://evil.example , turn:turn.example.com:3478 , stun:stun.example.com:3478 , stun:[2001:0db8::1]:3478 ",
                &["stun", "stuns"]
            ),
            vec![
                "stun:stun.example.com:3478",
                "stuns:stun2.example.com",
                "stun:[2001:db8::1]:3478",
            ]
        );
        assert_eq!(
            parse_ice_urls(
                "turn:turn.example.com:3478?transport=UDP, TURNS:Turn.Example.Com:5349?transport=tcp, turn:192.0.2.1:3478, turn:[2001:db8::1]:3478?transport=tcp, stun:stun.example.com:3478",
                &["turn", "turns"]
            ),
            vec![
                "turn:turn.example.com:3478?transport=udp",
                "turns:turn.example.com:5349?transport=tcp",
                "turn:192.0.2.1:3478",
                "turn:[2001:db8::1]:3478?transport=tcp",
            ]
        );

        for invalid in [
            "",
            "   ",
            "stun:",
            "turn:",
            "stun://stun.example.com:3478",
            "turn://turn.example.com:3478",
            "http://example.com",
            "javascript:alert(1)",
            "stun:stun.example.com:0",
            "stun:stun.example.com:65536",
            "stun:stun.example.com:abc",
            "stun:user@stun.example.com",
            "stun:stun.example.com/path",
            "stun:stun.example.com#frag",
            "stun:stun.example.com:3478?transport=udp",
            "turn:turn.example.com:3478?transport=sctp",
            "turn:turn.example.com:3478?foo=bar",
            "turn:2001:db8::1:3478",
            "turn:[not-ipv6]:3478",
            "turn:-bad.example.com:3478",
            "turn:bad-.example.com:3478",
            "turn:a..b.example.com:3478",
            "turn:bad host.example.com:3478",
            "turn:turn.example.com\r\nX-Inject: 1",
        ] {
            assert_eq!(
                normalize_ice_url(invalid, &["stun", "stuns", "turn", "turns"]),
                None,
                "expected invalid URL to be rejected: {invalid:?}"
            );
        }
    }

    #[test]
    fn cloudflare_turn_normalization_supports_object_and_array_shapes_and_filters_urls() {
        // Object shape (standard Cloudflare Realtime TURN response)
        let obj_json = br#"{
            "iceServers": {
                "urls": [
                    "stun:stun.cloudflare.com:3478",
                    "turn:turn.cloudflare.com:3478?transport=udp",
                    "turns:turn.cloudflare.com:5349?transport=tcp",
                    "https://evil.example/ignored"
                ],
                "username": "cf-user-1",
                "credential": "cf-cred-1"
            }
        }"#;
        let normalized_obj = normalize_cloudflare_turn_response(obj_json).unwrap();
        assert_eq!(
            normalized_obj,
            vec![IceServer {
                urls: vec![
                    "stun:stun.cloudflare.com:3478".into(),
                    "turn:turn.cloudflare.com:3478?transport=udp".into(),
                    "turns:turn.cloudflare.com:5349?transport=tcp".into(),
                ],
                username: Some("cf-user-1".into()),
                credential: Some("cf-cred-1".into()),
            }]
        );
        assert!(servers_have_relay(&normalized_obj));

        // Array shape with mixed string & array `urls`
        let arr_json = br#"{
            "iceServers": [
                { "urls": "stun:stun.cloudflare.com:3478" },
                {
                    "urls": ["turn:turn.cloudflare.com:3478?transport=tcp"],
                    "username": "cf-user-2",
                    "credential": "cf-cred-2"
                }
            ]
        }"#;
        let normalized_arr = normalize_cloudflare_turn_response(arr_json).unwrap();
        assert_eq!(
            normalized_arr,
            vec![
                IceServer {
                    urls: vec!["stun:stun.cloudflare.com:3478".into()],
                    username: None,
                    credential: None,
                },
                IceServer {
                    urls: vec!["turn:turn.cloudflare.com:3478?transport=tcp".into()],
                    username: Some("cf-user-2".into()),
                    credential: Some("cf-cred-2".into()),
                },
            ]
        );
        assert!(servers_have_relay(&normalized_arr));

        // TURN URLs without complete credentials are stripped; valid independent STUN URLs stay.
        let uncred_mixed = br#"{
            "iceServers": {
                "urls": [
                    "stun:stun.cloudflare.com:3478",
                    "turn:turn.cloudflare.com:3478?transport=udp"
                ],
                "username": "cf-user-only"
            }
        }"#;
        let stun_only = normalize_cloudflare_turn_response(uncred_mixed).unwrap();
        assert_eq!(
            stun_only,
            vec![IceServer {
                urls: vec!["stun:stun.cloudflare.com:3478".into()],
                username: None,
                credential: None,
            }]
        );
        assert!(!servers_have_relay(&stun_only));

        // TURN-only entry without credentials is rejected entirely (never claims relayAvailable).
        assert!(
            normalize_cloudflare_turn_response(
                br#"{"iceServers":{"urls":["turn:turn.cloudflare.com:3478"]}}"#
            )
            .is_err()
        );

        // Redacted Debug never prints TURN username or credential.
        let debug_out = format!("{normalized_obj:?}");
        assert!(!debug_out.contains("cf-user-1"));
        assert!(!debug_out.contains("cf-cred-1"));

        // Rejects empty / all-invalid responses
        assert!(normalize_cloudflare_turn_response(br#"{"iceServers":[]}"#).is_err());
        assert!(
            normalize_cloudflare_turn_response(
                br#"{"iceServers":{"urls":["https://not-ice.example"]}}"#
            )
            .is_err()
        );
        assert!(normalize_cloudflare_turn_response(b"not-json").is_err());
    }

    #[test]
    fn turn_key_id_validation_blocks_path_traversal() {
        assert!(is_valid_turn_key_id("abcDEF_0123-4567"));
        for bad in ["", "../other", "a/b", "a?b=1", "a#frag", "has space"] {
            assert!(!is_valid_turn_key_id(bad), "should reject {bad:?}");
        }
        assert!(!is_valid_turn_key_id(&"a".repeat(MAX_TURN_KEY_ID_LEN + 1)));
    }

    #[test]
    fn ice_response_serializes_expected_camel_case_json_shape() {
        let empty = IceResponse {
            ice_servers: vec![],
            relay_available: false,
            ttl: 3600,
        };
        assert_eq!(
            serde_json::to_value(&empty).unwrap(),
            serde_json::json!({
                "iceServers": [],
                "relayAvailable": false,
                "ttl": 3600,
            })
        );

        let with_stun_and_turn = IceResponse {
            ice_servers: vec![
                IceServer {
                    urls: vec!["stun:stun.example.com:3478".into()],
                    username: None,
                    credential: None,
                },
                IceServer {
                    urls: vec!["turns:turn.example.com:5349?transport=tcp".into()],
                    username: Some("u".into()),
                    credential: Some("c".into()),
                },
            ],
            relay_available: true,
            ttl: 600,
        };
        assert_eq!(
            serde_json::to_value(&with_stun_and_turn).unwrap(),
            serde_json::json!({
                "iceServers": [
                    { "urls": ["stun:stun.example.com:3478"] },
                    {
                        "urls": ["turns:turn.example.com:5349?transport=tcp"],
                        "username": "u",
                        "credential": "c",
                    }
                ],
                "relayAvailable": true,
                "ttl": 600,
            })
        );
    }

    #[test]
    fn upstream_turn_response_cap_enforces_content_length_and_bounded_streaming() {
        use futures_util::stream;
        use std::future::Future;
        use std::task::{Context, Poll, Waker};

        fn block_on_ready<F: Future>(future: F) -> F::Output {
            let mut future = std::pin::pin!(future);
            let mut cx = Context::from_waker(Waker::noop());
            match future.as_mut().poll(&mut cx) {
                Poll::Ready(out) => out,
                Poll::Pending => panic!("stream test future unexpectedly pending"),
            }
        }

        assert_eq!(crate::parse_strict_content_length(None), Ok(None));
        assert!(!is_compressed_content_encoding(None));
        assert!(!is_compressed_content_encoding(Some("")));
        assert!(!is_compressed_content_encoding(Some("identity")));
        assert!(!is_compressed_content_encoding(Some(" IDENTITY ")));
        assert!(is_compressed_content_encoding(Some("gzip")));
        assert!(is_compressed_content_encoding(Some("br")));
        assert!(is_compressed_content_encoding(Some("gzip, br")));

        assert_eq!(crate::parse_strict_content_length(Some("0")), Ok(Some(0)));
        assert_eq!(
            crate::parse_strict_content_length(Some("65536")),
            Ok(Some(65536))
        );
        assert_eq!(
            crate::parse_strict_content_length(Some("not-a-number")),
            Err(())
        );
        assert_eq!(
            crate::parse_strict_content_length(Some(" 1048576 ")),
            Ok(Some(1_048_576))
        );

        block_on_ready(async {
            let empty = crate::read_bounded_stream(
                stream::iter(Vec::<std::result::Result<Vec<u8>, &'static str>>::new()),
                MAX_UPSTREAM_RESPONSE_BYTES,
                UPSTREAM_SLAB_BYTES,
                None,
            )
            .await
            .unwrap();
            assert!(empty.is_empty());

            let single = crate::read_bounded_stream(
                stream::iter([Ok::<_, &'static str>(b"{\"iceServers\":[]}".to_vec())]),
                MAX_UPSTREAM_RESPONSE_BYTES,
                UPSTREAM_SLAB_BYTES,
                Some(17),
            )
            .await
            .unwrap();
            assert_eq!(single.as_slice(), b"{\"iceServers\":[]}");

            // Exact 64 KiB split across multiple chunks succeeds.
            let half = vec![b'a'; MAX_UPSTREAM_RESPONSE_BYTES / 2];
            let exact = crate::read_bounded_stream(
                stream::iter([Ok::<_, &'static str>(half.clone()), Ok(half)]),
                MAX_UPSTREAM_RESPONSE_BYTES,
                UPSTREAM_SLAB_BYTES,
                Some(MAX_UPSTREAM_RESPONSE_BYTES as u64),
            )
            .await
            .unwrap();
            assert_eq!(exact.len(), MAX_UPSTREAM_RESPONSE_BYTES);

            // Truncated stream (shorter than Content-Length) returns Incomplete.
            let truncated = crate::read_bounded_stream(
                stream::iter([Ok::<_, &'static str>(b"{\"ice".to_vec())]),
                MAX_UPSTREAM_RESPONSE_BYTES,
                UPSTREAM_SLAB_BYTES,
                Some(17),
            )
            .await;
            assert!(matches!(truncated, Err(BodyReadError::Incomplete)));

            // Exceeding 64 KiB by 1 byte aborts BEFORE polling any subsequent stream items.
            let over = crate::read_bounded_stream(
                stream::iter([
                    Ok::<_, &'static str>(vec![b'x'; MAX_UPSTREAM_RESPONSE_BYTES]),
                    Ok(vec![b'y']),
                    Err("must not be polled after overflow"),
                ]),
                MAX_UPSTREAM_RESPONSE_BYTES,
                UPSTREAM_SLAB_BYTES,
                None,
            )
            .await;
            assert!(matches!(over, Err(BodyReadError::TooLarge)));

            // Underlying stream error propagates cleanly.
            let err = crate::read_bounded_stream(
                stream::iter([
                    Ok::<_, &'static str>(b"partial".to_vec()),
                    Err("io failure"),
                ]),
                MAX_UPSTREAM_RESPONSE_BYTES,
                UPSTREAM_SLAB_BYTES,
                None,
            )
            .await;
            assert!(matches!(err, Err(BodyReadError::Transport("io failure"))));
        });
    }

    #[test]
    fn normalize_cloudflare_turn_preserves_relays_and_strips_unused_creds_at_url_cap() {
        // 1. 16 STUN URLs followed by a valid credentialed TURN URL MUST preserve the TURN relay
        //    within the 16-URL cap (`relayAvailable == true`).
        let mut sixteen_stuns_then_turn: Vec<String> = (1..=16)
            .map(|i| format!("stun:stun{i}.example.com:3478"))
            .collect();
        sixteen_stuns_then_turn.push("turns:relay.example.com:5349?transport=tcp".into());
        let json_a = serde_json::json!({
            "iceServers": {
                "urls": sixteen_stuns_then_turn,
                "username": "u1",
                "credential": "c1",
            }
        });
        let res_a = normalize_cloudflare_turn_response(&serde_json::to_vec(&json_a).unwrap())
            .expect("must preserve trailing relay");
        assert_eq!(res_a.len(), 1);
        assert_eq!(res_a[0].urls.len(), MAX_CONFIGURED_ICE_URLS);
        assert!(
            res_a[0]
                .urls
                .contains(&"turns:relay.example.com:5349?transport=tcp".to_string())
        );
        assert!(servers_have_relay(&res_a));

        // 2. 15 STUN + 1 TURN (= 16 exact) keeps all 16 in original order.
        let mut fifteen_stuns_one_turn: Vec<String> = (1..=15)
            .map(|i| format!("stun:stun{i}.example.com:3478"))
            .collect();
        fifteen_stuns_one_turn.push("turn:relay.example.com:3478?transport=udp".into());
        let json_b = serde_json::json!({
            "iceServers": {
                "urls": fifteen_stuns_one_turn,
                "username": "u2",
                "credential": "c2",
            }
        });
        let res_b = normalize_cloudflare_turn_response(&serde_json::to_vec(&json_b).unwrap())
            .expect("exact 16 URLs");
        assert_eq!(res_b[0].urls.len(), 16);
        assert_eq!(
            res_b[0].urls.last().map(String::as_str),
            Some("turn:relay.example.com:3478?transport=udp")
        );

        // 3. 16 credential-less TURN URLs followed by a valid STUN URL MUST keep the STUN URL.
        let mut sixteen_turns_then_stun: Vec<String> = (1..=16)
            .map(|i| format!("turn:t{i}.example.com:3478?transport=udp"))
            .collect();
        sixteen_turns_then_stun.push("stun:fallback.example.com:3478".into());
        let json_c = serde_json::json!({
            "iceServers": {
                "urls": sixteen_turns_then_stun,
                "username": "only-user-no-cred",
            }
        });
        let res_c = normalize_cloudflare_turn_response(&serde_json::to_vec(&json_c).unwrap())
            .expect("must retain trailing STUN when TURN lacks credentials");
        assert_eq!(
            res_c,
            vec![IceServer {
                urls: vec!["stun:fallback.example.com:3478".into()],
                username: None,
                credential: None,
            }]
        );
        assert!(!servers_have_relay(&res_c));

        // 4. Complete credentials paired ONLY with STUN URLs omit credentials from the output.
        let json_d = serde_json::json!({
            "iceServers": {
                "urls": ["stun:only.example.com:3478"],
                "username": "unused-user",
                "credential": "unused-cred",
            }
        });
        let res_d = normalize_cloudflare_turn_response(&serde_json::to_vec(&json_d).unwrap())
            .expect("STUN-only entry");
        assert_eq!(
            res_d,
            vec![IceServer {
                urls: vec!["stun:only.example.com:3478".into()],
                username: None,
                credential: None,
            }]
        );
    }

    #[test]
    fn partial_turn_config_diagnosis_catches_half_configured_providers() {
        // Neither configured -> Ok (None) so local dev / E2E / STUN-only works.
        assert_eq!(
            diagnose_partial_turn_config(false, false, false, false),
            None
        );
        // Complete providers -> Ok (None).
        assert_eq!(diagnose_partial_turn_config(true, true, false, false), None);
        assert_eq!(diagnose_partial_turn_config(false, false, true, true), None);
        assert_eq!(diagnose_partial_turn_config(true, true, true, true), None);

        // Partial Cloudflare TURN.
        assert!(
            diagnose_partial_turn_config(true, false, false, false)
                .is_some_and(|m| m.contains("TURN_API_TOKEN"))
        );
        assert!(
            diagnose_partial_turn_config(false, true, false, false)
                .is_some_and(|m| m.contains("TURN_KEY_ID"))
        );

        // Partial coturn.
        assert!(
            diagnose_partial_turn_config(false, false, true, false)
                .is_some_and(|m| m.contains("TURN_URLS"))
        );
        assert!(
            diagnose_partial_turn_config(false, false, false, true)
                .is_some_and(|m| m.contains("TURN_SECRET"))
        );
    }
}
