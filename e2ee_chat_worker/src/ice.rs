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
//!   1. Cloudflare Realtime TURN (`TURN_KEY_ID` + `TURN_API_TOKEN`)
//!   2. Self-hosted coturn time-limited HMAC-SHA1 credentials (`TURN_SECRET` + `TURN_URLS`)
//!   3. Optional `STUN_URLS` (`stun:` / `stuns:`) included alongside TURN or standalone
//!   4. Empty `iceServers` with `relayAvailable: false` when unconfigured.

use std::net::{Ipv4Addr, Ipv6Addr};

use base64::{Engine as _, prelude::BASE64_STANDARD};
use futures_util::{Stream, StreamExt};
use serde::{Deserialize, Serialize};
use wasm_bindgen::JsValue;
use worker::{
    Date, Env, Fetch, Headers, Method, Request, RequestInit, Response, ResponseBody, Result,
    console_error,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::auth;

/// Rate-limiter binding gating `POST /ice` (`20 / 60s`).
pub(crate) const ICE_RATE_LIMITER: &str = "ICE_RATE_LIMITER";
/// Maximum accepted request body length on `POST /ice` (empty or `{}`).
pub(crate) const MAX_ICE_BODY_BYTES: usize = 1024;
/// Maximum accepted upstream Cloudflare Realtime TURN JSON response size (64 KiB).
const MAX_UPSTREAM_RESPONSE_BYTES: usize = 64 << 10;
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct IceServer {
    pub urls: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
}

/// JSON response payload of `POST /ice`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct IceResponse {
    pub ice_servers: Vec<IceServer>,
    pub relay_available: bool,
    pub ttl: u64,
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

#[derive(Deserialize)]
#[serde(untagged)]
enum RawUrlsField {
    One(String),
    Many(Vec<String>),
}

/// Answer `POST /ice`: same-origin, cookie-authenticated, rate-limited, zero-knowledge ICE
/// configuration.
pub async fn handle(mut request: Request, env: &Env) -> Result<Response> {
    if request.method() != Method::Post {
        let headers = Headers::new();
        headers.set("allow", "POST")?;
        return with_no_cache(Response::error("method not allowed", 405)?.with_headers(headers));
    }

    if !auth::same_origin(&request)? {
        return with_no_cache(Response::error("not from this server's page", 403)?);
    }

    let Some((_claims, tag_hash)) = auth::signed_in_with_tag(&request, env) else {
        return with_no_cache(Response::error("sign in to this server to use it", 401)?);
    };

    let ip_key = auth::client_ip_key(&request);
    if !auth::check_rate_limits(env, ICE_RATE_LIMITER, "ice", &ip_key, Some(&tag_hash)).await {
        let mut resp = Response::error("too many ICE credential requests", 429)?;
        resp.headers_mut().set("retry-after", "60")?;
        return with_no_cache(resp);
    }

    // Drain/enforce body cap; contents are intentionally ignored (zero-knowledge).
    let Some(_body) = crate::read_body(&mut request, MAX_ICE_BODY_BYTES).await? else {
        return with_no_cache(Response::error("request body too large", 413)?);
    };

    let ttl = parse_ttl_seconds(read_var(env, "TURN_TTL_SECONDS").as_deref());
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
    let cf_api_token = read_trimmed_secret(env, "TURN_API_TOKEN");

    if let (Some(key_id), Some(api_token)) = (cf_key_id, cf_api_token) {
        match fetch_cloudflare_turn(&key_id, api_token, ttl).await {
            Ok(servers) => {
                if servers_have_relay(&servers) {
                    relay_available = true;
                }
                ice_servers.extend(servers);
            }
            Err(reason) => {
                console_error!("Cloudflare Realtime TURN fetch failed: {reason}");
                return with_no_cache(Response::error(
                    "TURN credential provider unavailable",
                    502,
                )?);
            }
        }
    } else if let (Some(turn_secret), Some(turn_urls_raw)) = (
        read_raw_secret(env, "TURN_SECRET"),
        read_var(env, "TURN_URLS"),
    ) {
        let turn_urls = parse_ice_urls(&turn_urls_raw, &["turn", "turns"]);
        if !turn_urls.is_empty() {
            let mut nonce = [0u8; 16];
            if getrandom::fill(&mut nonce).is_err() {
                return with_no_cache(Response::error("random number generator unavailable", 500)?);
            }
            let now_secs = Date::now().as_millis() / 1000;
            let (username, credential) =
                mint_coturn_credentials(turn_secret.as_bytes(), now_secs, ttl, &nonce);
            drop(turn_secret);
            ice_servers.push(IceServer {
                urls: turn_urls,
                username: Some(username),
                credential: Some(credential),
            });
            relay_available = true;
        }
    }

    let payload = IceResponse {
        ice_servers,
        relay_available,
        ttl,
    };
    let body = serde_json::to_string(&payload)?;
    let headers = Headers::new();
    headers.set("content-type", "application/json")?;
    with_no_cache(Response::ok(body)?.with_headers(headers))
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
    env.secret(name)
        .ok()
        .or_else(|| env.var(name).ok())
        .map(|v| {
            let raw = Zeroizing::new(v.to_string());
            Zeroizing::new(raw.trim().to_owned())
        })
        .filter(|s| !s.is_empty())
}

fn read_raw_secret(env: &Env, name: &str) -> Option<Zeroizing<String>> {
    env.secret(name)
        .ok()
        .or_else(|| env.var(name).ok())
        .map(|v| Zeroizing::new(v.to_string()))
        .filter(|s| !s.is_empty())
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

fn upstream_content_length_exceeds(header: Option<&str>, limit: usize) -> bool {
    header
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .is_some_and(|len| len > limit as u64)
}

fn push_into_slabs(
    slabs: &mut Vec<Zeroizing<Vec<u8>>>,
    chunk: Zeroizing<Vec<u8>>,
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
        let mut slab = Zeroizing::new(Vec::with_capacity(slab_cap));
        let take = slab_cap.min(rem.len());
        slab.extend_from_slice(&rem[..take]);
        slabs.push(slab);
        rem = &rem[take..];
    }
    drop(chunk);
}

async fn read_bounded_stream<S, E>(
    stream: S,
    limit: usize,
) -> std::result::Result<Zeroizing<Vec<u8>>, &'static str>
where
    S: Stream<Item = std::result::Result<Vec<u8>, E>>,
{
    let mut stream = std::pin::pin!(stream);
    let slab_cap = UPSTREAM_SLAB_BYTES.min(limit).max(1);
    let mut first_chunk: Option<Zeroizing<Vec<u8>>> = None;
    let mut slabs: Vec<Zeroizing<Vec<u8>>> = Vec::new();
    let mut total_len = 0usize;
    while let Some(chunk_res) = stream.next().await {
        let chunk = Zeroizing::new(chunk_res.map_err(|_| "failed reading upstream TURN response")?);
        let Some(next_len) = total_len.checked_add(chunk.len()) else {
            return Err("upstream TURN response exceeded size cap");
        };
        if next_len > limit {
            return Err("upstream TURN response exceeded size cap");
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
        return Ok(Zeroizing::new(Vec::new()));
    }
    if let Some(only) = first_chunk {
        return Ok(only);
    }
    if slabs.len() == 1 && slabs[0].capacity() <= total_len.saturating_mul(2) {
        return Ok(slabs.pop().expect("single slab"));
    }
    let mut body = Zeroizing::new(Vec::with_capacity(total_len));
    for slab in slabs.drain(..) {
        body.extend_from_slice(&slab);
        drop(slab);
    }
    Ok(body)
}

async fn read_bounded_response(
    mut response: Response,
    limit: usize,
) -> std::result::Result<Zeroizing<Vec<u8>>, &'static str> {
    let content_length = response
        .headers()
        .get("content-length")
        .map_err(|_| "failed reading upstream TURN headers")?;
    if upstream_content_length_exceeds(content_length.as_deref(), limit) {
        return Err("upstream TURN response exceeded size cap");
    }
    match response.body() {
        ResponseBody::Empty => Ok(Zeroizing::new(Vec::new())),
        ResponseBody::Body(_) => {
            let (_init, body) = response.into_parts();
            let ResponseBody::Body(bytes) = body else {
                unreachable!("matched ResponseBody::Body");
            };
            let bytes = Zeroizing::new(bytes);
            if bytes.len() > limit {
                return Err("upstream TURN response exceeded size cap");
            }
            Ok(bytes)
        }
        ResponseBody::Stream(_) => {
            let stream = response
                .stream()
                .map_err(|_| "failed reading upstream TURN response")?;
            read_bounded_stream(stream, limit).await
        }
    }
}

async fn fetch_cloudflare_turn(
    key_id: &str,
    api_token: Zeroizing<String>,
    ttl: u64,
) -> std::result::Result<Vec<IceServer>, &'static str> {
    if !is_valid_turn_key_id(key_id) {
        return Err("invalid TURN_KEY_ID format");
    }
    let url = format!("{CLOUDFLARE_TURN_API_PREFIX}{key_id}{CLOUDFLARE_TURN_API_SUFFIX}");
    let headers = Headers::new();
    let bearer = Zeroizing::new(format!("Bearer {}", api_token.as_str()));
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
        .send()
        .await
        .map_err(|_| "upstream TURN request failed")?;
    if !(200..300).contains(&response.status_code()) {
        return Err("upstream TURN provider returned non-2xx status");
    }
    let bytes = read_bounded_response(response, MAX_UPSTREAM_RESPONSE_BYTES).await?;
    normalize_cloudflare_turn_response(&bytes)
}

/// Normalizes a Cloudflare Realtime TURN JSON response (accepting both single-object and array
/// `iceServers`, and single-string or array `urls` per entry), validating every URI scheme.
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
    for entry in raw_list {
        let candidate_urls = match entry.urls {
            RawUrlsField::One(u) => vec![u],
            RawUrlsField::Many(list) => list,
        };
        let mut valid_urls = Vec::new();
        for url in candidate_urls {
            if valid_urls.len() >= MAX_CONFIGURED_ICE_URLS {
                break;
            }
            if let Some(clean) = normalize_ice_url(&url, &["stun", "stuns", "turn", "turns"])
                && !valid_urls.contains(&clean)
            {
                valid_urls.push(clean);
            }
        }
        if valid_urls.is_empty() {
            continue;
        }
        let username = entry
            .username
            .map(|u| u.trim().to_owned())
            .filter(|u| !u.is_empty());
        let credential = entry
            .credential
            .map(|c| c.trim().to_owned())
            .filter(|c| !c.is_empty());
        normalized.push(IceServer {
            urls: valid_urls,
            username,
            credential,
        });
    }
    if normalized.is_empty() {
        return Err("upstream TURN response contained no valid ICE servers");
    }
    Ok(normalized)
}

fn servers_have_relay(servers: &[IceServer]) -> bool {
    servers.iter().any(|server| {
        server
            .urls
            .iter()
            .any(|u| u.starts_with("turn:") || u.starts_with("turns:"))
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

        assert!(!upstream_content_length_exceeds(
            None,
            MAX_UPSTREAM_RESPONSE_BYTES
        ));
        assert!(!upstream_content_length_exceeds(
            Some("0"),
            MAX_UPSTREAM_RESPONSE_BYTES
        ));
        assert!(!upstream_content_length_exceeds(
            Some("65536"),
            MAX_UPSTREAM_RESPONSE_BYTES
        ));
        assert!(!upstream_content_length_exceeds(
            Some("not-a-number"),
            MAX_UPSTREAM_RESPONSE_BYTES
        ));
        assert!(upstream_content_length_exceeds(
            Some("65537"),
            MAX_UPSTREAM_RESPONSE_BYTES
        ));
        assert!(upstream_content_length_exceeds(
            Some(" 1048576 "),
            MAX_UPSTREAM_RESPONSE_BYTES
        ));

        block_on_ready(async {
            let empty = read_bounded_stream(
                stream::iter(Vec::<std::result::Result<Vec<u8>, ()>>::new()),
                MAX_UPSTREAM_RESPONSE_BYTES,
            )
            .await
            .unwrap();
            assert!(empty.is_empty());

            let single = read_bounded_stream(
                stream::iter([Ok::<_, ()>(b"{\"iceServers\":[]}".to_vec())]),
                MAX_UPSTREAM_RESPONSE_BYTES,
            )
            .await
            .unwrap();
            assert_eq!(single.as_slice(), b"{\"iceServers\":[]}");

            // Exact 64 KiB split across multiple chunks succeeds.
            let half = vec![b'a'; MAX_UPSTREAM_RESPONSE_BYTES / 2];
            let exact = read_bounded_stream(
                stream::iter([Ok::<_, ()>(half.clone()), Ok(half)]),
                MAX_UPSTREAM_RESPONSE_BYTES,
            )
            .await
            .unwrap();
            assert_eq!(exact.len(), MAX_UPSTREAM_RESPONSE_BYTES);

            // Exceeding 64 KiB by 1 byte aborts BEFORE polling any subsequent stream items.
            let over = read_bounded_stream(
                stream::iter([
                    Ok::<_, &'static str>(vec![b'x'; MAX_UPSTREAM_RESPONSE_BYTES]),
                    Ok(vec![b'y']),
                    Err("must not be polled after overflow"),
                ]),
                MAX_UPSTREAM_RESPONSE_BYTES,
            )
            .await;
            assert_eq!(over, Err("upstream TURN response exceeded size cap"));

            // Underlying stream error propagates cleanly.
            let err = read_bounded_stream(
                stream::iter([
                    Ok::<_, &'static str>(b"partial".to_vec()),
                    Err("io failure"),
                ]),
                MAX_UPSTREAM_RESPONSE_BYTES,
            )
            .await;
            assert_eq!(err, Err("failed reading upstream TURN response"));
        });
    }
}
