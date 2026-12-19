//! Pure-PQC v3 (`notify.v3`) WebSocket notifications: DO-internal `HMAC-SHA512` authentication
//! against private `(notify_key, notify_key_gen)`, `ws_replay` nonce protection (256-entry cap
//! without evicting live entries), hibernation tagged with `notify_key_gen`, and immediate
//! old-generation socket eviction on `PublishV3`.

use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use pq_identity::AccountId;
use prost::Message as _;
use protocol::{
    ErrorKind as ProtocolErrorKind, MAX_CLOCK_SKEW,
    limits::NOTIFICATIONS_MAX_DECODED_BYTES,
    notify_v3::{Notification, SUBSCRIBE_NONCE_LENGTH, SubscribeRequest},
};
use serde::{Deserialize, Serialize};
use storage::{
    Error as StorageError, ErrorKind as StorageErrorKind, MAX_SAFE_INTEGER, NotifyAuthRecord,
    Result as StorageResult, WS_REPLAY_CAPACITY, WsNonceOutcome, WsReplayKey,
};
use wasm_bindgen::{JsCast, JsValue, prelude::wasm_bindgen};
use worker::{
    Date, Headers, Request, Response, Result, WebSocket, WebSocketIncomingMessage, WebSocketPair,
    js_sys,
};

use super::{AlarmUpdate, IdentityStore, IdentityV3, rows::*, sql_err};
use crate::objects::sql::{SqlExec, params};

/// Preferred negotiated WebSocket subprotocol echoed on `101 Switching Protocols`.
pub const WS_SUBPROTOCOL_V3: &str = "e2ee-notify.v3";
/// Alternate clean negotiated WebSocket subprotocol accepted and echoed on `101`.
pub const WS_SUBPROTOCOL_V3_ALT: &str = "notify.v3";
/// Internal header set to `"1"` when deployment password auth is satisfied.
pub const HEADER_DEPLOYMENT_AUTH: &str = "x-e2ee-deployment-auth";
/// Internal header carrying the hex-encoded 32-byte `AccountId` routed to this DO.
pub const HEADER_EXPECTED_ACCOUNT: &str = "x-e2ee-expected-account";
/// Internal header carrying the normalized relay audience verified at edge.
pub const HEADER_EXPECTED_AUDIENCE: &str = "x-e2ee-expected-audience";
/// Internal header carrying the clean negotiated subprotocol (`e2ee-notify.v3` or `notify.v3`).
pub const HEADER_WS_SUBPROTOCOL: &str = "x-e2ee-ws-subprotocol";
/// Internal header carrying unpadded base64url-encoded `notify.v3.SubscribeRequest` bytes.
pub const HEADER_WS_SUBSCRIBE_B64: &str = "x-e2ee-ws-subscribe";
/// Internal header carrying the sign-in cookie's expiry timestamp (ms since Unix epoch) so
/// hibernated WebSockets close once the session expires.
pub const HEADER_SESSION_EXPIRES: &str = "x-e2ee-session-expires";

/// What a client sends to keep its WebSocket open, and the answer, given without waking the
/// object.
pub(super) const PING: &str = "ping";
pub(super) const PONG: &str = "pong";
/// How long, in milliseconds, a socket may go without a ping: its client pings every minute.
///
/// Stale-ping cleanup is intentionally opportunistic (enforced whenever the DO wakes for a
/// message, notification fan-out, upgrade, or scheduled expiry alarm) rather than scheduling a
/// 3-minute alarm so idle hibernated WebSockets answered by `set_websocket_auto_response("ping",
/// "pong")` never incur periodic wakeup charges. Cookie expiry (`session_expires`) IS explicitly
/// alarm-scheduled.
const STALE: f64 = 3.0 * 60_000.0;
/// Maximum concurrent authenticated WebSocket connections per `IdentityV3` DO.
const MAX_WEBSOCKETS: usize = 16;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(extends = worker::worker_sys::DurableObjectState, js_name = DurableObjectState)]
    type AutoResponseState;

    #[wasm_bindgen(method, catch, js_name = setWebSocketAutoResponse)]
    fn set_websocket_auto_response_checked(
        this: &AutoResponseState,
        pair: &worker::worker_sys::WebSocketRequestResponsePair,
    ) -> std::result::Result<(), JsValue>;

    #[wasm_bindgen(method, catch, js_name = getWebSocketAutoResponseTimestamp)]
    fn get_websocket_auto_response_timestamp(
        this: &AutoResponseState,
        ws: &worker::web_sys::WebSocket,
    ) -> std::result::Result<Option<js_sys::Date>, JsValue>;
}

/// Fallibly configures Durable Object WebSocket auto-response (`"ping"` -> `"pong"`) without
/// panicking if the runtime setter throws, allowing `handle_websocket_message` to act as a safe
/// fallback (`Round 8b diff-review #7`).
pub(super) fn try_set_websocket_auto_response(
    state: &worker::State,
    pair: &worker::WebSocketRequestResponsePair,
) -> std::result::Result<(), JsValue> {
    let raw_state: &AutoResponseState = state.as_raw().unchecked_ref();
    raw_state.set_websocket_auto_response_checked(pair.as_ref())
}

#[derive(Debug, PartialEq, Eq)]
struct WsClose {
    code: u16,
    reason: &'static str,
}

impl WsClose {
    const fn new(code: u16, reason: &'static str) -> Self {
        Self { code, reason }
    }
}

fn reject(socket: &WebSocket, close: WsClose) {
    let _ = socket.close(Some(close.code), Some(close.reason));
}

/// Cloudflare `state.getWebSockets()` can continue enumerating `CLOSING`/`CLOSED` sockets while
/// close handshakes finish; treat only `WebSocket.OPEN` (`readyState === 1`) sockets as live.
fn is_open_websocket(socket: &WebSocket) -> bool {
    match js_sys::Reflect::get(socket.as_ref(), &JsValue::from_str("readyState")) {
        Ok(val) => val.as_f64().is_none_or(|state| state == 1.0),
        Err(_) => true,
    }
}

/// Last millisecond at which a subscription with `timestamp` and `skew_ms` stays live in
/// `ws_replay`.
pub(super) fn ws_replay_expiry(timestamp: u64, skew_ms: u64) -> u64 {
    timestamp.saturating_add(skew_ms).min(MAX_SAFE_INTEGER)
}

/// Earliest DO alarm target required for a newly accepted WebSocket: `ws_replay` pruning at
/// `replay_expires_at + 1` (strict `<` pruning) vs exact inclusive cookie expiry at `exp`.
fn ws_accept_alarm_target(replay_expires_at: u64, session_expires: Option<u64>) -> u64 {
    let mut alarm_target = replay_expires_at.saturating_add(1);
    if let Some(exp) = session_expires {
        alarm_target = alarm_target.min(exp);
    }
    alarm_target
}

/// Per-WebSocket attachment stored via hibernation API (all accepted sockets are already
/// authenticated via `HMAC-SHA512` before `101 Switching Protocols` and tagged with their
/// `notify_key_gen`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct WsAttachment {
    opened_at: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_ping_at: Option<f64>,
    #[serde(default)]
    session_expires: Option<u64>,
    notify_key_gen: u64,
}

impl WsAttachment {
    fn is_session_expired(&self, now_ms: u64) -> bool {
        self.session_expires.is_some_and(|exp| now_ms >= exp)
    }

    fn close_if_expired(&self, now_ms: u64) -> Option<WsClose> {
        if self.is_session_expired(now_ms) {
            Some(WsClose::new(1008, "session expired"))
        } else {
            None
        }
    }

    fn next_deadline(&self) -> Option<u64> {
        self.session_expires
    }

    fn record_manual_ping(&mut self, now_ms: f64) {
        if !now_ms.is_finite() {
            return;
        }
        let next = match self.last_ping_at {
            Some(prev) if prev.is_finite() => prev.max(now_ms),
            _ => now_ms,
        };
        self.last_ping_at = Some(next);
    }

    fn effective_last_seen(&self, auto_response_ts: Option<f64>) -> f64 {
        let mut best = self.opened_at;
        if let Some(manual) = self.last_ping_at
            && manual.is_finite()
        {
            best = best.max(manual);
        }
        if let Some(auto_ts) = auto_response_ts
            && auto_ts.is_finite()
        {
            best = best.max(auto_ts);
        }
        best
    }
}

trait WsSocketOps {
    fn attachment(&self) -> Option<WsAttachment>;
    fn save_attachment(&self, att: &WsAttachment) -> bool;
    fn has_gen_tag(&self, gen_val: u64) -> bool;
    fn auto_response_timestamp(&self) -> Option<f64>;
    fn send_text(&self, text: &str) -> bool;
    fn send_bytes(&self, bytes: &[u8]) -> bool;
    fn close(&self, close: WsClose);
}

struct LiveWsSocket<'a> {
    state: &'a worker::State,
    socket: &'a WebSocket,
}

impl WsSocketOps for LiveWsSocket<'_> {
    fn attachment(&self) -> Option<WsAttachment> {
        read_ws_attachment(self.socket)
    }

    fn save_attachment(&self, att: &WsAttachment) -> bool {
        match self.socket.serialize_attachment(att) {
            Ok(()) => true,
            Err(err) => {
                worker::console_error!("failed persisting fallback ping attachment: {err}");
                false
            }
        }
    }

    fn has_gen_tag(&self, gen_val: u64) -> bool {
        let expected_tag = format!("gen:{gen_val}");
        self.state
            .get_tags(self.socket)
            .iter()
            .any(|tag| tag == &expected_tag)
    }

    fn auto_response_timestamp(&self) -> Option<f64> {
        let state: &AutoResponseState = self.state.as_raw().unchecked_ref();
        match state.get_websocket_auto_response_timestamp(self.socket.as_ref()) {
            Ok(Some(pinged)) => Some(pinged.get_time()),
            Ok(None) | Err(_) => None,
        }
    }

    fn send_text(&self, text: &str) -> bool {
        self.socket.send_with_str(text).is_ok()
    }

    fn send_bytes(&self, bytes: &[u8]) -> bool {
        self.socket.send_with_bytes(bytes).is_ok()
    }

    fn close(&self, close: WsClose) {
        reject(self.socket, close);
    }
}

fn validate_socket_ops<S: WsSocketOps>(
    socket: &S,
    now_ms: u64,
    current_notify_gen: NotifyGenState,
    cached_rotated: &mut Option<(u64, Vec<u8>)>,
) -> Option<WsAttachment> {
    let att = socket.attachment();
    let has_matching_tag = att
        .as_ref()
        .is_some_and(|a| socket.has_gen_tag(a.notify_key_gen));
    match evaluate_socket_auth(att.as_ref(), has_matching_tag, now_ms, current_notify_gen) {
        SocketAuthDecision::Allow => att,
        SocketAuthDecision::Close(close) => {
            socket.close(close);
            None
        }
        SocketAuthDecision::RotateAndClose { new_gen, close } => {
            let needs_encode = cached_rotated
                .as_ref()
                .is_none_or(|(cached_gen, _)| *cached_gen != new_gen);
            if needs_encode {
                *cached_rotated = Some((
                    new_gen,
                    Notification::notify_key_rotated(new_gen).encode_to_vec(),
                ));
            }
            if let Some((_, bytes)) = cached_rotated.as_ref() {
                let _ = socket.send_bytes(bytes);
            }
            socket.close(close);
            None
        }
        SocketAuthDecision::Skip => None,
    }
}

/// Validates and handles an incoming WebSocket message (including fallback `"ping"` handling when
/// DO auto-response setup failed).
fn handle_incoming_ws_message_ops<S: WsSocketOps>(
    socket: &S,
    is_ping: bool,
    now_ms: u64,
    current_notify_gen: NotifyGenState,
) {
    let mut cached_rotated = None;
    let Some(mut att) =
        validate_socket_ops(socket, now_ms, current_notify_gen, &mut cached_rotated)
    else {
        return;
    };
    if !is_ping {
        socket.close(WsClose::new(1008, "unexpected message"));
        return;
    }
    // Persist the advanced liveness baseline BEFORE sending PONG so a serialization failure never
    // leaves the client receiving PONGs while subsequent pruning treats the socket as stale.
    att.record_manual_ping(now_ms as f64);
    if !socket.save_attachment(&att) {
        socket.close(WsClose::new(1011, "state error"));
        return;
    }
    if !socket.send_text(PONG) {
        socket.close(WsClose::new(1011, "pong failed"));
    }
}

/// Delivers `encode_notification` to validated, non-stale open sockets while avoiding generation
/// lookups and protobuf encoding when `open_sockets` is empty.
fn deliver_notification_ops<S, FGen, FEncode>(
    open_sockets: &[S],
    now_ms: u64,
    lookup_gen: FGen,
    encode_notification: FEncode,
) where
    S: WsSocketOps,
    FGen: FnOnce() -> NotifyGenState,
    FEncode: FnOnce() -> Vec<u8>,
{
    if open_sockets.is_empty() {
        return;
    }
    let current_notify_gen = lookup_gen();
    if matches!(current_notify_gen, NotifyGenState::StorageError) {
        // Fail closed: skip notification fan-out when generation state cannot be verified.
        return;
    }
    let now_f64 = now_ms as f64;
    let mut cached_rotated: Option<(u64, Vec<u8>)> = None;
    let mut encoded_notification: Option<Vec<u8>> = None;
    let mut encoder = Some(encode_notification);
    for socket in open_sockets {
        let Some(att) =
            validate_socket_ops(socket, now_ms, current_notify_gen, &mut cached_rotated)
        else {
            continue;
        };
        if now_f64 - att.effective_last_seen(socket.auto_response_timestamp()) > STALE {
            socket.close(WsClose::new(1001, "no pings"));
            continue;
        }
        let payload = encoded_notification.get_or_insert_with(|| {
            encoder
                .take()
                .expect("notification encoder invoked at most once")()
        });
        if !socket.send_bytes(payload) {
            socket.close(WsClose::new(1011, "send failed"));
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum SocketAuthDecision {
    Allow,
    Close(WsClose),
    RotateAndClose { new_gen: u64, close: WsClose },
    Skip,
}

/// Consolidated validation predicate shared across notification delivery, incoming WS message
/// handling, alarm pruning, and post-`PublishV3` rotation eviction.
///
/// Order of checks:
/// 1. Attachment present
/// 2. Hibernation tag `gen:<att.notify_key_gen>` matches attachment
/// 3. Session cookie expiry (`now_ms >= session_expires`) BEFORE rotation notification
/// 4. Exact `notify_key_gen` match (`<` rotates & closes, `>` closes with state mismatch)
fn evaluate_socket_auth(
    att: Option<&WsAttachment>,
    has_matching_tag: bool,
    now_ms: u64,
    current_notify_gen: NotifyGenState,
) -> SocketAuthDecision {
    let Some(att) = att else {
        return SocketAuthDecision::Close(WsClose::new(1008, "missing state"));
    };
    if !has_matching_tag {
        return SocketAuthDecision::Close(WsClose::new(1008, "state mismatch"));
    }
    if let Some(close) = att.close_if_expired(now_ms) {
        return SocketAuthDecision::Close(close);
    }
    match current_notify_gen {
        NotifyGenState::Active(current_gen) => {
            if att.notify_key_gen == current_gen {
                SocketAuthDecision::Allow
            } else if att.notify_key_gen < current_gen {
                SocketAuthDecision::RotateAndClose {
                    new_gen: current_gen,
                    close: WsClose::new(1008, "notify key rotated"),
                }
            } else {
                SocketAuthDecision::Close(WsClose::new(1008, "state mismatch"))
            }
        }
        NotifyGenState::UnknownAccount => {
            SocketAuthDecision::Close(WsClose::new(1008, "unknown account"))
        }
        NotifyGenState::StorageError => SocketAuthDecision::Skip,
    }
}

fn check_ws_replay_state<S: SqlExec>(
    sql: &S,
    replay_key: &WsReplayKey,
) -> worker::Result<WsNonceOutcome> {
    let existing: CountRow = sql.query_one(
        "SELECT count(*) AS count FROM ws_replay WHERE replay_key = ?",
        params![replay_key.as_slice()]?,
    )?;
    if existing.count > 0 {
        return Ok(WsNonceOutcome::Replayed);
    }
    let total: CountRow = sql.query_one("SELECT count(*) AS count FROM ws_replay", vec![])?;
    if total.count >= WS_REPLAY_CAPACITY as u64 {
        return Ok(WsNonceOutcome::CapacityExceeded);
    }
    Ok(WsNonceOutcome::Accepted)
}

impl<S: SqlExec> IdentityStore<'_, S> {
    /// Looks up the account's private `(notify_key, notify_key_gen)` without allocating SQLite
    /// tables for unknown accounts.
    pub(super) fn get_notify_auth(&self) -> StorageResult<Option<NotifyAuthRecord>> {
        if !self.has_tables().map_err(sql_err)? {
            return Ok(None);
        }
        let Some(row) = self
            .sql
            .query_opt::<NotifyAuthRow>(
                "SELECT notify_key, notify_key_gen FROM identity_cert WHERE only = 0",
                vec![],
            )
            .map_err(sql_err)?
        else {
            return Ok(None);
        };
        NotifyAuthRecord::try_from(row)
            .map(Some)
            .map_err(|e| StorageError::new(StorageErrorKind::Corrupt, e.to_string()))
    }

    /// Returns the active `notify_key_gen` without allocating SQLite tables for unknown accounts.
    pub(super) fn current_notify_key_gen(&self) -> worker::Result<Option<u64>> {
        if !self.has_tables()? {
            return Ok(None);
        }
        Ok(self
            .sql
            .query_opt::<NotifyKeyGenRow>(
                "SELECT notify_key_gen FROM identity_cert WHERE only = 0",
                vec![],
            )?
            .map(|row| row.notify_key_gen))
    }

    /// Removes strictly expired replay keys (`expires_at < now_ms`).
    pub(super) fn prune_ws_replay(&self, now_ms: u64) -> worker::Result<()> {
        self.sql.exec(
            "DELETE FROM ws_replay WHERE expires_at < ?",
            params![now_ms]?,
        )
    }

    /// Prunes expired `ws_replay` entries and checks replay & capacity BEFORE arming the DO alarm.
    pub(super) fn precheck_ws_replay(
        &self,
        replay_key: &WsReplayKey,
        timestamp: u64,
        skew_ms: u64,
        now_ms: u64,
    ) -> StorageResult<WsNonceOutcome> {
        if timestamp == 0
            || timestamp > MAX_SAFE_INTEGER
            || skew_ms > MAX_SAFE_INTEGER
            || now_ms == 0
            || now_ms > MAX_SAFE_INTEGER
        {
            return Err(StorageErrorKind::InvalidArgument.into());
        }
        if !self.has_tables().map_err(sql_err)? {
            return Ok(WsNonceOutcome::UnknownAccount);
        }
        self.sql
            .transaction_sync_result(|sql| -> worker::Result<StorageResult<WsNonceOutcome>> {
                if !Self::has_identity_cert_sql(sql)? {
                    return Ok(Ok(WsNonceOutcome::UnknownAccount));
                }
                if now_ms.abs_diff(timestamp) > skew_ms {
                    return Ok(Err(StorageErrorKind::StaleTimestamp.into()));
                }
                sql.exec(
                    "DELETE FROM ws_replay WHERE expires_at < ?",
                    params![now_ms]?,
                )?;
                Ok(Ok(check_ws_replay_state(sql, replay_key)?))
            })
            .map_err(sql_err)?
    }

    /// Atomically validates timestamp skew, optionally confirms `identity_cert.notify_key_gen`
    /// still matches `expected_notify_key_gen`, prunes expired entries (`expires_at < now_ms`),
    /// checks replay & 256-entry capacity (without evicting live entries), and records
    /// `(replay_key, min(timestamp + skew_ms, MAX_SAFE_INTEGER))`.
    pub(super) fn check_and_record_ws_nonce_for_gen(
        &self,
        replay_key: &WsReplayKey,
        expected_notify_key_gen: Option<u64>,
        timestamp: u64,
        skew_ms: u64,
        now_ms: u64,
    ) -> StorageResult<WsNonceOutcome> {
        if timestamp == 0
            || timestamp > MAX_SAFE_INTEGER
            || skew_ms > MAX_SAFE_INTEGER
            || now_ms == 0
            || now_ms > MAX_SAFE_INTEGER
        {
            return Err(StorageErrorKind::InvalidArgument.into());
        }
        if !self.has_tables().map_err(sql_err)? {
            return Ok(WsNonceOutcome::UnknownAccount);
        }
        self.sql
            .transaction_sync_result(|sql| -> worker::Result<StorageResult<WsNonceOutcome>> {
                let Some(gen_row) = sql.query_opt::<NotifyKeyGenRow>(
                    "SELECT notify_key_gen FROM identity_cert WHERE only = 0",
                    vec![],
                )?
                else {
                    return Ok(Ok(WsNonceOutcome::UnknownAccount));
                };
                if expected_notify_key_gen
                    .is_some_and(|expected| gen_row.notify_key_gen != expected)
                {
                    return Ok(Ok(WsNonceOutcome::UnknownAccount));
                }
                if now_ms.abs_diff(timestamp) > skew_ms {
                    return Ok(Err(StorageErrorKind::StaleTimestamp.into()));
                }
                sql.exec(
                    "DELETE FROM ws_replay WHERE expires_at < ?",
                    params![now_ms]?,
                )?;
                let state = check_ws_replay_state(sql, replay_key)?;
                if state != WsNonceOutcome::Accepted {
                    return Ok(Ok(state));
                }
                let expires_at = ws_replay_expiry(timestamp, skew_ms);
                sql.exec(
                    "INSERT INTO ws_replay (replay_key, expires_at) VALUES (?, ?)",
                    params![replay_key.as_slice(), expires_at]?,
                )?;
                Ok(Ok(WsNonceOutcome::Accepted))
            })
            .map_err(sql_err)?
    }

    /// Conformance wrapper recording a replay nonce without a generation guard.
    #[cfg_attr(not(any(test, feature = "conformance")), allow(dead_code))]
    pub(super) fn check_and_record_ws_nonce(
        &self,
        replay_key: &WsReplayKey,
        timestamp: u64,
        skew_ms: u64,
        now_ms: u64,
    ) -> StorageResult<WsNonceOutcome> {
        self.check_and_record_ws_nonce_for_gen(replay_key, None, timestamp, skew_ms, now_ms)
    }
}

/// Resolved durable `notify_key_gen` lookup state for WebSocket validation.
///
/// Distinguishes a live generation, a missing account row, and a transient SQL storage error so
/// notification fan-out and incoming message handling always fail closed instead of silently
/// bypassing generation enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NotifyGenState {
    Active(u64),
    UnknownAccount,
    StorageError,
}

impl IdentityV3 {
    pub(super) fn current_notify_key_gen_state(&self) -> NotifyGenState {
        match self.with_store(|store| store.current_notify_key_gen()) {
            Ok(Some(generation)) => NotifyGenState::Active(generation),
            Ok(None) => NotifyGenState::UnknownAccount,
            Err(err) => {
                worker::console_error!("failed reading notify_key_gen: {err}");
                NotifyGenState::StorageError
            }
        }
    }

    /// Validates a hibernated or live socket's attachment, `gen:<n>` hibernation tag consistency,
    /// sign-in cookie expiry, and exact durable `notify_key_gen` equality, closing any invalid,
    /// expired, or rotated socket immediately.
    fn validate_socket_with_cache(
        &self,
        socket: &WebSocket,
        now_ms: u64,
        current_notify_gen: NotifyGenState,
        cached_rotated: &mut Option<(u64, Vec<u8>)>,
    ) -> Option<WsAttachment> {
        let live = LiveWsSocket {
            state: &self.state,
            socket,
        };
        validate_socket_ops(&live, now_ms, current_notify_gen, cached_rotated)
    }

    /// Iterates open, unexpired, tag-consistent sockets matching the active `notify_key_gen`
    /// while closing any invalid, expired, or rotated open socket.
    fn sockets(
        &self,
        now_ms: u64,
        current_notify_gen: NotifyGenState,
    ) -> impl Iterator<Item = (WebSocket, WsAttachment)> {
        let mut cached_rotated: Option<(u64, Vec<u8>)> = None;
        self.state
            .get_websockets()
            .into_iter()
            .filter(is_open_websocket)
            .filter_map(move |socket| {
                let att = self.validate_socket_with_cache(
                    &socket,
                    now_ms,
                    current_notify_gen,
                    &mut cached_rotated,
                )?;
                Some((socket, att))
            })
    }

    /// Immediately evicts and closes all open hibernated WebSockets authenticated under an older
    /// generation (or invalid/expired/mismatched state) when `PublishV3` rotates `notify_key`.
    pub(super) fn evict_old_notify_gen(
        &self,
        current_notify_gen: NotifyGenState,
        min_rotated_gen: u64,
    ) {
        let open_sockets: Vec<WebSocket> = self
            .state
            .get_websockets()
            .into_iter()
            .filter(is_open_websocket)
            .collect();
        if open_sockets.is_empty() {
            return;
        }
        let now_ms = Date::now().as_millis();
        match current_notify_gen {
            NotifyGenState::Active(generation) => {
                let active_gen = generation.max(min_rotated_gen);
                let mut cached_rotated = None;
                for socket in open_sockets {
                    let _ = self.validate_socket_with_cache(
                        &socket,
                        now_ms,
                        NotifyGenState::Active(active_gen),
                        &mut cached_rotated,
                    );
                }
            }
            NotifyGenState::UnknownAccount => {
                let mut cached_rotated = None;
                for socket in open_sockets {
                    let _ = self.validate_socket_with_cache(
                        &socket,
                        now_ms,
                        NotifyGenState::UnknownAccount,
                        &mut cached_rotated,
                    );
                }
            }
            NotifyGenState::StorageError => {
                // Storage lookup failed right after publish: close missing/tag-mismatched/expired
                // sockets and rotate sockets strictly older than `min_rotated_gen`, without
                // treating `> min_rotated_gen` as a mismatch.
                let mut rotated: Option<Vec<u8>> = None;
                for socket in open_sockets {
                    let Some(att) = read_ws_attachment(&socket) else {
                        reject(&socket, WsClose::new(1008, "missing state"));
                        continue;
                    };
                    let expected_tag = format!("gen:{}", att.notify_key_gen);
                    if !self
                        .state
                        .get_tags(&socket)
                        .iter()
                        .any(|tag| tag == &expected_tag)
                    {
                        reject(&socket, WsClose::new(1008, "state mismatch"));
                        continue;
                    }
                    if let Some(close) = att.close_if_expired(now_ms) {
                        reject(&socket, close);
                        continue;
                    }
                    if att.notify_key_gen < min_rotated_gen {
                        let bytes = rotated.get_or_insert_with(|| {
                            Notification::notify_key_rotated(min_rotated_gen).encode_to_vec()
                        });
                        let _ = socket.send_with_bytes(bytes);
                        reject(&socket, WsClose::new(1008, "notify key rotated"));
                    }
                }
            }
        }
    }

    /// Best-effort in-memory scan used during alarm error recovery (does not touch SQLite): closes
    /// any already-expired open socket and returns the earliest future cookie-expiry deadline
    /// (`> now_ms`) across surviving open sockets.
    pub(super) fn earliest_unexpired_socket_deadline(&self, now_ms: u64) -> Option<u64> {
        let mut earliest: Option<u64> = None;
        for socket in self
            .state
            .get_websockets()
            .into_iter()
            .filter(is_open_websocket)
        {
            let Some(att) = read_ws_attachment(&socket) else {
                reject(&socket, WsClose::new(1008, "missing state"));
                continue;
            };
            if let Some(close) = att.close_if_expired(now_ms) {
                reject(&socket, close);
                continue;
            }
            if let Some(deadline) = att.next_deadline() {
                earliest = Some(earliest.map_or(deadline, |cur| cur.min(deadline)));
            }
        }
        earliest
    }

    /// Prunes invalid, rotated, cookie-expired, and stale sockets in one pass, returning the
    /// earliest remaining cookie-expiry deadline across ONLY surviving open sockets (avoiding
    /// `getWebSockets()` re-enumeration of freshly `CLOSING` sockets).
    pub(super) fn prune_sockets(
        &self,
        now_ms: u64,
        current_notify_gen: NotifyGenState,
    ) -> Option<u64> {
        let now_f64 = now_ms as f64;
        let mut earliest_deadline: Option<u64> = None;
        for (socket, att) in self.sockets(now_ms, current_notify_gen) {
            if now_f64 - self.last_seen(&socket, &att) > STALE {
                reject(&socket, WsClose::new(1001, "no pings"));
                continue;
            }
            if let Some(deadline) = att.next_deadline() {
                earliest_deadline =
                    Some(earliest_deadline.map_or(deadline, |cur| cur.min(deadline)));
            }
        }
        earliest_deadline
    }

    pub(super) async fn handle_websocket_message(
        &self,
        socket: WebSocket,
        message: WebSocketIncomingMessage,
    ) -> Result<()> {
        let now_ms = Date::now().as_millis();
        let current_notify_gen = match self.with_store(|store| store.current_notify_key_gen())? {
            Some(generation) => NotifyGenState::Active(generation),
            None => NotifyGenState::UnknownAccount,
        };
        let is_ping = matches!(&message, WebSocketIncomingMessage::String(text) if text == PING);
        let live = LiveWsSocket {
            state: &self.state,
            socket: &socket,
        };
        handle_incoming_ws_message_ops(&live, is_ping, now_ms, current_notify_gen);
        Ok(())
    }

    /// Authenticates a v3 `/notifications` WebSocket upgrade **inside `IdentityV3` DO**:
    /// - Rejects unknown `account_id` with `401` WITHOUT allocating SQLite schema.
    /// - Verifies `HMAC-SHA512` MAC under stored private `notify_key` and `notify_key_gen`.
    /// - Records `ws_replay` nonce (persisting through `timestamp + skew`, 256 cap without evicting
    ///   live entries) and arms the expiry alarm BEFORE `101 Switching Protocols`.
    /// - Tags the hibernated WebSocket with `notify_key_gen` (`gen:<n>` + `WsAttachment`) and
    ///   echoes ONLY the clean selected subprotocol name (`e2ee-notify.v3` or `notify.v3`).
    pub(super) async fn accept_websocket(&self, request: &Request) -> Result<Response> {
        let now_ms = Date::now().as_millis();
        if request.headers().get(HEADER_DEPLOYMENT_AUTH)?.as_deref() != Some("1") {
            return Response::error("sign in to this server to use it", 403);
        }
        let Some(expected_account_hex) = request.headers().get(HEADER_EXPECTED_ACCOUNT)? else {
            return Response::error("unauthorized", 401);
        };
        let Some(expected_account_bytes) = crate::decode_hex_fixed::<32>(&expected_account_hex)
        else {
            return Response::error("malformed account id", 400);
        };
        let expected_account = AccountId::from_bytes(expected_account_bytes);

        let Some(forwarded_audience) = request.headers().get(HEADER_EXPECTED_AUDIENCE)? else {
            return Response::error("unauthorized", 401);
        };
        let Ok(expected_authority) = crate::server_id(&self.env, request) else {
            return Response::error("malformed subscription audience", 400);
        };
        if forwarded_audience != expected_authority.as_str() {
            return Response::error("invalid subscription audience", 401);
        }
        let expected_aud = expected_authority;

        let selected_protocol = match request.headers().get(HEADER_WS_SUBPROTOCOL)?.as_deref() {
            Some(WS_SUBPROTOCOL_V3) => WS_SUBPROTOCOL_V3,
            Some(WS_SUBPROTOCOL_V3_ALT) => WS_SUBPROTOCOL_V3_ALT,
            _ => return Response::error("malformed subscription subprotocol", 400),
        };

        let session_expires = match request.headers().get(HEADER_SESSION_EXPIRES)? {
            Some(raw) => {
                let Ok(expires) = raw.parse::<u64>() else {
                    return Response::error("malformed session expiry", 400);
                };
                if expires <= now_ms {
                    return Response::error("session expired", 403);
                }
                Some(expires)
            }
            None => None,
        };

        let Some(sub_b64) = request
            .headers()
            .get(HEADER_WS_SUBSCRIBE_B64)?
            .map(protocol::Zeroizing::new)
        else {
            return Response::error("missing subscription", 400);
        };
        let Ok(raw_sub) = BASE64_URL_SAFE_NO_PAD
            .decode(sub_b64.as_bytes())
            .map(protocol::Zeroizing::new)
        else {
            return Response::error("malformed subscription", 400);
        };
        drop(sub_b64);
        if raw_sub.len() > NOTIFICATIONS_MAX_DECODED_BYTES {
            return Response::error("malformed subscription", 400);
        }
        let Ok(subscription) = SubscribeRequest::decode(raw_sub.as_slice()) else {
            return Response::error("malformed subscription", 400);
        };
        drop(raw_sub);

        let Ok(sub_account) = subscription.account() else {
            return Response::error("malformed subscription", 400);
        };
        if sub_account != expected_account {
            return Response::error("unauthorized", 401);
        }

        // Lookup stored private `(notify_key, notify_key_gen)` WITHOUT allocating SQLite schema.
        let auth = match self.with_store(|store| Ok(store.get_notify_auth()))? {
            Ok(Some(auth)) => auth,
            Ok(None) => return Response::error("unauthorized", 401),
            Err(_) => return Response::error("internal storage error", 500),
        };

        // Constant-time HMAC-SHA512 verification inside the DO.
        if let Err(err) =
            subscription.verify(&auth.notify_key, auth.notify_key_gen, &expected_aud, now_ms)
        {
            drop(auth);
            let status = match err.kind() {
                ProtocolErrorKind::Malformed => 400,
                _ => 401,
            };
            return Response::error("unauthorized", status);
        }
        let notify_key_gen = auth.notify_key_gen;
        drop(auth);

        let nonce: [u8; SUBSCRIBE_NONCE_LENGTH] = match subscription.nonce.as_ref().try_into() {
            Ok(nonce) => nonce,
            Err(_) => return Response::error("malformed subscription", 400),
        };
        let Ok(replay_key) = storage::ws_replay_key(
            &expected_account,
            &subscription.audience,
            notify_key_gen,
            subscription.timestamp,
            &nonce,
        ) else {
            return Response::error("malformed subscription", 400);
        };

        // Precheck replay & 256-entry capacity BEFORE arming the expiry alarm.
        match self.with_store(|store| {
            Ok(store.precheck_ws_replay(
                &replay_key,
                subscription.timestamp,
                MAX_CLOCK_SKEW,
                now_ms,
            ))
        })? {
            Ok(WsNonceOutcome::Accepted) => {}
            Ok(WsNonceOutcome::UnknownAccount) => return Response::error("unauthorized", 401),
            Ok(WsNonceOutcome::Replayed) => {
                return Response::error("replayed subscription", 401);
            }
            Ok(WsNonceOutcome::CapacityExceeded) => {
                return Response::error("too many recent subscriptions", 429);
            }
            Err(err) => {
                let status = match err.kind() {
                    StorageErrorKind::StaleTimestamp => 401,
                    StorageErrorKind::InvalidArgument => 400,
                    _ => 500,
                };
                return Response::error("unauthorized", status);
            }
        }

        // Arm the expiry alarm BEFORE inserting the `ws_replay` row so a transient alarm error
        // never leaves an unexpiring replay record behind.
        let expires_at = ws_replay_expiry(subscription.timestamp, MAX_CLOCK_SKEW);
        let alarm_target = ws_accept_alarm_target(expires_at, session_expires);
        self.update_alarm(AlarmUpdate::PullEarlier(alarm_target))
            .await?;

        // Resample the clock immediately after awaiting alarm setup and re-verify session expiry
        // and `notify_key_gen` synchronously inside the nonce-commit transaction.
        let commit_now_ms = Date::now().as_millis();
        if session_expires.is_some_and(|exp| commit_now_ms >= exp) {
            return Response::error("session expired", 403);
        }
        match self.with_store(|store| {
            Ok(store.check_and_record_ws_nonce_for_gen(
                &replay_key,
                Some(notify_key_gen),
                subscription.timestamp,
                MAX_CLOCK_SKEW,
                commit_now_ms,
            ))
        })? {
            Ok(WsNonceOutcome::Accepted) => {}
            Ok(WsNonceOutcome::UnknownAccount) => return Response::error("unauthorized", 401),
            Ok(WsNonceOutcome::Replayed) => {
                return Response::error("replayed subscription", 401);
            }
            Ok(WsNonceOutcome::CapacityExceeded) => {
                return Response::error("too many recent subscriptions", 429);
            }
            Err(err) => {
                let status = match err.kind() {
                    StorageErrorKind::StaleTimestamp => 401,
                    StorageErrorKind::InvalidArgument => 400,
                    _ => 500,
                };
                return Response::error("unauthorized", status);
            }
        }

        let attachment = WsAttachment {
            opened_at: commit_now_ms as f64,
            last_ping_at: None,
            session_expires,
            notify_key_gen,
        };
        let pair = WebSocketPair::new()?;
        let gen_tag = format!("gen:{notify_key_gen}");
        self.state
            .accept_websocket_with_tags(&pair.server, &[gen_tag.as_str()]);
        if let Err(e) = pair.server.serialize_attachment(&attachment) {
            reject(&pair.server, WsClose::new(1011, "state error"));
            return Err(e);
        }
        self.prune_and_cap_authenticated(
            commit_now_ms,
            NotifyGenState::Active(notify_key_gen),
            MAX_WEBSOCKETS,
            Some(&pair.server),
        );

        let headers = Headers::new();
        headers.set("sec-websocket-protocol", selected_protocol)?;
        Ok(Response::from_websocket(pair.client)?.with_headers(headers))
    }

    /// Prunes invalid, rotated, stale, and expired sockets, then caps authenticated sockets at
    /// `keep_max` by closing the oldest sockets (never closing `preserve`, if supplied).
    fn prune_and_cap_authenticated(
        &self,
        now_ms: u64,
        current_notify_gen: NotifyGenState,
        keep_max: usize,
        preserve: Option<&WebSocket>,
    ) {
        let now_f64 = now_ms as f64;
        let mut authenticated: Vec<(f64, WebSocket)> = Vec::new();
        for (socket, att) in self.sockets(now_ms, current_notify_gen) {
            if preserve.is_some_and(|p| p.as_ref() == socket.as_ref()) {
                continue;
            }
            let seen = self.last_seen(&socket, &att);
            if now_f64 - seen > STALE {
                reject(&socket, WsClose::new(1001, "no pings"));
                continue;
            }
            authenticated.push((seen, socket));
        }
        let effective_cap = if preserve.is_some() {
            keep_max.saturating_sub(1)
        } else {
            keep_max
        };
        if authenticated.len() > effective_cap {
            authenticated.sort_by(|a, b| a.0.total_cmp(&b.0));
            let to_close = authenticated.len() - effective_cap;
            for (_, socket) in authenticated.into_iter().take(to_close) {
                reject(&socket, WsClose::new(1008, "too many connections"));
            }
        }
    }

    /// Tell every authenticated subscriber of `notification`, failing closed on missing or
    /// mismatched state and pruning rotated, stale, or session-expired sockets.
    pub(super) fn notify(&self, notification: &Notification) {
        let open_sockets: Vec<WebSocket> = self
            .state
            .get_websockets()
            .into_iter()
            .filter(is_open_websocket)
            .collect();
        if open_sockets.is_empty() {
            return;
        }
        let live_sockets: Vec<LiveWsSocket<'_>> = open_sockets
            .iter()
            .map(|socket| LiveWsSocket {
                state: &self.state,
                socket,
            })
            .collect();
        let now_ms = Date::now().as_millis();
        deliver_notification_ops(
            &live_sockets,
            now_ms,
            || self.current_notify_key_gen_state(),
            || notification.encode_to_vec(),
        );
    }

    fn last_seen(&self, socket: &WebSocket, att: &WsAttachment) -> f64 {
        let live = LiveWsSocket {
            state: &self.state,
            socket,
        };
        att.effective_last_seen(live.auto_response_timestamp())
    }
}

/// Reads the socket attachment strictly as [`WsAttachment`] (failing closed if missing or corrupt).
fn read_ws_attachment(socket: &WebSocket) -> Option<WsAttachment> {
    socket
        .deserialize_attachment::<WsAttachment>()
        .ok()
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws_attachment_tracks_session_expiry_and_notify_key_gen() {
        let authed = WsAttachment {
            opened_at: 10_000.0,
            last_ping_at: None,
            session_expires: Some(50_000),
            notify_key_gen: 3,
        };
        assert_eq!(authed.close_if_expired(49_999), None);
        assert_eq!(
            authed.close_if_expired(50_000),
            Some(WsClose::new(1008, "session expired"))
        );
        assert_eq!(authed.next_deadline(), Some(50_000));
        assert_eq!(
            evaluate_socket_auth(Some(&authed), true, 49_999, NotifyGenState::Active(3)),
            SocketAuthDecision::Allow
        );
        // Expiry takes precedence over rotation: never send `notify_key_rotated` to an expired session.
        assert_eq!(
            evaluate_socket_auth(Some(&authed), true, 50_000, NotifyGenState::Active(4)),
            SocketAuthDecision::Close(WsClose::new(1008, "session expired"))
        );
        // Unexpired older generation receives rotation notification and closes.
        assert_eq!(
            evaluate_socket_auth(Some(&authed), true, 49_999, NotifyGenState::Active(4)),
            SocketAuthDecision::RotateAndClose {
                new_gen: 4,
                close: WsClose::new(1008, "notify key rotated"),
            }
        );
        // Attachment generation strictly greater than durable generation closes with state mismatch.
        assert_eq!(
            evaluate_socket_auth(Some(&authed), true, 49_999, NotifyGenState::Active(2)),
            SocketAuthDecision::Close(WsClose::new(1008, "state mismatch"))
        );
        assert_eq!(
            evaluate_socket_auth(Some(&authed), false, 49_999, NotifyGenState::Active(3)),
            SocketAuthDecision::Close(WsClose::new(1008, "state mismatch"))
        );
        assert_eq!(
            evaluate_socket_auth(None, true, 49_999, NotifyGenState::Active(3)),
            SocketAuthDecision::Close(WsClose::new(1008, "missing state"))
        );
        assert_eq!(
            evaluate_socket_auth(Some(&authed), true, 49_999, NotifyGenState::UnknownAccount),
            SocketAuthDecision::Close(WsClose::new(1008, "unknown account"))
        );
        assert_eq!(
            evaluate_socket_auth(Some(&authed), true, 49_999, NotifyGenState::StorageError),
            SocketAuthDecision::Skip
        );

        let no_cookie = WsAttachment {
            session_expires: None,
            ..authed
        };
        assert_eq!(no_cookie.close_if_expired(u64::MAX), None);
        assert_eq!(no_cookie.next_deadline(), None);
        assert_eq!(ws_accept_alarm_target(50_000, None), 50_001);
        assert_eq!(ws_accept_alarm_target(50_000, Some(60_000)), 50_001);
        assert_eq!(ws_accept_alarm_target(50_000, Some(50_000)), 50_000);
        assert_eq!(ws_accept_alarm_target(50_000, Some(40_000)), 40_000);
    }

    #[test]
    fn fallback_ping_sends_pong_advances_liveness_and_closes_on_failure() {
        use std::cell::{Cell, RefCell};

        struct MockSocket {
            att: RefCell<Option<WsAttachment>>,
            matching_tag: bool,
            auto_ts: Option<f64>,
            fail_save_attachment: Cell<bool>,
            fail_send_text: Cell<bool>,
            sent_texts: RefCell<Vec<String>>,
            sent_bytes: RefCell<Vec<Vec<u8>>>,
            closed: RefCell<Vec<WsClose>>,
        }

        impl MockSocket {
            fn new(opened_at: f64, notify_key_gen: u64) -> Self {
                Self {
                    att: RefCell::new(Some(WsAttachment {
                        opened_at,
                        last_ping_at: None,
                        session_expires: None,
                        notify_key_gen,
                    })),
                    matching_tag: true,
                    auto_ts: None,
                    fail_save_attachment: Cell::new(false),
                    fail_send_text: Cell::new(false),
                    sent_texts: RefCell::new(Vec::new()),
                    sent_bytes: RefCell::new(Vec::new()),
                    closed: RefCell::new(Vec::new()),
                }
            }
        }

        impl WsSocketOps for MockSocket {
            fn attachment(&self) -> Option<WsAttachment> {
                self.att.borrow().clone()
            }

            fn save_attachment(&self, att: &WsAttachment) -> bool {
                if self.fail_save_attachment.get() {
                    return false;
                }
                *self.att.borrow_mut() = Some(att.clone());
                true
            }

            fn has_gen_tag(&self, _gen_val: u64) -> bool {
                self.matching_tag
            }

            fn auto_response_timestamp(&self) -> Option<f64> {
                self.auto_ts
            }

            fn send_text(&self, text: &str) -> bool {
                if self.fail_send_text.get() {
                    return false;
                }
                self.sent_texts.borrow_mut().push(text.to_owned());
                true
            }

            fn send_bytes(&self, bytes: &[u8]) -> bool {
                self.sent_bytes.borrow_mut().push(bytes.to_vec());
                true
            }

            fn close(&self, close: WsClose) {
                self.closed.borrow_mut().push(close);
            }
        }

        // Repeated fallback pings (with auto-response disabled) must reply with PONG and keep
        // the connection alive well past `opened_at + STALE`.
        let sock = MockSocket::new(1_000.0, 2);
        for step in 1..=5u64 {
            let now_ms = 1_000 + step * 60_000;
            handle_incoming_ws_message_ops(&sock, true, now_ms, NotifyGenState::Active(2));
        }
        assert_eq!(sock.sent_texts.borrow().as_slice(), &[PONG; 5]);
        assert!(sock.closed.borrow().is_empty());

        // At `opened_at + 5 min + 30 s` (well beyond `opened_at + 3 min`), notification succeeds.
        let deliver_slice = [sock];
        deliver_notification_ops(
            &deliver_slice[..0],
            331_000,
            || panic!("empty slice must not query gen"),
            || panic!("empty slice must not encode"),
        );
        deliver_notification_ops(
            &deliver_slice,
            331_000,
            || NotifyGenState::Active(2),
            || Notification::message().encode_to_vec(),
        );
        assert!(deliver_slice[0].closed.borrow().is_empty());
        assert_eq!(deliver_slice[0].sent_bytes.borrow().len(), 1);

        // Failed PONG send closes the socket with 1011.
        let failing = MockSocket::new(1_000.0, 2);
        failing.fail_send_text.set(true);
        handle_incoming_ws_message_ops(&failing, true, 61_000, NotifyGenState::Active(2));
        assert_eq!(
            failing.closed.borrow().as_slice(),
            &[WsClose::new(1011, "pong failed")]
        );

        // Failed attachment persistence closes the socket with 1011 BEFORE sending PONG.
        let save_failing = MockSocket::new(1_000.0, 2);
        save_failing.fail_save_attachment.set(true);
        handle_incoming_ws_message_ops(&save_failing, true, 61_000, NotifyGenState::Active(2));
        assert!(save_failing.sent_texts.borrow().is_empty());
        assert_eq!(
            save_failing.closed.borrow().as_slice(),
            &[WsClose::new(1011, "state error")]
        );
    }

    #[test]
    fn deliver_notification_skips_work_when_empty_and_closes_failed_sender_only() {
        use std::cell::{Cell, RefCell};

        struct SubSocket {
            att: WsAttachment,
            fail_send_bytes: bool,
            received: RefCell<Vec<Vec<u8>>>,
            closed: RefCell<Vec<WsClose>>,
        }

        impl WsSocketOps for SubSocket {
            fn attachment(&self) -> Option<WsAttachment> {
                Some(self.att.clone())
            }

            fn save_attachment(&self, _att: &WsAttachment) -> bool {
                true
            }

            fn has_gen_tag(&self, gen_val: u64) -> bool {
                self.att.notify_key_gen == gen_val
            }

            fn auto_response_timestamp(&self) -> Option<f64> {
                None
            }

            fn send_text(&self, _text: &str) -> bool {
                true
            }

            fn send_bytes(&self, bytes: &[u8]) -> bool {
                if self.fail_send_bytes {
                    return false;
                }
                self.received.borrow_mut().push(bytes.to_vec());
                true
            }

            fn close(&self, close: WsClose) {
                self.closed.borrow_mut().push(close);
            }
        }

        // Zero subscribers: zero generation queries and zero encodings.
        let gen_queries = Cell::new(0usize);
        let encodings = Cell::new(0usize);
        let empty: [SubSocket; 0] = [];
        deliver_notification_ops(
            &empty,
            10_000,
            || {
                gen_queries.set(gen_queries.get() + 1);
                NotifyGenState::Active(1)
            },
            || {
                encodings.set(encodings.get() + 1);
                Notification::message().encode_to_vec()
            },
        );
        assert_eq!(gen_queries.get(), 0);
        assert_eq!(encodings.get(), 0);

        // One failing subscriber + one healthy subscriber: failing one is closed; healthy one
        // receives the encoded notification; generation and encoding each happen once.
        let subs = [
            SubSocket {
                att: WsAttachment {
                    opened_at: 9_000.0,
                    last_ping_at: None,
                    session_expires: None,
                    notify_key_gen: 1,
                },
                fail_send_bytes: true,
                received: RefCell::new(Vec::new()),
                closed: RefCell::new(Vec::new()),
            },
            SubSocket {
                att: WsAttachment {
                    opened_at: 9_000.0,
                    last_ping_at: None,
                    session_expires: None,
                    notify_key_gen: 1,
                },
                fail_send_bytes: false,
                received: RefCell::new(Vec::new()),
                closed: RefCell::new(Vec::new()),
            },
        ];
        deliver_notification_ops(
            &subs,
            10_000,
            || {
                gen_queries.set(gen_queries.get() + 1);
                NotifyGenState::Active(1)
            },
            || {
                encodings.set(encodings.get() + 1);
                Notification::message().encode_to_vec()
            },
        );
        assert_eq!(gen_queries.get(), 1);
        assert_eq!(encodings.get(), 1);
        assert_eq!(
            subs[0].closed.borrow().as_slice(),
            &[WsClose::new(1011, "send failed")]
        );
        assert!(subs[1].closed.borrow().is_empty());
        assert_eq!(
            subs[1].received.borrow().as_slice(),
            &[Notification::message().encode_to_vec()]
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod native_sqlite_tests {
        use pq_identity::{
            DEFAULT_CERT_TTL_MS, DelegationCert, ML_KEM_1024_EK_LENGTH, OP_PUBLIC_KEY_LENGTH,
            OP_SIGNATURE_LENGTH, OpSignature, ROOT_PUBLIC_KEY_LENGTH, ROOT_SIGNATURE_LENGTH,
            RootPublicKey, spk_id,
        };
        use storage::{
            Bytes, PublishV3Record, PublishV3Status, SpkPublishV3, StoredCapabilityManifestV3,
            StoredSpkV3, V3_PROTOCOL_VERSION, ws_replay_key,
        };

        use super::*;
        use crate::objects::identity::TestIdentity;

        fn publish_account(env: &TestIdentity, now: u64, notify_key: [u8; 32]) -> AccountId {
            let root = RootPublicKey::from_bytes([0x33; ROOT_PUBLIC_KEY_LENGTH]);
            let bob = root.account_id();
            let cert = DelegationCert::from_raw_parts(
                V3_PROTOCOL_VERSION,
                root.as_bytes(),
                &vec![0x11; OP_PUBLIC_KEY_LENGTH],
                &vec![0x01; pq_identity::IK_KEM_PUBLIC_KEY_LENGTH],
                1,
                now,
                now + DEFAULT_CERT_TTL_MS,
                &vec![0x44; ROOT_SIGNATURE_LENGTH],
            )
            .unwrap();
            let ek = Bytes::from(vec![0x55; ML_KEM_1024_EK_LENGTH]);
            let id = spk_id(&ek).unwrap();
            let sig = OpSignature::from_slice(&vec![0x66; OP_SIGNATURE_LENGTH]).unwrap();
            let spk = StoredSpkV3 {
                generation: 1,
                spk_id: id,
                spk_ek: ek,
                spk_sig: sig.clone(),
            };
            let manifest = StoredCapabilityManifestV3 {
                version: V3_PROTOCOL_VERSION,
                audience: "relay.example".into(),
                account_id: bob,
                cert_seq: 1,
                manifest_seq: 1,
                generation: 1,
                issued_at: now,
                expires_at: now + DEFAULT_CERT_TTL_MS,
                spk_id: id,
                signature: sig,
                manifest_blob: Bytes::from_static(b"manifest"),
            };
            assert!(matches!(env.store()
                    .publish_v3(
                        PublishV3Record {
                            mutation:storage::testing::test_mutation(0,0,0),
                            cert: cert.clone(),
                            manifest,
                            spk_update: SpkPublishV3::Install {
                                spk,
                                initial_opk_batch: None,
                            },
                            compromise_revoke: false,
                            notify_key: notify_key.into(),
                            timestamp: now,
                        },
                        now,
                    )
                    .unwrap(), PublishV3Status::Stored(receipt) if receipt.notify_key_gen == 1 && receipt.cert_digest.as_ref() == cert.cert_digest()));
            bob
        }

        #[test]
        fn unknown_account_rejects_ws_auth_without_allocating_schema() {
            let env = TestIdentity::new(50_000);
            let store = env.store();
            let bob = RootPublicKey::from_bytes([0x99; 64]).account_id();
            let rk = ws_replay_key(&bob, "relay.example", 1, 10_000, &[0x11; 16]).unwrap();

            assert_eq!(store.get_notify_auth().unwrap(), None);
            assert_eq!(
                store
                    .check_and_record_ws_nonce(&rk, 10_000, MAX_CLOCK_SKEW, 10_000)
                    .unwrap(),
                WsNonceOutcome::UnknownAccount
            );
            assert!(!store.has_tables().unwrap());
        }

        #[test]
        fn ws_replay_persists_future_ts_through_ts_plus_skew_and_caps_at_256_without_eviction() {
            let env = TestIdentity::new(50_000);
            let now = 1_000_000;
            let bob = publish_account(&env, now, [0xAB; 32]);
            let store = env.store();

            assert_eq!(
                store.get_notify_auth().unwrap(),
                Some(NotifyAuthRecord {
                    notify_key: [0xAB; 32],
                    notify_key_gen: 1,
                })
            );

            // Future-dated timestamp within skew persists through `future_ts + skew`.
            let future_ts = now + MAX_CLOCK_SKEW;
            let future_key =
                ws_replay_key(&bob, "relay.example", 1, future_ts, &[0xF1; 16]).unwrap();
            assert_eq!(
                store
                    .check_and_record_ws_nonce(&future_key, future_ts, MAX_CLOCK_SKEW, now)
                    .unwrap(),
                WsNonceOutcome::Accepted
            );
            assert_eq!(
                store
                    .check_and_record_ws_nonce(
                        &future_key,
                        future_ts,
                        MAX_CLOCK_SKEW,
                        future_ts + MAX_CLOCK_SKEW
                    )
                    .unwrap(),
                WsNonceOutcome::Replayed
            );

            // Fill all 256 slots at `cap_now` after future_key expires.
            let cap_now = future_ts + MAX_CLOCK_SKEW + 1;
            let mut keys = Vec::with_capacity(WS_REPLAY_CAPACITY + 1);
            for i in 0..=WS_REPLAY_CAPACITY {
                let mut nonce = [0u8; 16];
                nonce[0..2].copy_from_slice(&(i as u16).to_be_bytes());
                keys.push(ws_replay_key(&bob, "relay.example", 1, cap_now, &nonce).unwrap());
            }
            for key in &keys[..WS_REPLAY_CAPACITY] {
                assert_eq!(
                    store
                        .check_and_record_ws_nonce(key, cap_now, MAX_CLOCK_SKEW, cap_now)
                        .unwrap(),
                    WsNonceOutcome::Accepted
                );
            }
            // 257th entry rejected without evicting live entry #0.
            assert_eq!(
                store
                    .check_and_record_ws_nonce(
                        &keys[WS_REPLAY_CAPACITY],
                        cap_now,
                        MAX_CLOCK_SKEW,
                        cap_now
                    )
                    .unwrap(),
                WsNonceOutcome::CapacityExceeded
            );
            assert_eq!(
                store
                    .check_and_record_ws_nonce(
                        &keys[0],
                        cap_now,
                        MAX_CLOCK_SKEW,
                        cap_now + MAX_CLOCK_SKEW
                    )
                    .unwrap(),
                WsNonceOutcome::Replayed
            );

            // Expiry frees all slots cleanly.
            let after_expiry = cap_now + MAX_CLOCK_SKEW + 1;
            assert_eq!(
                store
                    .check_and_record_ws_nonce(
                        &keys[WS_REPLAY_CAPACITY],
                        after_expiry,
                        MAX_CLOCK_SKEW,
                        after_expiry
                    )
                    .unwrap(),
                WsNonceOutcome::Accepted
            );

            // Stale `expected_notify_key_gen` is rejected synchronously without inserting a row.
            let stale_key =
                ws_replay_key(&bob, "relay.example", 2, after_expiry, &[0xEE; 16]).unwrap();
            assert_eq!(
                store
                    .check_and_record_ws_nonce_for_gen(
                        &stale_key,
                        Some(2),
                        after_expiry,
                        MAX_CLOCK_SKEW,
                        after_expiry
                    )
                    .unwrap(),
                WsNonceOutcome::UnknownAccount
            );
            let stored: CountRow = env
                .sql
                .query_one(
                    "SELECT count(*) AS count FROM ws_replay WHERE replay_key = ?",
                    params![stale_key.as_slice()].unwrap(),
                )
                .unwrap();
            assert_eq!(stored.count, 0);
        }
    }
}
