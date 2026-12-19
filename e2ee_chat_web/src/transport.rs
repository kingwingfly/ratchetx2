//! The Connect calls, over the browser's `XMLHttpRequest`, which, unlike `fetch`, tells how far
//! a request's body got.

use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    fmt,
    rc::Rc,
};

#[cfg(any(target_arch = "wasm32", not(test)))]
use futures_channel::oneshot;
#[cfg(any(target_arch = "wasm32", not(test)))]
use futures_util::future::{Either, select};
#[cfg(any(target_arch = "wasm32", not(test)))]
use js_sys::{ArrayBuffer, Uint8Array};
#[cfg(any(target_arch = "wasm32", not(test)))]
use session::protocol::connect::{CONTENT_TYPE, PROTOCOL_VERSION, PROTOCOL_VERSION_HEADER};
use session::{
    ServerClock, parse_http_date_millis,
    protocol::{
        self, Error, ErrorKind, Zeroizing,
        connect::{ConnectClient, LocalPost, ObservedHeader, PostResponse},
    },
};
#[cfg(any(target_arch = "wasm32", not(test)))]
use wasm_bindgen::{JsCast, closure::Closure};
#[cfg(any(target_arch = "wasm32", not(test)))]
use web_sys::{ProgressEvent, XmlHttpRequest, XmlHttpRequestResponseType, XmlHttpRequestUpload};

use crate::util::monotonic_now_ms;
#[cfg(any(target_arch = "wasm32", not(test)))]
use crate::util::{js_error, now, sleep};

/// The handshake and mailbox client of a server.
pub type Connect = ConnectClient<Fetch>;

/// How long a call may go without moving, in milliseconds: sending nothing, receiving nothing,
/// and no answer. A large one over a slow link takes as long as it keeps moving.
#[cfg(any(target_arch = "wasm32", not(test)))]
const STALL_MILLIS: u64 = 30_000;
/// Milliseconds between checks of whether a call moves.
#[cfg(any(target_arch = "wasm32", not(test)))]
const STALL_CHECK: i32 = 1_000;
/// Maximum Connect HTTP response body size accepted before decoding (5 MiB, matching server max ~4 MiB + framing).
pub const MAX_CONNECT_RESPONSE_BYTES: usize = 5 << 20;
/// Maximum response size for non-Connect auxiliary calls (e.g. `/auth`).
const MAX_CALL_RESPONSE_BYTES: usize = 64 << 10;
/// Upper bound on server-supplied `Retry-After` delays (5 minutes), protecting clients against
/// absurdly large or malicious header values while honoring normal rate limits.
pub const MAX_RETRY_AFTER_MS: u64 = 5 * 60 * 1_000;
/// Maximum request-to-headers latency (ms) accepted for replacing an existing server clock sample.
const MAX_CLOCK_SAMPLE_DELAY_MS: u64 = 30_000;
/// Maximum request-to-headers latency (ms) accepted when bootstrapping the very first clock sample.
const INITIAL_CLOCK_SAMPLE_DELAY_MS: u64 = 60_000;

/// Told how far the body of a request got: bytes sent, of how many.
pub type Progress = Rc<dyn Fn(u64, u64)>;

/// Told when a server refuses a call for sign-in, scoped to `(server, started_auth_epoch)`.
type RefusedHook = Rc<dyn Fn(&str, u64)>;

/// Told when a server response `Date` reveals clock drift exceeding the trusted threshold.
type ClockSkewHook = Rc<dyn Fn(i64)>;

/// Ordering and staleness tracker for per-server HTTP `Date` observations.
#[derive(Debug, Default, Clone, Copy)]
struct ClockSampleTracker {
    has_sample: bool,
    last_accepted_seq: u64,
    last_accepted_mono_ms: u64,
    /// Server timestamp (ms since Unix epoch) parsed from the latest accepted HTTP `Date` header,
    /// anchored to `last_accepted_mono_ms` so offline device wall-clock jumps cannot fabricate
    /// elapsed expiry time (`Round 8h DR #1`).
    last_accepted_server_ms: u64,
}

impl ClockSampleTracker {
    fn should_accept(&self, request_seq: u64, started_mono_ms: u64, observed_mono_ms: u64) -> bool {
        let elapsed_ms = observed_mono_ms.saturating_sub(started_mono_ms);
        let max_delay = if self.has_sample {
            MAX_CLOCK_SAMPLE_DELAY_MS
        } else {
            INITIAL_CLOCK_SAMPLE_DELAY_MS
        };
        if elapsed_ms > max_delay {
            return false;
        }
        if self.has_sample
            && (request_seq < self.last_accepted_seq
                || observed_mono_ms < self.last_accepted_mono_ms)
        {
            return false;
        }
        true
    }

    fn record(&mut self, request_seq: u64, observed_mono_ms: u64, server_ms: u64) {
        self.has_sample = true;
        self.last_accepted_seq = request_seq;
        self.last_accepted_mono_ms = observed_mono_ms;
        self.last_accepted_server_ms = server_ms;
    }
}

thread_local! {
    /// The clocks of the servers called, by address, kept to their time by their responses.
    static CLOCKS: RefCell<HashMap<String, ServerClock>> = RefCell::default();
    /// Freshness/order metadata for each server's latest accepted `Date` header sample.
    static CLOCK_SAMPLES: RefCell<HashMap<String, ClockSampleTracker>> = RefCell::default();
    /// Monotonic request sequence counter ordering HTTP clock observations.
    static NEXT_REQUEST_SEQ: Cell<u64> = const { Cell::new(0) };
    /// Current same-origin authentication epoch, kept in sync with `Engine`'s `StartupFlow`.
    static AUTH_EPOCH: Cell<u64> = const { Cell::new(0) };
    /// Told when a server refuses a call for the sign-in, whichever call it was.
    static REFUSED: RefCell<Option<RefusedHook>> = RefCell::default();
    /// Told when the observed server clock differs from local time past the trusted drift cap.
    static CLOCK_SKEW: RefCell<Option<ClockSkewHook>> = RefCell::default();
}

/// Synchronize the transport's current same-origin authentication epoch with the engine.
pub fn set_auth_epoch(epoch: u64) {
    AUTH_EPOCH.set(epoch);
}

/// Read the transport's current same-origin authentication epoch.
pub fn auth_epoch() -> u64 {
    AUTH_EPOCH.get()
}

#[cfg(any(target_arch = "wasm32", not(test)))]
fn next_request_seq() -> u64 {
    NEXT_REQUEST_SEQ.with(|seq| {
        let next = seq.get().wrapping_add(1).max(1);
        seq.set(next);
        next
    })
}

/// Tell `refused(server, started_auth_epoch)` whenever a server definitively refuses a Connect
/// call as `SignInRequired` for the current authentication epoch.
pub fn on_sign_in_required(refused: impl Fn(&str, u64) + 'static) {
    REFUSED.with_borrow_mut(|hook| *hook = Some(Rc::new(refused)));
}

/// Tell `handler` whenever a server response `Date` reveals clock drift exceeding the trusted
/// threshold ([`session::DEFAULT_MAX_TRUSTED_DRIFT_MS`]).
pub fn on_clock_skew(handler: impl Fn(i64) + 'static) {
    CLOCK_SKEW.with_borrow_mut(|hook| *hook = Some(Rc::new(handler)));
}

/// Parse an HTTP `Retry-After` header value (either non-negative delta-seconds or IMF-fixdate
/// relative to `server_now_ms`) into a bounded delay in milliseconds (`0..=MAX_RETRY_AFTER_MS`).
pub fn parse_retry_after_ms(header: &str, server_now_ms: u64) -> Option<u64> {
    let trimmed = header.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let mut secs: u64 = 0;
        for b in trimmed.bytes() {
            secs = secs.saturating_mul(10).saturating_add(u64::from(b - b'0'));
        }
        return Some(secs.saturating_mul(1_000).min(MAX_RETRY_AFTER_MS));
    }
    let target_ms = parse_http_date_millis(trimmed)?;
    Some(
        target_ms
            .saturating_sub(server_now_ms)
            .min(MAX_RETRY_AFTER_MS),
    )
}

/// Check that a Connect response body length does not exceed [`MAX_CONNECT_RESPONSE_BYTES`].
fn check_response_size(len: u64) -> protocol::Result<()> {
    if len > MAX_CONNECT_RESPONSE_BYTES as u64 {
        return Err(Error::ambiguous_response(
            ErrorKind::LimitExceeded,
            format!("response exceeds maximum size of {MAX_CONNECT_RESPONSE_BYTES} bytes"),
        ));
    }
    Ok(())
}

/// Maximum age (10 minutes) for a server HTTP `Date` observation to remain trusted for
/// destructive expiry pruning of pending relay delete credentials (`DR-P2-3`).
const MAX_EXPIRY_PRUNE_SAMPLE_AGE_MS: u64 = 10 * 60 * 1000;

/// The clock of `server`, as its responses tell it, which signs the requests whose time it
/// checks: this device's may be off.
pub fn clock(server: &str) -> ServerClock {
    CLOCKS.with_borrow_mut(|clocks| {
        clocks
            .entry(server.trim_end_matches('/').to_string())
            .or_default()
            .clone()
    })
}

/// Pure monotonic-anchored derivation helper shared by [`trusted_server_now_ms`] and unit tests.
fn derive_trusted_server_now_ms(
    tracker: &ClockSampleTracker,
    now_mono: u64,
    clock: &ServerClock,
) -> Option<u64> {
    if clock.is_drift_exceeded() || !tracker.has_sample || tracker.last_accepted_server_ms == 0 {
        return None;
    }
    let elapsed = now_mono.checked_sub(tracker.last_accepted_mono_ms)?;
    if elapsed > MAX_EXPIRY_PRUNE_SAMPLE_AGE_MS {
        return None;
    }
    let derived = tracker.last_accepted_server_ms.checked_add(elapsed)?;
    (derived > 0 && derived <= protocol::MAX_SAFE_INTEGER).then_some(derived)
}

/// Monotonic-anchored server timestamp (ms since Unix epoch) for destructive expiry pruning
/// (`DR-P2-3`, `Round 8h DR #1`).
///
/// Advances from the latest accepted HTTP `Date` observation strictly by monotonic elapsed time
/// (`last_accepted_server_ms + elapsed_mono`), ignoring subsequent device wall-clock jumps while
/// offline. Returns `None` when no recent valid server sample exists, observed clock drift exceeds
/// trusted bounds, or the derived timestamp is out of safe bounds.
pub fn trusted_server_now_ms(server: &str, clock: &ServerClock) -> Option<u64> {
    let key = server.trim_end_matches('/');
    let now_mono = monotonic_now_ms();
    CLOCK_SAMPLES.with_borrow(|samples| {
        let tracker = samples.get(key)?;
        derive_trusted_server_now_ms(tracker, now_mono, clock)
    })
}

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) fn record_test_clock_sample_at(server: &str, server_ms: u64) {
    let key = server.trim_end_matches('/').to_string();
    let seq = NEXT_REQUEST_SEQ.get().wrapping_add(1).max(1);
    NEXT_REQUEST_SEQ.set(seq);
    CLOCK_SAMPLES.with_borrow_mut(|samples| {
        samples
            .entry(key)
            .or_default()
            .record(seq, monotonic_now_ms(), server_ms);
    });
}

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) fn record_test_clock_sample(server: &str) {
    record_test_clock_sample_at(server, crate::util::now());
}

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) fn clear_test_clock_sample(server: &str) {
    let key = server.trim_end_matches('/');
    CLOCK_SAMPLES.with_borrow_mut(|samples| {
        samples.remove(key);
    });
}

/// Record a header-time `Date` observation for `server` if it is neither excessively delayed nor
/// superseded by a newer request's observation.
#[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
fn observe_date_sample(
    server: &str,
    request_seq: u64,
    started_mono_ms: u64,
    observed_mono_ms: u64,
    local_now_ms: u64,
    date: &str,
) -> bool {
    let key = server.trim_end_matches('/');
    let acceptable = CLOCK_SAMPLES.with_borrow(|samples| {
        samples.get(key).copied().unwrap_or_default().should_accept(
            request_seq,
            started_mono_ms,
            observed_mono_ms,
        )
    });
    if !acceptable {
        return false;
    }
    let Some(millis) = parse_http_date_millis(date) else {
        return false;
    };
    let midpoint = millis.saturating_add(500);
    if midpoint == 0 || midpoint > protocol::MAX_SAFE_INTEGER {
        return false;
    }
    let clk = clock(key);
    if !clk.observe_at(midpoint, local_now_ms) {
        return false;
    }
    CLOCK_SAMPLES.with_borrow_mut(|samples| {
        samples
            .entry(key.to_string())
            .or_default()
            .record(request_seq, observed_mono_ms, midpoint);
    });
    if clk.is_drift_exceeded()
        && let Some(handler) = CLOCK_SKEW.with_borrow(Clone::clone)
    {
        handler(clk.offset_ms());
    }
    true
}

/// Learn the time of `server` from the `Date` of `request`'s response when headers become
/// available, recording the local clock immediately so download duration is excluded.
#[cfg(any(target_arch = "wasm32", not(test)))]
fn observe_request_headers(
    server: &str,
    request: &XmlHttpRequest,
    request_seq: u64,
    started_mono_ms: u64,
) {
    if let Ok(Some(date)) = request.get_response_header("date") {
        let observed_mono_ms = monotonic_now_ms();
        let local_now_ms = now();
        let _ = observe_date_sample(
            server,
            request_seq,
            started_mono_ms,
            observed_mono_ms,
            local_now_ms,
            &date,
        );
    }
}

/// Posts to a server.
#[derive(Clone)]
pub struct Fetch {
    /// The server's address, without a trailing slash, e.g. `https://chat.example.com`.
    server: String,
    /// Told as each request's body goes, if anything is.
    progress: Option<Progress>,
    /// Whether a validated Connect `403 permission_denied` (`SignInRequired`) invokes the global
    /// `REFUSED` sign-in hook (`false` for generation-validated greeting sends in `start_chat`
    /// Phase 4 and callers managing their own sign-in prompts).
    notify_refused: bool,
}

impl std::fmt::Debug for Fetch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fetch")
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}

impl Fetch {
    pub fn client(server: &str) -> Connect {
        ConnectClient::new(Self {
            server: server.trim_end_matches('/').to_string(),
            progress: None,
            notify_refused: true,
        })
    }

    /// A client that suppresses the global transport-level `REFUSED` sign-in hook so the caller
    /// can validate conversation generation/cancellation before opening `Dialog::SignIn`
    /// (`R18-P2-3`).
    pub fn client_without_refused_hook(server: &str) -> Connect {
        ConnectClient::new(Self {
            server: server.trim_end_matches('/').to_string(),
            progress: None,
            notify_refused: false,
        })
    }

    /// A progress-reporting client that suppresses the global transport-level `REFUSED` sign-in
    /// hook so the caller can validate liveness, cancellation, and conversation generation before
    /// opening `Dialog::SignIn` (`R23-P2-1`).
    pub fn reporting_without_refused_hook(server: &str, progress: Progress) -> Connect {
        ConnectClient::new(Self {
            server: server.trim_end_matches('/').to_string(),
            progress: Some(progress),
            notify_refused: false,
        })
    }
}

#[cfg(any(target_arch = "wasm32", not(test)))]
#[derive(Clone, Copy)]
enum XhrOutcome {
    Loaded,
    Failed,
    Oversized,
}

#[cfg(all(test, not(target_arch = "wasm32")))]
type MockPostFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = protocol::Result<PostResponse>>>>;

#[cfg(all(test, not(target_arch = "wasm32")))]
type MockPostHandler = Box<dyn FnMut(&str, &str, Vec<u8>) -> MockPostFuture>;

#[cfg(all(test, not(target_arch = "wasm32")))]
thread_local! {
    /// Thread-local mock responder for `impl LocalPost for Fetch` and `transport::call` in native tests.
    static MOCK_POST: RefCell<Option<MockPostHandler>> = RefCell::default();
}

/// RAII guard restoring any previous thread-local mock [`Fetch`] responder on drop.
#[cfg(all(test, not(target_arch = "wasm32")))]
#[allow(dead_code)]
pub struct MockFetchGuard {
    previous: Option<MockPostHandler>,
}

#[cfg(all(test, not(target_arch = "wasm32")))]
impl Drop for MockFetchGuard {
    fn drop(&mut self) {
        MOCK_POST.with(|slot| {
            *slot.borrow_mut() = self.previous.take();
        });
    }
}

/// Install a thread-local mock responder for `impl LocalPost for Fetch` in native tests.
/// Any previous responder is restored automatically when the returned guard is dropped.
#[cfg(all(test, not(target_arch = "wasm32")))]
#[allow(dead_code)]
pub fn mock_fetch(
    mut handler: impl FnMut(&str, &str, Vec<u8>) -> protocol::Result<(u16, Vec<u8>)> + 'static,
) -> MockFetchGuard {
    let previous = MOCK_POST.with(|slot| {
        slot.borrow_mut()
            .replace(Box::new(move |server, path, body| {
                let res = handler(server, path, body).map(|(status, body)| PostResponse {
                    status,
                    body,
                    content_type: ObservedHeader::Unavailable,
                    retry_after_ms: None,
                    transport_tag: 0,
                });
                Box::pin(std::future::ready(res))
            }))
    });
    MockFetchGuard { previous }
}

/// Install a thread-local mock responder returning full [`PostResponse`] metadata (`Content-Type`,
/// `Retry-After`) for `impl LocalPost for Fetch` and [`call`] in native tests.
#[cfg(all(test, not(target_arch = "wasm32")))]
#[allow(dead_code)]
pub fn mock_fetch_with_meta(
    mut handler: impl FnMut(&str, &str, Vec<u8>) -> protocol::Result<PostResponse> + 'static,
) -> MockFetchGuard {
    let previous = MOCK_POST.with(|slot| {
        slot.borrow_mut()
            .replace(Box::new(move |server, path, body| {
                let res = handler(server, path, body);
                Box::pin(std::future::ready(res))
            }))
    });
    MockFetchGuard { previous }
}

/// Install an async thread-local mock responder for `impl LocalPost for Fetch` in native tests,
/// releasing the `MOCK_POST` borrow before awaiting the returned future so concurrent RPCs can
/// progress while specific calls are deterministically suspended on a channel.
#[cfg(all(test, not(target_arch = "wasm32")))]
#[allow(dead_code)]
pub fn mock_fetch_async<F>(
    mut handler: impl FnMut(String, String, Vec<u8>) -> F + 'static,
) -> MockFetchGuard
where
    F: std::future::Future<Output = protocol::Result<(u16, Vec<u8>)>> + 'static,
{
    let previous = MOCK_POST.with(|slot| {
        slot.borrow_mut()
            .replace(Box::new(move |server, path, body| {
                let fut = handler(server.to_string(), path.to_string(), body);
                Box::pin(async move {
                    let (status, body) = fut.await?;
                    Ok(PostResponse {
                        status,
                        body,
                        content_type: ObservedHeader::Unavailable,
                        retry_after_ms: None,
                        transport_tag: 0,
                    })
                })
            }))
    });
    MockFetchGuard { previous }
}

impl LocalPost for Fetch {
    async fn post(&self, path: &str, body: Vec<u8>) -> protocol::Result<(u16, Vec<u8>)> {
        let resp = self.post_with_meta(path, body).await?;
        Ok((resp.status, resp.body))
    }

    async fn post_with_meta(&self, path: &str, body: Vec<u8>) -> protocol::Result<PostResponse> {
        // Guard sensitive request payloads (e.g. upload tokens, signed requests) with `Zeroizing`
        // and release them as soon as browser handoff finishes.
        let body = Zeroizing::new(body);
        let started_auth_epoch = auth_epoch();

        #[cfg(all(test, not(target_arch = "wasm32")))]
        {
            if let Some(progress) = &self.progress {
                let len = body.len() as u64;
                progress(len, len);
            }
            let fut = MOCK_POST.with(|slot| {
                let mut handler = slot.borrow_mut();
                match handler.as_mut() {
                    Some(respond) => respond(&self.server, path, body.to_vec()),
                    None => Box::pin(std::future::ready(Err(Error::new(
                        ErrorKind::Connect,
                        format!("no mock responder installed for POST {}{path}", self.server),
                    )))),
                }
            });
            drop(body);
            let mut resp = fut.await?;
            check_response_size(resp.body.len() as u64)?;
            resp.transport_tag = started_auth_epoch;
            Ok(resp)
        }

        #[cfg(any(target_arch = "wasm32", not(test)))]
        {
            let failed = |error| Error::new(ErrorKind::Connect, js_error(error));
            let request = XmlHttpRequest::new().map_err(failed)?;
            request
                .open("POST", &format!("{}{path}", self.server))
                .map_err(failed)?;
            request
                .set_request_header("content-type", CONTENT_TYPE)
                .map_err(failed)?;
            request
                .set_request_header(PROTOCOL_VERSION_HEADER, PROTOCOL_VERSION)
                .map_err(failed)?;
            request.set_response_type(XmlHttpRequestResponseType::Arraybuffer);
            let upload = request.upload().map_err(failed)?;
            // Capture request sequence and start time before sending for header-time clock sync.
            let request_seq = next_request_seq();
            let started_mono_ms = monotonic_now_ms();
            // When it last moved (monotonic), and whether it ended with an answer, failed, or exceeded cap.
            let moved = Rc::new(Cell::new(started_mono_ms));
            let headers_seen = Rc::new(Cell::new(false));
            let (ended, mut end) = oneshot::channel::<XhrOutcome>();
            let ended = Rc::new(Cell::new(Some(ended)));
            let on_state = {
                let moved = moved.clone();
                let headers_seen = headers_seen.clone();
                let ended = ended.clone();
                let req = request.clone();
                let upload_ref = upload.clone();
                let server = self.server.clone();
                Closure::<dyn FnMut()>::new(move || {
                    if req.ready_state() == XmlHttpRequest::HEADERS_RECEIVED
                        && !headers_seen.replace(true)
                    {
                        moved.set(monotonic_now_ms());
                        observe_request_headers(&server, &req, request_seq, started_mono_ms);
                        if let Ok(Some(cl)) = req.get_response_header("content-length")
                            && let Ok(parsed) = cl.trim().parse::<u64>()
                            && parsed > MAX_CONNECT_RESPONSE_BYTES as u64
                        {
                            abort_oversized_xhr(&req, Some(&upload_ref), &ended);
                        }
                    }
                })
            };
            let progress = {
                let moved = moved.clone();
                let ended = ended.clone();
                let req = request.clone();
                let upload_ref = upload.clone();
                Closure::<dyn FnMut(ProgressEvent)>::new(move |event: ProgressEvent| {
                    moved.set(monotonic_now_ms());
                    let loaded = event.loaded();
                    let total = if event.length_computable() {
                        event.total()
                    } else {
                        0.0
                    };
                    if loaded > MAX_CONNECT_RESPONSE_BYTES as f64
                        || total > MAX_CONNECT_RESPONSE_BYTES as f64
                    {
                        abort_oversized_xhr(&req, Some(&upload_ref), &ended);
                    }
                })
            };
            let sent = {
                let (moved, progress) = (moved.clone(), self.progress.clone());
                Closure::<dyn FnMut(ProgressEvent)>::new(move |event: ProgressEvent| {
                    moved.set(monotonic_now_ms());
                    if let Some(progress) = &progress
                        && event.length_computable()
                    {
                        progress(event.loaded() as u64, event.total() as u64);
                    }
                })
            };
            let ends = |outcome: XhrOutcome| {
                let ended = ended.clone();
                Closure::<dyn FnMut()>::new(move || {
                    if let Some(ended) = ended.take() {
                        let _ = ended.send(outcome);
                    }
                })
            };
            let (load, error) = (ends(XhrOutcome::Loaded), ends(XhrOutcome::Failed));
            // Declared after the closures, so that it goes first.
            let _handlers = Handlers {
                request: &request,
                upload: Some(&upload),
            };
            request.set_onreadystatechange(Some(on_state.as_ref().unchecked_ref()));
            request.set_onprogress(Some(progress.as_ref().unchecked_ref()));
            upload.set_onprogress(Some(sent.as_ref().unchecked_ref()));
            request.set_onload(Some(load.as_ref().unchecked_ref()));
            request.set_onerror(Some(error.as_ref().unchecked_ref()));
            request
                .send_with_opt_u8_array(Some(&body))
                .map_err(failed)?;
            // Wipe request bytes immediately after handing them to the browser.
            drop(body);
            let ended = loop {
                match select(end, Box::pin(sleep(STALL_CHECK))).await {
                    // Its sender lives as long as the closures.
                    Either::Left((Ok(XhrOutcome::Loaded), _)) => break Ok(()),
                    Either::Left((Ok(XhrOutcome::Oversized), _)) => {
                        break Err(Error::ambiguous_response(
                            ErrorKind::LimitExceeded,
                            format!(
                                "response exceeds maximum size of {MAX_CONNECT_RESPONSE_BYTES} bytes"
                            ),
                        ));
                    }
                    Either::Left(_) => {
                        break Err(Error::new(
                            ErrorKind::Connect,
                            "the server cannot be reached",
                        ));
                    }
                    Either::Right(_)
                        if monotonic_now_ms().saturating_sub(moved.get()) > STALL_MILLIS =>
                    {
                        break Err(Error::new(
                            ErrorKind::Connect,
                            format!("nothing moved for {} s", STALL_MILLIS / 1000),
                        ));
                    }
                    Either::Right((_, pending)) => end = pending,
                }
            };
            ended?;
            let invalid = |e| Error::ambiguous_response(ErrorKind::InvalidResponse, js_error(e));
            let status = request.status().map_err(invalid)?;
            let content_type = request.get_response_header("content-type").ok().flatten();
            let retry_after_ms = request
                .get_response_header("retry-after")
                .ok()
                .flatten()
                .and_then(|value| parse_retry_after_ms(&value, clock(&self.server).now()));
            // Enforce bounded response size BEFORE copying into Rust memory or decoding.
            if let Ok(Some(cl)) = request.get_response_header("content-length")
                && let Ok(parsed) = cl.trim().parse::<u64>()
            {
                check_response_size(parsed)?;
            }
            let body: ArrayBuffer =
                request
                    .response()
                    .map_err(invalid)?
                    .dyn_into()
                    .map_err(|_| {
                        Error::ambiguous_response(
                            ErrorKind::InvalidResponse,
                            "unexpected response buffer type",
                        )
                    })?;
            check_response_size(u64::from(body.byte_length()))?;
            let view = Uint8Array::new(&body);
            let bytes = view.to_vec();
            // P3-10: Scrub the temporary browser-side ArrayBuffer immediately after copying
            // (responses may contain attachment upload tokens or signed payloads).
            let len = view.length();
            if len > 0 {
                view.fill(0, 0, len);
            }
            Ok(PostResponse {
                status,
                body: bytes,
                content_type: ObservedHeader::Observed(content_type),
                retry_after_ms,
                transport_tag: started_auth_epoch,
            })
        }
    }

    fn on_connect_error(&self, error: &Error, transport_tag: u64) {
        if self.notify_refused
            && error.is_connect_error()
            && error.kind() == ErrorKind::SignInRequired
            && transport_tag == auth_epoch()
            && let Some(refused) = REFUSED.with_borrow(Clone::clone)
        {
            refused(&self.server, transport_tag);
        }
    }
}

/// A request's handlers, detached when this goes, before the closures they call; and the
/// request stopped if it has not ended, as when nothing moved, or the call was dropped.
#[cfg(any(target_arch = "wasm32", not(test)))]
struct Handlers<'a> {
    request: &'a XmlHttpRequest,
    /// The request's upload, if its progress is handled.
    upload: Option<&'a XmlHttpRequestUpload>,
}

#[cfg(any(target_arch = "wasm32", not(test)))]
impl Drop for Handlers<'_> {
    fn drop(&mut self) {
        self.request.set_onreadystatechange(None);
        self.request.set_onprogress(None);
        if let Some(upload) = self.upload {
            upload.set_onprogress(None);
        }
        self.request.set_onload(None);
        self.request.set_onerror(None);
        self.request.set_ontimeout(None);
        if self.request.ready_state() != XmlHttpRequest::DONE {
            // It only fires events, whose handlers are gone.
            let _ = self.request.abort();
        }
    }
}

/// How long a call outside Connect may take, in milliseconds.
#[cfg(any(target_arch = "wasm32", not(test)))]
const CALL_TIMEOUT: u32 = 30_000;

#[cfg(any(target_arch = "wasm32", not(test)))]
/// Detach all XHR event listeners and settle `XhrOutcome::Oversized` BEFORE calling `req.abort()`
/// so synchronous `readystatechange` / `error` / `abort` dispatches inside `abort()` can never
/// re-enter an active `wasm_bindgen` `Closure<dyn FnMut()>` (`Round 8e L2`).
fn abort_oversized_xhr(
    req: &XmlHttpRequest,
    upload: Option<&XmlHttpRequestUpload>,
    ended: &Cell<Option<oneshot::Sender<XhrOutcome>>>,
) {
    req.set_onreadystatechange(None);
    req.set_onprogress(None);
    req.set_onload(None);
    req.set_onerror(None);
    req.set_ontimeout(None);
    if let Some(upload) = upload {
        upload.set_onprogress(None);
    }
    if let Some(tx) = ended.take() {
        let _ = tx.send(XhrOutcome::Oversized);
    }
    let _ = req.abort();
}

/// Decode a sensitive response buffer into a [`Zeroizing<String>`], immediately zeroizing the
/// underlying bytes if UTF-8 decoding fails (`Round 8e L3`).
fn decode_utf8_zeroizing(mut bytes: Zeroizing<Vec<u8>>) -> Result<Zeroizing<String>, String> {
    let raw = std::mem::take(&mut *bytes);
    match String::from_utf8(raw) {
        Ok(text) => Ok(Zeroizing::new(text)),
        Err(err) => {
            let mut bad = err.into_bytes();
            zeroize::Zeroize::zeroize(&mut bad);
            Err("the server's response was not valid UTF-8".to_string())
        }
    }
}

/// Check that a non-Connect auxiliary response body length does not exceed
/// [`MAX_CALL_RESPONSE_BYTES`].
fn check_call_response_size(len: u64) -> Result<(), String> {
    if len > MAX_CALL_RESPONSE_BYTES as u64 {
        return Err("the server's response was too large".to_string());
    }
    Ok(())
}

/// Response returned by an auxiliary HTTP call outside Connect (such as `/auth`, `/auth/password`,
/// `/auth/sign-out`, and `/ice`).
///
/// [`Debug`](fmt::Debug) redacts `body` (printing only `body_len`) so responses carrying temporary
/// TURN credentials or auth metadata are never formatted in logs.
#[derive(Clone, PartialEq, Eq)]
pub struct CallResponse {
    pub status: u16,
    pub body: Zeroizing<String>,
    pub content_type: ObservedHeader,
    pub retry_after_ms: Option<u64>,
}

impl fmt::Debug for CallResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallResponse")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .field("content_type", &self.content_type)
            .field("retry_after_ms", &self.retry_after_ms)
            .finish()
    }
}

/// Call `path` of `server` outside Connect, e.g. to sign in: `method`, with `body` if any.
/// Returns the server's status, UTF-8 text body, observed `Content-Type`, and bounded `Retry-After`
/// delay. Cookies come and go as with the page's own calls.
pub async fn call(
    server: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<CallResponse, String> {
    #[cfg(all(test, not(target_arch = "wasm32")))]
    {
        let fut = MOCK_POST.with(|slot| {
            let mut handler = slot.borrow_mut();
            match handler.as_mut() {
                Some(respond) => respond(
                    server.trim_end_matches('/'),
                    path,
                    body.unwrap_or_default().as_bytes().to_vec(),
                ),
                None => Box::pin(std::future::ready(Err(Error::new(
                    ErrorKind::Connect,
                    format!("no mock responder installed for {method} {server}{path}"),
                )))),
            }
        });
        let resp = fut.await.map_err(|e| e.to_string())?;
        check_call_response_size(resp.body.len() as u64)?;
        let text = decode_utf8_zeroizing(Zeroizing::new(resp.body))?;
        Ok(CallResponse {
            status: resp.status,
            body: text,
            content_type: resp.content_type,
            retry_after_ms: resp.retry_after_ms,
        })
    }

    #[cfg(any(target_arch = "wasm32", not(test)))]
    {
        let canonical_server = server.trim_end_matches('/');
        let request = XmlHttpRequest::new().map_err(js_error)?;
        request
            .open(method, &format!("{canonical_server}{path}"))
            .map_err(js_error)?;
        request.set_timeout(CALL_TIMEOUT);
        // Use binary ArrayBuffer responses so declared and actual byte lengths are bounded BEFORE
        // copying into WASM memory or decoding UTF-8 (avoiding UTF-16 `responseText` expansion).
        request.set_response_type(XmlHttpRequestResponseType::Arraybuffer);
        let request_seq = next_request_seq();
        let started_mono_ms = monotonic_now_ms();
        let headers_seen = Rc::new(Cell::new(false));
        let (ended, end) = oneshot::channel::<XhrOutcome>();
        let ended = Rc::new(Cell::new(Some(ended)));
        let on_state = {
            let headers_seen = headers_seen.clone();
            let ended = ended.clone();
            let req = request.clone();
            let server_owned = canonical_server.to_string();
            Closure::<dyn FnMut()>::new(move || {
                if req.ready_state() == XmlHttpRequest::HEADERS_RECEIVED
                    && !headers_seen.replace(true)
                {
                    observe_request_headers(&server_owned, &req, request_seq, started_mono_ms);
                    if let Ok(Some(cl)) = req.get_response_header("content-length")
                        && let Ok(parsed) = cl.trim().parse::<u64>()
                        && parsed > MAX_CALL_RESPONSE_BYTES as u64
                    {
                        abort_oversized_xhr(&req, None, &ended);
                    }
                }
            })
        };
        let progress = {
            let ended = ended.clone();
            let req = request.clone();
            Closure::<dyn FnMut(ProgressEvent)>::new(move |event: ProgressEvent| {
                let loaded = event.loaded();
                let total = if event.length_computable() {
                    event.total()
                } else {
                    0.0
                };
                if loaded > MAX_CALL_RESPONSE_BYTES as f64 || total > MAX_CALL_RESPONSE_BYTES as f64
                {
                    abort_oversized_xhr(&req, None, &ended);
                }
            })
        };
        let ends = |outcome: XhrOutcome| {
            let ended = ended.clone();
            Closure::<dyn FnMut()>::new(move || {
                if let Some(ended) = ended.take() {
                    let _ = ended.send(outcome);
                }
            })
        };
        let (load, error, timeout) = (
            ends(XhrOutcome::Loaded),
            ends(XhrOutcome::Failed),
            ends(XhrOutcome::Failed),
        );
        // Declared after the closures, so that it goes first, also if this call is dropped.
        let _handlers = Handlers {
            request: &request,
            upload: None,
        };
        request.set_onreadystatechange(Some(on_state.as_ref().unchecked_ref()));
        request.set_onprogress(Some(progress.as_ref().unchecked_ref()));
        request.set_onload(Some(load.as_ref().unchecked_ref()));
        request.set_onerror(Some(error.as_ref().unchecked_ref()));
        request.set_ontimeout(Some(timeout.as_ref().unchecked_ref()));
        request.send_with_opt_str(body).map_err(js_error)?;
        match end.await.unwrap_or(XhrOutcome::Failed) {
            XhrOutcome::Loaded => {}
            XhrOutcome::Oversized => {
                return Err("the server's response was too large".to_string());
            }
            XhrOutcome::Failed => return Err("the server cannot be reached".to_string()),
        }
        let status = request.status().map_err(js_error)?;
        let content_type = request.get_response_header("content-type").ok().flatten();
        let retry_after_ms = request
            .get_response_header("retry-after")
            .ok()
            .flatten()
            .and_then(|value| parse_retry_after_ms(&value, clock(canonical_server).now()));
        if let Ok(Some(cl)) = request.get_response_header("content-length")
            && let Ok(parsed) = cl.trim().parse::<u64>()
        {
            check_call_response_size(parsed)?;
        }
        let buf: ArrayBuffer = request
            .response()
            .map_err(js_error)?
            .dyn_into()
            .map_err(|_| "unexpected response buffer type".to_string())?;
        check_call_response_size(u64::from(buf.byte_length()))?;
        let view = Uint8Array::new(&buf);
        let mut bytes = Zeroizing::new(vec![0u8; view.length() as usize]);
        view.copy_to(&mut bytes);
        view.fill(0, 0, view.length());
        let text = decode_utf8_zeroizing(bytes)?;
        Ok(CallResponse {
            status,
            body: text,
            content_type: ObservedHeader::Observed(content_type),
            retry_after_ms,
        })
    }
}

#[cfg(test)]
mod tests {
    #[cfg(not(target_arch = "wasm32"))]
    use std::cell::Cell;

    #[cfg(not(target_arch = "wasm32"))]
    use session::protocol::attachment::{LocalAttachments, PutChunkRequest};

    use super::*;

    #[test]
    fn connect_response_size_cap_is_enforced() {
        assert!(check_response_size(0).is_ok());
        assert!(check_response_size(MAX_CONNECT_RESPONSE_BYTES as u64).is_ok());
        let err = check_response_size(MAX_CONNECT_RESPONSE_BYTES as u64 + 1).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::LimitExceeded);
        assert!(!err.is_server_refusal());

        assert!(check_call_response_size(0).is_ok());
        assert!(check_call_response_size(MAX_CALL_RESPONSE_BYTES as u64).is_ok());
        assert!(check_call_response_size(MAX_CALL_RESPONSE_BYTES as u64 + 1).is_err());
    }

    #[test]
    fn parse_retry_after_handles_delta_seconds_http_dates_and_bounds() {
        let now_ms = 1_793_162_018_000; // Wed, 28 Oct 2026 04:33:38 GMT
        assert_eq!(parse_retry_after_ms("0", now_ms), Some(0));
        assert_eq!(parse_retry_after_ms(" 60 ", now_ms), Some(60_000));
        assert_eq!(
            parse_retry_after_ms("9999999", now_ms),
            Some(MAX_RETRY_AFTER_MS)
        );
        // Arbitrary-length digit-only values saturate cleanly instead of overflowing u64 into None.
        assert_eq!(
            parse_retry_after_ms("99999999999999999999999999999999", now_ms),
            Some(MAX_RETRY_AFTER_MS)
        );
        // HTTP-date 30 seconds in the future.
        assert_eq!(
            parse_retry_after_ms("Wed, 28 Oct 2026 04:34:08 GMT", now_ms),
            Some(30_000)
        );
        // HTTP-date in the past clamps cleanly to 0 ms.
        assert_eq!(
            parse_retry_after_ms("Wed, 28 Oct 2026 04:30:00 GMT", now_ms),
            Some(0)
        );
        // Far-future HTTP-date clamps to MAX_RETRY_AFTER_MS.
        assert_eq!(
            parse_retry_after_ms("Wed, 28 Oct 2026 05:30:00 GMT", now_ms),
            Some(MAX_RETRY_AFTER_MS)
        );
        // Invalid values return None.
        assert_eq!(parse_retry_after_ms("", now_ms), None);
        assert_eq!(parse_retry_after_ms("-5", now_ms), None);
        assert_eq!(parse_retry_after_ms("soon", now_ms), None);
    }

    #[test]
    fn clock_sample_rejects_slow_and_out_of_order_observations() {
        let server = "https://clock-sample-order-test.example";
        // Fresh request #10 (100 ms RTT) establishes baseline offset: server 04:33:38.500 vs local 04:33:38.500 -> offset 0.
        let base_local = 1_793_162_018_500;
        assert!(observe_date_sample(
            server,
            10,
            1_000,
            1_100,
            base_local,
            "Wed, 28 Oct 2026 04:33:38 GMT",
        ));
        assert_eq!(clock(server).offset_ms(), 0);

        // Older request #5 arriving late with a skewed timestamp MUST NOT overwrite #10.
        assert!(!observe_date_sample(
            server,
            5,
            500,
            1_200,
            base_local + 100,
            "Wed, 28 Oct 2026 04:30:00 GMT",
        ));
        assert_eq!(clock(server).offset_ms(), 0);

        // Newer request #11 whose headers took >30s MUST NOT overwrite the fresh sample.
        assert!(!observe_date_sample(
            server,
            11,
            2_000,
            35_000,
            base_local + 34_000,
            "Wed, 28 Oct 2026 04:33:38 GMT",
        ));
        assert_eq!(clock(server).offset_ms(), 0);

        // Fresh newer request #12 (200 ms RTT) advances offset cleanly (+2000 ms).
        assert!(observe_date_sample(
            server,
            12,
            2_000,
            2_200,
            base_local + 1_000,
            "Wed, 28 Oct 2026 04:33:41 GMT",
        ));
        assert_eq!(clock(server).offset_ms(), 2_000);
    }

    #[test]
    #[cfg(not(target_arch = "wasm32"))]
    fn transport_refused_hook_respects_connect_validation_and_auth_epoch() {
        let called = Rc::new(Cell::new(0usize));
        let called_ref = called.clone();
        on_sign_in_required(move |_, _| {
            called_ref.set(called_ref.get() + 1);
        });
        set_auth_epoch(10);

        // 1. Malformed `{"code":"permission_denied","details":null}` does NOT trigger REFUSED.
        let _guard = mock_fetch_with_meta(|_, _, _| {
            Ok(PostResponse {
                status: 403,
                body: br#"{"code":"permission_denied","details":null}"#.to_vec(),
                content_type: ObservedHeader::Observed(Some("application/json".into())),
                retry_after_ms: None,
                transport_tag: 0,
            })
        });
        let client = Fetch::client("https://relay.example");
        let err =
            futures::executor::block_on(client.put_chunk(PutChunkRequest::default())).unwrap_err();
        assert_ne!(err.kind(), ErrorKind::SignInRequired);
        assert_eq!(called.get(), 0);

        // 2. Valid Connect 403 `permission_denied` triggers REFUSED once for the matching epoch.
        let _guard = mock_fetch_with_meta(|_, _, _| {
            Ok(PostResponse {
                status: 403,
                body: br#"{"code":"permission_denied","message":"sign in"}"#.to_vec(),
                content_type: ObservedHeader::Observed(Some("application/json".into())),
                retry_after_ms: Some(60_000),
                transport_tag: 0,
            })
        });
        let err =
            futures::executor::block_on(client.put_chunk(PutChunkRequest::default())).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::SignInRequired);
        assert_eq!(err.retry_after_ms(), Some(60_000));
        assert_eq!(called.get(), 1);

        // 3. Stale auth epoch (bumped while RPC was in flight) suppresses REFUSED.
        let _guard = mock_fetch_with_meta(|_, _, _| {
            set_auth_epoch(11);
            Ok(PostResponse {
                status: 403,
                body: br#"{"code":"permission_denied","message":"sign in"}"#.to_vec(),
                content_type: ObservedHeader::Observed(Some("application/json".into())),
                retry_after_ms: None,
                transport_tag: 0,
            })
        });
        let err =
            futures::executor::block_on(client.put_chunk(PutChunkRequest::default())).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::SignInRequired);
        assert_eq!(called.get(), 1, "stale epoch must not fire REFUSED");

        // 4. Wrong-MIME empty HTTP 200 fails PutChunk as ambiguous InvalidResponse.
        let _guard = mock_fetch_with_meta(|_, _, _| {
            Ok(PostResponse {
                status: 200,
                body: Vec::new(),
                content_type: ObservedHeader::Observed(Some("text/html".into())),
                retry_after_ms: None,
                transport_tag: 0,
            })
        });
        let err =
            futures::executor::block_on(client.put_chunk(PutChunkRequest::default())).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidResponse);
        assert!(!err.is_server_refusal());
    }

    #[test]
    fn call_response_debug_redacts_body_text() {
        let resp = CallResponse {
            status: 200,
            body: Zeroizing::new(r#"{"credential":"super-secret-turn-token"}"#.to_string()),
            content_type: ObservedHeader::Observed(Some("application/json".into())),
            retry_after_ms: Some(5_000),
        };
        let formatted = format!("{resp:?}");
        assert!(formatted.contains("status: 200"));
        assert!(formatted.contains("body_len:"));
        assert!(!formatted.contains("super-secret-turn-token"));
    }

    #[test]
    fn round8e3_l3_decode_utf8_zeroizing_handles_valid_and_invalid() {
        let ok = decode_utf8_zeroizing(Zeroizing::new(b"{\"iceServers\":[]}".to_vec()))
            .expect("valid UTF-8");
        assert_eq!(ok.as_str(), "{\"iceServers\":[]}");
        let err = decode_utf8_zeroizing(Zeroizing::new(vec![0xFF, 0xFE, 0xFD]))
            .expect_err("invalid UTF-8 must fail");
        assert!(err.contains("UTF-8"));
    }

    #[test]
    fn round8h_dr1_trusted_server_now_ignores_offline_wall_clock_jump() {
        use std::sync::{
            Arc,
            atomic::{AtomicU64, Ordering},
        };

        let server = "https://round8h-dr1-wall-jump.example";
        clear_test_clock_sample(server);
        let t0 = 1_793_162_018_500u64; // Wed, 28 Oct 2026 04:33:38.500 GMT
        let wall_clock = Arc::new(AtomicU64::new(t0));
        let clk_ref = Arc::clone(&wall_clock);
        let local_clock = ServerClock::with_local_clock(move || clk_ref.load(Ordering::Relaxed));
        // Valid observation at t0 -> offset 0.
        assert!(local_clock.observe_at(t0, t0));
        let mono_now = monotonic_now_ms();
        assert!(observe_date_sample(
            server,
            1,
            mono_now,
            mono_now,
            t0,
            "Wed, 28 Oct 2026 04:33:38 GMT",
        ));

        // Simulate offline +31-day device wall-clock jump within the 10-minute freshness window.
        let jump = 31 * 24 * 60 * 60 * 1000u64;
        wall_clock.store(t0 + jump, Ordering::Relaxed);
        // `trusted_clock_pair()` reflects the jumped wall clock...
        assert_eq!(
            local_clock.trusted_clock_pair().unwrap().1,
            t0 + jump,
            "sanity: wall-clock-based trusted_clock_pair advances with device wall clock"
        );
        // ...but monotonic-anchored `trusted_server_now_ms` MUST stay anchored near `t0`!
        let trusted = trusted_server_now_ms(server, &local_clock)
            .expect("fresh sample remains valid across wall-clock jump");
        assert!(
            trusted >= t0 && trusted < t0 + 60_000,
            "DR #1: trusted_server_now_ms must advance monotonically from t0, got {trusted} vs t0={t0}"
        );

        // Boundary freshness check: exact window limit succeeds, 1 ms past limit returns None.
        let tracker = CLOCK_SAMPLES.with_borrow(|samples| *samples.get(server).unwrap());
        assert_eq!(
            derive_trusted_server_now_ms(
                &tracker,
                tracker.last_accepted_mono_ms + MAX_EXPIRY_PRUNE_SAMPLE_AGE_MS,
                &local_clock,
            ),
            Some(t0 + MAX_EXPIRY_PRUNE_SAMPLE_AGE_MS),
        );
        assert_eq!(
            derive_trusted_server_now_ms(
                &tracker,
                tracker.last_accepted_mono_ms + MAX_EXPIRY_PRUNE_SAMPLE_AGE_MS + 1,
                &local_clock,
            ),
            None,
            "DR #1: stale server sample must return None"
        );

        clear_test_clock_sample(server);
    }
}
