//! The previews' web workers, of [`e2ee_chat_preview`], each started when a preview first needs
//! it: PDF pages, Mermaid diagrams, Markdown/MathML/slides, audio tags, search, and code
//! highlighted by four workers, a group of languages each. Calls to each worker are queued FIFO
//! client-side so only the active head-of-line call arms its [`TIMEOUT`] guard; a stalled or
//! failed worker is terminated, failing its pending calls, and the next call starts a fresh one.

use std::{
    cell::{Cell, RefCell},
    collections::{HashMap, VecDeque},
    rc::Rc,
};

use e2ee_chat_preview::{
    Worker,
    audio::Tags,
    language::Language,
    rpc::{
        AudioTagsCall, CodeHighlightCall, DiagramSvgCall, MarkdownCall, PATTERN_MAX_BYTES,
        PdfCloseCall, PdfOpenCall, PdfRenderCall, RpcCall, SEARCH_TEXT_MAX_BYTES, SearchFindCall,
        SlidesCall, WirePayload, WorkerEvent, encode_request_frame,
    },
};
use futures_channel::oneshot;
use futures_util::future::{Either, select};
use js_sys::{Function, Promise};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::{JsFuture, spawn_local};
use web_sys::{ImageData, MessageEvent};

use crate::util::{CancelSignal, EventListener, Timeout, js_error};

/// How long an active head-of-line call or worker start may take, in milliseconds.
const TIMEOUT: i32 = 60_000;
/// Execution watchdog for interactive search calls, in milliseconds.
const SEARCH_CALL_TIMEOUT_MS: i32 = 5_000;
/// Execution watchdog for browser-side Mermaid diagram layout calls, matching the native 10 s
/// deadline in `e2ee_chat_preview::diagram`.
const DIAGRAM_CALL_TIMEOUT_MS: i32 = 10_000;
/// Call ID reserved for the worker's initial `READY` handshake.
const READY_ID: u32 = 0;

thread_local! {
    /// Monotonic sequence number for [`find_latest`] so superseded search jobs queued behind an
    /// active worker call drop immediately without posting stale work to the search worker.
    static LATEST_SEARCH_SEQ: Cell<u64> = const { Cell::new(0) };
    /// Wakeup signal for the currently active/queued [`find_latest`] slot (`Round 8a #17`).
    /// Advancing `LATEST_SEARCH_SEQ` immediately cancels the superseded slot's signal so queued
    /// searches release their waiter and borrowed inputs without waiting for the FIFO to advance.
    static LATEST_SEARCH_SUPERSEDED: RefCell<Option<CancelSignal>> = const { RefCell::new(None) };
}

fn claim_latest_search_slot() -> (u64, CancelSignal) {
    let seq = LATEST_SEARCH_SEQ.with(|seq| {
        let next = seq.get().wrapping_add(1).max(1);
        seq.set(next);
        next
    });
    let superseded = CancelSignal::default();
    let prev = LATEST_SEARCH_SUPERSEDED.with(|slot| slot.borrow_mut().replace(superseded.clone()));
    if let Some(prev) = prev {
        prev.cancel();
    }
    (seq, superseded)
}

enum TypedCallError {
    Superseded,
    /// Worker stopped or failed before this request was ever posted (`Round 8f L4`), eligible for
    /// a single bounded retry on a fresh worker for stateless `find_latest` calls.
    WorkerStoppedBeforeDispatch(String),
    Failed(String),
}
/// CSS selector for the build-injected worker script manifest `<meta>` tag.
const WORKER_MANIFEST_SELECTOR: &str = r#"meta[name="e2ee-worker-manifest"]"#;
/// Actionable notice surfaced when a worker fails before its initial `READY` handshake while the
/// browser is online (typically because a newer deploy replaced hashed worker assets).
const DEPLOY_SKEW_NOTICE: &str =
    "A newer version of this app was deployed — reload to open this preview";

#[cfg(all(test, target_arch = "wasm32"))]
thread_local! {
    static TEST_TIMEOUT_MS: Cell<Option<i32>> = const { Cell::new(None) };
    static TEST_ONLINE: Cell<Option<bool>> = const { Cell::new(None) };
    static TEST_SCRIPTS: RefCell<HashMap<Worker, std::collections::VecDeque<String>>> =
        RefCell::new(HashMap::new());
}

fn timeout_ms() -> i32 {
    #[cfg(all(test, target_arch = "wasm32"))]
    if let Some(ms) = TEST_TIMEOUT_MS.with(Cell::get) {
        return ms;
    }
    TIMEOUT
}

fn call_timeout_ms(kind: Worker) -> i32 {
    #[cfg(all(test, target_arch = "wasm32"))]
    if let Some(ms) = TEST_TIMEOUT_MS.with(Cell::get) {
        return ms;
    }
    match kind {
        Worker::Search => SEARCH_CALL_TIMEOUT_MS,
        Worker::Diagram => DIAGRAM_CALL_TIMEOUT_MS,
        _ => TIMEOUT,
    }
}

fn is_online() -> bool {
    #[cfg(all(test, target_arch = "wasm32"))]
    if let Some(online) = TEST_ONLINE.with(Cell::get) {
        return online;
    }
    web_sys::window().is_none_or(|window| window.navigator().on_line())
}

fn parse_worker_manifest(json: &str) -> Result<HashMap<String, String>, String> {
    let manifest: HashMap<String, String> =
        serde_json::from_str(json).map_err(|e| format!("invalid worker manifest: {e}"))?;
    if manifest.is_empty() {
        return Err("empty worker manifest".to_string());
    }
    for (key, url) in &manifest {
        if key.is_empty() || url.trim().is_empty() {
            return Err("invalid worker manifest entry".to_string());
        }
    }
    Ok(manifest)
}

fn load_worker_manifest() -> Result<HashMap<String, String>, String> {
    let document = web_sys::window()
        .and_then(|window| window.document())
        .ok_or_else(|| "worker manifest unavailable".to_string())?;
    let meta = document
        .query_selector(WORKER_MANIFEST_SELECTOR)
        .map_err(js_error)?
        .ok_or_else(|| "missing worker manifest".to_string())?;
    let content = meta
        .get_attribute("content")
        .ok_or_else(|| "missing worker manifest content".to_string())?;
    parse_worker_manifest(&content)
}

/// Resolve a logical worker key (e.g. `"pdf"`, `"diagram"`, `"vault_kdf"`) to its content-hashed
/// loader script URL from `<meta name="e2ee-worker-manifest">`, caching the parsed manifest once.
pub(crate) fn resolve_worker_script(key: &str) -> Result<String, String> {
    WORKER_MANIFEST.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.is_none() {
            *cache = Some(load_worker_manifest()?);
        }
        cache
            .as_ref()
            .and_then(|manifest| manifest.get(key))
            .cloned()
            .ok_or_else(|| format!("missing worker manifest entry for {key}"))
    })
}

fn worker_script(kind: Worker) -> Result<String, String> {
    #[cfg(all(test, target_arch = "wasm32"))]
    if let Some(url) = TEST_SCRIPTS.with(|scripts| {
        let mut scripts = scripts.borrow_mut();
        let queue = scripts.get_mut(&kind)?;
        if queue.len() > 1 {
            queue.pop_front()
        } else {
            queue.front().cloned()
        }
    }) {
        return Ok(url);
    }
    resolve_worker_script(kind.key())
}

/// Advance a non-zero call ID, skipping [`READY_ID`] (`0`) on 32-bit wraparound.
fn next_call_id(current: u32) -> u32 {
    let next = current.wrapping_add(1);
    if next == READY_ID { 1 } else { next }
}

/// Advance a non-zero worker start generation, skipping `0` on 32-bit wraparound.
fn next_start_id(current: u32) -> u32 {
    let next = current.wrapping_add(1);
    if next == 0 { 1 } else { next }
}

/// Clears a browser timeout before dropping its closure, even if the awaiting future is cancelled.
struct TimeoutGuard {
    _timeout: Timeout,
}

impl TimeoutGuard {
    fn arm(kind: Worker, calls: &Rc<Calls>, id: u32, reason: &'static str) -> Self {
        Self::arm_with(kind, calls, id, timeout_ms(), reason)
    }

    fn arm_call(kind: Worker, calls: &Rc<Calls>, id: u32, reason: &'static str) -> Self {
        Self::arm_with(kind, calls, id, call_timeout_ms(kind), reason)
    }

    fn arm_with(kind: Worker, calls: &Rc<Calls>, id: u32, ms: i32, reason: &'static str) -> Self {
        let calls = Rc::downgrade(calls);
        let timeout = Timeout::new(ms, move || {
            if let Some(calls) = calls.upgrade()
                && calls.pending.borrow().contains_key(&id)
            {
                stop(kind, &calls, reason);
            }
        });
        Self { _timeout: timeout }
    }
}

/// Removes an in-flight call entry from [`Calls::pending`] if the awaiting future is dropped.
struct PendingGuard {
    calls: Rc<Calls>,
    id: u32,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        self.calls.pending.borrow_mut().remove(&self.id);
    }
}

/// Strict FIFO serializer ensuring queued preview calls execute in exact arrival order and
/// cancellation of queued waiters never stalls subsequent callers.
#[derive(Default)]
struct FifoQueue {
    active: Cell<bool>,
    waiters: RefCell<VecDeque<oneshot::Sender<()>>>,
}

struct FifoPermit {
    queue: Rc<FifoQueue>,
}

impl Drop for FifoPermit {
    fn drop(&mut self) {
        self.queue.release();
    }
}

impl FifoQueue {
    fn release(&self) {
        let mut waiters = self.waiters.borrow_mut();
        while let Some(tx) = waiters.pop_front() {
            if tx.send(()).is_ok() {
                return;
            }
        }
        self.active.set(false);
    }

    /// Remove cancelled waiter senders immediately while preserving strict FIFO order for live
    /// waiters so repeated cancellations/supersessions cannot accumulate stale entries (`Round 8a #17`).
    fn prune_closed(&self) {
        self.waiters.borrow_mut().retain(|tx| !tx.is_canceled());
    }

    async fn acquire(self: &Rc<Self>) -> FifoPermit {
        if !self.active.get() {
            self.active.set(true);
            return FifoPermit {
                queue: Rc::clone(self),
            };
        }
        let (tx, rx) = oneshot::channel();
        self.waiters.borrow_mut().push_back(tx);

        struct WaiterGuard {
            queue: Rc<FifoQueue>,
            rx: Option<oneshot::Receiver<()>>,
            acquired: bool,
        }
        impl Drop for WaiterGuard {
            fn drop(&mut self) {
                if !self.acquired
                    && let Some(mut rx) = self.rx.take()
                {
                    rx.close();
                    if rx.try_recv() == Ok(Some(())) {
                        self.queue.release();
                    } else {
                        self.queue.prune_closed();
                    }
                }
            }
        }

        let mut guard = WaiterGuard {
            queue: Rc::clone(self),
            rx: Some(rx),
            acquired: false,
        };
        let _ = guard.rx.as_mut().expect("rx active").await;
        guard.acquired = true;
        FifoPermit {
            queue: Rc::clone(self),
        }
    }
}

/// A worker, started.
struct Running {
    worker: web_sys::Worker,
    /// Which start of its worker this is, as a PDF document belongs to one.
    start: u32,
    /// Resolved once it listens: what it is sent before goes unheard.
    ready: Promise,
    /// Strict client-side FIFO serializer so queued calls wait without arming premature timeouts.
    queue: Rc<FifoQueue>,
    calls: Rc<Calls>,
    // Its event listeners, detached on stop or automatically on drop.
    listeners: RefCell<Option<[EventListener; 3]>>,
}

/// The calls a worker has yet to answer: how to resolve and reject each, by ID. ID 0 is reserved
/// for its initial `READY` handshake and is never reused after wraparound.
#[derive(Default)]
struct Calls {
    pending: RefCell<HashMap<u32, (Function, Function)>>,
    next: Cell<u32>,
    ready: Cell<bool>,
    stopped: RefCell<Option<String>>,
    /// Startup watchdog owned by the worker instance rather than any individual caller so
    /// dropping the last caller mid-startup still terminates a wedged worker.
    ready_timeout: RefCell<Option<TimeoutGuard>>,
}

impl Calls {
    /// Register the initial `READY` promise under [`READY_ID`].
    fn add_ready(&self) -> Promise {
        self.next.set(1);
        Promise::new(&mut |resolve, reject| {
            self.pending
                .borrow_mut()
                .insert(READY_ID, (resolve, reject));
        })
    }

    fn add(&self) -> (u32, Promise) {
        let mut id = self.next.get();
        if id == READY_ID {
            id = 1;
        }
        self.next.set(next_call_id(id));
        let promise = Promise::new(&mut |resolve, reject| {
            self.pending.borrow_mut().insert(id, (resolve, reject));
        });
        (id, promise)
    }

    fn settle(&self, id: u32, ok: bool, value: &JsValue) -> bool {
        let Some((resolve, reject)) = self.pending.borrow_mut().remove(&id) else {
            return false;
        };
        let _ = if ok { resolve } else { reject }.call1(&JsValue::NULL, value);
        true
    }

    fn fail_all(&self, reason: &str) {
        self.ready_timeout.borrow_mut().take();
        {
            let mut stopped = self.stopped.borrow_mut();
            if stopped.is_none() {
                *stopped = Some(reason.to_string());
            }
        }
        let pending: Vec<_> = self.pending.borrow_mut().drain().collect();
        for (_, (_, reject)) in pending {
            let _ = reject.call1(&JsValue::NULL, &reason.into());
        }
    }
}

thread_local! {
    static WORKER_MANIFEST: RefCell<Option<HashMap<String, String>>> = const { RefCell::new(None) };
    static RUNNING: RefCell<HashMap<Worker, Rc<Running>>> = RefCell::new(HashMap::new());
    static STARTS: Cell<u32> = const { Cell::new(0) };
    /// Bumped synchronously in [`terminate_all`] so late async continuations captured prior to
    /// teardown cannot spawn replacement workers or post obsolete requests (`P2-06`).
    static LIFECYCLE_GEN: Cell<u64> = const { Cell::new(1) };
}

fn current_lifecycle_gen() -> u64 {
    LIFECYCLE_GEN.with(Cell::get)
}

fn worker_lifecycle_closed(captured_gen: u64) -> bool {
    crate::glue::lock_released()
        || crate::app::is_shutting_down()
        || current_lifecycle_gen() != captured_gen
}

/// The worker `kind`, started if it is not running (or if its previous instance was marked stopped).
fn running(kind: Worker, captured_gen: u64) -> Result<Rc<Running>, String> {
    if worker_lifecycle_closed(captured_gen) {
        return Err("page is closing".to_string());
    }
    if let Some(running) = RUNNING.with(|running| running.borrow().get(&kind).cloned())
        && running.calls.stopped.borrow().is_none()
    {
        return Ok(running);
    }
    let script = worker_script(kind)?;
    let worker = web_sys::Worker::new(&script).map_err(js_error)?;
    let calls = Rc::new(Calls::default());
    let ready = calls.add_ready();
    let on_message = {
        let calls = calls.clone();
        EventListener::new(&worker, "message", move |event| {
            let Some(event) = event.dyn_ref::<MessageEvent>() else {
                return;
            };
            match WorkerEvent::decode(event.data()) {
                Ok(WorkerEvent::Ready) => {
                    calls.ready.set(true);
                    calls.ready_timeout.borrow_mut().take();
                    calls.settle(READY_ID, true, &JsValue::UNDEFINED);
                }
                Ok(WorkerEvent::Reply { id, result }) if id != READY_ID => {
                    let matched = match result {
                        Ok(value) => calls.settle(id, true, &value),
                        Err(error) => calls.settle(id, false, &error),
                    };
                    // Round 8f P3-4: If a reply arrives with an unknown ID while an active call is
                    // waiting (or carrying an ID never issued by this worker), fail immediately
                    // instead of waiting for the full watchdog. Legitimate late replies after
                    // cancellation arrive when `pending` is empty and `id < calls.next`.
                    if !matched && (!calls.pending.borrow().is_empty() || id >= calls.next.get()) {
                        calls.fail_all("unexpected reply id from preview worker");
                        let calls = calls.clone();
                        spawn_local(async move {
                            stop(kind, &calls, "unexpected reply id from preview worker")
                        });
                    }
                }
                // Round 8f L6: Malformed worker replies that passed structured cloning must fail
                // and restart the worker immediately instead of waiting out the full watchdog.
                Ok(WorkerEvent::Reply { .. }) | Err(_) => {
                    calls.fail_all("malformed reply from preview worker");
                    let calls = calls.clone();
                    spawn_local(async move {
                        stop(kind, &calls, "malformed reply from preview worker")
                    });
                }
            }
        })
    };
    let on_message_error = {
        let calls = calls.clone();
        EventListener::new(&worker, "messageerror", move |_event| {
            // Mark stopped & fail pending synchronously so no same-tick call posts to this worker;
            // terminate & drop listeners on the next microtask to avoid dropping self inside handler.
            calls.fail_all("the preview reply could not be decoded");
            let calls = calls.clone();
            spawn_local(
                async move { stop(kind, &calls, "the preview reply could not be decoded") },
            );
        })
    };
    let on_error = {
        let calls = calls.clone();
        EventListener::new_cancellable(&worker, "error", move |event| {
            event.prevent_default();
            let reason = if !calls.ready.get() && is_online() {
                DEPLOY_SKEW_NOTICE
            } else {
                "the preview failed"
            };
            // Synchronously mark stopped & reject pending callers before yielding, preventing
            // same-tick posts to a crashed worker while deferring listener drop via `spawn_local`.
            calls.fail_all(reason);
            let calls = calls.clone();
            spawn_local(async move { stop(kind, &calls, reason) });
        })
    };
    let start = STARTS.with(|starts| {
        let next = next_start_id(starts.get());
        starts.set(next);
        next
    });
    *calls.ready_timeout.borrow_mut() = Some(TimeoutGuard::arm(
        kind,
        &calls,
        READY_ID,
        "the preview took too long to start",
    ));
    let running = Rc::new(Running {
        worker,
        start,
        ready,
        queue: Rc::new(FifoQueue::default()),
        calls,
        listeners: RefCell::new(Some([on_message, on_message_error, on_error])),
    });
    RUNNING.with(|all| all.borrow_mut().insert(kind, running.clone()));
    Ok(running)
}

/// Stop the worker `kind`, if `calls` are still its, failing them for `reason`.
fn stop(kind: Worker, calls: &Rc<Calls>, reason: &str) {
    let stopped = RUNNING.with(|running| {
        let mut running = running.borrow_mut();
        let current = running.get(&kind)?;
        Rc::ptr_eq(&current.calls, calls).then(|| running.remove(&kind))?
    });
    if let Some(stopped) = stopped {
        *stopped.listeners.borrow_mut() = None;
        stopped.worker.terminate();
    }
    calls.fail_all(reason);
}

/// Synchronously terminate every live preview worker, detach its event handlers, and reject all
/// pending calls (called from `Engine::teardown_on_pagehide()`).
pub(crate) fn terminate_all() {
    LIFECYCLE_GEN.with(|gen_cell| {
        let next = gen_cell.get().wrapping_add(1).max(1);
        gen_cell.set(next);
    });
    let all: Vec<Rc<Running>> = RUNNING.with(|running| {
        running
            .borrow_mut()
            .drain()
            .map(|(_, worker)| worker)
            .collect()
    });
    for running in all {
        *running.listeners.borrow_mut() = None;
        running.worker.terminate();
        running.calls.fail_all("page is closing");
    }
}

#[cfg(all(test, target_arch = "wasm32"))]
pub(crate) fn reset_manifest_cache() {
    WORKER_MANIFEST.with(|cache| {
        *cache.borrow_mut() = None;
    });
}
/// What a call failed with, as text (bounded so oversized worker errors cannot force large copies).
fn failure(error: JsValue) -> String {
    if let Some(js_str) = error.dyn_ref::<js_sys::JsString>() {
        if js_str.length() as usize > e2ee_chat_preview::rpc::MAX_WORKER_ERROR_CHARS {
            return "worker returned an oversized error".into();
        }
        return js_str.into();
    }
    js_error(error)
}

/// Send a typed [`RpcCall`] to its worker, queueing strictly FIFO client-side so only the active
/// head-of-line call arms a timeout guard. Once posted to the worker, a lightweight supervisor
/// retains queue ownership and timeout supervision until the worker replies or is terminated so a
/// dropped caller never leaves subsequent calls racing behind abandoned work.
async fn call_typed<'a, C: RpcCall<'a>>(
    start: Option<u32>,
    call: C,
) -> Result<(C::Reply, u32), String> {
    call_typed_with_cleanup(start, call, None, None, None, None)
        .await
        .map_err(|err| match err {
            TypedCallError::Superseded => "preview call superseded".to_string(),
            TypedCallError::WorkerStoppedBeforeDispatch(msg) | TypedCallError::Failed(msg) => msg,
        })
}

async fn wait_either_cancelled(cancel: Option<&CancelSignal>, superseded: Option<&CancelSignal>) {
    match (cancel, superseded) {
        (Some(a), Some(b)) => {
            let fa = std::pin::pin!(a.cancelled());
            let fb = std::pin::pin!(b.cancelled());
            let _ = select(fa, fb).await;
        }
        (Some(a), None) | (None, Some(a)) => a.cancelled().await,
        (None, None) => std::future::pending::<()>().await,
    }
}

async fn call_typed_with_cleanup<'a, C: RpcCall<'a>>(
    start: Option<u32>,
    call: C,
    on_abandoned_ok: Option<fn(u32, JsValue)>,
    should_dispatch: Option<&dyn Fn() -> bool>,
    cancel: Option<&CancelSignal>,
    superseded: Option<&CancelSignal>,
) -> Result<(C::Reply, u32), TypedCallError> {
    let lifecycle_gen = current_lifecycle_gen();
    let is_superseded = || {
        cancel.is_some_and(CancelSignal::is_cancelled)
            || superseded.is_some_and(CancelSignal::is_cancelled)
            || should_dispatch.is_some_and(|check| !check())
    };
    let fail_or_superseded = |msg: String| {
        if is_superseded() {
            TypedCallError::Superseded
        } else {
            TypedCallError::Failed(msg)
        }
    };
    let stopped_before_dispatch = |msg: String| {
        if is_superseded() {
            TypedCallError::Superseded
        } else {
            TypedCallError::WorkerStoppedBeforeDispatch(msg)
        }
    };
    if is_superseded() {
        return Err(TypedCallError::Superseded);
    }
    if worker_lifecycle_closed(lifecycle_gen) {
        return Err(TypedCallError::Failed("page is closing".to_string()));
    }
    let kind = call.worker();
    let running = match start {
        // What it opened went with the worker that opened it.
        Some(start) => RUNNING
            .with(|running| running.borrow().get(&kind).cloned())
            .filter(|running| running.start == start)
            .ok_or_else(|| {
                fail_or_superseded("the preview restarted: open the file again".to_string())
            })?,
        None => running(kind, lifecycle_gen).map_err(fail_or_superseded)?,
    };
    let has_wake = cancel.is_some() || superseded.is_some();
    let turn = if has_wake {
        let cancel_fut = std::pin::pin!(wait_either_cancelled(cancel, superseded));
        let acquire_fut = std::pin::pin!(running.queue.acquire());
        match select(cancel_fut, acquire_fut).await {
            Either::Left(_) => return Err(TypedCallError::Superseded),
            Either::Right((permit, _)) => permit,
        }
    } else {
        running.queue.acquire().await
    };
    if is_superseded() {
        return Err(TypedCallError::Superseded);
    }
    if worker_lifecycle_closed(lifecycle_gen) {
        return Err(TypedCallError::Failed("page is closing".to_string()));
    }
    if let Some(reason) = running.calls.stopped.borrow().clone() {
        return Err(stopped_before_dispatch(reason));
    }
    if has_wake {
        let cancel_fut = std::pin::pin!(wait_either_cancelled(cancel, superseded));
        let ready_fut = std::pin::pin!(JsFuture::from(running.ready.clone()));
        match select(cancel_fut, ready_fut).await {
            Either::Left(_) => return Err(TypedCallError::Superseded),
            Either::Right((res, _)) => {
                res.map_err(|err| stopped_before_dispatch(failure(err)))?;
            }
        }
    } else {
        JsFuture::from(running.ready.clone())
            .await
            .map_err(|err| stopped_before_dispatch(failure(err)))?;
    }
    if is_superseded() {
        return Err(TypedCallError::Superseded);
    }
    if worker_lifecycle_closed(lifecycle_gen) {
        return Err(TypedCallError::Failed("page is closing".to_string()));
    }
    if let Some(reason) = running.calls.stopped.borrow().clone() {
        return Err(stopped_before_dispatch(reason));
    }
    let still_running = RUNNING.with(|all| {
        all.borrow()
            .get(&kind)
            .is_some_and(|current| Rc::ptr_eq(&current.calls, &running.calls))
    });
    if !still_running {
        return Err(stopped_before_dispatch(
            "the preview restarted: open the file again".to_string(),
        ));
    }
    let (id, answer) = running.calls.add();
    let pending_guard = PendingGuard {
        calls: running.calls.clone(),
        id,
    };
    let payload: WirePayload = encode_request_frame(id, call.into_request());
    let sent = match payload.transfer {
        Some(transfer) => running
            .worker
            .post_message_with_transfer(&payload.value, &transfer),
        None => running.worker.post_message(&payload.value),
    };
    if let Err(e) = sent {
        running.calls.settle(id, false, &e);
    }
    /// Owning guard for a reply sent through the supervisor oneshot: invokes `on_abandoned_ok`
    /// whether the receiver dropped BEFORE `send()` or AFTER `send()` before consuming the value.
    struct GuardedReply {
        value: Option<JsValue>,
        start: u32,
        on_abandoned_ok: Option<fn(u32, JsValue)>,
    }

    impl GuardedReply {
        fn take(mut self) -> JsValue {
            self.value.take().expect("GuardedReply already consumed")
        }
    }

    impl Drop for GuardedReply {
        fn drop(&mut self) {
            if let Some(val) = self.value.take()
                && let Some(cleanup) = self.on_abandoned_ok
            {
                cleanup(self.start, val);
            }
        }
    }

    // Keep queue ownership, pending cleanup, and timeout supervision alive even if the caller's
    // future is dropped while the worker is still computing.
    let (result_tx, result_rx) = oneshot::channel::<Result<GuardedReply, String>>();
    let running_sup = running.clone();
    spawn_local(async move {
        let _turn = turn;
        let _pending_guard = pending_guard;
        // Stuck, if it takes that long: whatever it is doing, it would not finish.
        let _call_timeout =
            TimeoutGuard::arm_call(kind, &running_sup.calls, id, "the preview took too long");
        let outcome = JsFuture::from(answer).await.map_err(failure);
        drop(_call_timeout);
        drop(_pending_guard);
        drop(_turn);
        let guarded = outcome.map(|val| GuardedReply {
            value: Some(val),
            start: running_sup.start,
            on_abandoned_ok,
        });
        let _ = result_tx.send(guarded);
    });
    // Race the worker reply against caller cancellation or supersession so a disposed/superseded
    // preview stops waiting immediately without decoding or retaining large reply buffers
    // (`P2-06`, `Round 8a #4`, `#17`). The spawned supervisor still keeps queue ownership, timeout
    // supervision, and `GuardedReply` abandonment cleanup alive until the worker settles.
    let guarded_reply = if has_wake {
        if is_superseded() {
            return Err(TypedCallError::Superseded);
        }
        let cancelled = std::pin::pin!(wait_either_cancelled(cancel, superseded));
        match select(result_rx, cancelled).await {
            Either::Left((res, _)) => res
                .map_err(|_| fail_or_superseded("preview call supervisor cancelled".to_string()))?
                .map_err(fail_or_superseded)?,
            Either::Right(((), _)) => return Err(TypedCallError::Superseded),
        }
    } else {
        result_rx
            .await
            .map_err(|_| fail_or_superseded("preview call supervisor cancelled".to_string()))?
            .map_err(fail_or_superseded)?
    };
    if is_superseded() {
        return Err(TypedCallError::Superseded);
    }
    if worker_lifecycle_closed(lifecycle_gen) {
        return Err(TypedCallError::Failed("preview worker stopped".to_string()));
    }
    let answer = guarded_reply.take();
    let reply = C::decode_reply(answer).map_err(fail_or_superseded)?;
    if is_superseded() {
        return Err(TypedCallError::Superseded);
    }
    Ok((reply, running.start))
}

async fn call_typed_cancellable<'a, C: RpcCall<'a>>(
    start: Option<u32>,
    call: C,
    cancel: &CancelSignal,
) -> Result<Option<(C::Reply, u32)>, String> {
    match call_typed_with_cleanup(start, call, None, None, Some(cancel), None).await {
        Ok(ok) => Ok(Some(ok)),
        Err(TypedCallError::Superseded) => Ok(None),
        Err(TypedCallError::WorkerStoppedBeforeDispatch(msg))
        | Err(TypedCallError::Failed(msg)) => Err(msg),
    }
}

/// Highlight `text` as `language` HTML (escaped text in spans), dropping queued requests if
/// `cancel` fires (`P2-05`).
pub async fn highlight_cancellable(
    language: &Language,
    text: &str,
    cancel: &CancelSignal,
) -> Result<Option<String>, String> {
    Ok(call_typed_cancellable(
        None,
        CodeHighlightCall {
            group: language.group,
            language: language.name,
            text,
        },
        cancel,
    )
    .await?
    .map(|(html, _)| html))
}

/// Render the Mermaid diagram `source` as SVG, dropping queued requests if `cancel` fires (`P2-05`).
pub async fn diagram_cancellable(
    source: &str,
    cancel: &CancelSignal,
) -> Result<Option<String>, String> {
    Ok(call_typed_cancellable(None, DiagramSvgCall(source), cancel)
        .await?
        .map(|(svg, _)| svg))
}

/// Markdown `source`, rendered as sanitized HTML (including MathML) in the Markdown worker.
#[cfg(all(test, target_arch = "wasm32"))]
pub async fn markdown(source: &str) -> Result<String, String> {
    let (html, _) = call_typed(None, MarkdownCall(source)).await?;
    Ok(html)
}

/// Cancellable Markdown worker render (`P2-05`).
pub async fn markdown_cancellable(
    source: &str,
    cancel: &CancelSignal,
) -> Result<Option<String>, String> {
    Ok(call_typed_cancellable(None, MarkdownCall(source), cancel)
        .await?
        .map(|(html, _)| html))
}

/// reveal.js Markdown `source`, rendered as columns of sanitized HTML slides in the Markdown worker.
#[cfg(all(test, target_arch = "wasm32"))]
pub async fn slides(source: &str) -> Result<Vec<Vec<String>>, String> {
    let (deck, _) = call_typed(None, SlidesCall(source)).await?;
    Ok(deck)
}

/// Cancellable reveal.js slides worker render (`P2-05`).
pub async fn slides_cancellable(
    source: &str,
    cancel: &CancelSignal,
) -> Result<Option<Vec<Vec<String>>>, String> {
    Ok(call_typed_cancellable(None, SlidesCall(source), cancel)
        .await?
        .map(|(deck, _)| deck))
}

/// Host preflight check rejecting oversized audio buffers before allocating transferable JS memory.
fn preflight_audio_size(len: usize) -> Result<(), String> {
    if len > e2ee_chat_preview::audio::MAX_AUDIO_BYTES {
        return Err("audio file is too large for tag preview".to_string());
    }
    Ok(())
}

/// Host preflight check rejecting oversized PDF buffers before allocating transferable JS memory.
fn preflight_pdf_size(len: usize) -> Result<(), String> {
    if len > e2ee_chat_preview::rpc::MAX_PDF_BYTES {
        return Err("PDF file is too large to preview".to_string());
    }
    Ok(())
}

/// What the tags of the audio `data` say of it, if it has any.
#[cfg_attr(not(test), allow(dead_code))]
pub async fn audio_tags(data: &[u8]) -> Result<Option<Tags>, String> {
    preflight_audio_size(data.len())?;
    let (tags, _) = call_typed(None, AudioTagsCall(data)).await?;
    Ok(tags)
}

/// Cancellable variant of [`audio_tags`] (`P2-05`).
pub async fn audio_tags_cancellable(
    data: &[u8],
    cancel: &CancelSignal,
) -> Result<Option<Option<Tags>>, String> {
    preflight_audio_size(data.len())?;
    Ok(call_typed_cancellable(None, AudioTagsCall(data), cancel)
        .await?
        .map(|(tags, _)| tags))
}

/// The matches of `pattern` in `text`, a regular expression unless `regex` says otherwise,
/// ignoring case unless `case` says otherwise: each one's start and end, in UTF-16 code units,
/// and whether there are more than these. An invalid pattern says why.
#[cfg(all(test, target_arch = "wasm32"))]
pub async fn find(
    text: &str,
    pattern: &str,
    case: bool,
    regex: bool,
) -> Result<(Vec<(u32, u32)>, bool), String> {
    if pattern.len() > PATTERN_MAX_BYTES {
        return Err("the search pattern is too long".to_string());
    }
    if text.len() > SEARCH_TEXT_MAX_BYTES {
        return Err("the text is too large to search".to_string());
    }
    let (found, _) = call_typed(
        None,
        SearchFindCall {
            text,
            pattern,
            case,
            regex,
        },
    )
    .await?;
    Ok((found.matches, found.more))
}

/// Like `find`, but only the newest search request is dispatched when multiple calls queue
/// behind an in-flight worker search; superseded or cancelled requests immediately drop out of
/// the queue without retaining snapshots or posting to the worker (`Round 8a #4`, `#17`).
pub async fn find_latest(
    text: &str,
    pattern: &str,
    case: bool,
    regex: bool,
    cancel: &CancelSignal,
    is_current: impl Fn() -> bool,
) -> Result<Option<(Vec<(u32, u32)>, bool)>, String> {
    // Check cancellation and caller freshness BEFORE advancing `LATEST_SEARCH_SEQ` so an already
    // cancelled or obsolete poll can never invalidate an active newer search (`Round 8a #4`).
    if cancel.is_cancelled() || !is_current() {
        return Ok(None);
    }
    if pattern.len() > PATTERN_MAX_BYTES {
        return Err("the search pattern is too long".to_string());
    }
    if text.len() > SEARCH_TEXT_MAX_BYTES {
        return Err("the text is too large to search".to_string());
    }
    let (my_seq, superseded) = claim_latest_search_slot();
    let check = || LATEST_SEARCH_SEQ.get() == my_seq && is_current();
    // Round 8f L4: Give stateless `find_latest` a single bounded retry on a fresh worker when an
    // earlier superseded search timed out and terminated the worker BEFORE this search was ever
    // posted, rechecking cancellation and search generation before retrying.
    for attempt in 0..2 {
        if cancel.is_cancelled() || superseded.is_cancelled() || !check() {
            return Ok(None);
        }
        match call_typed_with_cleanup(
            None,
            SearchFindCall {
                text,
                pattern,
                case,
                regex,
            },
            None,
            Some(&check),
            Some(cancel),
            Some(&superseded),
        )
        .await
        {
            Ok((found, _)) => {
                return if cancel.is_cancelled() || superseded.is_cancelled() || !check() {
                    Ok(None)
                } else {
                    Ok(Some((found.matches, found.more)))
                };
            }
            Err(TypedCallError::Superseded) => return Ok(None),
            Err(TypedCallError::WorkerStoppedBeforeDispatch(_)) if attempt == 0 => {
                continue;
            }
            Err(TypedCallError::WorkerStoppedBeforeDispatch(err))
            | Err(TypedCallError::Failed(err)) => {
                return if cancel.is_cancelled() || superseded.is_cancelled() || !check() {
                    Ok(None)
                } else {
                    Err(err)
                };
            }
        }
    }
    Ok(None)
}

/// A PDF document a worker opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pdf {
    start: u32,
    id: u32,
}

/// Whether the PDF worker generation owning `pdf` is still live (`P3-10`).
pub fn is_pdf_handle_live(pdf: Pdf) -> bool {
    RUNNING.with(|running| {
        running
            .borrow()
            .get(&Worker::Pdf)
            .is_some_and(|w| w.start == pdf.start && w.calls.stopped.borrow().is_none())
    })
}

/// Open the PDF `data`: the document, and its pages' sizes, in points.
#[cfg(all(test, target_arch = "wasm32"))]
pub async fn open_pdf(data: &[u8]) -> Result<(Pdf, Vec<(f64, f64)>), String> {
    preflight_pdf_size(data.len())?;
    fn close_abandoned_pdf(start: u32, raw: JsValue) {
        if let Ok(opened) = PdfOpenCall::decode_reply(raw) {
            close_pdf(Pdf {
                start,
                id: opened.doc_id,
            });
        }
    }
    let (opened, start) = call_typed_with_cleanup(
        None,
        PdfOpenCall(data),
        Some(close_abandoned_pdf),
        None,
        None,
        None,
    )
    .await
    .map_err(|err| match err {
        TypedCallError::Superseded => "preview call superseded".to_string(),
        TypedCallError::Failed(msg) => msg,
    })?;
    Ok((
        Pdf {
            start,
            id: opened.doc_id,
        },
        opened.sizes,
    ))
}

/// Cancellable PDF open worker call (`P2-05`).
pub async fn open_pdf_cancellable(
    data: &[u8],
    cancel: &CancelSignal,
) -> Result<Option<(Pdf, Vec<(f64, f64)>)>, String> {
    preflight_pdf_size(data.len())?;
    fn close_abandoned_pdf(start: u32, raw: JsValue) {
        if let Ok(opened) = PdfOpenCall::decode_reply(raw) {
            close_pdf(Pdf {
                start,
                id: opened.doc_id,
            });
        }
    }
    match call_typed_with_cleanup(
        None,
        PdfOpenCall(data),
        Some(close_abandoned_pdf),
        None,
        Some(cancel),
        None,
    )
    .await
    {
        Ok((opened, start)) => Ok(Some((
            Pdf {
                start,
                id: opened.doc_id,
            },
            opened.sizes,
        ))),
        Err(TypedCallError::Superseded) => Ok(None),
        Err(TypedCallError::WorkerStoppedBeforeDispatch(msg))
        | Err(TypedCallError::Failed(msg)) => Err(msg),
    }
}

/// The page `index` of `pdf`, drawn `width` pixels wide.
#[cfg(all(test, target_arch = "wasm32"))]
pub async fn render_pdf(pdf: Pdf, index: usize, width: u32) -> Result<ImageData, String> {
    let page = u32::try_from(index).map_err(|_| "invalid page index")?;
    let (rendered, _) = call_typed(
        Some(pdf.start),
        PdfRenderCall {
            doc_id: pdf.id,
            page,
            width,
        },
    )
    .await?;
    ImageData::new_with_js_u8_clamped_array_and_sh(
        &rendered.pixels,
        rendered.width,
        rendered.height,
    )
    .map_err(js_error)
}

/// Cancellable PDF page render worker call (`P2-05`).
pub async fn render_pdf_cancellable(
    pdf: Pdf,
    index: usize,
    width: u32,
    cancel: &CancelSignal,
) -> Result<Option<ImageData>, String> {
    let page = u32::try_from(index).map_err(|_| "invalid page index")?;
    let Some((rendered, _)) = call_typed_cancellable(
        Some(pdf.start),
        PdfRenderCall {
            doc_id: pdf.id,
            page,
            width,
        },
        cancel,
    )
    .await?
    else {
        return Ok(None);
    };
    ImageData::new_with_js_u8_clamped_array_and_sh(
        &rendered.pixels,
        rendered.width,
        rendered.height,
    )
    .map(Some)
    .map_err(js_error)
}

/// Free `pdf`, if its worker still runs.
pub fn close_pdf(pdf: Pdf) {
    spawn_local(async move {
        let _ = call_typed(Some(pdf.start), PdfCloseCall { doc_id: pdf.id }).await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_call_timeouts_select_method_specific_watchdogs() {
        assert_eq!(timeout_ms(), 60_000);
        assert_eq!(call_timeout_ms(Worker::Search), 5_000);
        assert_eq!(call_timeout_ms(Worker::Diagram), 10_000);
        assert_eq!(call_timeout_ms(Worker::Pdf), 60_000);
        assert_eq!(call_timeout_ms(Worker::Markdown), 60_000);
    }

    #[test]
    fn fifo_queue_preserves_strict_order_across_arrivals_and_cancellations() {
        use std::{
            future::Future,
            pin::Pin,
            task::{Context, Poll, Waker},
        };

        let queue = Rc::new(FifoQueue::default());
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        let mut p1 = Box::pin(queue.acquire());
        let permit1 = match Pin::new(&mut p1).poll(&mut cx) {
            Poll::Ready(p) => p,
            Poll::Pending => panic!("first acquire should succeed immediately"),
        };

        let mut p2 = Box::pin(queue.acquire());
        let mut p3 = Box::pin(queue.acquire());
        let mut p4 = Box::pin(queue.acquire());
        assert!(Pin::new(&mut p2).poll(&mut cx).is_pending());
        assert!(Pin::new(&mut p3).poll(&mut cx).is_pending());
        assert!(Pin::new(&mut p4).poll(&mut cx).is_pending());

        // Drop middle waiter p3 while queued.
        drop(p3);

        // Release permit1 -> p2 MUST acquire, NOT a freshly arriving p5!
        drop(permit1);
        let mut p5 = Box::pin(queue.acquire());
        assert!(
            Pin::new(&mut p5).poll(&mut cx).is_pending(),
            "new arrival must not jump ahead of FIFO waiter p2"
        );
        let permit2 = match Pin::new(&mut p2).poll(&mut cx) {
            Poll::Ready(p) => p,
            Poll::Pending => panic!("p2 must acquire next"),
        };

        // Release permit2 -> p4 receives token, then drop p4 BEFORE polling it!
        // WaiterGuard::drop must immediately hand off to p5 without deadlock.
        drop(permit2);
        drop(p4);
        let permit5 = match Pin::new(&mut p5).poll(&mut cx) {
            Poll::Ready(p) => p,
            Poll::Pending => panic!("p5 must inherit permit immediately when woken p4 drops"),
        };
        drop(permit5);
        assert!(!queue.active.get());
        assert_eq!(queue.waiters.borrow().len(), 0);
    }

    #[test]
    fn fifo_queue_prunes_cancelled_waiters_and_search_supersession_wakes_immediately() {
        use std::{
            future::Future,
            pin::Pin,
            task::{Context, Poll, Waker},
        };

        let queue = Rc::new(FifoQueue::default());
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        let mut head = Box::pin(queue.acquire());
        let permit = match Pin::new(&mut head).poll(&mut cx) {
            Poll::Ready(p) => p,
            Poll::Pending => panic!("head acquire should succeed immediately"),
        };

        // Round 8a #17: Dropping many queued/superseded waiters while head holds the permit must
        // prune closed senders immediately instead of growing `waiters` unboundedly.
        for _ in 0..64 {
            let mut queued = Box::pin(queue.acquire());
            assert!(Pin::new(&mut queued).poll(&mut cx).is_pending());
            assert_eq!(queue.waiters.borrow().len(), 1);
            drop(queued);
            assert_eq!(
                queue.waiters.borrow().len(),
                0,
                "cancelled waiter must be pruned immediately"
            );
        }

        // Superseding a `find_latest` slot immediately cancels the prior slot's wakeup signal.
        let (seq_a, sup_a) = claim_latest_search_slot();
        assert!(!sup_a.is_cancelled());
        let mut wait_a = Box::pin(wait_either_cancelled(None, Some(&sup_a)));
        assert!(Pin::new(&mut wait_a).poll(&mut cx).is_pending());

        // Round 8a #4: An already-cancelled or stale `find_latest` call returns Ok(None) WITHOUT
        // advancing `LATEST_SEARCH_SEQ` or cancelling `sup_a`.
        let pre_cancelled = CancelSignal::default();
        pre_cancelled.cancel();
        let mut cancelled_find = Box::pin(find_latest(
            "hello",
            "hello",
            false,
            false,
            &pre_cancelled,
            || true,
        ));
        assert!(matches!(
            Pin::new(&mut cancelled_find).poll(&mut cx),
            Poll::Ready(Ok(None))
        ));
        assert_eq!(LATEST_SEARCH_SEQ.get(), seq_a);
        assert!(!sup_a.is_cancelled());

        let live_cancel = CancelSignal::default();
        let mut stale_find = Box::pin(find_latest(
            "hello",
            "hello",
            false,
            false,
            &live_cancel,
            || false,
        ));
        assert!(matches!(
            Pin::new(&mut stale_find).poll(&mut cx),
            Poll::Ready(Ok(None))
        ));
        assert_eq!(LATEST_SEARCH_SEQ.get(), seq_a);
        assert!(!sup_a.is_cancelled());

        // Claiming a newer search slot immediately wakes and supersedes slot A.
        let (seq_b, sup_b) = claim_latest_search_slot();
        assert_ne!(seq_b, seq_a);
        assert!(sup_a.is_cancelled());
        assert!(!sup_b.is_cancelled());
        assert!(Pin::new(&mut wait_a).poll(&mut cx).is_ready());

        drop(permit);
        assert!(!queue.active.get());
    }

    #[test]
    fn call_and_start_ids_wrap_without_reusing_zero() {
        assert_eq!(next_call_id(1), 2);
        assert_eq!(next_call_id(u32::MAX - 1), u32::MAX);
        assert_eq!(next_call_id(u32::MAX), 1);
        assert_ne!(next_call_id(u32::MAX), READY_ID);

        assert_eq!(next_start_id(0), 1);
        assert_eq!(next_start_id(u32::MAX), 1);
    }

    #[test]
    fn parse_worker_manifest_accepts_valid_map_and_rejects_malformed() {
        let parsed = parse_worker_manifest(
            r#"{"pdf":"/assets/preview_pdf-abc123_loader.js","vault_kdf":"/assets/vault_kdf-def456_loader.js"}"#,
        )
        .expect("valid manifest JSON");
        assert_eq!(
            parsed.get("pdf").map(String::as_str),
            Some("/assets/preview_pdf-abc123_loader.js")
        );
        assert_eq!(
            parsed.get("vault_kdf").map(String::as_str),
            Some("/assets/vault_kdf-def456_loader.js")
        );

        for invalid in [
            "",
            "{}",
            "[]",
            r#"{"":"\/assets\/x.js"}"#,
            r#"{"pdf":""}"#,
            r#"{"pdf":"   "}"#,
            r#"{"pdf":123}"#,
            "not json",
        ] {
            assert!(
                parse_worker_manifest(invalid).is_err(),
                "expected rejection for {invalid:?}"
            );
        }
    }

    #[test]
    fn worker_payload_preflight_checks_pdf_and_audio_byte_limits() {
        assert!(preflight_pdf_size(e2ee_chat_preview::rpc::MAX_PDF_BYTES).is_ok());
        let err = preflight_pdf_size(e2ee_chat_preview::rpc::MAX_PDF_BYTES + 1)
            .expect_err("oversized PDF rejected");
        assert!(err.contains("PDF"));

        assert!(preflight_audio_size(e2ee_chat_preview::audio::MAX_AUDIO_BYTES).is_ok());
        let err = preflight_audio_size(e2ee_chat_preview::audio::MAX_AUDIO_BYTES + 1)
            .expect_err("oversized audio rejected");
        assert!(err.contains("audio"));
    }

    #[test]
    fn worker_lifecycle_generation_invalidates_captured_calls_on_teardown() {
        let captured = LIFECYCLE_GEN.get();
        assert!(!worker_lifecycle_closed(captured));
        LIFECYCLE_GEN.set(captured.wrapping_add(1));
        assert!(worker_lifecycle_closed(captured));
        assert!(!worker_lifecycle_closed(LIFECYCLE_GEN.get()));
    }
}

#[cfg(all(test, target_arch = "wasm32"))]
mod wasm_tests {
    use std::collections::VecDeque;

    use futures_util::future::{join, join3};
    use js_sys::Array;
    use wasm_bindgen_test::*;
    use web_sys::{Blob, BlobPropertyBag, Element, Url};

    use super::*;

    struct ManifestMetaGuard {
        element: Element,
    }

    impl ManifestMetaGuard {
        fn install(content: &str) -> Self {
            reset_manifest_cache();
            let document = web_sys::window()
                .and_then(|w| w.document())
                .expect("test document");
            if let Ok(Some(existing)) = document.query_selector(WORKER_MANIFEST_SELECTOR) {
                existing.remove();
            }
            let meta = document.create_element("meta").expect("create meta");
            meta.set_attribute("name", "e2ee-worker-manifest")
                .expect("set meta name");
            meta.set_attribute("content", content)
                .expect("set meta content");
            let container = document
                .query_selector("head")
                .ok()
                .flatten()
                .or_else(|| document.document_element())
                .expect("document head or root");
            container.append_child(&meta).expect("append manifest meta");
            Self { element: meta }
        }
    }

    impl Drop for ManifestMetaGuard {
        fn drop(&mut self) {
            self.element.remove();
            reset_manifest_cache();
        }
    }

    fn make_blob_script(source: &str) -> String {
        let parts = Array::of1(&JsValue::from_str(source));
        let options = BlobPropertyBag::new();
        options.set_type("application/javascript");
        let blob = Blob::new_with_str_sequence_and_options(&parts, &options)
            .expect("create mock worker JS Blob");
        Url::create_object_url_with_blob(&blob).expect("create Blob URL for mock worker")
    }

    fn stop_kind(kind: Worker) {
        if let Some(current) = RUNNING.with(|running| running.borrow().get(&kind).cloned()) {
            stop(kind, &current.calls, "test cleanup");
        }
    }

    fn current_start_id(kind: Worker) -> Option<u32> {
        RUNNING.with(|running| running.borrow().get(&kind).map(|w| w.start))
    }

    struct MockWorkerHarness {
        kind: Worker,
        urls: Vec<String>,
    }

    impl MockWorkerHarness {
        fn new(kind: Worker, scripts: &[&str], timeout: Option<i32>) -> Self {
            stop_kind(kind);
            let urls: Vec<String> = scripts.iter().map(|src| make_blob_script(src)).collect();
            TEST_SCRIPTS.with(|map| {
                map.borrow_mut()
                    .insert(kind, VecDeque::from_iter(urls.iter().cloned()));
            });
            TEST_TIMEOUT_MS.with(|slot| slot.set(timeout));
            TEST_ONLINE.with(|slot| slot.set(None));
            Self { kind, urls }
        }
    }

    impl Drop for MockWorkerHarness {
        fn drop(&mut self) {
            TEST_TIMEOUT_MS.with(|slot| slot.set(None));
            TEST_ONLINE.with(|slot| slot.set(None));
            TEST_SCRIPTS.with(|map| {
                map.borrow_mut().remove(&self.kind);
            });
            stop_kind(self.kind);
            for url in &self.urls {
                let _ = Url::revoke_object_url(url);
            }
        }
    }

    #[wasm_bindgen_test]
    async fn resolve_worker_script_reads_caches_and_requires_meta_manifest() {
        stop_kind(Worker::Search);
        reset_manifest_cache();

        // No fallback to unhashed paths when the manifest meta tag is absent.
        let missing_err = resolve_worker_script("search")
            .expect_err("missing manifest must fail explicitly without fallback");
        assert!(
            missing_err.contains("missing worker manifest"),
            "{missing_err}"
        );

        // Invalid JSON fails explicitly and must not poison the cache.
        {
            let _bad = ManifestMetaGuard::install("{not-json");
            let invalid_err = resolve_worker_script("search")
                .expect_err("invalid JSON manifest must fail explicitly");
            assert!(
                invalid_err.contains("invalid worker manifest"),
                "{invalid_err}"
            );
        }

        // Valid manifest resolves both preview keys and arbitrary future keys (e.g. `vault_kdf`),
        // caches after the first read, and spawns workers through `resolve_worker_script`.
        const MANIFEST_SEARCH_WORKER: &str = r#"
            self.onmessage = (event) => {
                const [id] = event.data;
                const offsets = new Uint32Array([1, 4]);
                self.postMessage([id, true, [offsets, false]], [offsets.buffer]);
            };
            self.postMessage("ready");
        "#;
        let blob_url = make_blob_script(MANIFEST_SEARCH_WORKER);
        let manifest_json = serde_json::json!({
            "search": blob_url,
            "vault_kdf": "/assets/vault_kdf-deadbeef_loader.js",
        })
        .to_string();
        let meta_guard = ManifestMetaGuard::install(&manifest_json);

        assert_eq!(
            resolve_worker_script("search").as_deref(),
            Ok(blob_url.as_str())
        );
        assert_eq!(
            resolve_worker_script("vault_kdf").as_deref(),
            Ok("/assets/vault_kdf-deadbeef_loader.js")
        );
        assert!(resolve_worker_script("unknown").is_err());

        // Mutating the DOM meta tag after caching must not change the cached lookup.
        meta_guard
            .element
            .set_attribute("content", r#"{"search":"/assets/changed_loader.js"}"#)
            .expect("mutate meta tag");
        assert_eq!(
            resolve_worker_script("search").as_deref(),
            Ok(blob_url.as_str())
        );

        // Spawning a worker without `TEST_SCRIPTS` uses the manifest entry.
        let found = find("hello", "ell", false, false)
            .await
            .expect("worker loaded from meta manifest must succeed");
        assert_eq!(found, (vec![(1, 4)], false));

        stop_kind(Worker::Search);
        drop(meta_guard);
        let _ = Url::revoke_object_url(&blob_url);
    }

    #[wasm_bindgen_test]
    async fn workers_pre_ready_error_surfaces_deploy_skew_notice_only_when_online() {
        const PRE_READY_FAIL_WORKER: &str = r#"
            throw new Error("simulated pre-ready asset load failure");
        "#;
        const HEALTHY_WORKER: &str = r#"
            self.onmessage = (event) => {
                const [id] = event.data;
                const offsets = new Uint32Array([4, 9]);
                self.postMessage([id, true, [offsets, false]], [offsets.buffer]);
            };
            self.postMessage("ready");
        "#;

        // Online: failing before READY surfaces the actionable deploy-skew reload notice.
        {
            let _harness = MockWorkerHarness::new(
                Worker::Search,
                &[PRE_READY_FAIL_WORKER, HEALTHY_WORKER],
                Some(2_000),
            );
            TEST_ONLINE.with(|slot| slot.set(Some(true)));
            let err = find("online-skew", "q", false, false)
                .await
                .expect_err("pre-ready online error must fail");
            assert_eq!(err, DEPLOY_SKEW_NOTICE);

            let recovered = find("after-skew", "q", false, false)
                .await
                .expect("subsequent call after pre-ready error must spawn fresh worker");
            assert_eq!(recovered, (vec![(4, 9)], false));
        }

        // Offline: failing before READY must NOT claim a newer version was deployed.
        {
            let _harness =
                MockWorkerHarness::new(Worker::Search, &[PRE_READY_FAIL_WORKER], Some(2_000));
            TEST_ONLINE.with(|slot| slot.set(Some(false)));
            let err = find("offline-fail", "q", false, false)
                .await
                .expect_err("pre-ready offline error must fail");
            assert_eq!(err, "the preview failed");
        }
    }

    #[wasm_bindgen_test]
    async fn workers_ready_handshake_and_fifo_queue_ordering() {
        // Delays READY (after posting a bogus id=0 reply that must be ignored), enforces
        // single-flight non-overlap (proving client-side FIFO queue serialization), and sleeps
        // 180ms each for the first two requests so total queued time (~440ms) exceeds the 400ms
        // per-call timeout while each head-of-line call stays well under 400ms.
        const SCRIPT: &str = r#"
            let ready = false;
            let inFlight = false;
            let seq = 0;

            self.onmessage = (event) => {
                const [id, method, text] = event.data;
                if (!ready) {
                    self.postMessage([id, false, "received request before READY"]);
                    return;
                }
                if (method !== "find") {
                    self.postMessage([id, false, "unexpected method: " + method]);
                    return;
                }
                if (inFlight) {
                    self.postMessage([id, false, "concurrent request overlap detected"]);
                    return;
                }
                inFlight = true;
                seq += 1;
                const mySeq = seq;
                const delay = text === "third" ? 20 : 180;
                setTimeout(() => {
                    inFlight = false;
                    const offsets = new Uint32Array([mySeq, id]);
                    self.postMessage([id, true, [offsets, false]], [offsets.buffer]);
                }, delay);
            };

            // Bogus id=0 reply before READY must be ignored by `workers.rs` (`id != READY_ID`).
            self.postMessage([0, true, "spurious-zero-id"]);
            setTimeout(() => {
                ready = true;
                self.postMessage("ready");
            }, 60);
        "#;

        let _harness = MockWorkerHarness::new(Worker::Search, &[SCRIPT], Some(400));
        let (r1, r2, r3) = join3(
            find("first", "q", false, false),
            find("second", "q", false, false),
            find("third", "q", false, false),
        )
        .await;

        assert_eq!(r1, Ok((vec![(1, 1)], false)));
        assert_eq!(r2, Ok((vec![(2, 2)], false)));
        assert_eq!(r3, Ok((vec![(3, 3)], false)));
        assert!(current_start_id(Worker::Search).is_some());
    }

    #[wasm_bindgen_test]
    async fn workers_timeout_guard_terminates_and_restarts_cleanly() {
        // Subcase 1: worker never emits READY -> start timeout terminates & next call recovers.
        const SILENT_WORKER: &str = r#"
            self.onmessage = () => {};
        "#;
        const READY_OK_WORKER: &str = r#"
            self.onmessage = (event) => {
                const [id] = event.data;
                const offsets = new Uint32Array([10, 20]);
                self.postMessage([id, true, [offsets, false]], [offsets.buffer]);
            };
            self.postMessage("ready");
        "#;
        {
            let _harness = MockWorkerHarness::new(
                Worker::Search,
                &[SILENT_WORKER, READY_OK_WORKER],
                Some(150),
            );
            let err = find("boot", "q", false, false)
                .await
                .expect_err("silent worker must hit start timeout");
            assert_eq!(err, "the preview took too long to start");
            assert!(current_start_id(Worker::Search).is_none());

            TEST_TIMEOUT_MS.with(|slot| slot.set(Some(2_000)));
            let recovered = find("after-start-timeout", "q", false, false)
                .await
                .expect("fresh worker must succeed after start timeout");
            assert_eq!(recovered, (vec![(10, 20)], false));
            assert!(current_start_id(Worker::Search).is_some());
        }

        // Subcase 2: worker answers one call, then stalls on "stall" -> TimeoutGuard terminates
        // it, fails both head-of-line and queued callers, and the next call starts a fresh worker.
        const STALL_WORKER: &str = r#"
            self.onmessage = (event) => {
                const [id, _method, text] = event.data;
                if (text === "stall") {
                    return;
                }
                const offsets = new Uint32Array([1, 2]);
                self.postMessage([id, true, [offsets, false]], [offsets.buffer]);
            };
            self.postMessage("ready");
        "#;
        const RECOVERED_WORKER: &str = r#"
            self.onmessage = (event) => {
                const [id] = event.data;
                const offsets = new Uint32Array([7, 14]);
                self.postMessage([id, true, [offsets, true]], [offsets.buffer]);
            };
            self.postMessage("ready");
        "#;
        {
            let _harness = MockWorkerHarness::new(
                Worker::Search,
                &[STALL_WORKER, RECOVERED_WORKER],
                Some(2_000),
            );
            assert_eq!(
                find("ok", "q", false, false).await,
                Ok((vec![(1, 2)], false))
            );
            let start_1 = current_start_id(Worker::Search).expect("worker 1 running");

            TEST_TIMEOUT_MS.with(|slot| slot.set(Some(150)));
            let (stalled, queued) = join(
                find("stall", "q", false, false),
                find("queued-behind-stall", "q", false, false),
            )
            .await;
            assert_eq!(stalled, Err("the preview took too long".to_string()));
            assert_eq!(queued, Err("the preview took too long".to_string()));
            assert!(current_start_id(Worker::Search).is_none());

            TEST_TIMEOUT_MS.with(|slot| slot.set(Some(2_000)));
            let recovered = find("recovered", "q", false, false)
                .await
                .expect("fresh worker must succeed after call timeout");
            assert_eq!(recovered, (vec![(7, 14)], true));
            let start_2 = current_start_id(Worker::Search).expect("worker 2 running");
            assert_ne!(start_2, start_1);
        }
    }

    #[wasm_bindgen_test]
    async fn workers_on_error_crash_restarts_cleanly() {
        const CRASHING_WORKER: &str = r#"
            self.onmessage = (event) => {
                const [id, _method, text] = event.data;
                if (text === "crash") {
                    throw new Error("simulated preview worker crash");
                }
                const offsets = new Uint32Array([0, 2]);
                self.postMessage([id, true, [offsets, false]], [offsets.buffer]);
            };
            self.postMessage("ready");
        "#;
        const HEALTHY_WORKER: &str = r#"
            self.onmessage = (event) => {
                const [id] = event.data;
                const offsets = new Uint32Array([3, 8]);
                self.postMessage([id, true, [offsets, false]], [offsets.buffer]);
            };
            self.postMessage("ready");
        "#;

        let _harness = MockWorkerHarness::new(
            Worker::Search,
            &[CRASHING_WORKER, HEALTHY_WORKER],
            Some(2_000),
        );
        assert_eq!(
            find("ok", "q", false, false).await,
            Ok((vec![(0, 2)], false))
        );
        let start_1 = current_start_id(Worker::Search).expect("worker 1 started");

        let crash_err = find("crash", "q", false, false)
            .await
            .expect_err("uncaught worker exception must reject via on_error");
        assert_eq!(crash_err, "the preview failed");

        // Next call immediately restarts into a fresh worker even before deferred stop settles.
        let recovered = find("after-crash", "q", false, false)
            .await
            .expect("call after crash must spawn a healthy worker");
        assert_eq!(recovered, (vec![(3, 8)], false));
        let start_2 = current_start_id(Worker::Search).expect("worker 2 started");
        assert_ne!(start_2, start_1);
    }

    #[wasm_bindgen_test]
    async fn workers_pdf_generation_id_staleness_after_restart() {
        const PDF_WORKER_1: &str = r#"
            self.onmessage = (event) => {
                const [id, method, arg] = event.data;
                if (method === "open") {
                    if (arg.length > 0 && arg[0] === 0xff) {
                        throw new Error("simulated pdf worker crash");
                    }
                    const sizes = new Float64Array([612, 792]);
                    self.postMessage([id, true, [42, sizes]], [sizes.buffer]);
                } else if (method === "render") {
                    const pixels = new Uint8ClampedArray(2 * 2 * 4);
                    pixels.fill(128);
                    self.postMessage([id, true, [2, 2, pixels]], [pixels.buffer]);
                } else if (method === "close") {
                    self.postMessage([id, true, undefined]);
                } else {
                    self.postMessage([id, false, "unknown method"]);
                }
            };
            self.postMessage("ready");
        "#;
        const PDF_WORKER_2: &str = r#"
            self.onmessage = (event) => {
                const [id, method] = event.data;
                if (method === "open") {
                    const sizes = new Float64Array([300, 400]);
                    self.postMessage([id, true, [42, sizes]], [sizes.buffer]);
                } else if (method === "render") {
                    const pixels = new Uint8ClampedArray([10, 20, 30, 255]);
                    self.postMessage([id, true, [1, 1, pixels]], [pixels.buffer]);
                } else if (method === "close") {
                    self.postMessage([id, true, undefined]);
                } else {
                    self.postMessage([id, false, "unknown method"]);
                }
            };
            self.postMessage("ready");
        "#;

        let _harness =
            MockWorkerHarness::new(Worker::Pdf, &[PDF_WORKER_1, PDF_WORKER_2], Some(2_000));

        let (pdf1, sizes1) = open_pdf(b"%PDF-1.7").await.expect("open pdf1");
        assert_eq!(sizes1, vec![(612.0, 792.0)]);
        let img1 = render_pdf(pdf1, 0, 2).await.expect("render pdf1 page 0");
        assert_eq!((img1.width(), img1.height()), (2, 2));

        // Crash worker 1, then open a new PDF which spawns worker 2 with a new generation ID.
        let crash_err = open_pdf(&[0xff])
            .await
            .expect_err("sentinel bytes must crash pdf worker 1");
        assert_eq!(crash_err, "the preview failed");

        let (pdf2, sizes2) = open_pdf(b"%PDF-2.0")
            .await
            .expect("open pdf2 on restarted worker");
        assert_eq!(sizes2, vec![(300.0, 400.0)]);
        assert_ne!(pdf2.start, pdf1.start);

        // Stale handle from generation 1 must be rejected without reaching worker 2.
        let stale_err = render_pdf(pdf1, 0, 2)
            .await
            .expect_err("stale pdf handle must be rejected after restart");
        assert_eq!(stale_err, "the preview restarted: open the file again");

        // Fresh handle on generation 2 continues rendering normally.
        let img2 = render_pdf(pdf2, 0, 1).await.expect("render pdf2 page 0");
        assert_eq!((img2.width(), img2.height()), (1, 1));

        // Stopping the worker also invalidates pdf2 with the same staleness error.
        stop_kind(Worker::Pdf);
        let stopped_err = render_pdf(pdf2, 0, 1)
            .await
            .expect_err("stopped pdf worker must reject existing handle");
        assert_eq!(stopped_err, "the preview restarted: open the file again");
    }

    #[wasm_bindgen_test]
    async fn workers_markdown_and_slides_roundtrip_and_recover_from_crash() {
        const CRASHING_MD_WORKER: &str = r#"
            self.onmessage = (event) => {
                const [id, method, source] = event.data;
                if (source === "crash") {
                    throw new Error("simulated markdown worker crash");
                }
                if (method === "markdown") {
                    self.postMessage([id, true, "<h1>" + source + "</h1>"]);
                } else if (method === "slides") {
                    self.postMessage([id, true, [["<h1>" + source + "</h1>"], ["<p>two</p>"]]]);
                } else {
                    self.postMessage([id, false, "unknown method"]);
                }
            };
            self.postMessage("ready");
        "#;
        const HEALTHY_MD_WORKER: &str = r#"
            self.onmessage = (event) => {
                const [id, method, source] = event.data;
                if (method === "markdown") {
                    self.postMessage([id, true, "<p>" + source + "</p>"]);
                } else if (method === "slides") {
                    self.postMessage([id, true, [["<p>" + source + "</p>"]]]);
                } else {
                    self.postMessage([id, false, "unknown method"]);
                }
            };
            self.postMessage("ready");
        "#;

        let _harness = MockWorkerHarness::new(
            Worker::Markdown,
            &[CRASHING_MD_WORKER, HEALTHY_MD_WORKER],
            Some(2_000),
        );
        assert_eq!(markdown("hi").await.as_deref(), Ok("<h1>hi</h1>"));
        assert_eq!(
            slides("deck").await,
            Ok(vec![
                vec!["<h1>deck</h1>".to_string()],
                vec!["<p>two</p>".to_string()],
            ])
        );
        assert_eq!(
            markdown("crash").await,
            Err("the preview failed".to_string())
        );
        assert_eq!(
            markdown("recovered").await.as_deref(),
            Ok("<p>recovered</p>")
        );
    }

    #[wasm_bindgen_test]
    async fn workers_terminate_all_stops_live_workers_and_fails_pending_calls() {
        const HUNG_SEARCH_WORKER: &str = r#"
            self.onmessage = (_event) => {
                // Never reply so call stays pending until terminate_all() runs.
            };
            self.postMessage("ready");
        "#;
        let _harness = MockWorkerHarness::new(Worker::Search, &[HUNG_SEARCH_WORKER], Some(5_000));
        spawn_local(async move {
            crate::util::sleep(25).await;
            assert!(current_start_id(Worker::Search).is_some());
            terminate_all();
            assert!(current_start_id(Worker::Search).is_none());
        });
        let err = find("secret text", "secret", false, false)
            .await
            .expect_err("terminate_all must reject in-flight worker call");
        assert_eq!(err, "page is closing");
        assert!(current_start_id(Worker::Search).is_none());
    }
}
