//! Browser APIs that may be missing: the Web Locks API, in older browsers; the clipboard, outside
//! secure contexts; and service workers, there and in some private windows. Calling a missing one
//! would throw into the WebAssembly caller, so each is looked for first. web-sys has the Web Locks
//! API only among its unstable APIs, so it is called as JavaScript sees it.

use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    rc::Rc,
};

use futures_channel::oneshot;
use js_sys::{Array, ArrayBuffer, Function, Object, Promise, Reflect, Uint8Array};
use wasm_bindgen::{JsCast, JsValue, closure::Closure, prelude::wasm_bindgen};
use wasm_bindgen_futures::{JsFuture, spawn_local};
use web_sys::{
    AbortController, AbortSignal, Blob, BlobPropertyBag, Clipboard, MessageEvent, MessagePort,
    Navigator, PageTransitionEvent, ServiceWorkerContainer,
};

use crate::util::{EventListener, Timeout};

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(extends = Navigator)]
    type BrowserNavigator;
    #[wasm_bindgen(method, getter = clipboard, catch)]
    fn optional_clipboard(this: &BrowserNavigator) -> Result<Option<Clipboard>, JsValue>;
    #[wasm_bindgen(method, getter = serviceWorker, catch)]
    fn optional_service_worker(
        this: &BrowserNavigator,
    ) -> Result<Option<MediaServiceWorkers>, JsValue>;
    #[wasm_bindgen(method, getter = locks, catch)]
    fn optional_locks(this: &BrowserNavigator) -> Result<Option<WebLockManager>, JsValue>;

    type WebLockManager;
    #[wasm_bindgen(method, catch)]
    fn request(
        this: &WebLockManager,
        name: &str,
        options: &LockOptions,
        callback: &JsValue,
    ) -> Result<Promise, JsValue>;
    #[wasm_bindgen(extends = Object)]
    type LockOptions;
    #[wasm_bindgen(method, setter = ifAvailable)]
    fn set_if_available(this: &LockOptions, value: bool);
    #[wasm_bindgen(method, setter = signal)]
    fn set_signal(this: &LockOptions, value: &AbortSignal);

    #[wasm_bindgen(extends = ServiceWorkerContainer)]
    type MediaServiceWorkers;
    #[wasm_bindgen(method, js_name = startMessages, catch)]
    fn try_start_messages(this: &MediaServiceWorkers) -> Result<(), JsValue>;

    #[wasm_bindgen(extends = Object)]
    type MediaRequestMsg;
    #[wasm_bindgen(method, getter, catch)]
    fn media(this: &MediaRequestMsg) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(method, getter, catch)]
    fn start(this: &MediaRequestMsg) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(method, getter, catch)]
    fn end(this: &MediaRequestMsg) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(method, getter, catch)]
    fn suffix(this: &MediaRequestMsg) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(method, getter, catch)]
    fn whole(this: &MediaRequestMsg) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(method, getter, catch)]
    fn invalid(this: &MediaRequestMsg) -> Result<JsValue, JsValue>;

    #[wasm_bindgen(extends = Object)]
    type MediaReplyMsg;
    #[wasm_bindgen(method, setter = size)]
    fn set_size(this: &MediaReplyMsg, size: f64);
    #[wasm_bindgen(method, setter = start)]
    fn set_start(this: &MediaReplyMsg, start: f64);
    #[wasm_bindgen(method, setter = mime)]
    fn set_mime(this: &MediaReplyMsg, mime: &str);
    #[wasm_bindgen(method, setter = bytes)]
    fn set_bytes(this: &MediaReplyMsg, bytes: &ArrayBuffer);
    #[wasm_bindgen(method, setter = error)]
    fn set_error(this: &MediaReplyMsg, status: u16);
}

fn navigator() -> BrowserNavigator {
    web_sys::window()
        .expect("a window")
        .navigator()
        .unchecked_into()
}

/// Result of attempting to acquire the exclusive tab lock for the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockStatus {
    /// Exclusive lock acquired for the lifetime of this page.
    Acquired,
    /// Another tab or window already holds the lock.
    HeldElsewhere,
    /// Web Locks API is unavailable (e.g. insecure non-HTTPS context or unsupported browser).
    Unavailable { insecure_context: bool },
}

/// Whether this page is running in a secure context (HTTPS or localhost).
fn is_secure_context() -> bool {
    web_sys::window().is_some_and(|window| window.is_secure_context())
}

/// Grace period to wait for a freshly closing or reloading tab to release its Web Lock before
/// showing `Open in another tab`, avoiding brief IPC-teardown flashes on fast reloads.
const LOCK_RELOAD_GRACE_MS: i32 = 250;

/// Handler callback for media range requests forwarded from `media-worker.js`.
type MediaHandler = Rc<dyn Fn(MediaRequest)>;
/// Tracked service-worker media reply port and its shared abort flag.
type MediaPortEntry = (crate::util::CancelSignal, MessagePort);
/// Callback notified when browser PWA installability changes.
type InstallAvailableCallback = Rc<dyn Fn(bool)>;
/// Callback notified with a PWA `window.launchQueue` target URL.
type LaunchConsumerCallback = Rc<dyn Fn(String)>;

thread_local! {
    /// Whether `pagehide` has fired for this page (unconditionally set so neither late lock grants
    /// nor vault writes can proceed once the page begins unloading or entering bfcache).
    static LOCK_RELEASED: Cell<bool> = const { Cell::new(false) };
    /// Whether this page currently holds the exclusive vault Web Lock.
    static LOCK_HELD: Cell<bool> = const { Cell::new(false) };
    /// Monotonic lock generation bumped synchronously inside `pagehide` teardown BEFORE releasing
    /// the Web Lock so any in-flight IDB transaction that outlived `pagehide` fails closed.
    static LOCK_GENERATION: Cell<u64> = const { Cell::new(1) };
    /// Synchronous teardown callback invoked directly inside the `pagehide` handler BEFORE
    /// releasing the Web Lock.
    static ON_PAGEHIDE: RefCell<Option<Rc<dyn Fn()>>> = const { RefCell::new(None) };
    /// Resolver for the currently held Web Lock promise, invoked synchronously on `pagehide` so
    /// shared-process tabs and bfcache entries release `"e2ee-chat"` immediately.
    static LOCK_RESOLVER: RefCell<Option<Function>> = const { RefCell::new(None) };
    /// Active abortable lock-wait request (reload grace window or `Elsewhere` wait), cancelled on
    /// `pagehide` so unloading/reloading tabs never linger in the browser's Web Lock queue.
    static LOCK_WAIT_ABORT: RefCell<Option<(Rc<Cell<bool>>, AbortController)>> =
        const { RefCell::new(None) };
    /// Optional wakeup callback for a paused background `Elsewhere` waiter so `pagehide` unblocks
    /// it immediately and lets it clean up its event listeners.
    static LOCK_INACTIVE_WAKE: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    static LOCK_LIFECYCLE_INSTALLED: Cell<bool> = const { Cell::new(false) };
    /// Replaceable media-request handler invoked by the one-time service-worker message listener.
    static MEDIA_HANDLER: RefCell<Option<MediaHandler>> = const { RefCell::new(None) };
    static MEDIA_LISTENER_INSTALLED: Cell<bool> = const { Cell::new(false) };
    /// Every currently open service-worker media reply `MessagePort` and its abort flag, keyed by
    /// monotonic request ID; automatically removed in [`MediaRequest::drop`] and synchronously
    /// drained/closed on `pagehide`.
    static ACTIVE_MEDIA_PORTS: RefCell<HashMap<u64, MediaPortEntry>> =
        RefCell::new(HashMap::new());
    static NEXT_MEDIA_PORT_ID: Cell<u64> = const { Cell::new(0) };
    /// Active IndexedDB write transaction abort hooks invoked synchronously during teardown
    /// BEFORE the Web Lock is released so in-flight writes abort cleanly while still abortable.
    static ACTIVE_WRITE_TXS: RefCell<HashMap<u64, Box<dyn FnOnce()>>> =
        RefCell::new(HashMap::new());
    static NEXT_WRITE_TX_ID: Cell<u64> = const { Cell::new(0) };
    /// Captured Chrome `BeforeInstallPromptEvent`, held until the user opts in via Settings or the
    /// app is installed.
    static DEFERRED_INSTALL_PROMPT: RefCell<Option<JsValue>> = const { RefCell::new(None) };
    static INSTALL_AVAILABLE_CB: RefCell<Option<InstallAvailableCallback>> =
        const { RefCell::new(None) };
    static PWA_LISTENERS_INSTALLED: Cell<bool> = const { Cell::new(false) };
    /// Consumer callback for PWA `window.launchQueue` target URLs.
    static LAUNCH_CONSUMER_CB: RefCell<Option<LaunchConsumerCallback>> =
        const { RefCell::new(None) };
    static LAUNCH_CONSUMER_INSTALLED: Cell<bool> = const { Cell::new(false) };
    /// Once-per-page guard ensuring [`teardown_and_release_lock`] runs at most once even when
    /// manual Lock triggers `location.reload()` followed by browser `pagehide` (`Round 8f L7`).
    static TEARDOWN_COMPLETED: Cell<bool> = const { Cell::new(false) };
    /// Remember if `window.showOpenFilePicker` failed with a non-abort error (e.g. blocked by
    /// browser privacy shields) so subsequent attachment taps fall back immediately to `<input>`.
    static OPEN_FILE_PICKER_DISABLED: Cell<bool> = const { Cell::new(false) };
}

/// Whether `pagehide` has fired for this page (releasing or forfeiting its exclusive vault lock).
pub fn lock_released() -> bool {
    LOCK_RELEASED.with(Cell::get)
}

/// Monotonic vault lock generation; incremented synchronously on `pagehide` BEFORE releasing the
/// Web Lock so in-flight IndexedDB reads/writes fail closed even across lock re-acquisition races.
pub fn lock_generation() -> u64 {
    LOCK_GENERATION.with(Cell::get)
}

/// Increment and return the monotonic lock generation synchronously.
pub fn bump_lock_generation() -> u64 {
    LOCK_GENERATION.with(|gen_cell| {
        let next = gen_cell.get().wrapping_add(1).max(1);
        gen_cell.set(next);
        next
    })
}

fn post_aborted(port: &MessagePort) {
    let msg = Object::new();
    let _ = Reflect::set(&msg, &JsValue::from_str("aborted"), &JsValue::TRUE);
    let _ = port.post_message(&msg);
}

/// Synchronously abort, detach, and close every active service-worker media `MessagePort`.
pub fn close_all_media_ports() {
    MEDIA_HANDLER.with(|handler| *handler.borrow_mut() = None);
    let ports: Vec<_> = ACTIVE_MEDIA_PORTS.with(|map| map.borrow_mut().drain().collect());
    for (_, (aborted, port)) in ports {
        aborted.cancel();
        post_aborted(&port);
        port.set_onmessage(None);
        port.close();
    }
}

/// RAII registration for an in-flight IndexedDB write transaction so [`teardown_and_release_lock`]
/// can attempt synchronous `abort()` before releasing the exclusive Web Lock.
pub(crate) struct ActiveWriteTxGuard {
    id: u64,
}

impl Drop for ActiveWriteTxGuard {
    fn drop(&mut self) {
        ACTIVE_WRITE_TXS.with(|map| {
            map.borrow_mut().remove(&self.id);
        });
    }
}

/// Register a synchronous abort callback for an active IndexedDB write transaction.
///
/// If lock ownership has already been revoked, invokes `abort` immediately and returns an inert
/// guard.
pub(crate) fn register_active_write_tx(abort: impl FnOnce() + 'static) -> ActiveWriteTxGuard {
    if !owns_lock() || lock_released() {
        abort();
        return ActiveWriteTxGuard { id: 0 };
    }
    let id = NEXT_WRITE_TX_ID.with(|cell| {
        let next = cell.get().wrapping_add(1).max(1);
        cell.set(next);
        next
    });
    ACTIVE_WRITE_TXS.with(|map| {
        map.borrow_mut().insert(id, Box::new(abort));
    });
    ActiveWriteTxGuard { id }
}

/// Synchronously invoke all registered active write-transaction abort hooks.
pub(crate) fn abort_active_write_txs() {
    let callbacks: Vec<_> =
        ACTIVE_WRITE_TXS.with(|map| map.borrow_mut().drain().map(|(_, cb)| cb).collect());
    for cb in callbacks {
        cb();
    }
}

/// Synchronously revoke lock ownership, bump the monotonic lock generation, abort in-flight
/// IndexedDB write transactions, close all media ports, invoke the registered `pagehide` teardown
/// callback (e.g. `Engine::teardown_on_pagehide`), and release the exclusive Web Lock. Shared by
/// both the browser `pagehide` listener and manual vault Lock so `lock_released()` is `true`
/// BEFORE `teardown_on_pagehide()` scrubs `Ui` signals. Strictly once-per-page idempotent
/// (`Round 8f L7`).
pub fn teardown_and_release_lock() {
    if TEARDOWN_COMPLETED.with(|done| done.replace(true)) {
        return;
    }
    // 1. Revoke lock ownership and bump monotonic generation FIRST so no in-flight IDB
    //    operation, reactive history Effect, or async continuation can act after this point.
    LOCK_RELEASED.with(|released| released.set(true));
    LOCK_HELD.with(|held| held.set(false));
    bump_lock_generation();
    // 1b. Synchronously abort any in-flight IndexedDB write transactions while still abortable.
    abort_active_write_txs();
    // 2. Close all active service-worker media ports synchronously.
    close_all_media_ports();
    // 3. Run synchronous Engine teardown (cancel KDF, close WS, revoke blob URLs,
    //    terminate preview workers, scrub DOM/Ui/title, drop Inner) BEFORE releasing Lock.
    let teardown = ON_PAGEHIDE.with(|cb| cb.borrow().clone());
    if let Some(teardown) = teardown {
        teardown();
    }
    // 4. Abort queued lock waits and release the exclusive Web Lock LAST.
    if let Some((cancelled, controller)) = LOCK_WAIT_ABORT.with(|slot| slot.borrow_mut().take()) {
        cancelled.set(true);
        controller.abort();
    }
    if let Some(wake) = LOCK_INACTIVE_WAKE.with(|slot| slot.borrow_mut().take()) {
        wake();
    }
    if let Some(resolve) = LOCK_RESOLVER.with(|slot| slot.borrow_mut().take()) {
        let _ = resolve.call0(&JsValue::UNDEFINED);
    }
}

/// Register a synchronous teardown callback invoked directly inside the browser `pagehide` event
/// handler BEFORE releasing the exclusive Web Lock. Also installs the `pagehide`/`pageshow`
/// listeners immediately on `wasm32`.
pub fn on_pagehide(callback: impl Fn() + 'static) {
    ON_PAGEHIDE.with(|slot| {
        *slot.borrow_mut() = Some(Rc::new(callback));
    });
    #[cfg(target_arch = "wasm32")]
    install_lock_lifecycle();
}

/// Whether this page currently owns the exclusive vault lock and may open IndexedDB write
/// transactions.
pub fn owns_lock() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        LOCK_HELD.with(Cell::get) && !LOCK_RELEASED.with(Cell::get)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        !LOCK_RELEASED.with(Cell::get)
    }
}

#[cfg(all(test, target_arch = "wasm32"))]
pub(crate) fn set_lock_released_for_test(released: bool) -> bool {
    LOCK_RELEASED.with(|slot| slot.replace(released))
}

#[cfg(all(test, target_arch = "wasm32"))]
pub(crate) fn bump_lock_generation_for_test() -> u64 {
    bump_lock_generation()
}

#[cfg(all(test, not(target_arch = "wasm32")))]
#[allow(dead_code)]
pub(crate) fn active_media_port_count() -> usize {
    ACTIVE_MEDIA_PORTS.with(|map| map.borrow().len())
}

/// Whether this tab is currently visible and focused (eligible to automatically claim the vault
/// lock when another tab releases it, without stealing it from a foreground tab on refresh).
fn is_tab_active() -> bool {
    web_sys::window()
        .and_then(|window| window.document())
        .is_some_and(|doc| !doc.hidden() && doc.has_focus().unwrap_or(false))
}

/// Install one-time `pagehide` / `pageshow` listeners so:
/// - `pagehide` unconditionally marks the page closed, aborts any queued wait, and releases any
///   held Web Lock promise immediately, preventing leaked locks across shared renderer/WebContent
///   processes or bfcache entries.
/// - `pageshow` with `event.persisted() == true` reloads a bfcache-restored page so it never
///   resumes unlocked vault state without re-acquiring the exclusive lock.
fn install_lock_lifecycle() {
    let already_installed = LOCK_LIFECYCLE_INSTALLED.with(|installed| installed.replace(true));
    if already_installed {
        return;
    }
    let Some(window) = web_sys::window() else {
        return;
    };
    EventListener::new(&window, "pagehide", move |_event| {
        teardown_and_release_lock();
    })
    .forget();

    EventListener::new(&window, "pageshow", move |event| {
        if let Some(event) = event.dyn_ref::<PageTransitionEvent>()
            && event.persisted()
            && let Some(window) = web_sys::window()
        {
            let _ = window.location().reload();
        }
    })
    .forget();
}

/// Return a held Web Lock promise whose `resolve` callback is stored for `pagehide` release.
/// Returns `None` if `pagehide` already fired (caller must immediately release the lock).
fn hold_acquired_lock() -> Option<Promise> {
    if lock_released() {
        return None;
    }
    let mut stored = None;
    let promise = Promise::new(&mut |resolve, _| {
        stored = Some(resolve);
    });
    LOCK_HELD.with(|held| held.set(true));
    if let Some(previous) = LOCK_RESOLVER.with(|slot| {
        slot.borrow_mut()
            .replace(stored.expect("promise executor runs synchronously"))
    }) {
        let _ = previous.call0(&JsValue::UNDEFINED);
    }
    Some(promise)
}

fn clear_lock_wait_abort(cancelled: &Rc<Cell<bool>>) {
    LOCK_WAIT_ABORT.with(|slot| {
        let mut slot = slot.borrow_mut();
        if slot
            .as_ref()
            .is_some_and(|(current, _)| Rc::ptr_eq(current, cancelled))
        {
            *slot = None;
        }
    });
}

async fn request_lock_if_available(
    locks: &WebLockManager,
    name: &str,
    unavailable: LockStatus,
) -> LockStatus {
    if lock_released() {
        return LockStatus::HeldElsewhere;
    }
    let (taken, told) = oneshot::channel();
    let taken = Rc::new(RefCell::new(Some(taken)));
    let tell = {
        let taken = taken.clone();
        move |status: LockStatus| {
            if let Some(taken) = taken.borrow_mut().take() {
                let _ = taken.send(status);
            }
        }
    };
    let granted = {
        let tell = tell.clone();
        Closure::<dyn FnMut(JsValue) -> Promise>::new(move |lock: JsValue| {
            let held = !lock.is_null() && !lock.is_undefined();
            if held && let Some(promise) = hold_acquired_lock() {
                tell(LockStatus::Acquired);
                promise
            } else {
                tell(LockStatus::HeldElsewhere);
                Promise::resolve(&JsValue::UNDEFINED)
            }
        })
    };
    let options: LockOptions = Object::new().unchecked_into();
    options.set_if_available(true);
    match locks.request(name, &options, granted.as_ref()) {
        Ok(requested) => {
            spawn_local(async move {
                let _ = JsFuture::from(requested).await;
                drop(granted);
                tell(unavailable);
            });
        }
        Err(_) => tell(unavailable),
    }
    told.await.unwrap_or(unavailable)
}

struct EventListenerGuard {
    _window_listener: EventListener,
    _doc_listener: Option<EventListener>,
    clear_inactive_wake: bool,
}

impl EventListenerGuard {
    fn attach(
        window: &web_sys::Window,
        window_event: &'static str,
        clear_inactive_wake: bool,
        callback: impl Fn() + Clone + 'static,
    ) -> Self {
        let on_window = {
            let callback = callback.clone();
            EventListener::new(window, window_event, move |_| callback())
        };
        let on_vis = window
            .document()
            .map(|doc| EventListener::new(&doc, "visibilitychange", move |_| callback()));
        Self {
            _window_listener: on_window,
            _doc_listener: on_vis,
            clear_inactive_wake,
        }
    }
}

impl Drop for EventListenerGuard {
    fn drop(&mut self) {
        if self.clear_inactive_wake {
            LOCK_INACTIVE_WAKE.with(|slot| {
                *slot.borrow_mut() = None;
            });
        }
    }
}

struct TimeoutGuard(Rc<RefCell<Option<Timeout>>>);

impl Drop for TimeoutGuard {
    fn drop(&mut self) {
        self.0.borrow_mut().take();
    }
}

enum SignalWaitResult {
    Status(LockStatus),
    AbortedInactive,
    /// Genuine Web Locks / AbortController API error distinct from lock contention (`Round 8f M11`).
    ApiError,
}

async fn request_lock_with_signal(
    locks: &WebLockManager,
    name: &str,
    timeout_ms: Option<i32>,
    abort_when_inactive: bool,
) -> SignalWaitResult {
    if lock_released() {
        return SignalWaitResult::Status(LockStatus::HeldElsewhere);
    }
    if abort_when_inactive && !is_tab_active() {
        return SignalWaitResult::AbortedInactive;
    }
    let Ok(controller) = AbortController::new() else {
        return SignalWaitResult::ApiError;
    };
    let (taken, told) = oneshot::channel();
    let taken = Rc::new(RefCell::new(Some(taken)));
    let tell = {
        let taken = taken.clone();
        move |result: SignalWaitResult| {
            if let Some(taken) = taken.borrow_mut().take() {
                let _ = taken.send(result);
            }
        }
    };
    let cancelled = Rc::new(Cell::new(false));
    let aborted_inactive = Rc::new(Cell::new(false));
    let timeout_slot = Rc::new(RefCell::new(None::<Timeout>));
    let clear_timer = {
        let timeout_slot = timeout_slot.clone();
        move || {
            timeout_slot.borrow_mut().take();
        }
    };
    LOCK_WAIT_ABORT.with(|slot| {
        if let Some((prev_cancelled, prev_controller)) = slot
            .borrow_mut()
            .replace((cancelled.clone(), controller.clone()))
        {
            prev_cancelled.set(true);
            prev_controller.abort();
        }
    });
    let settled = Rc::new(Cell::new(false));
    let _cancel_on_drop = scopeguard::guard(
        (settled.clone(), cancelled.clone(), controller.clone()),
        |(settled, cancelled, controller)| {
            if !settled.get() {
                cancelled.set(true);
                clear_lock_wait_abort(&cancelled);
                controller.abort();
            }
        },
    );
    let mut _inactive_listeners: Option<EventListenerGuard> = None;
    if abort_when_inactive && let Some(window) = web_sys::window() {
        let cancelled = cancelled.clone();
        let aborted_inactive = aborted_inactive.clone();
        let controller = controller.clone();
        let tell = tell.clone();
        _inactive_listeners = Some(EventListenerGuard::attach(
            &window,
            "blur",
            false,
            move || {
                if !is_tab_active() {
                    aborted_inactive.set(true);
                    cancelled.set(true);
                    clear_lock_wait_abort(&cancelled);
                    controller.abort();
                    tell(SignalWaitResult::AbortedInactive);
                }
            },
        ));
    }
    let mut _timeout_guard: Option<TimeoutGuard> = None;
    if let Some(ms) = timeout_ms {
        let cancelled = cancelled.clone();
        let controller = controller.clone();
        let tell = tell.clone();
        *timeout_slot.borrow_mut() = Some(Timeout::new(ms, move || {
            cancelled.set(true);
            clear_lock_wait_abort(&cancelled);
            controller.abort();
            tell(SignalWaitResult::Status(LockStatus::HeldElsewhere));
        }));
        _timeout_guard = Some(TimeoutGuard(timeout_slot));
    }
    let granted = {
        let tell = tell.clone();
        let cancelled = cancelled.clone();
        let aborted_inactive = aborted_inactive.clone();
        let clear_timer = clear_timer.clone();
        Closure::<dyn FnMut(JsValue) -> Promise>::new(move |lock: JsValue| {
            clear_timer();
            clear_lock_wait_abort(&cancelled);
            let held = !lock.is_null() && !lock.is_undefined();
            let inactive = abort_when_inactive && !is_tab_active();
            if held
                && !cancelled.get()
                && !inactive
                && let Some(promise) = hold_acquired_lock()
            {
                tell(SignalWaitResult::Status(LockStatus::Acquired));
                promise
            } else {
                if inactive || aborted_inactive.get() {
                    tell(SignalWaitResult::AbortedInactive);
                } else {
                    tell(SignalWaitResult::Status(LockStatus::HeldElsewhere));
                }
                Promise::resolve(&JsValue::UNDEFINED)
            }
        })
    };
    let options: LockOptions = Object::new().unchecked_into();
    options.set_signal(&controller.signal());
    match locks.request(name, &options, granted.as_ref()) {
        Ok(requested) => {
            let cancelled = cancelled.clone();
            let aborted_inactive = aborted_inactive.clone();
            let clear_timer = clear_timer.clone();
            spawn_local(async move {
                let _ = JsFuture::from(requested).await;
                drop(granted);
                clear_timer();
                clear_lock_wait_abort(&cancelled);
                if aborted_inactive.get() {
                    tell(SignalWaitResult::AbortedInactive);
                } else if cancelled.get() || lock_released() {
                    tell(SignalWaitResult::Status(LockStatus::HeldElsewhere));
                } else {
                    tell(SignalWaitResult::ApiError);
                }
            });
        }
        Err(_) => {
            clear_timer();
            clear_lock_wait_abort(&cancelled);
            tell(SignalWaitResult::ApiError);
        }
    }
    let outcome = told.await.unwrap_or(SignalWaitResult::ApiError);
    settled.set(true);
    drop(_timeout_guard);
    drop(_inactive_listeners);
    outcome
}

/// Suspend until this tab is both visible and focused (or `pagehide` closes it), cleaning up all
/// temporary event listeners even if this future is dropped before completing.
async fn wait_until_tab_active() {
    if is_tab_active() || lock_released() {
        return;
    }
    let Some(window) = web_sys::window() else {
        return;
    };
    let (tx, rx) = oneshot::channel::<()>();
    let tx = Rc::new(RefCell::new(Some(tx)));
    let wake = {
        let tx = tx.clone();
        move || {
            if let Some(tx) = tx.borrow_mut().take() {
                let _ = tx.send(());
            }
        }
    };
    LOCK_INACTIVE_WAKE.with(|slot| {
        let wake = wake.clone();
        *slot.borrow_mut() = Some(Box::new(wake));
    });
    let _listeners = {
        let wake = wake.clone();
        EventListenerGuard::attach(&window, "focus", true, move || {
            if is_tab_active() || lock_released() {
                wake();
            }
        })
    };
    if is_tab_active() || lock_released() {
        wake();
    }
    let _ = rx.await;
}

/// Take the lock `name` for as long as the page lives, failing closed if another tab holds it
/// or if the Web Locks API is unavailable or fails (preventing concurrent vault corruption).
///
/// Installs `pagehide` release and bfcache-restore reload handlers, and waits briefly if the lock
/// is busy so fast same-tab reloads or just-closed tabs do not flash `Open in another tab`.
pub async fn take_lock(name: &str) -> LockStatus {
    let insecure_context = !is_secure_context();
    let unavailable = LockStatus::Unavailable { insecure_context };
    let Ok(Some(locks)) = navigator().optional_locks() else {
        return unavailable;
    };
    install_lock_lifecycle();
    if lock_released() {
        return LockStatus::HeldElsewhere;
    }
    match request_lock_if_available(&locks, name, unavailable).await {
        LockStatus::HeldElsewhere if !lock_released() => {
            if !is_tab_active() {
                return LockStatus::HeldElsewhere;
            }
            match request_lock_with_signal(&locks, name, Some(LOCK_RELOAD_GRACE_MS), true).await {
                SignalWaitResult::Status(status) => status,
                SignalWaitResult::AbortedInactive => LockStatus::HeldElsewhere,
                SignalWaitResult::ApiError => unavailable,
            }
        }
        status => status,
    }
}

/// Wait until the exclusive lock `name` becomes available while this tab is visible and focused
/// (e.g. while displaying `Open in another tab`), pausing whenever the tab moves to the background
/// or loses focus so refreshing or locking a foreground tab never hands the vault to an idle
/// background waiter.
///
/// Distinguishes genuine contention from Web Locks API failures (`Round 8f M11`): retries
/// transiently with bounded focus-aware backoff, then surfaces `LockStatus::Unavailable` instead
/// of stranding the tab in `Elsewhere` with no active waiter.
pub async fn wait_for_lock_when_active(name: &str) -> LockStatus {
    const MAX_LOCK_API_RETRIES: u8 = 3;
    const LOCK_API_RETRY_DELAY_MS: i32 = 500;
    let insecure_context = !is_secure_context();
    let unavailable = LockStatus::Unavailable { insecure_context };
    let Ok(Some(locks)) = navigator().optional_locks() else {
        return unavailable;
    };
    install_lock_lifecycle();
    let mut api_errors: u8 = 0;
    loop {
        if lock_released() {
            return LockStatus::HeldElsewhere;
        }
        if !is_tab_active() {
            wait_until_tab_active().await;
            continue;
        }
        match request_lock_with_signal(&locks, name, None, true).await {
            SignalWaitResult::AbortedInactive => {
                api_errors = 0;
                continue;
            }
            SignalWaitResult::ApiError => {
                api_errors = api_errors.saturating_add(1);
                if api_errors > MAX_LOCK_API_RETRIES {
                    return unavailable;
                }
                crate::util::sleep(LOCK_API_RETRY_DELAY_MS).await;
                continue;
            }
            SignalWaitResult::Status(status) => return status,
        }
    }
}

/// Copy `text` to the clipboard; `false` if the browser refused.
pub async fn copy(text: &str) -> bool {
    let Ok(Some(clipboard)) = navigator().optional_clipboard() else {
        return false;
    };
    JsFuture::from(clipboard.write_text(text)).await.is_ok()
}

/// Start copying PNG `bytes` to the clipboard synchronously within a user gesture, returning the
/// pending clipboard write promise if `navigator.clipboard.write` and `ClipboardItem` are present.
pub fn start_copy_png(bytes: &[u8]) -> Option<Promise> {
    let clipboard = navigator().optional_clipboard().ok().flatten()?;
    let window = web_sys::window()?;
    let clipboard_item_ctor = Reflect::get(&window, &JsValue::from_str("ClipboardItem"))
        .ok()?
        .dyn_into::<Function>()
        .ok()?;
    let write_fn = Reflect::get(&clipboard, &JsValue::from_str("write"))
        .ok()?
        .dyn_into::<Function>()
        .ok()?;

    let parts = Array::of1(&Uint8Array::from(bytes));
    let options = BlobPropertyBag::new();
    options.set_type("image/png");
    let blob = Blob::new_with_u8_array_sequence_and_options(&parts, &options).ok()?;

    let entry = Object::new();
    Reflect::set(&entry, &JsValue::from_str("image/png"), &blob).ok()?;
    let item = Reflect::construct(&clipboard_item_ctor, &Array::of1(&entry)).ok()?;
    write_fn
        .call1(&clipboard, &Array::of1(&item))
        .ok()?
        .dyn_into::<Promise>()
        .ok()
}

/// Register the service worker that streams media, `media-worker.js`, if the browser has them.
pub fn register_media_worker() {
    if let Ok(Some(container)) = navigator().optional_service_worker() {
        let promise = container.register("/media-worker.js");
        // Consume rejection explicitly so restricted contexts (private windows, blocked SWs) do
        // not surface unhandled promise rejections.
        spawn_local(async move {
            let _ = JsFuture::from(promise).await;
        });
    }
}

/// Whether the service worker controls the page, so that media streams through it; else it is
/// fetched whole before it plays.
pub fn streaming() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        navigator()
            .optional_service_worker()
            .ok()
            .flatten()
            .is_some_and(|container| container.controller().is_some())
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        true
    }
}

/// The byte range requested by the service worker for a media stream.
pub enum MediaRange {
    Whole,
    From { start: u64, end: Option<u64> },
    Suffix(u64),
    Invalid,
}

/// An HTTP error replying to a [`MediaRequest`], including total size for `416` `Content-Range`.
pub enum MediaError {
    Status(u16),
    OutOfRange { size: u64 },
}

/// The service worker's request for the bytes of a stream for a player of the page.
pub struct MediaRequest {
    id: u64,
    pub token: String,
    pub range: MediaRange,
    reply: MessagePort,
    aborted: crate::util::CancelSignal,
    replied: bool,
    _on_abort: Option<Closure<dyn FnMut(MessageEvent)>>,
}

/// What answers a [`MediaRequest`]: the stream's total size, resolved start offset, MIME type,
/// and bytes; or a [`MediaError`].
pub type MediaReply<'a> = Result<(u64, u64, &'a str, &'a [u8]), MediaError>;

impl MediaRequest {
    /// Whether the service worker signalled that the underlying fetch request was aborted.
    pub fn is_aborted(&self) -> bool {
        self.aborted.is_cancelled()
    }

    /// Cooperative cancellation signal fired immediately when the service worker aborts this
    /// range request or `pagehide` closes active media ports (`P2-16`).
    pub fn cancel_signal(&self) -> crate::util::CancelSignal {
        self.aborted.clone()
    }

    pub fn reply(mut self, reply: MediaReply<'_>) {
        if self.aborted.is_cancelled() {
            return;
        }
        let message: MediaReplyMsg = Object::new().unchecked_into();
        let transfer = Array::new();
        let mut js_view: Option<Uint8Array> = None;
        match reply {
            Ok((size, start, mime, bytes)) => {
                // Moved to the service worker rather than copied.
                let view = Uint8Array::from(bytes);
                let buffer = view.buffer();
                message.set_size(size as f64);
                message.set_start(start as f64);
                message.set_mime(mime);
                message.set_bytes(&buffer);
                transfer.push(&buffer);
                js_view = Some(view);
            }
            Err(MediaError::Status(status)) => message.set_error(status),
            Err(MediaError::OutOfRange { size }) => {
                message.set_error(416);
                message.set_size(size as f64);
            }
        }
        if self
            .reply
            .post_message_with_transferable(&message, &transfer)
            .is_ok()
        {
            self.replied = true;
        } else if let Some(view) = js_view {
            // Transfer failed: wipe the still-attached JS buffer before `Drop` notifies abort and
            // closes the port.
            let len = view.byte_length();
            if len > 0 {
                view.fill(0, 0, len);
            }
        }
    }
}

impl Drop for MediaRequest {
    fn drop(&mut self) {
        ACTIVE_MEDIA_PORTS.with(|map| {
            map.borrow_mut().remove(&self.id);
        });
        if !self.replied && !self.aborted.is_cancelled() {
            post_aborted(&self.reply);
        }
        self.reply.set_onmessage(None);
        self.reply.close();
    }
}

/// Answer the service worker's requests for media, as they come, with `answer`.
///
/// Idempotent: registers the underlying `serviceWorker` `message` event listener once per page
/// lifetime and atomically replaces the active handler so repeated unlocks never install
/// colliding listeners.
pub fn serve_media(answer: impl Fn(MediaRequest) + 'static) {
    MEDIA_HANDLER.with(|handler| {
        *handler.borrow_mut() = Some(Rc::new(answer));
    });
    if MEDIA_LISTENER_INSTALLED.with(|installed| installed.replace(true)) {
        return;
    }
    let Ok(Some(container)) = navigator().optional_service_worker() else {
        MEDIA_LISTENER_INSTALLED.with(|installed| installed.set(false));
        return;
    };
    let listener = EventListener::new(&container, "message", move |event| {
        let Some(event) = event.dyn_ref::<MessageEvent>() else {
            return;
        };
        let data = event.data();
        if !data.is_object() || data.is_null() {
            return;
        }
        let request: MediaRequestMsg = data.unchecked_into();
        let token = request.media().ok().and_then(|v| v.as_string());
        let reply = event.ports().get(0).dyn_into::<MessagePort>().ok();
        let (Some(token), Some(reply)) = (token, reply) else {
            return;
        };
        if lock_released() {
            post_aborted(&reply);
            reply.close();
            return;
        }
        let valid_u64 = |v: f64| {
            (v.is_finite() && (0.0..=9_007_199_254_740_991.0).contains(&v) && v.fract() == 0.0)
                .then_some(v as u64)
        };
        let range = if request.invalid().ok().and_then(|v| v.as_bool()) == Some(true) {
            MediaRange::Invalid
        } else if request.whole().ok().and_then(|v| v.as_bool()) == Some(true) {
            MediaRange::Whole
        } else if let Some(suffix) = request
            .suffix()
            .ok()
            .and_then(|v| v.as_f64())
            .and_then(valid_u64)
        {
            MediaRange::Suffix(suffix)
        } else if let Some(start) = request
            .start()
            .ok()
            .and_then(|v| v.as_f64())
            .and_then(valid_u64)
        {
            let end = request
                .end()
                .ok()
                .and_then(|v| v.as_f64())
                .and_then(valid_u64);
            MediaRange::From { start, end }
        } else {
            MediaRange::Invalid
        };
        let aborted = crate::util::CancelSignal::default();
        let on_abort = {
            let aborted = aborted.clone();
            Closure::<dyn FnMut(MessageEvent)>::new(move |msg: MessageEvent| {
                let data = msg.data();
                if data.is_object()
                    && !data.is_null()
                    && Reflect::get(&data, &JsValue::from_str("aborted"))
                        .ok()
                        .and_then(|v| v.as_bool())
                        == Some(true)
                {
                    aborted.cancel();
                }
            })
        };
        reply.set_onmessage(Some(on_abort.as_ref().unchecked_ref()));
        let id = NEXT_MEDIA_PORT_ID.with(|cell| {
            let next = cell.get().wrapping_add(1).max(1);
            cell.set(next);
            next
        });
        ACTIVE_MEDIA_PORTS.with(|map| {
            map.borrow_mut()
                .insert(id, (aborted.clone(), reply.clone()));
        });
        let req = MediaRequest {
            id,
            token,
            range,
            reply,
            aborted,
            replied: false,
            _on_abort: Some(on_abort),
        };
        if let Some(handler) = MEDIA_HANDLER.with(|h| h.borrow().clone()) {
            handler(req);
        } else {
            req.reply(Err(MediaError::Status(404)));
        }
    });
    // Messages are let through once the page loads, or once asked to, which web-sys cannot.
    let _ = container.try_start_messages();
    // Listening once for as long as the page lives.
    listener.forget();
}

#[cfg(target_arch = "wasm32")]
fn swallow_promise_rejection(value: JsValue) {
    thread_local! {
        static NOOP_REJECT: Closure<dyn FnMut(JsValue)> = Closure::new(|_: JsValue| {});
    }
    if let Ok(promise) = value.dyn_into::<Promise>() {
        NOOP_REJECT.with(|noop| {
            let _ = promise.catch(noop);
        });
    }
}

/// Update the installed PWA's OS icon badge to `count`, or clear it when `count == 0`.
pub fn set_app_badge(count: u32) {
    if count == 0 {
        clear_app_badge();
    } else {
        #[cfg(target_arch = "wasm32")]
        {
            let Some(window) = web_sys::window() else {
                return;
            };
            let nav = window.navigator();
            if let Ok(func) = Reflect::get(&nav, &JsValue::from_str("setAppBadge"))
                && let Ok(func) = func.dyn_into::<Function>()
                && let Ok(result) = func.call1(&nav, &JsValue::from_f64(f64::from(count)))
            {
                swallow_promise_rejection(result);
            }
        }
    }
}

/// Clear the installed PWA's OS icon badge if the Badging API is supported.
pub fn clear_app_badge() {
    #[cfg(target_arch = "wasm32")]
    {
        let Some(window) = web_sys::window() else {
            return;
        };
        let nav = window.navigator();
        if let Ok(func) = Reflect::get(&nav, &JsValue::from_str("clearAppBadge"))
            && let Ok(func) = func.dyn_into::<Function>()
            && let Ok(result) = func.call0(&nav)
        {
            swallow_promise_rejection(result);
        }
    }
}

/// Whether this window is already running as an installed standalone PWA.
pub fn is_standalone_display_mode() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        let Some(window) = web_sys::window() else {
            return false;
        };
        if window
            .match_media("(display-mode: standalone)")
            .ok()
            .flatten()
            .is_some_and(|list| list.matches())
        {
            return true;
        }
        Reflect::get(&window.navigator(), &JsValue::from_str("standalone"))
            .ok()
            .and_then(|v| v.as_bool())
            == Some(true)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        false
    }
}

fn notify_install_available(available: bool) {
    if let Some(cb) = INSTALL_AVAILABLE_CB.with(|slot| slot.borrow().clone()) {
        cb(available);
    }
}

/// Claim any `beforeinstallprompt` event captured early by `init.js` before WASM mounted, removing
/// `init.js`'s early listeners in the same atomic handoff (`Round 7d #17`).
#[cfg(target_arch = "wasm32")]
fn take_early_install_prompt(window: &web_sys::Window) -> Option<JsValue> {
    let taker = Reflect::get(
        window.as_ref(),
        &JsValue::from_str("__e2eeTakeDeferredInstallPrompt"),
    )
    .ok()?
    .dyn_into::<Function>()
    .ok()?;
    let captured = taker.call0(window.as_ref()).ok()?;
    (!captured.is_null() && !captured.is_undefined()).then_some(captured)
}

/// Listen for Chrome's `beforeinstallprompt` and `appinstalled` lifecycle events.
///
/// Calling `preventDefault()` on `beforeinstallprompt` suppresses Chrome's automatic mobile
/// mini-infobar while preserving the desktop omnibox icon and powering the opt-in Settings button.
pub fn install_pwa_listeners(on_available: impl Fn(bool) + 'static) {
    let cb: Rc<dyn Fn(bool)> = Rc::new(on_available);
    INSTALL_AVAILABLE_CB.with(|slot| {
        *slot.borrow_mut() = Some(cb.clone());
    });

    #[cfg(target_arch = "wasm32")]
    {
        if !PWA_LISTENERS_INSTALLED.with(|installed| installed.replace(true)) {
            if let Some(window) = web_sys::window() {
                if let Some(early) = take_early_install_prompt(&window)
                    && !is_standalone_display_mode()
                {
                    DEFERRED_INSTALL_PROMPT.with(|slot| {
                        *slot.borrow_mut() = Some(early);
                    });
                }
                let on_prompt =
                    EventListener::new_cancellable(&window, "beforeinstallprompt", move |event| {
                        event.prevent_default();
                        if is_standalone_display_mode() {
                            DEFERRED_INSTALL_PROMPT.with(|slot| *slot.borrow_mut() = None);
                            notify_install_available(false);
                            return;
                        }
                        let event_val: JsValue = event.into();
                        DEFERRED_INSTALL_PROMPT.with(|slot| {
                            *slot.borrow_mut() = Some(event_val);
                        });
                        notify_install_available(true);
                    });
                let on_installed = EventListener::new(&window, "appinstalled", move |_| {
                    DEFERRED_INSTALL_PROMPT.with(|slot| {
                        *slot.borrow_mut() = None;
                    });
                    notify_install_available(false);
                });
                on_prompt.forget();
                on_installed.forget();
            } else {
                PWA_LISTENERS_INSTALLED.with(|installed| installed.set(false));
            }
        }
    }

    let already_available = !is_standalone_display_mode()
        && DEFERRED_INSTALL_PROMPT.with(|slot| slot.borrow().is_some());
    cb(already_available);
}

/// Trigger Chrome's saved PWA install prompt. Returns `Some(true)` if accepted, `Some(false)` if
/// dismissed, or `None` if no deferred prompt is available, `prompt()` rejected, or the complete
/// install interaction (`prompt()` + optional `userChoice`) timed out (`Round 8f M12` / `P2-13`).
pub async fn prompt_install() -> Option<bool> {
    #[cfg(target_arch = "wasm32")]
    {
        const INSTALL_INTERACTION_TIMEOUT_MS: i32 = 120_000;
        let parse_outcome = |val: &JsValue| -> Option<bool> {
            let outcome = Reflect::get(val, &JsValue::from_str("outcome"))
                .ok()?
                .as_string()?;
            match outcome.as_str() {
                "accepted" => Some(true),
                "dismissed" => Some(false),
                _ => None,
            }
        };
        let event = DEFERRED_INSTALL_PROMPT.with(|slot| slot.borrow_mut().take())?;
        notify_install_available(false);
        let prompt_fn = Reflect::get(&event, &JsValue::from_str("prompt"))
            .ok()?
            .dyn_into::<Function>()
            .ok()?;
        let prompt_res = prompt_fn.call0(&event).ok()?;
        let install_fut = std::pin::pin!(async {
            if let Ok(prompt_promise) = prompt_res.dyn_into::<Promise>() {
                // Round 8f M12 + P2-13: Await `prompt()` inside the shared deadline so an
                // unsettled or rejected `prompt()` never hangs `install_busy` or falls through
                // to an orphaned `userChoice`.
                let prompt_val = JsFuture::from(prompt_promise).await.ok()?;
                if let Some(direct) = parse_outcome(&prompt_val) {
                    return Some(direct);
                }
            }
            if lock_released() {
                return None;
            }
            let choice_promise = Reflect::get(&event, &JsValue::from_str("userChoice"))
                .ok()?
                .dyn_into::<Promise>()
                .ok()?;
            let choice = JsFuture::from(choice_promise).await.ok()?;
            parse_outcome(&choice)
        });
        let timeout_fut = std::pin::pin!(crate::util::sleep(INSTALL_INTERACTION_TIMEOUT_MS));
        match futures_util::future::select(install_fut, timeout_fut).await {
            futures_util::future::Either::Left((outcome, _)) => outcome,
            futures_util::future::Either::Right(((), _)) => None,
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = notify_install_available;
        None
    }
}

/// Extract a non-empty `#...` fragment from a PWA launch `target_url` only when it strictly
/// matches `page_origin` (scheme, host, and effective port).
pub fn extract_same_origin_invitation_hash(page_origin: &str, target_url: &str) -> Option<String> {
    let page = url::Url::parse(page_origin).ok()?;
    let target = url::Url::parse(target_url).ok()?;
    if !matches!(page.scheme(), "http" | "https")
        || !page.origin().is_tuple()
        || page.origin() != target.origin()
    {
        return None;
    }
    let fragment = target.fragment()?;
    if fragment.is_empty() {
        return None;
    }
    Some(format!("#{fragment}"))
}

/// Register a `window.launchQueue` consumer so `launch_handler: focus-existing` relaunches and
/// captured `#chat=` invitation links are delivered to the already-open PWA window.
pub fn set_launch_consumer(on_target_url: impl Fn(String) + 'static) {
    LAUNCH_CONSUMER_CB.with(|slot| {
        *slot.borrow_mut() = Some(Rc::new(on_target_url));
    });

    #[cfg(target_arch = "wasm32")]
    {
        if LAUNCH_CONSUMER_INSTALLED.with(|installed| installed.replace(true)) {
            return;
        }
        let Some(window) = web_sys::window() else {
            LAUNCH_CONSUMER_INSTALLED.with(|installed| installed.set(false));
            return;
        };
        let Ok(queue) = Reflect::get(&window, &JsValue::from_str("launchQueue")) else {
            LAUNCH_CONSUMER_INSTALLED.with(|installed| installed.set(false));
            return;
        };
        if !queue.is_object() || queue.is_null() {
            LAUNCH_CONSUMER_INSTALLED.with(|installed| installed.set(false));
            return;
        }
        let Ok(set_consumer) = Reflect::get(&queue, &JsValue::from_str("setConsumer"))
            .and_then(|v| v.dyn_into::<Function>())
        else {
            LAUNCH_CONSUMER_INSTALLED.with(|installed| installed.set(false));
            return;
        };
        let consumer = Closure::<dyn FnMut(JsValue)>::new(move |params: JsValue| {
            if !params.is_object() || params.is_null() {
                return;
            }
            let Some(target_url) = Reflect::get(&params, &JsValue::from_str("targetURL"))
                .ok()
                .and_then(|v| v.as_string())
                .filter(|s| !s.is_empty())
            else {
                return;
            };
            if let Some(cb) = LAUNCH_CONSUMER_CB.with(|slot| slot.borrow().clone()) {
                cb(target_url);
            }
        });
        if set_consumer.call1(&queue, consumer.as_ref()).is_ok() {
            consumer.forget();
        } else {
            LAUNCH_CONSUMER_INSTALLED.with(|installed| installed.set(false));
        }
    }
}

/// Whether the root window scroll offset should be snapped back to `(0, 0)` to eliminate mobile
/// browser / iOS Safari post-keyboard viewport drift without fighting an active `resizes-visual`
/// virtual-keyboard pan (`visual_viewport_height < inner_height - 60`).
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub fn should_reset_window_scroll(
    scroll_x: f64,
    scroll_y: f64,
    inner_height: f64,
    visual_viewport_height: Option<f64>,
) -> bool {
    if !scroll_x.is_finite() || !scroll_y.is_finite() {
        return false;
    }
    if scroll_x.abs() < 0.5 && scroll_y.abs() < 0.5 {
        return false;
    }
    if let Some(vv_h) = visual_viewport_height
        && inner_height.is_finite()
        && vv_h.is_finite()
        && inner_height > 0.0
        && vv_h < inner_height - 60.0
    {
        return false;
    }
    true
}

/// RAII handle keeping mobile viewport scroll-drift guard listeners alive until `App` unmounts.
pub struct ViewportScrollGuard {
    #[cfg(target_arch = "wasm32")]
    _listeners: Vec<EventListener>,
}

/// Guard against mobile browsers (especially iOS Safari after dismissing the virtual keyboard)
/// leaving a stale non-zero `window.scrollY` that opens an empty gap beneath `.composer`.
pub fn install_viewport_scroll_guard() -> ViewportScrollGuard {
    #[cfg(target_arch = "wasm32")]
    {
        let mut listeners = Vec::new();
        let Some(window) = web_sys::window() else {
            return ViewportScrollGuard {
                _listeners: listeners,
            };
        };
        let reset_if_needed = move || {
            let Some(win) = web_sys::window() else {
                return;
            };
            let scroll_x = win.scroll_x().unwrap_or(0.0);
            let scroll_y = win.scroll_y().unwrap_or(0.0);
            let inner_height = win
                .inner_height()
                .ok()
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            let vv_height = Reflect::get(&win, &JsValue::from_str("visualViewport"))
                .ok()
                .filter(|v| v.is_object() && !v.is_null())
                .and_then(|vv| Reflect::get(&vv, &JsValue::from_str("height")).ok())
                .and_then(|v| v.as_f64());
            if should_reset_window_scroll(scroll_x, scroll_y, inner_height, vv_height) {
                win.scroll_to_with_x_and_y(0.0, 0.0);
            }
        };
        listeners.push(EventListener::new(&window, "scroll", move |_| {
            reset_if_needed();
        }));
        listeners.push(EventListener::new(&window, "focusout", move |_| {
            reset_if_needed();
        }));
        if let Ok(vv) = Reflect::get(&window, &JsValue::from_str("visualViewport"))
            && let Ok(vv_target) = vv.dyn_into::<web_sys::EventTarget>()
        {
            listeners.push(EventListener::new(&vv_target, "resize", move |_| {
                reset_if_needed();
            }));
            listeners.push(EventListener::new(&vv_target, "scroll", move |_| {
                reset_if_needed();
            }));
        }
        ViewportScrollGuard {
            _listeners: listeners,
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        ViewportScrollGuard {}
    }
}

/// Outcome failure of an async `window.showOpenFilePicker()` invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenFilePickerError {
    /// The user dismissed the system file picker without selecting a file (`AbortError`).
    Cancelled,
    /// The browser rejected or could not complete `showOpenFilePicker`; subsequent taps fall back
    /// to `<input type="file">`.
    Unavailable,
}

/// Whether to prefer the File System Access API (`window.showOpenFilePicker`) over a hidden
/// `<input type="file">`.
///
/// Used on touch/mobile browsers (e.g. Chrome/Edge/Samsung Internet/WebView on Android 132+) so
/// tapping Attach opens Android's pure `ACTION_OPEN_DOCUMENT` file picker directly instead of an
/// unrestricted `<input type="file">` chooser that bundles camera, camcorder, and sound-recorder
/// capture intents and triggers unrelated camera/microphone permissions.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub fn should_prefer_open_file_picker(
    is_touch: bool,
    api_present: bool,
    previously_failed: bool,
) -> bool {
    is_touch && api_present && !previously_failed
}

/// Whether a JS rejection error from `showOpenFilePicker` represents user cancellation
/// (`AbortError`).
pub fn is_picker_abort_error_name(name: Option<&str>) -> bool {
    name == Some("AbortError")
}

/// Synchronously invoke `window.showOpenFilePicker({ multiple })` inside a click gesture on touch
/// devices when available, returning `None` if unavailable or if the call throws synchronously so
/// callers can fall back immediately to `<input type="file">` within the same user activation.
pub fn start_open_file_picker(is_touch: bool, multiple: bool) -> Option<Promise> {
    #[cfg(target_arch = "wasm32")]
    {
        if !is_touch || !is_secure_context() || OPEN_FILE_PICKER_DISABLED.with(Cell::get) {
            return None;
        }
        let window = web_sys::window()?;
        let picker_fn = Reflect::get(&window, &JsValue::from_str("showOpenFilePicker"))
            .ok()?
            .dyn_into::<Function>()
            .ok()?;
        if !should_prefer_open_file_picker(is_touch, true, false) {
            return None;
        }
        let options = Object::new();
        let _ = Reflect::set(
            &options,
            &JsValue::from_str("multiple"),
            &JsValue::from_bool(multiple),
        );
        match picker_fn.call1(&window, &options) {
            Ok(val) => match val.dyn_into::<Promise>() {
                Ok(promise) => Some(promise),
                Err(_) => {
                    OPEN_FILE_PICKER_DISABLED.with(|flag| flag.set(true));
                    None
                }
            },
            Err(_) => {
                OPEN_FILE_PICKER_DISABLED.with(|flag| flag.set(true));
                None
            }
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (is_touch, multiple);
        None
    }
}

/// Resolve a pending `showOpenFilePicker` promise into `web_sys::File` values via `handle.getFile()`.
pub async fn collect_open_file_picker(
    promise: Promise,
) -> Result<Vec<web_sys::File>, OpenFilePickerError> {
    let raw = match JsFuture::from(promise).await {
        Ok(val) => val,
        Err(err) => {
            let name = Reflect::get(&err, &JsValue::from_str("name"))
                .ok()
                .and_then(|v| v.as_string());
            if is_picker_abort_error_name(name.as_deref()) {
                return Err(OpenFilePickerError::Cancelled);
            }
            OPEN_FILE_PICKER_DISABLED.with(|flag| flag.set(true));
            return Err(OpenFilePickerError::Unavailable);
        }
    };
    let handles = Array::from(&raw);
    let mut files = Vec::with_capacity(handles.length() as usize);
    for i in 0..handles.length() {
        let handle = handles.get(i);
        let Ok(get_file) = Reflect::get(&handle, &JsValue::from_str("getFile"))
            .and_then(|v| v.dyn_into::<Function>())
        else {
            OPEN_FILE_PICKER_DISABLED.with(|flag| flag.set(true));
            return Err(OpenFilePickerError::Unavailable);
        };
        let Ok(file_promise) = get_file
            .call0(&handle)
            .and_then(|v| v.dyn_into::<Promise>())
        else {
            OPEN_FILE_PICKER_DISABLED.with(|flag| flag.set(true));
            return Err(OpenFilePickerError::Unavailable);
        };
        let Ok(file_val) = JsFuture::from(file_promise).await else {
            return Err(OpenFilePickerError::Unavailable);
        };
        let Ok(file) = file_val.dyn_into::<web_sys::File>() else {
            OPEN_FILE_PICKER_DISABLED.with(|flag| flag.set(true));
            return Err(OpenFilePickerError::Unavailable);
        };
        files.push(file);
    }
    Ok(files)
}

#[cfg(test)]
mod pwa_tests {
    use super::{
        extract_same_origin_invitation_hash, is_picker_abort_error_name,
        should_prefer_open_file_picker, should_reset_window_scroll,
    };

    #[test]
    fn mobile_viewport_scroll_guard_and_open_file_picker_policy() {
        // Zero / subpixel / non-finite offsets need no reset.
        assert!(!should_reset_window_scroll(0.0, 0.0, 844.0, Some(844.0)));
        assert!(!should_reset_window_scroll(0.2, 0.4, 844.0, Some(844.0)));
        assert!(!should_reset_window_scroll(
            f64::NAN,
            10.0,
            844.0,
            Some(844.0)
        ));
        assert!(!should_reset_window_scroll(
            0.0,
            f64::INFINITY,
            844.0,
            Some(844.0)
        ));

        // Active `resizes-visual` keyboard (e.g. iOS Safari): do not fight Safari's pan.
        assert!(!should_reset_window_scroll(0.0, 260.0, 844.0, Some(500.0)));

        // Post-keyboard dismiss (iOS Safari) or `resizes-content` Android drift: snap back to (0, 0).
        assert!(should_reset_window_scroll(0.0, 120.0, 844.0, Some(844.0)));
        assert!(should_reset_window_scroll(0.0, 40.0, 500.0, Some(500.0)));
        assert!(should_reset_window_scroll(12.0, 0.0, 844.0, None));

        // Prefer `showOpenFilePicker` strictly on touch devices when available and unblocked.
        assert!(should_prefer_open_file_picker(true, true, false));
        assert!(!should_prefer_open_file_picker(false, true, false));
        assert!(!should_prefer_open_file_picker(true, false, false));
        assert!(!should_prefer_open_file_picker(true, true, true));

        // Only `AbortError` counts as silent user cancellation.
        assert!(is_picker_abort_error_name(Some("AbortError")));
        assert!(!is_picker_abort_error_name(Some("SecurityError")));
        assert!(!is_picker_abort_error_name(Some("NotAllowedError")));
        assert!(!is_picker_abort_error_name(None));
    }

    #[test]
    fn extract_same_origin_invitation_hash_validates_origin_and_fragment() {
        assert_eq!(
            extract_same_origin_invitation_hash(
                "https://chat.example.com",
                "https://chat.example.com/#chat=abc&name=Alice",
            ),
            Some("#chat=abc&name=Alice".to_string())
        );
        // Default port normalization matches origin.
        assert_eq!(
            extract_same_origin_invitation_hash(
                "https://chat.example.com",
                "https://chat.example.com:443/#chat=abc",
            ),
            Some("#chat=abc".to_string())
        );
        // Localhost development port matching.
        assert_eq!(
            extract_same_origin_invitation_hash(
                "http://127.0.0.1:8788",
                "http://127.0.0.1:8788/#chat=abc",
            ),
            Some("#chat=abc".to_string())
        );
        // Plain relaunch without fragment returns None.
        assert_eq!(
            extract_same_origin_invitation_hash(
                "https://chat.example.com",
                "https://chat.example.com/",
            ),
            None
        );
        assert_eq!(
            extract_same_origin_invitation_hash(
                "https://chat.example.com",
                "https://chat.example.com/#",
            ),
            None
        );
        // Cross-origin, scheme mismatch, port mismatch, and non-HTTP schemes are rejected.
        assert_eq!(
            extract_same_origin_invitation_hash(
                "https://chat.example.com",
                "https://evil.example.com/#chat=abc",
            ),
            None
        );
        assert_eq!(
            extract_same_origin_invitation_hash(
                "https://chat.example.com",
                "http://chat.example.com/#chat=abc",
            ),
            None
        );
        assert_eq!(
            extract_same_origin_invitation_hash(
                "http://127.0.0.1:8788",
                "http://127.0.0.1:9999/#chat=abc",
            ),
            None
        );
        assert_eq!(
            extract_same_origin_invitation_hash(
                "https://chat.example.com",
                "javascript:alert(1)#chat=abc",
            ),
            None
        );
    }
}
