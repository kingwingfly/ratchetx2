use std::{
    cell::{Cell, RefCell},
    collections::{HashMap, HashSet, VecDeque},
    time::Duration,
};

use base64::{Engine as _, prelude::BASE64_STANDARD};
use js_sys::Uint8Array;
use leptos::{ev, html, prelude::*, task::spawn_local};
use pq_identity::AccountId;
use wasm_bindgen::{JsCast, closure::Closure};
use web_sys::{
    Blob, BlobPropertyBag, IntersectionObserver, IntersectionObserverEntry,
    IntersectionObserverInit, Url,
};

use crate::{
    engine::MEDIA_INLINE_MAX,
    icon::{Icon, icon},
    preview::{self, Sort},
    state::{Attachment, Body, LocalFile, RemoteFile, Streamed},
    util::{sanitize_filename, size_u64},
    workers,
};

use super::{
    common::{act, extension},
    engine, ui,
};

type FallbackListeners = (
    Closure<dyn FnMut(web_sys::Event)>,
    Closure<dyn FnMut(web_sys::Event)>,
);

type FallbackLoadTask = Box<dyn FnOnce(FallbackLoadPermit)>;

thread_local! {
    /// Monotonic generation for viewer-opening requests so leaving a chat or closing the viewer
    /// cancels any in-flight local file read or attachment stream setup before it opens the viewer.
    static PREVIEW_GEN: Cell<u64> = const { Cell::new(0) };
    /// Every live `blob:` object URL created by the app, tracked so `pagehide` can revoke all of
    /// them synchronously while normal `revoke_blob_url` calls keep the set leak-free.
    static LIVE_BLOB_URLS: RefCell<HashSet<String>> = RefCell::new(HashSet::new());
    /// Bounded fallback queue + active concurrency counter used ONLY when `IntersectionObserver`
    /// is unavailable, so large chat histories or file shelves never allocate unbounded concurrent
    /// media downloads (`P2-07`, `Round 7d #23`).
    static FALLBACK_LOAD_QUEUE: RefCell<VecDeque<FallbackLoadTask>> = const { RefCell::new(VecDeque::new()) };
    static FALLBACK_LOAD_DRAINING: Cell<bool> = const { Cell::new(false) };
    static FALLBACK_ACTIVE_LOADS: Cell<usize> = const { Cell::new(0) };
    /// Registered media elements awaiting near/far viewport geometry when `IntersectionObserver`
    /// is unavailable (`Round 7d #12`, `#23`). Driven by a single shared rAF-coalesced scan.
    static FALLBACK_WATCHER_SEQ: Cell<u64> = const { Cell::new(0) };
    static FALLBACK_WATCHERS: RefCell<HashMap<u64, FallbackMediaWatcher>> = RefCell::new(HashMap::new());
    static FALLBACK_SCAN_SCHEDULED: Cell<bool> = const { Cell::new(false) };
    static FALLBACK_LISTENERS: RefCell<Option<FallbackListeners>> = const { RefCell::new(None) };
}

/// RAII concurrency permit bounding active in-flight fallback media loads (`Round 7d #23`).
/// Dropping the permit frees a slot and triggers draining / re-scanning waiting elements.
struct FallbackLoadPermit;

impl Drop for FallbackLoadPermit {
    fn drop(&mut self) {
        FALLBACK_ACTIVE_LOADS.with(|n| n.set(n.get().saturating_sub(1)));
        let has_queued = FALLBACK_LOAD_QUEUE.with(|q| !q.borrow().is_empty());
        if has_queued && !FALLBACK_LOAD_DRAINING.with(|d| d.replace(true)) {
            set_timeout(drain_fallback_load_queue, Duration::from_millis(0));
        }
        if FALLBACK_WATCHERS.with(|w| !w.borrow().is_empty()) {
            schedule_fallback_geometry_scan();
        }
    }
}

enum FallbackWatcherMode {
    /// One-shot lazy loader used by `MediaThumb` (`when_shown`).
    OneShot(Option<Box<dyn FnOnce(FallbackLoadPermit)>>),
    /// Persistent dual-threshold loader + offscreen evictor used by `InlineMedia`.
    Retention {
        on_enter: Box<dyn Fn(Option<FallbackLoadPermit>)>,
        on_far_exit: Box<dyn Fn()>,
        in_far_zone: bool,
        queued_near: bool,
    },
}

struct FallbackMediaWatcher {
    element: web_sys::Element,
    mode: FallbackWatcherMode,
}

/// Root margin for eager lazy-loading of inline media near the viewport.
const MEDIA_LOAD_MARGIN: &str = "200px 0px";
/// Generous retention margin beyond which idle, unfocused inline media releases its blob URL and
/// cached decrypted attachment bytes to keep long-chat memory bounded (`Round 7d #12`).
const MEDIA_EVICT_MARGIN: &str = "900px 0px";
const MEDIA_EVICT_MARGIN_PX: f64 = 900.0;

/// Geometric retention zone computed when `IntersectionObserver` is unavailable (`Round 7d #12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FallbackMediaZone {
    UnlaidOut,
    Near,
    Retained,
    Far,
}

/// Classify an element's vertical span `[top, bottom]` relative to a scroll container's vertical
/// viewport `[view_top, view_bottom]` into Near (`<= 200 px`), Retained (`200..=900 px`), or Far
/// (`> 900 px`) (`Round 7d #12`, `#23`).
pub(super) fn classify_fallback_media_zone(
    top: f64,
    bottom: f64,
    width: f64,
    height: f64,
    view_top: f64,
    view_bottom: f64,
) -> FallbackMediaZone {
    if !top.is_finite()
        || !bottom.is_finite()
        || !width.is_finite()
        || !height.is_finite()
        || !view_top.is_finite()
        || !view_bottom.is_finite()
        || width <= 0.0
        || height <= 0.0
        || view_bottom <= view_top
    {
        return FallbackMediaZone::UnlaidOut;
    }
    if bottom >= view_top - OBSERVER_FALLBACK_MARGIN_PX
        && top <= view_bottom + OBSERVER_FALLBACK_MARGIN_PX
    {
        FallbackMediaZone::Near
    } else if bottom < view_top - MEDIA_EVICT_MARGIN_PX || top > view_bottom + MEDIA_EVICT_MARGIN_PX
    {
        FallbackMediaZone::Far
    } else {
        FallbackMediaZone::Retained
    }
}

/// Pure retention decision for offscreen inline media (`Round 7d #12`): evicts idle loaded media
/// far outside the viewport while strictly preserving in-flight loads, active audio/video
/// playback, focused controls, and media while the full-screen viewer is open.
pub(super) fn should_evict_offscreen_media(
    is_loaded: bool,
    is_loading: bool,
    is_playing: bool,
    is_focused_within: bool,
    viewer_open: bool,
) -> bool {
    is_loaded && !is_loading && !is_playing && !is_focused_within && !viewer_open
}

/// Maximum number of near-viewport media items queued simultaneously when `IntersectionObserver`
/// is unavailable (`P2-07`).
const MAX_OBSERVER_FALLBACK_QUEUE: usize = 8;
/// Vertical margin around the viewport considered near-visible for observer fallback loads.
const OBSERVER_FALLBACK_MARGIN_PX: f64 = 200.0;

/// Pure viewport check gating eager media loads when `IntersectionObserver` construction fails
/// (`P2-07`). Offscreen or unlaid-out elements remain clickable placeholders instead of bursting
/// concurrent attachment downloads across an entire history.
#[cfg(test)]
pub(super) fn should_eager_load_without_observer(
    top: f64,
    bottom: f64,
    width: f64,
    height: f64,
    viewport_height: f64,
) -> bool {
    matches!(
        classify_fallback_media_zone(top, bottom, width, height, 0.0, viewport_height),
        FallbackMediaZone::Near
    )
}

fn fallback_has_budget() -> bool {
    let active = FALLBACK_ACTIVE_LOADS.with(Cell::get);
    let queued = FALLBACK_LOAD_QUEUE.with(|q| q.borrow().len());
    active.saturating_add(queued) < MAX_OBSERVER_FALLBACK_QUEUE
}

fn drain_fallback_load_queue() {
    let active = FALLBACK_ACTIVE_LOADS.with(Cell::get);
    if active >= MAX_OBSERVER_FALLBACK_QUEUE {
        FALLBACK_LOAD_DRAINING.with(|d| d.set(false));
        return;
    }
    let next = FALLBACK_LOAD_QUEUE.with(|q| q.borrow_mut().pop_front());
    let Some(work) = next else {
        FALLBACK_LOAD_DRAINING.with(|d| d.set(false));
        return;
    };
    FALLBACK_ACTIVE_LOADS.with(|n| n.set(n.get().saturating_add(1)));
    work(FallbackLoadPermit);
    let can_continue = FALLBACK_LOAD_QUEUE.with(|q| !q.borrow().is_empty())
        && FALLBACK_ACTIVE_LOADS.with(Cell::get) < MAX_OBSERVER_FALLBACK_QUEUE;
    if can_continue {
        set_timeout(drain_fallback_load_queue, Duration::from_millis(80));
    } else {
        FALLBACK_LOAD_DRAINING.with(|d| d.set(false));
    }
}

fn enqueue_bounded_fallback_load(work: Box<dyn FnOnce(FallbackLoadPermit)>) -> bool {
    if !fallback_has_budget() {
        return false;
    }
    let should_start = FALLBACK_LOAD_QUEUE.with(|q| {
        q.borrow_mut().push_back(work);
        FALLBACK_LOAD_DRAINING.with(|d| !d.replace(true))
    });
    if should_start {
        set_timeout(drain_fallback_load_queue, Duration::from_millis(0));
    }
    true
}

fn fallback_viewport_bounds(element: &web_sys::Element) -> (f64, f64) {
    if let Ok(Some(scroller)) = element.closest(".messages") {
        let frame = scroller.get_bounding_client_rect();
        let top = frame.top() + f64::from(scroller.client_top());
        let bottom = top + f64::from(scroller.client_height());
        if bottom > top {
            return (top, bottom);
        }
    }
    let viewport_h = web_sys::window()
        .and_then(|w| w.inner_height().ok())
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    (0.0, viewport_h)
}

fn detach_fallback_listeners_if_empty() {
    if FALLBACK_WATCHERS.with(|w| !w.borrow().is_empty()) {
        return;
    }
    let listeners = FALLBACK_LISTENERS.with(|slot| slot.borrow_mut().take());
    if let (Some((scroll_cb, resize_cb)), Some(win)) = (listeners, web_sys::window()) {
        let _ = win.remove_event_listener_with_callback_and_bool(
            "scroll",
            scroll_cb.as_ref().unchecked_ref(),
            true,
        );
        let _ =
            win.remove_event_listener_with_callback("resize", resize_cb.as_ref().unchecked_ref());
    }
}

fn ensure_fallback_listeners() {
    let already_installed = FALLBACK_LISTENERS.with(|slot| slot.borrow().is_some());
    if already_installed {
        return;
    }
    let Some(win) = web_sys::window() else {
        return;
    };
    let scroll_cb = Closure::<dyn FnMut(web_sys::Event)>::new(move |_| {
        schedule_fallback_geometry_scan();
    });
    let resize_cb = Closure::<dyn FnMut(web_sys::Event)>::new(move |_| {
        schedule_fallback_geometry_scan();
    });
    let _ = win.add_event_listener_with_callback_and_bool(
        "scroll",
        scroll_cb.as_ref().unchecked_ref(),
        true,
    );
    let _ = win.add_event_listener_with_callback("resize", resize_cb.as_ref().unchecked_ref());
    FALLBACK_LISTENERS.with(|slot| *slot.borrow_mut() = Some((scroll_cb, resize_cb)));
}

fn run_fallback_geometry_scan() {
    FALLBACK_SCAN_SCHEDULED.with(|flag| flag.set(false));
    let mut one_shot_ready = Vec::new();
    let mut retention_near = Vec::new();
    let mut retention_far = Vec::new();
    let mut disconnected_ids = Vec::new();
    FALLBACK_WATCHERS.with(|watchers| {
        for (&id, entry) in watchers.borrow_mut().iter_mut() {
            if !entry.element.is_connected() {
                disconnected_ids.push(id);
                continue;
            }
            let rect = entry.element.get_bounding_client_rect();
            let (view_top, view_bottom) = fallback_viewport_bounds(&entry.element);
            let zone = classify_fallback_media_zone(
                rect.top(),
                rect.bottom(),
                rect.width(),
                rect.height(),
                view_top,
                view_bottom,
            );
            match &mut entry.mode {
                FallbackWatcherMode::OneShot(_) => {
                    if zone == FallbackMediaZone::Near {
                        one_shot_ready.push(id);
                    }
                }
                FallbackWatcherMode::Retention {
                    in_far_zone,
                    queued_near,
                    ..
                } => match zone {
                    FallbackMediaZone::Near => {
                        *in_far_zone = false;
                        if !*queued_near {
                            retention_near.push(id);
                        }
                    }
                    FallbackMediaZone::Retained => {
                        *in_far_zone = false;
                        *queued_near = false;
                    }
                    FallbackMediaZone::Far => {
                        *queued_near = false;
                        if !*in_far_zone {
                            *in_far_zone = true;
                            retention_far.push(id);
                        }
                    }
                    FallbackMediaZone::UnlaidOut => {}
                },
            }
        }
    });
    FALLBACK_WATCHERS.with(|watchers| {
        let mut map = watchers.borrow_mut();
        for id in disconnected_ids {
            map.remove(&id);
        }
    });
    // Evict far-offscreen retention items immediately (no download slot needed).
    for id in retention_far {
        FALLBACK_WATCHERS.with(|watchers| {
            if let Some(entry) = watchers.borrow().get(&id)
                && let FallbackWatcherMode::Retention { on_far_exit, .. } = &entry.mode
            {
                on_far_exit();
            }
        });
    }
    // Queue near-viewport persistent retention items within active+queued budget, revalidating
    // proximity right before dispatch so fast-scrolled items skip unnecessary downloads.
    for id in retention_near {
        if !fallback_has_budget() {
            break;
        }
        let marked = FALLBACK_WATCHERS.with(|watchers| {
            if let Some(entry) = watchers.borrow_mut().get_mut(&id)
                && let FallbackWatcherMode::Retention { queued_near, .. } = &mut entry.mode
            {
                *queued_near = true;
                true
            } else {
                false
            }
        });
        if marked {
            let _ = enqueue_bounded_fallback_load(Box::new(move |permit| {
                FALLBACK_WATCHERS.with(|watchers| {
                    if let Some(entry) = watchers.borrow_mut().get_mut(&id)
                        && let FallbackWatcherMode::Retention {
                            on_enter,
                            queued_near,
                            ..
                        } = &mut entry.mode
                    {
                        *queued_near = false;
                        if entry.element.is_connected() {
                            let rect = entry.element.get_bounding_client_rect();
                            let (vt, vb) = fallback_viewport_bounds(&entry.element);
                            if classify_fallback_media_zone(
                                rect.top(),
                                rect.bottom(),
                                rect.width(),
                                rect.height(),
                                vt,
                                vb,
                            ) == FallbackMediaZone::Near
                            {
                                on_enter(Some(permit));
                            }
                        }
                    }
                });
            }));
        }
    }
    // Queue one-shot MediaThumb items within budget, preserving capacity check before removal.
    for id in one_shot_ready {
        if !fallback_has_budget() {
            break;
        }
        if let Some(watcher) = FALLBACK_WATCHERS.with(|watchers| watchers.borrow_mut().remove(&id))
            && let FallbackWatcherMode::OneShot(Some(action)) = watcher.mode
        {
            let element = watcher.element;
            let _ = enqueue_bounded_fallback_load(Box::new(move |permit| {
                if element.is_connected() {
                    let rect = element.get_bounding_client_rect();
                    let (vt, vb) = fallback_viewport_bounds(&element);
                    if classify_fallback_media_zone(
                        rect.top(),
                        rect.bottom(),
                        rect.width(),
                        rect.height(),
                        vt,
                        vb,
                    ) == FallbackMediaZone::Near
                    {
                        action(permit);
                        return;
                    }
                }
                // Scrolled away before dispatch: re-register as one-shot watcher for later.
                let _ = register_fallback_one_shot(element, action);
            }));
        }
    }
    detach_fallback_listeners_if_empty();
}

fn schedule_fallback_geometry_scan() {
    if FALLBACK_SCAN_SCHEDULED.with(|flag| flag.replace(true)) {
        return;
    }
    request_animation_frame(run_fallback_geometry_scan);
}

fn register_fallback_one_shot(
    element: web_sys::Element,
    action: impl FnOnce(FallbackLoadPermit) + 'static,
) -> u64 {
    let id = FALLBACK_WATCHER_SEQ.with(|seq| {
        let next = seq.get().wrapping_add(1).max(1);
        seq.set(next);
        next
    });
    FALLBACK_WATCHERS.with(|watchers| {
        watchers.borrow_mut().insert(
            id,
            FallbackMediaWatcher {
                element,
                mode: FallbackWatcherMode::OneShot(Some(Box::new(action))),
            },
        );
    });
    ensure_fallback_listeners();
    schedule_fallback_geometry_scan();
    id
}

fn register_fallback_retention(
    element: web_sys::Element,
    on_enter: impl Fn(Option<FallbackLoadPermit>) + 'static,
    on_far_exit: impl Fn() + 'static,
) -> u64 {
    let id = FALLBACK_WATCHER_SEQ.with(|seq| {
        let next = seq.get().wrapping_add(1).max(1);
        seq.set(next);
        next
    });
    FALLBACK_WATCHERS.with(|watchers| {
        watchers.borrow_mut().insert(
            id,
            FallbackMediaWatcher {
                element,
                mode: FallbackWatcherMode::Retention {
                    on_enter: Box::new(on_enter),
                    on_far_exit: Box::new(on_far_exit),
                    in_far_zone: false,
                    queued_near: false,
                },
            },
        );
    });
    ensure_fallback_listeners();
    schedule_fallback_geometry_scan();
    id
}

fn unregister_fallback_media_watcher(id: u64) {
    FALLBACK_WATCHERS.with(|watchers| {
        watchers.borrow_mut().remove(&id);
    });
    detach_fallback_listeners_if_empty();
}

pub(super) fn begin_preview_request() -> u64 {
    PREVIEW_GEN.with(|gen_cell| {
        let next = gen_cell.get().wrapping_add(1);
        gen_cell.set(next);
        next
    })
}

/// Invalidate any pending asynchronous viewer opens (local file reads, stream setups, or
/// in-flight attachment chunk downloads) (`DR-P2-5`).
pub(crate) fn cancel_pending_previews() {
    let _ = begin_preview_request();
    if let Some(eng) = super::try_engine() {
        eng.cancel_open_downloads();
        eng.ui().opening.set(None);
    }
}

/// Record a newly minted `blob:` object URL for synchronous revocation on `pagehide`.
pub(crate) fn register_blob_url(url: &str) {
    if url.starts_with("blob:") {
        LIVE_BLOB_URLS.with(|urls| {
            urls.borrow_mut().insert(url.to_string());
        });
    }
}

/// Revoke `url` (if `blob:`) and remove it from `LIVE_BLOB_URLS` so long sessions never leak
/// tracked entries.
pub(crate) fn revoke_blob_url(url: &str) {
    if !url.starts_with("blob:") {
        return;
    }
    LIVE_BLOB_URLS.with(|urls| {
        urls.borrow_mut().remove(url);
    });
    #[cfg(target_arch = "wasm32")]
    {
        let _ = Url::revoke_object_url(url);
    }
}

/// Synchronously drain and revoke every remaining `blob:` object URL created by the app (invoked
/// inside `pagehide` teardown).
pub(crate) fn revoke_all_blob_urls() {
    FALLBACK_LOAD_QUEUE.with(|q| q.borrow_mut().clear());
    FALLBACK_LOAD_DRAINING.with(|d| d.set(false));
    let urls: Vec<String> = LIVE_BLOB_URLS.with(|urls| urls.borrow_mut().drain().collect());
    #[cfg(target_arch = "wasm32")]
    for url in urls {
        let _ = Url::revoke_object_url(&url);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = urls;
}

#[cfg(test)]
pub(crate) fn live_blob_url_count() -> usize {
    LIVE_BLOB_URLS.with(|urls| urls.borrow().len())
}

fn is_preview_current(token: u64, peer: AccountId) -> bool {
    PREVIEW_GEN.with(|gen_cell| gen_cell.get() == token) && ui().open.get_untracked() == Some(peer)
}

/// Show an attachment in the viewer, fetching it first unless it is kept here.
fn open_attachment(remote: RemoteFile) {
    let (ui, engine) = (ui(), engine());
    let token = begin_preview_request();
    spawn_local(async move {
        // A video or audio plays as it is fetched, if a service worker can stream it.
        let sort = preview::sort(&remote.pointer.name, &remote.pointer.mime, &[]);
        if matches!(sort, Sort::Video | Sort::Audio)
            && let Some(url) = engine
                .stream_for_gen(
                    remote.peer,
                    remote.conversation_gen,
                    remote.index,
                    &remote.pointer,
                    remote.clock,
                )
                .await
        {
            if !is_preview_current(token, remote.peer) {
                engine.end_stream(&url);
                return;
            }
            ui.viewer.set(None);
            ui.opening.set(None);
            let video = sort == Sort::Video;
            ui.streaming.set(Some(Streamed { url, remote, video }));
            return;
        }
        if !is_preview_current(token, remote.peer) {
            return;
        }
        if let Err(e) = engine
            .open_attachment_for_gen(
                token,
                remote.peer,
                remote.conversation_gen,
                remote.index,
                remote.pointer,
                remote.clock,
            )
            .await
        {
            ui.notify(e);
        }
    });
}

/// How long a stream let go of still answers what its players asked for before they stopped.
const STREAM_GRACE: Duration = Duration::from_secs(10);

/// Let go of `url`, a blob URL or a stream's, as what showed it went. Players stop their own
/// `NodeRef` elements in `on_cleanup`, and what they asked for already is still answered for
/// [`STREAM_GRACE`], so that none fails. `data:` URLs are ignored.
pub(super) fn release(url: &str) {
    if url.starts_with("/media/") {
        let url = url.to_string();
        set_timeout(move || engine().end_stream(&url), STREAM_GRACE);
    } else if url.starts_with("blob:") {
        revoke_blob_url(url);
    }
}

/// Stop a `<video>` or `<audio>` element directly via its `NodeRef`, cancelling in-flight range
/// fetches even if the element has already been detached during cleanup.
pub(super) fn stop_media(player: &web_sys::HtmlMediaElement) {
    let _ = player.remove_attribute("src");
    player.load();
}

/// Register an `on_cleanup` hook that stops `node_ref`'s media element using
/// `try_get_untracked().flatten()` so component disposal never panics.
pub(super) fn stop_media_on_cleanup<E>(node_ref: NodeRef<E>)
where
    E: leptos::html::ElementType + 'static,
    E::Output: AsRef<web_sys::HtmlMediaElement> + JsCast + Clone + 'static,
{
    on_cleanup(move || {
        if let Some(el) = node_ref.try_get_untracked().flatten() {
            stop_media(el.as_ref());
        }
    });
}

/// Show `file`, of a chat's history, in the viewer, its bytes read unless they are here.
fn show_file(file: LocalFile) {
    let ui = ui();
    let token = begin_preview_request();
    ui.opening.set(None);
    match file.data {
        Some(attachment) => ui.viewer.set(Some(attachment)),
        None => act(async move {
            let data = engine().file(file.peer, file.index).await?;
            if !is_preview_current(token, file.peer) {
                return Ok(());
            }
            ui.opening.set(None);
            ui.viewer.set(Some(Attachment {
                name: file.name,
                mime: file.mime,
                data,
            }));
            Ok(())
        }),
    }
}

/// Where a file of a chat's history is: in the vault, or here already, or an attachment.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Source {
    Local(LocalFile),
    Remote(RemoteFile),
}

impl Source {
    /// The file `body` is, if any.
    pub(super) fn of(body: &Body) -> Option<Self> {
        match body {
            Body::File(file) => Some(Self::Local(file.clone())),
            Body::Remote(remote) => Some(Self::Remote(remote.clone())),
            _ => None,
        }
    }

    fn name(&self) -> &str {
        match self {
            Self::Local(file) => &file.name,
            Self::Remote(remote) => &remote.pointer.name,
        }
    }

    fn size(&self) -> u64 {
        match self {
            Self::Local(file) => file.size,
            Self::Remote(remote) => remote.pointer.size,
        }
    }

    /// Show it in the viewer.
    pub(super) fn open(&self) {
        match self {
            Self::Local(file) => show_file(file.clone()),
            Self::Remote(remote) => open_attachment(remote.clone()),
        }
    }

    /// Its bytes: read from the vault, or, an attachment's, fetched as long as `shows` says it
    /// shows and `cancel` has not fired; none if it stopped showing first (`P2-04`).
    async fn read(
        &self,
        shows: &dyn Fn() -> bool,
        cancel: Option<&crate::util::CancelSignal>,
    ) -> Result<Option<Attachment>, String> {
        match self {
            Self::Local(file) => match &file.data {
                Some(attachment) => Ok(Some(attachment.clone())),
                None => Ok(Some(Attachment {
                    name: file.name.clone(),
                    mime: file.mime.clone(),
                    data: engine().file(file.peer, file.index).await?,
                })),
            },
            Self::Remote(remote) => {
                engine()
                    .media_for_gen(
                        remote.peer,
                        remote.conversation_gen,
                        remote.index,
                        remote.pointer.clone(),
                        remote.clock,
                        shows,
                        cancel,
                    )
                    .await
            }
        }
    }
}

/// The file `body` is, and its sort, if it is media small enough to show in place: one that came
/// in its message, as its bytes show, or an attachment up to [`MEDIA_INLINE_MAX`] bytes, as the
/// type its sender gave and its name say, until its bytes are fetched.
pub(super) fn inline_media(body: &Body) -> Option<(Source, Sort)> {
    let sort = match body {
        Body::File(file) => match file.media.as_deref()?.split_once('/')? {
            ("image", _) => Sort::Image,
            ("video", _) => Sort::Video,
            _ => Sort::Audio,
        },
        // Not one whose upload waits to start or is already confirmed deleted from the server
        // (`R22-P3-3`), which has nothing to auto-fetch.
        Body::Remote(remote)
            if !remote.gone
                && remote.pointer.size <= MEDIA_INLINE_MAX
                && !remote.pointer.id.is_empty() =>
        {
            let pointer = &remote.pointer;
            match preview::sort(&pointer.name, &pointer.mime, &[]) {
                sort @ (Sort::Image | Sort::Video | Sort::Audio) => sort,
                _ => return None,
            }
        }
        _ => return None,
    };
    Some((Source::of(body)?, sort))
}

/// A file of a chat's history, as a card of its extension, name and size, which opens it in the
/// viewer.
pub(super) fn file_card(source: Source) -> AnyView {
    let name = sanitize_filename(source.name());
    let extension = extension(&name);
    let length = size_u64(source.size());
    let remote_meta = match &source {
        Source::Remote(remote) => Some((remote.peer, remote.index, remote.gone)),
        Source::Local(_) => None,
    };
    let ui = ui();
    let gone = move || {
        remote_meta.is_some_and(|(peer, index, initial_gone)| {
            initial_gone || ui.gone.with(|gone| gone.contains(&(peer, index)))
        })
    };
    view! {
        <button class="file-card" class:gone=gone on:click=move |_| source.open()>
            <span class="file-icon">{extension}</span>
            <span>
                <strong>{name}</strong>
                <span>
                    {move || {
                        if gone() {
                            format!("{length} · deleted from server")
                        } else {
                            length.clone()
                        }
                    }}
                </span>
            </span>
        </button>
    }
    .into_any()
}

/// Small media of a chat's history, `source`, shown in place as `sort` says it is: an image, or
/// a video or audio with its controls, which never plays by itself. Its bytes are read, or an
/// attachment's fetched, once it is about to show, so that a long history does not read them
/// all; an attachment's video or audio plays as it is fetched, if a service worker can stream
/// it. One that cannot be read, or whose bytes are no media after all, shows as a file.
#[component]
pub(super) fn InlineMedia(source: Source, sort: Sort) -> impl IntoView {
    let ui = ui();
    let node = NodeRef::<html::Div>::new();
    // Explicitly tracked media element cleared on eviction/unmount so detached `<video>` /
    // `<audio>` nodes are never pinned after switching back to placeholders (`Round 7d #12`).
    let active_media_el = StoredValue::new_local(None::<web_sys::HtmlMediaElement>);
    // Its URL and MIME type, once read, and what the viewer shows of it.
    let shown = RwSignal::new(None::<(String, &'static str)>);
    let read = StoredValue::new(None::<Attachment>);
    let failed = RwSignal::new(false);
    let loading = StoredValue::new(false);
    let far_offscreen = StoredValue::new(false);
    let load_gen = StoredValue::new(0u64);
    // Gone with the media, e.g. as the chat closed: cancels pending network/chunk downloads
    // immediately via `CancelSignal` (`P2-04`) and releases any URL created after unmount.
    let here = StoredValue::new(());
    let cancel = StoredValue::new_local(crate::util::CancelSignal::default());
    let stop_active = move || {
        if let Some(el) = active_media_el.try_update_value(Option::take).flatten() {
            stop_media(&el);
        }
    };
    let is_actively_playing = move || {
        active_media_el
            .try_with_value(|slot| slot.as_ref().is_some_and(|el| !el.paused() && !el.ended()))
            .unwrap_or(false)
    };
    let is_focused_within = move || {
        node.try_get_untracked()
            .flatten()
            .zip(document().active_element())
            .is_some_and(|(root, active)| root.contains(Some(active.as_ref())))
    };
    let viewer_open_untracked = move || {
        ui.viewer.try_with_untracked(Option::is_some) == Some(true)
            || ui.streaming.try_with_untracked(Option::is_some) == Some(true)
            || ui.opening.try_with_untracked(Option::is_some) == Some(true)
    };
    // Evict idle loaded display URLs and decrypted attachment caches whenever this media sits
    // beyond the far retention margin and all retention guards are clear (`Round 7d #12`).
    // Note: in-memory `Source::Local { data: Some(_) }` retains its sole unpersisted plaintext
    // backing inside the message model while still revoking its blob URL and `read` copy.
    let try_evict_if_offscreen = move || {
        if far_offscreen.try_get_value() != Some(true) {
            return;
        }
        let is_loaded = shown.try_with_untracked(Option::is_some) == Some(true);
        let is_loading = loading.try_get_value() == Some(true);
        if !should_evict_offscreen_media(
            is_loaded,
            is_loading,
            is_actively_playing(),
            is_focused_within(),
            viewer_open_untracked(),
        ) {
            return;
        }
        let _ = load_gen.try_update_value(|g| *g = g.wrapping_add(1).max(1));
        stop_active();
        if let Some(Some((url, _))) = shown.try_update(Option::take) {
            release(&url);
        }
        let _ = read.try_set_value(None);
    };
    let play = move |url: String, mime: &'static str| {
        let had_focus =
            shown.try_with_untracked(Option::is_none) == Some(true) && is_focused_within();
        if let Some(Some((old_url, _))) = shown.try_set(Some((url, mime))) {
            release(&old_url);
        }
        // Preserve keyboard focus when a focused waiting placeholder upgrades to loaded media
        // instead of letting focus fall back to `<body>` (`Round 7d #23`).
        if had_focus {
            request_animation_frame(move || {
                if let Some(root) = node.try_get_untracked().flatten()
                    && let Ok(Some(target)) = root.query_selector("button.thumb, button.clip-name")
                    && let Ok(html_el) = target.dyn_into::<web_sys::HtmlElement>()
                {
                    let _ = html_el.focus();
                }
            });
        }
    };
    let show = move |attachment: Attachment, expected_gen: u64| {
        if here.try_get_value().is_none() || load_gen.try_get_value() != Some(expected_gen) {
            return;
        }
        // Re-check far-offscreen state upon async completion so media scrolled far away while
        // downloading does not stay pinned in memory until another scroll event (`Round 7d #12`).
        if far_offscreen.try_get_value() == Some(true)
            && should_evict_offscreen_media(
                true,
                false,
                false,
                is_focused_within(),
                viewer_open_untracked(),
            )
        {
            return;
        }
        let data = &attachment.data;
        let Some(mime) = preview::media_mime(&attachment.name, &attachment.mime, data) else {
            failed.try_set(true);
            return;
        };
        let url = if mime.starts_with("image/") {
            image_url(data, mime)
        } else {
            blob_url(data, mime)
        };
        let Some(url) = url else {
            failed.try_set(true);
            return;
        };
        play(url, mime);
        read.try_set_value(Some(attachment));
    };
    let load = {
        let source = source.clone();
        move |permit: Option<FallbackLoadPermit>| {
            let _ = far_offscreen.try_set_value(false);
            if here.try_get_value().is_none()
                || failed.try_get_untracked() == Some(true)
                || shown.try_with_untracked(Option::is_some) == Some(true)
                || loading.try_get_value() == Some(true)
            {
                return;
            }
            let my_gen = load_gen
                .try_update_value(|g| {
                    *g = g.wrapping_add(1).max(1);
                    *g
                })
                .unwrap_or(1);
            let _ = loading.try_set_value(true);
            let source = source.clone();
            spawn_local(async move {
                let _permit = permit;
                if let Source::Remote(remote) = &source
                    && sort != Sort::Image
                    && let Some(url) = engine()
                        .stream_for_gen(
                            remote.peer,
                            remote.conversation_gen,
                            remote.index,
                            &remote.pointer,
                            remote.clock,
                        )
                        .await
                {
                    if load_gen.try_get_value() == Some(my_gen) && here.try_get_value().is_some() {
                        let _ = loading.try_set_value(false);
                        if far_offscreen.try_get_value() == Some(true)
                            && should_evict_offscreen_media(
                                true,
                                false,
                                false,
                                is_focused_within(),
                                viewer_open_untracked(),
                            )
                        {
                            release(&url);
                            return;
                        }
                        play(
                            url,
                            if sort == Sort::Video {
                                "video/"
                            } else {
                                "audio/"
                            },
                        );
                    } else {
                        release(&url);
                    }
                    return;
                }
                let shows = move || {
                    here.try_get_value().is_some() && load_gen.try_get_value() == Some(my_gen)
                };
                let cancel_sig = cancel.try_get_value();
                let res = source.read(&shows, cancel_sig.as_ref()).await;
                if load_gen.try_get_value() == Some(my_gen) {
                    let _ = loading.try_set_value(false);
                    match res {
                        Ok(Some(attachment)) => show(attachment, my_gen),
                        Ok(None) => {}
                        Err(_) => {
                            failed.try_set(true);
                        }
                    }
                }
            });
        }
    };
    let on_far_exit = move || {
        let _ = far_offscreen.try_set_value(true);
        try_evict_if_offscreen();
    };
    let on_far_enter = move || {
        let _ = far_offscreen.try_set_value(false);
    };
    // Re-evaluate eviction when the full-screen viewer/stream/opening modal closes while this
    // media remains far offscreen (`Round 7d #12`).
    Effect::new(move || {
        let open_now = ui.viewer.with(Option::is_some)
            || ui.streaming.with(Option::is_some)
            || ui.opening.with(Option::is_some);
        if !open_now {
            try_evict_if_offscreen();
        }
    });
    // Both remote AND local media participate in lazy viewport loading and bounded offscreen URL
    // eviction so long conversations do not accumulate unbounded blob URLs or decoded buffers
    // (`Round 7d #12`).
    observe_media_retention(node, load, on_far_enter, on_far_exit);
    on_cleanup(move || {
        if let Some(sig) = cancel.try_get_value() {
            sig.cancel();
        }
        stop_active();
        if let Some(Some((url, _))) = shown.try_update(Option::take) {
            release(&url);
        }
        let _ = read.try_set_value(None);
    });
    let name = sanitize_filename(source.name());
    let caption = format!("{name} · {}", size_u64(source.size()));
    // What it read shows at once; a stream's opens as any attachment does.
    let opened = StoredValue::new(source.clone());
    let open = move |_| match read.get_value() {
        Some(attachment) => {
            let _ = begin_preview_request();
            ui.opening.set(None);
            ui.viewer.set(Some(attachment));
        }
        None => opened.with_value(Source::open),
    };
    // One that turns out not to play, e.g. as it is no video after all, stops playback, releases
    // its blob/stream URL and decrypted attachment bytes, and falls back to a file card (`P3-10`).
    let unplayable = move |_| {
        stop_active();
        if let Some(Some((url, _))) = shown.try_update(Option::take) {
            release(&url);
        }
        let _ = read.try_set_value(None);
        failed.set(true);
    };
    let on_focusout = move |_| {
        request_animation_frame(try_evict_if_offscreen);
    };
    view! {
        <div class="inline-media" node_ref=node on:focusout=on_focusout>
            {move || {
                if failed.get() {
                    return file_card(source.clone());
                }
                match (shown.get(), sort) {
                    (Some((url, mime)), _) if mime.starts_with("image/") => {
                        view! {
                            <button class="thumb" title=name.clone() on:click=open>
                                <img src=url alt=name.clone() on:error=unplayable />
                            </button>
                        }
                            .into_any()
                    }
                    (Some((url, mime)), _) if mime.starts_with("video/") => {
                        let vref = NodeRef::<html::Video>::new();
                        vref.on_load(move |el| {
                            let media_el: web_sys::HtmlMediaElement = el.into();
                            let _ = active_media_el.try_set_value(Some(media_el));
                        });
                        view! {
                            <div class="clip">
                                <video
                                    node_ref=vref
                                    src=url
                                    controls
                                    preload="metadata"
                                    playsinline
                                    on:pause=move |_| try_evict_if_offscreen()
                                    on:ended=move |_| try_evict_if_offscreen()
                                    on:error=unplayable
                                ></video>
                                <button class="clip-name" on:click=open>
                                    {caption.clone()}
                                </button>
                            </div>
                        }
                            .into_any()
                    }
                    (Some((url, _)), _) => {
                        let aref = NodeRef::<html::Audio>::new();
                        aref.on_load(move |el| {
                            let media_el: web_sys::HtmlMediaElement = el.into();
                            let _ = active_media_el.try_set_value(Some(media_el));
                        });
                        view! {
                            <div class="clip audio">
                                <audio
                                    node_ref=aref
                                    src=url
                                    controls
                                    preload="metadata"
                                    on:pause=move |_| try_evict_if_offscreen()
                                    on:ended=move |_| try_evict_if_offscreen()
                                    on:error=unplayable
                                ></audio>
                                <button class="clip-name" on:click=open>
                                    {caption.clone()}
                                </button>
                            </div>
                        }
                            .into_any()
                    }
                    // Holding its place while lazy-loading, still clickable to open (`P3-08`).
                    (None, Sort::Image) => {
                        view! {
                            <button
                                type="button"
                                class="thumb waiting"
                                aria-label=format!("Open {name}")
                                title=name.clone()
                                on:click=open
                            ></button>
                        }
                        .into_any()
                    }
                    (None, Sort::Video) => {
                        view! {
                            <button
                                type="button"
                                class="clip waiting"
                                aria-label=format!("Open {name}")
                                title=name.clone()
                                on:click=open
                            >
                                {caption.clone()}
                            </button>
                        }
                        .into_any()
                    }
                    (None, _) => {
                        view! {
                            <button
                                type="button"
                                class="clip audio waiting"
                                aria-label=format!("Open {name}")
                                title=name.clone()
                                on:click=open
                            >
                                {caption.clone()}
                            </button>
                        }
                        .into_any()
                    }
                }
            }}
        </div>
    }
}

type WatchingObserver = StoredValue<
    Option<(
        IntersectionObserver,
        Closure<dyn FnMut(js_sys::Array, IntersectionObserver)>,
    )>,
    LocalStorage,
>;

fn disconnect_watching(watching: WatchingObserver) {
    if let Some(Some((observer, _))) = watching.try_update_value(Option::take) {
        observer.disconnect();
        let _ = observer.take_records();
    }
}

/// Observe an inline media slot continuously against its `.messages` scroll container: call
/// `on_enter` whenever it comes within [`MEDIA_LOAD_MARGIN`] (`200px`), `on_far_enter` when within
/// [`MEDIA_EVICT_MARGIN`] (`900px`), and `on_far_exit` when beyond `900px` (`Round 7d #12`). If
/// EITHER observer fails to construct, cleanly install a persistent dual-threshold rAF geometry
/// fallback watcher (`Round 7d #23`).
fn observe_media_retention(
    node: NodeRef<html::Div>,
    on_enter: impl Fn(Option<FallbackLoadPermit>) + Clone + 'static,
    on_far_enter: impl Fn() + Clone + 'static,
    on_far_exit: impl Fn() + Clone + 'static,
) {
    let load_watching: WatchingObserver = StoredValue::new_local(None);
    let evict_watching: WatchingObserver = StoredValue::new_local(None);
    let fallback_id = StoredValue::new(None::<u64>);

    let cleanup_all = move || {
        disconnect_watching(load_watching);
        disconnect_watching(evict_watching);
        if let Some(id) = fallback_id.try_update_value(Option::take).flatten() {
            unregister_fallback_media_watcher(id);
        }
    };

    Effect::new(move || {
        cleanup_all();
        let Some(element) = node.get() else {
            return;
        };
        let scroll_root = element.closest(".messages").ok().flatten();
        let enter_cb = on_enter.clone();
        let seen = Closure::<dyn FnMut(js_sys::Array, IntersectionObserver)>::new(
            move |entries: js_sys::Array, _| {
                if entries.iter().any(|entry| {
                    entry
                        .unchecked_into::<IntersectionObserverEntry>()
                        .is_intersecting()
                }) {
                    enter_cb(None);
                }
            },
        );
        let load_opts = IntersectionObserverInit::new();
        load_opts.set_root(scroll_root.as_ref());
        load_opts.set_root_margin(MEDIA_LOAD_MARGIN);

        let far_enter_cb = on_far_enter.clone();
        let far_exit_cb = on_far_exit.clone();
        let far = Closure::<dyn FnMut(js_sys::Array, IntersectionObserver)>::new(
            move |entries: js_sys::Array, _| {
                let Some(last) = entries.iter().last() else {
                    return;
                };
                if last
                    .unchecked_into::<IntersectionObserverEntry>()
                    .is_intersecting()
                {
                    far_enter_cb();
                } else {
                    far_exit_cb();
                }
            },
        );
        let evict_opts = IntersectionObserverInit::new();
        evict_opts.set_root(scroll_root.as_ref());
        evict_opts.set_root_margin(MEDIA_EVICT_MARGIN);

        let load_res =
            IntersectionObserver::new_with_options(seen.as_ref().unchecked_ref(), &load_opts);
        let evict_res =
            IntersectionObserver::new_with_options(far.as_ref().unchecked_ref(), &evict_opts);
        match (load_res, evict_res) {
            (Ok(load_obs), Ok(evict_obs)) => {
                load_obs.observe(&element);
                evict_obs.observe(&element);
                load_watching.set_value(Some((load_obs, seen)));
                evict_watching.set_value(Some((evict_obs, far)));
            }
            (load_obs, evict_obs) => {
                if let Ok(obs) = load_obs {
                    obs.disconnect();
                }
                if let Ok(obs) = evict_obs {
                    obs.disconnect();
                }
                let fb_enter = on_enter.clone();
                let fb_exit = on_far_exit.clone();
                let id = register_fallback_retention(
                    element.into(),
                    move |permit| {
                        if fallback_id.try_with_value(|_| ()).is_some() {
                            fb_enter(permit);
                        }
                    },
                    move || {
                        if fallback_id.try_with_value(|_| ()).is_some() {
                            fb_exit();
                        }
                    },
                );
                fallback_id.set_value(Some(id));
            }
        }
    });
    on_cleanup(cleanup_all);
}

/// Run `action` once `node` is about to show, as it scrolls into view, so that a long chat or
/// list does not run it for all; not at all if `node` goes first.
fn when_shown(
    node: NodeRef<html::Div>,
    action: impl Fn(Option<FallbackLoadPermit>) + Clone + 'static,
) {
    // What watches it, and what that calls, until it fires or unmounts.
    let watching: WatchingObserver = StoredValue::new_local(None);
    let fallback_id = StoredValue::new(None::<u64>);
    Effect::new(move || {
        disconnect_watching(watching);
        if let Some(id) = fallback_id.try_update_value(Option::take).flatten() {
            unregister_fallback_media_watcher(id);
        }
        let Some(element) = node.get() else {
            return;
        };
        let action = action.clone();
        let fallback_action = action.clone();
        let fired = Cell::new(false);
        let seen = Closure::<dyn FnMut(js_sys::Array, IntersectionObserver)>::new(
            move |entries: js_sys::Array, observer: IntersectionObserver| {
                if fired.get() {
                    return;
                }
                let seen = entries.iter().any(|entry| {
                    entry
                        .unchecked_into::<IntersectionObserverEntry>()
                        .is_intersecting()
                });
                if seen {
                    fired.set(true);
                    observer.disconnect();
                    let _ = observer.take_records();
                    action(None);
                    // Defer dropping this Closure until after the JS callback unwinds.
                    spawn_local(async move { disconnect_watching(watching) });
                }
            },
        );
        let Ok(observer) = IntersectionObserver::new(seen.as_ref().unchecked_ref()) else {
            let id = register_fallback_one_shot(element.into(), move |permit| {
                if watching.try_with_value(|_| ()).is_some() {
                    fallback_action(Some(permit));
                }
            });
            fallback_id.set_value(Some(id));
            return;
        };
        observer.observe(&element);
        watching.set_value(Some((observer, seen)));
    });
    on_cleanup(move || {
        disconnect_watching(watching);
        if let Some(id) = fallback_id.try_update_value(Option::take).flatten() {
            unregister_fallback_media_watcher(id);
        }
    });
}

/// What a preview of media shows, once read: an image or a video, by a blob URL of this origin,
/// or a video's stream, or an image's `data:` URL, as an SVG's or an audio file's cover.
#[derive(Debug, Clone, PartialEq)]
enum Preview {
    Image(String),
    Video(String),
}

/// A preview of media of a chat's history, of the sort `sort`, for the file browser: an image as
/// itself, a video as its first frames, under its length, and audio as its cover, if its tags
/// have one. `source` is read, or fetched, once it is about to show, as small media in the
/// chat; with none, as it is too large to fetch for this, or if it cannot be read, a glyph of
/// its sort shows.
#[component]
pub(super) fn MediaThumb(source: Option<Source>, sort: Sort) -> impl IntoView {
    let node = NodeRef::<html::Div>::new();
    let video_ref = NodeRef::<html::Video>::new();
    let preview = RwSignal::new(None::<Preview>);
    let length = RwSignal::new(None::<String>);
    // Gone with the preview: cancels pending network/worker work immediately (`P2-04`, `P2-05`).
    let here = StoredValue::new(());
    let cancel = StoredValue::new_local(crate::util::CancelSignal::default());
    let probe_stream = StoredValue::new(None::<String>);
    let stop_active = move || {
        if let Some(video) = video_ref.try_get_untracked().flatten() {
            stop_media(&video);
        }
    };
    let show = move |made: Preview| {
        if let Some(Some(Preview::Image(url) | Preview::Video(url))) = preview.try_set(Some(made)) {
            release(&url);
        }
    };
    if let Some(source) = source {
        when_shown(node, move |permit| {
            let source = source.clone();
            spawn_local(async move {
                let _permit = permit;
                // An attachment's video or audio streams, if it can, as far as its preview
                // needs: its first frames, or its tags.
                if let Source::Remote(remote) = &source
                    && sort != Sort::Image
                    && let Some(url) = engine()
                        .stream_for_gen(
                            remote.peer,
                            remote.conversation_gen,
                            remote.index,
                            &remote.pointer,
                            remote.clock,
                        )
                        .await
                {
                    if here.try_get_value().is_none() {
                        engine().end_stream(&url);
                        return;
                    }
                    if sort == Sort::Video {
                        show(Preview::Video(url));
                        return;
                    }
                    probe_stream.set_value(Some(url.clone()));
                    let head = engine().stream_head(&url).await;
                    let _ = probe_stream.try_update_value(|slot| {
                        if slot.as_deref() == Some(url.as_str()) {
                            *slot = None;
                        }
                    });
                    engine().end_stream(&url);
                    if here.try_get_value().is_none() {
                        return;
                    }
                    let cancel_sig = cancel.try_get_value();
                    if let Some(head) = head
                        && let Some(made) = cover(&head, cancel_sig.as_ref()).await
                    {
                        show(made);
                    }
                    return;
                }
                let shows = move || here.try_get_value().is_some();
                let cancel_sig = cancel.try_get_value();
                let Ok(Some(attachment)) = source.read(&shows, cancel_sig.as_ref()).await else {
                    return;
                };
                if here.try_get_value().is_none() {
                    return;
                }
                let data = &attachment.data;
                let made = match preview::media_mime(&attachment.name, &attachment.mime, data) {
                    Some(mime) if mime.starts_with("image/") => {
                        image_url(data, mime).map(Preview::Image)
                    }
                    Some(mime) if mime.starts_with("video/") => {
                        blob_url(data, mime).map(Preview::Video)
                    }
                    Some(_) => cover(data, cancel_sig.as_ref()).await,
                    None => None,
                };
                if let Some(made) = made {
                    show(made);
                }
            });
        });
    }
    on_cleanup(move || {
        if let Some(sig) = cancel.try_get_value() {
            sig.cancel();
        }
        stop_active();
        if let Some(url) = probe_stream.try_update_value(Option::take).flatten() {
            engine().end_stream(&url);
        }
        if let Some(Some(Preview::Image(url) | Preview::Video(url))) =
            preview.try_update(Option::take)
        {
            release(&url);
        }
    });
    // Its length, once the video knows it.
    let measured = move |event: ev::Event| {
        let seconds = event_target::<web_sys::HtmlMediaElement>(&event).duration();
        if seconds.is_finite() {
            length.set(Some(duration(seconds)));
        }
    };
    let thumb_unplayable = move |_| {
        stop_active();
        if let Some(Some(Preview::Image(url) | Preview::Video(url))) =
            preview.try_update(Option::take)
        {
            release(&url);
        }
        length.set(None);
    };
    let glyph = match sort {
        Sort::Video => Icon::Resume,
        Sort::Audio => Icon::Music,
        _ => Icon::Document,
    };
    view! {
        <div class="preview" node_ref=node>
            {move || match preview.get() {
                Some(Preview::Image(url)) => {
                    view! { <img src=url alt="" on:error=thumb_unplayable /> }.into_any()
                }
                // Still, at its first frames: a fragment that has it show them, and no controls.
                Some(Preview::Video(url)) => {
                    view! {
                        <video
                            node_ref=video_ref
                            src=format!("{url}#t=0.1")
                            muted
                            preload="metadata"
                            playsinline
                            on:loadedmetadata=measured
                            on:error=thumb_unplayable
                        ></video>
                    }
                        .into_any()
                }
                None => icon(glyph).into_any(),
            }}
            {(sort == Sort::Video)
                .then(|| {
                    view! { <span class="badge">{icon(Icon::Resume)} {move || length.get()}</span> }
                })}
        </div>
    }
}

/// The cover of the audio `data`, as its tags have it, if they do: a `data:` URL, which needs no
/// letting go, of an image, as the worker made sure.
async fn cover(data: &[u8], cancel: Option<&crate::util::CancelSignal>) -> Option<Preview> {
    let tags = match cancel {
        Some(sig) => workers::audio_tags_cancellable(data, sig).await.ok()??,
        None => workers::audio_tags(data).await.ok()?,
    }?;
    let (mime, cover) = tags.cover?;
    Some(Preview::Image(format!(
        "data:{mime};base64,{}",
        BASE64_STANDARD.encode(cover)
    )))
}

/// A length of time, as `m:ss`, or `h:mm:ss` from an hour.
pub(super) fn duration(seconds: f64) -> String {
    let seconds = if !seconds.is_finite() || seconds <= 0.0 {
        0
    } else if seconds >= u64::MAX as f64 {
        u64::MAX
    } else {
        seconds.round() as u64
    };
    let (hours, minutes, seconds) = (seconds / 3600, seconds / 60 % 60, seconds % 60);
    if hours > 0 {
        format!("{hours}:{minutes:02}:{seconds:02}")
    } else {
        format!("{minutes}:{seconds:02}")
    }
}

/// A blob URL of this origin for `data`, typed `mime`, tracked for synchronous `pagehide`
/// revocation. Returns `None` once `pagehide` or manual lock teardown has begun.
pub(super) fn blob_url(data: &[u8], mime: &str) -> Option<String> {
    if crate::glue::lock_released() || super::is_shutting_down() {
        return None;
    }
    let view = Uint8Array::from(data);
    let parts = js_sys::Array::of1(&view);
    let options = BlobPropertyBag::new();
    options.set_type(mime);
    let created = Blob::new_with_u8_array_sequence_and_options(&parts, &options)
        .and_then(|blob| Url::create_object_url_with_blob(&blob));
    // P3-10: Zero-fill the temporary browser-side Uint8Array after Blob construction on both
    // success and error paths.
    let len = view.length();
    if len > 0 {
        view.fill(0, 0, len);
    }
    let url = created.ok()?;
    register_blob_url(&url);
    Some(url)
}

/// A URL that shows the image `data`, of the MIME type `mime`: a blob URL of this origin, but for
/// SVG, which would open from one as a page of this origin, running its scripts; a `data:` URL
/// opens as no page.
pub(super) fn image_url(data: &[u8], mime: &str) -> Option<String> {
    if mime == "image/svg+xml" {
        Some(format!(
            "data:{mime};base64,{}",
            BASE64_STANDARD.encode(data)
        ))
    } else {
        blob_url(data, mime)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::content::AttachmentPointer;

    #[test]
    fn inline_media_skips_remote_attachments_marked_gone() {
        let base = RemoteFile {
            peer: AccountId::from_bytes([1; 32]),
            conversation_gen: 1,
            index: 0,
            pointer: AttachmentPointer {
                id: vec![2; 16],
                key: vec![3; 32],
                name: "pic.png".into(),
                size: 128,
                mime: "image/png".into(),
                expires: 0,
                voice_note: false,
                duration_ms: 0,
                waveform: Vec::new(),
            },
            clock: 1,
            gone: false,
        };
        assert!(inline_media(&Body::Remote(base.clone())).is_some());
        let mut gone = base;
        gone.gone = true;
        assert!(inline_media(&Body::Remote(gone)).is_none());
    }

    #[test]
    fn live_blob_urls_do_not_leak_and_drain_on_revoke_all() {
        revoke_all_blob_urls();
        assert_eq!(live_blob_url_count(), 0);

        // Non-blob URLs are ignored.
        register_blob_url("data:image/svg+xml;base64,AAAA");
        register_blob_url("/media/deadbeef");
        assert_eq!(live_blob_url_count(), 0);

        // Normal create + revoke cycles keep the registry at 0 entries (zero leak).
        for i in 0..256u32 {
            let url = format!("blob:https://chat.example/{i}");
            register_blob_url(&url);
            assert_eq!(live_blob_url_count(), 1);
            revoke_blob_url(&url);
            assert_eq!(live_blob_url_count(), 0);
        }

        // Remaining active URLs are drained synchronously on `revoke_all_blob_urls`.
        register_blob_url("blob:https://chat.example/a");
        register_blob_url("blob:https://chat.example/b");
        register_blob_url("blob:https://chat.example/c");
        assert_eq!(live_blob_url_count(), 3);
        revoke_blob_url("blob:https://chat.example/b");
        assert_eq!(live_blob_url_count(), 2);
        revoke_all_blob_urls();
        assert_eq!(live_blob_url_count(), 0);
    }

    #[test]
    fn observer_fallback_only_loads_laid_out_near_viewport_elements() {
        // Inside viewport or within 200 px margin -> eligible.
        assert!(should_eager_load_without_observer(
            100.0, 220.0, 160.0, 120.0, 800.0
        ));
        assert!(should_eager_load_without_observer(
            -320.0, -200.0, 160.0, 120.0, 800.0
        ));
        assert!(should_eager_load_without_observer(
            1000.0, 1120.0, 160.0, 120.0, 800.0
        ));

        // Far offscreen -> skipped so large histories never burst concurrent fetches.
        assert!(!should_eager_load_without_observer(
            -400.0, -201.0, 160.0, 120.0, 800.0
        ));
        assert!(!should_eager_load_without_observer(
            1001.0, 1121.0, 160.0, 120.0, 800.0
        ));

        // Zero-sized / unlaid-out or non-finite geometry -> skipped.
        assert!(!should_eager_load_without_observer(
            100.0, 100.0, 0.0, 120.0, 800.0
        ));
        assert!(!should_eager_load_without_observer(
            100.0, 100.0, 160.0, 0.0, 800.0
        ));
        assert!(!should_eager_load_without_observer(
            f64::NAN,
            100.0,
            160.0,
            120.0,
            800.0
        ));
    }
}
