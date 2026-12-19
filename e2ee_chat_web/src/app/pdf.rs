use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
    sync::Arc,
};

use leptos::{html, prelude::*, task::spawn_local};
use wasm_bindgen::{JsCast, closure::Closure};
use web_sys::{
    CanvasRenderingContext2d, HtmlCanvasElement, IntersectionObserver, IntersectionObserverEntry,
    IntersectionObserverInit, ResizeObserver,
};

use crate::{
    util::{CancelSignal, js_error},
    workers,
};

pub(super) const MAX_PDF_PAGES: usize = e2ee_chat_preview::rpc::MAX_PAGES;
const PDF_MIN_ASPECT_RATIO: f64 = 0.1;
const PDF_MAX_ASPECT_RATIO: f64 = 10.0;
const PDF_PAGE_BUFFER: usize = 2;
const PDF_MAX_ACTIVE_CANVASES: usize = 9;
const PDF_MAX_IN_FLIGHT_RENDERS: usize = 1;
/// Aggregate RGBA backing-pixel budget across all mounted PDF canvases (~192 MiB ceiling across
/// up to 9 canvases while keeping ordinary pages crisp at up to 2× DPR) (`P2-10`).
const PDF_MAX_AGGREGATE_PIXELS: u64 = 48 * 1024 * 1024;
/// Default Letter aspect dimensions when a PDF page omits or reports invalid MediaBox bounds.
const PDF_DEFAULT_WIDTH: f64 = 612.0;
const PDF_DEFAULT_HEIGHT: f64 = 792.0;

struct PdfRenderScheduler<T> {
    max_in_flight: usize,
    in_flight: BTreeSet<u64>,
    pending: BTreeMap<usize, (u64, T)>,
    last_token: u64,
    active_window: Range<usize>,
    /// Pages currently intersecting the actual scroll viewport (`rootMargin: "0px"`) (`P2-08`).
    visible: BTreeSet<usize>,
    /// Pages intersecting the prefetch margin (`rootMargin: "200px 0px"`).
    prefetch: BTreeSet<usize>,
    anchor: usize,
}

impl<T> PdfRenderScheduler<T> {
    fn new(max_in_flight: usize) -> Self {
        Self {
            max_in_flight: max_in_flight.max(1),
            in_flight: BTreeSet::new(),
            pending: BTreeMap::new(),
            last_token: 0,
            active_window: 0..0,
            visible: BTreeSet::new(),
            prefetch: BTreeSet::new(),
            anchor: 0,
        }
    }

    fn enqueue(&mut self, page: usize, job: T) -> Option<u64> {
        if !self.active_window.contains(&page) {
            return None;
        }
        self.last_token = self.last_token.checked_add(1)?;
        self.pending.insert(page, (self.last_token, job));
        Some(self.last_token)
    }

    fn update_viewport(&mut self, window: Range<usize>, visible: BTreeSet<usize>, anchor: usize) {
        self.pending.retain(|page, _| window.contains(page));
        self.active_window = window;
        self.visible = visible;
        self.anchor = anchor;
    }

    fn update_viewport_layers(
        &mut self,
        window: Range<usize>,
        visible: BTreeSet<usize>,
        prefetch: BTreeSet<usize>,
        anchor: usize,
    ) {
        self.prefetch = prefetch;
        self.update_viewport(window, visible, anchor);
    }

    fn cancel(&mut self, page: usize, token: u64) {
        if self.pending.get(&page).is_some_and(|(id, _)| *id == token) {
            self.pending.remove(&page);
        }
    }

    fn next_dispatch(&mut self) -> Option<(usize, u64, T)> {
        if self.in_flight.len() >= self.max_in_flight {
            return None;
        }
        self.pending
            .retain(|page, _| self.active_window.contains(page));
        let page = *self.pending.keys().min_by_key(|&&page| {
            let tier = if self.visible.contains(&page) {
                0u8
            } else if self.prefetch.contains(&page) {
                1u8
            } else {
                2u8
            };
            (tier, page.abs_diff(self.anchor), page)
        })?;
        let (token, job) = self.pending.remove(&page)?;
        self.in_flight.insert(token);
        Some((page, token, job))
    }

    fn finish(&mut self, token: u64) {
        self.in_flight.remove(&token);
    }

    fn clear(&mut self) {
        self.prefetch.clear();
        self.update_viewport(0..0, BTreeSet::new(), 0);
    }
}

/// Desired or painted render specification: `(css_width, high_res_dpr)`.
type RenderSpec = (i32, bool);

/// Whether an existing or in-flight `spec` satisfies a new `(css_width, need_high_res)` request:
/// width must match exactly, and a 2× viewport render satisfies a 1.25× prefetch request without
/// downgrading, whereas a 1.25× prefetch render promotes when `need_high_res` becomes `true`.
fn pdf_render_satisfies(spec: Option<RenderSpec>, css_width: i32, need_high_res: bool) -> bool {
    matches!(spec, Some((w, high_res)) if w == css_width && (high_res || !need_high_res))
}

/// Pure decision returned when evaluating a layout/visibility change on a PDF canvas slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PdfRenderAction {
    /// An equivalent or sharper render is already in flight.
    KeepInFlight,
    /// Cancel any mismatched in-flight render; the currently painted canvas already satisfies.
    CancelInFlightAndKeepRendered,
    /// Cancel any mismatched in-flight render and enqueue a new render.
    CancelInFlightAndDispatch,
}

fn decide_pdf_render_action(
    in_flight: Option<RenderSpec>,
    rendered: Option<RenderSpec>,
    css_width: i32,
    need_high_res: bool,
    force_retry: bool,
) -> PdfRenderAction {
    if !force_retry && pdf_render_satisfies(in_flight, css_width, need_high_res) {
        return PdfRenderAction::KeepInFlight;
    }
    if !force_retry && pdf_render_satisfies(rendered, css_width, need_high_res) {
        return PdfRenderAction::CancelInFlightAndKeepRendered;
    }
    PdfRenderAction::CancelInFlightAndDispatch
}

struct RenderJob {
    pdf: workers::Pdf,
    page_w: f64,
    page_h: f64,
    target_css_width: i32,
    target_high_res: bool,
    max_canvases: usize,
    canvas: HtmlCanvasElement,
    mounted: StoredValue<bool>,
    request_token: StoredValue<Option<u64>>,
    requested_spec: StoredValue<Option<RenderSpec>>,
    rendered_spec: StoredValue<Option<RenderSpec>>,
    cancel: CancelSignal,
    drawn: RwSignal<bool>,
    error: RwSignal<Option<String>>,
}

impl RenderJob {
    fn is_current(&self, token: u64) -> bool {
        !self.cancel.is_cancelled()
            && self.mounted.try_get_value() == Some(true)
            && self.canvas.is_connected()
            && self.request_token.try_get_value().flatten() == Some(token)
    }
}

/// RAII wrapper keeping a `ResizeObserver` and its JS callback alive until dropped.
struct ResizeObserverGuard {
    observer: ResizeObserver,
    _callback: Closure<dyn FnMut(js_sys::Array)>,
}

impl Drop for ResizeObserverGuard {
    fn drop(&mut self) {
        self.observer.disconnect();
    }
}

type RenderQueue = StoredValue<PdfRenderScheduler<RenderJob>, LocalStorage>;

fn pump_renders(scheduler: RenderQueue) {
    spawn_local(async move {
        while let Some((page, token, job)) = scheduler
            .try_update_value(PdfRenderScheduler::next_dispatch)
            .flatten()
        {
            if job.is_current(token) {
                let result = draw_page(
                    job.pdf,
                    page,
                    job.page_w,
                    job.page_h,
                    job.target_css_width,
                    job.target_high_res,
                    job.max_canvases,
                    &job.canvas,
                    job.mounted,
                    job.request_token,
                    token,
                    &job.cancel,
                )
                .await;
                if job.is_current(token) {
                    let _ = job.requested_spec.try_set_value(None);
                    match result {
                        Ok(Some(painted_spec)) => {
                            let _ = job.rendered_spec.try_set_value(Some(painted_spec));
                            let _ = job.error.try_set(None);
                            let _ = job.drawn.try_set(true);
                        }
                        Ok(None) => {}
                        Err(e) => {
                            let _ = job.error.try_set(Some(e));
                        }
                    }
                }
            }
            scheduler.try_update_value(|s| s.finish(token));
        }
    });
}

/// Truncate a PDF's page list to [`MAX_PDF_PAGES`], returning `(kept_pages, original_total)`.
pub(super) fn cap_pdf_pages<T>(mut pages: Vec<T>) -> (Vec<T>, usize) {
    let total = pages.len();
    pages.truncate(MAX_PDF_PAGES);
    (pages, total)
}

/// Clamped `(width, height)` pair used for layout stability (both [`pdf_aspect_ratio`] and the
/// zero-inline-style `<svg class="pdf-page-sizer" viewBox=...>` element) (`P2-07`, `P2-10`).
pub(super) fn pdf_slot_viewbox_dims(width: f64, height: f64) -> (f64, f64) {
    if !width.is_finite() || !height.is_finite() || width <= 0.0 || height <= 0.0 {
        return (PDF_DEFAULT_WIDTH, PDF_DEFAULT_HEIGHT);
    }
    let ratio = width / height;
    if !ratio.is_finite() || ratio <= 0.0 {
        return (PDF_DEFAULT_WIDTH, PDF_DEFAULT_HEIGHT);
    }
    if ratio < PDF_MIN_ASPECT_RATIO {
        (1.0, 10.0)
    } else if ratio > PDF_MAX_ASPECT_RATIO {
        (10.0, 1.0)
    } else {
        (width, height)
    }
}

#[cfg(test)]
pub(super) fn pdf_aspect_ratio(width: f64, height: f64) -> String {
    let (w, h) = pdf_slot_viewbox_dims(width, height);
    format!("{w} / {h}")
}

/// Compute target raster pixel width for page `(page_w, page_h)` at CSS `css_width` and `dpr`,
/// bounding every canvas by the document's fixed worst-case canvas ceiling `max_canvases`
/// (`total_pages.min(PDF_MAX_ACTIVE_CANVASES)`) so expanding the active window can never exceed
/// [`PDF_MAX_AGGREGATE_PIXELS`] (`P2-10`).
pub(super) fn pdf_target_render_width(
    css_width: i32,
    dpr: f64,
    page_w: f64,
    page_h: f64,
    high_res: bool,
    max_canvases: usize,
) -> Option<u32> {
    if css_width <= 0 {
        return None;
    }
    let max_canvases = max_canvases.clamp(1, PDF_MAX_ACTIVE_CANVASES);
    let max_dpr = if high_res || max_canvases <= 3 {
        2.0
    } else {
        1.25
    };
    let clamped_dpr = if dpr.is_finite() && dpr > 0.0 {
        dpr.clamp(1.0, max_dpr)
    } else {
        1.0
    };
    let desired_w = (f64::from(css_width) * clamped_dpr).round().max(1.0) as u64;
    let aspect = if page_w.is_finite() && page_h.is_finite() && page_w > 0.0 && page_h > 0.0 {
        (page_w / page_h).clamp(0.05, 20.0)
    } else {
        PDF_DEFAULT_WIDTH / PDF_DEFAULT_HEIGHT
    };
    let per_canvas_pixels = (PDF_MAX_AGGREGATE_PIXELS / max_canvases as u64)
        .min(u64::from(e2ee_chat_preview::rpc::MAX_PDF_PIXELS))
        .max(1);
    let mut budget_max_w = ((per_canvas_pixels as f64) * aspect)
        .sqrt()
        .floor()
        .max(1.0) as u64;
    while budget_max_w > 1
        && budget_max_w.saturating_mul(((budget_max_w as f64) / aspect).ceil().max(1.0) as u64)
            > per_canvas_pixels
    {
        budget_max_w -= 1;
    }
    let final_w = desired_w.min(budget_max_w).max(1);
    Some(final_w.min(u64::from(u32::MAX)) as u32)
}

/// Keep a buffer around the visible pages, centered on the last anchor during a gap.
fn pdf_active_window(
    total_pages: usize,
    visible: &BTreeSet<usize>,
    anchor: usize,
    buffer: usize,
    max_active: usize,
) -> Range<usize> {
    if total_pages == 0 || max_active == 0 {
        return 0..0;
    }
    let mut valid = visible.range(..total_pages);
    let first = valid.next().copied().unwrap_or(anchor.min(total_pages - 1));
    let last = valid.next_back().copied().unwrap_or(first);
    let start = first.saturating_sub(buffer);
    let end = (last + 1).saturating_add(buffer).min(total_pages);
    if end - start <= max_active {
        return start..end;
    }

    let mid = first + (last - first) / 2;
    let start = mid
        .saturating_sub(max_active / 2)
        .min(total_pages - max_active);
    start..start + max_active
}

/// Select the bounded active canvas window prioritizing actual viewport intersections (`visible`)
/// ahead of 200 px prefetch-margin intersections (`prefetch`) so top/bottom visible pages are not
/// displaced by offscreen prefetch entries (`P2-08`).
fn pdf_active_window_prioritized(
    total_pages: usize,
    visible: &BTreeSet<usize>,
    prefetch: &BTreeSet<usize>,
    anchor: usize,
    buffer: usize,
    max_active: usize,
) -> Range<usize> {
    if total_pages == 0 || max_active == 0 {
        return 0..0;
    }
    let mut valid_vis = visible.range(..total_pages);
    if let Some(&first_vis) = valid_vis.next() {
        let last_vis = valid_vis.next_back().copied().unwrap_or(first_vis);
        let vis_span = last_vis - first_vis + 1;
        if vis_span >= max_active {
            // More pages intersect the real viewport than our 9-canvas ceiling: anchor the top of
            // the document at page 0, anchor the bottom of the document at its trailing pages, and
            // center middle windows so every page remains reachable (`P2-08`).
            let start = if first_vis == 0 {
                0
            } else if last_vis + 1 == total_pages {
                total_pages - max_active
            } else {
                let mid = first_vis + (last_vis - first_vis) / 2;
                mid.saturating_sub(max_active / 2)
                    .clamp(first_vis, (last_vis + 1).saturating_sub(max_active))
                    .min(total_pages - max_active)
            };
            return start..start + max_active;
        }
        let slack = max_active - vis_span;
        let before = (slack / 2).min(buffer);
        let after = (slack - before).min(buffer);
        let start = first_vis.saturating_sub(before);
        let end = (last_vis + 1).saturating_add(after).min(total_pages);
        return start..end;
    }
    pdf_active_window(total_pages, prefetch, anchor, buffer, max_active)
}

/// Format an actionable user-facing message when `workers::open_pdf` rejects a document, aligning
/// the page-limit notice with `e2ee_chat_preview`'s actual rejection error.
pub(super) fn format_pdf_open_error(err: &str) -> String {
    let lower = err.to_ascii_lowercase();
    if lower.contains("pages") && (lower.contains("too many") || lower.contains("limit")) {
        format!(
            "This PDF has more than {MAX_PDF_PAGES} pages and cannot be previewed. Download it to view it."
        )
    } else {
        format!("The PDF does not show: {err}")
    }
}

/// Whether a per-page render error indicates that the PDF worker restarted and invalidated the
/// open document handle (`P2-09`).
pub(super) fn is_pdf_worker_restart_error(err: &str) -> bool {
    err.to_ascii_lowercase().contains("restarted")
}

/// Offer `"Reopen PDF"` immediately whenever the open worker handle is no longer live (worker
/// crash, timeout, or restart), the error indicates a restart, or the worker evicted the document
/// handle from its LRU cache.
pub(super) fn should_offer_pdf_reopen(err: &str, handle_live: bool) -> bool {
    !handle_live
        || is_pdf_worker_restart_error(err)
        || err.contains(e2ee_chat_preview::rpc::PDF_NO_SUCH_DOCUMENT_ERROR)
}

/// Every page has a sized slot. Dual observers distinguish real viewport visibility from the
/// 200 px prefetch margin while keeping at most 9 active canvases mounted (`P2-07`, `P2-08`).
#[component]
pub(super) fn PdfView(data: Arc<session::protocol::Zeroizing<Vec<u8>>>) -> impl IntoView {
    let container = NodeRef::<html::Div>::new();
    let pdf_handle = StoredValue::new_local(None::<workers::Pdf>);
    let doc_gen = RwSignal::new(0u64);
    let doc_cancel = StoredValue::new_local(CancelSignal::default());
    let pages = RwSignal::new(Vec::<(u64, usize, f64, f64)>::new());
    let max_canvases = RwSignal::new(PDF_MAX_ACTIVE_CANVASES);
    let truncated_total = RwSignal::new(None::<usize>);
    let active_window = RwSignal::new(0..0);
    let visible_pages = RwSignal::new(BTreeSet::<usize>::new());
    let scheduler = RenderQueue::new_local(PdfRenderScheduler::new(PDF_MAX_IN_FLIGHT_RENDERS));
    let failed = RwSignal::new(None::<String>);
    let here = StoredValue::new(());
    let data_stored = StoredValue::new(data);

    let viewport_observer = StoredValue::new_local(None::<IntersectionObserver>);
    let prefetch_observer = StoredValue::new_local(None::<IntersectionObserver>);
    let observer_ready = RwSignal::new(false);

    let recompute_window = move || {
        let Some(total) = pages.try_with_untracked(Vec::len) else {
            return;
        };
        if total == 0 {
            return;
        }
        let (visible, prefetch, mut anchor) =
            scheduler.with_value(|s| (s.visible.clone(), s.prefetch.clone(), s.anchor));
        if let (Some(&first), Some(&last)) = (visible.first(), visible.last()) {
            anchor = first + (last - first) / 2;
        } else if let (Some(&first), Some(&last)) = (prefetch.first(), prefetch.last()) {
            anchor = first + (last - first) / 2;
        }
        let next = pdf_active_window_prioritized(
            total,
            &visible,
            &prefetch,
            anchor,
            PDF_PAGE_BUFFER,
            PDF_MAX_ACTIVE_CANVASES,
        );
        if visible_pages.with_untracked(|cur| *cur != visible) {
            visible_pages.set(visible.clone());
        }
        scheduler
            .update_value(|s| s.update_viewport_layers(next.clone(), visible, prefetch, anchor));
        if active_window.with_untracked(|current| *current != next) {
            active_window.set(next);
        }
        pump_renders(scheduler);
    };

    let on_viewport_intersection = StoredValue::new_local(
        Closure::<dyn FnMut(js_sys::Array)>::new(move |entries: js_sys::Array| {
            let Some(total) = pages.try_with_untracked(Vec::len) else {
                return;
            };
            let _ = scheduler.try_update_value(|s| {
                for entry in entries.iter() {
                    let entry: IntersectionObserverEntry = entry.unchecked_into();
                    let Some(index) = entry
                        .target()
                        .get_attribute("data-page")
                        .and_then(|s| s.parse::<usize>().ok())
                        .filter(|&index| index < total)
                    else {
                        continue;
                    };
                    if entry.is_intersecting() {
                        s.visible.insert(index);
                    } else {
                        s.visible.remove(&index);
                    }
                }
            });
            recompute_window();
        }),
    );

    let on_prefetch_intersection = StoredValue::new_local(
        Closure::<dyn FnMut(js_sys::Array)>::new(move |entries: js_sys::Array| {
            let Some(total) = pages.try_with_untracked(Vec::len) else {
                return;
            };
            let _ = scheduler.try_update_value(|s| {
                for entry in entries.iter() {
                    let entry: IntersectionObserverEntry = entry.unchecked_into();
                    let Some(index) = entry
                        .target()
                        .get_attribute("data-page")
                        .and_then(|s| s.parse::<usize>().ok())
                        .filter(|&index| index < total)
                    else {
                        continue;
                    };
                    if entry.is_intersecting() {
                        s.prefetch.insert(index);
                    } else {
                        s.prefetch.remove(&index);
                    }
                }
            });
            recompute_window();
        }),
    );

    container.on_load(move |element| {
        let root = element.closest(".viewer-content").ok().flatten();

        let vp_opts = IntersectionObserverInit::new();
        vp_opts.set_root(root.as_ref());
        vp_opts.set_root_margin("0px");
        let vp_res = on_viewport_intersection.with_value(|cb| {
            IntersectionObserver::new_with_options(cb.as_ref().unchecked_ref(), &vp_opts)
        });

        let pf_opts = IntersectionObserverInit::new();
        pf_opts.set_root(root.as_ref());
        pf_opts.set_root_margin("200px 0px");
        let pf_res = on_prefetch_intersection.with_value(|cb| {
            IntersectionObserver::new_with_options(cb.as_ref().unchecked_ref(), &pf_opts)
        });

        match (vp_res, pf_res) {
            (Ok(vp), Ok(pf)) => {
                viewport_observer.set_value(Some(vp));
                prefetch_observer.set_value(Some(pf));
                observer_ready.set(true);
            }
            (Err(e), _) | (_, Err(e)) => failed.set(Some(format_pdf_open_error(&js_error(e)))),
        }
    });

    let open_document = move || {
        if let Some(prev_cancel) = doc_cancel.try_get_value() {
            prev_cancel.cancel();
        }
        let next_cancel = CancelSignal::default();
        let _ = doc_cancel.try_set_value(next_cancel.clone());
        let next_gen = doc_gen
            .try_get_untracked()
            .unwrap_or(0)
            .wrapping_add(1)
            .max(1);
        let _ = doc_gen.try_set(next_gen);
        scheduler.try_update_value(PdfRenderScheduler::clear);
        if let Some(old_pdf) = pdf_handle.try_update_value(Option::take).flatten() {
            workers::close_pdf(old_pdf);
        }
        let _ = pages.try_set(Vec::new());
        let _ = max_canvases.try_set(PDF_MAX_ACTIVE_CANVASES);
        let _ = truncated_total.try_set(None);
        let _ = active_window.try_set(0..0);
        let _ = visible_pages.try_set(BTreeSet::new());
        let _ = failed.try_set(None);

        let Some(data) = data_stored.try_get_value() else {
            return;
        };
        spawn_local(async move {
            match workers::open_pdf_cancellable(&data, &next_cancel).await {
                Ok(Some((pdf, dims))) => {
                    if here.try_get_value().is_none()
                        || next_cancel.is_cancelled()
                        || doc_gen.try_get_untracked() != Some(next_gen)
                    {
                        workers::close_pdf(pdf);
                        return;
                    }
                    pdf_handle.set_value(Some(pdf));
                    let (dims, total_pages) = cap_pdf_pages(dims);
                    let doc_max_canvases = dims.len().clamp(1, PDF_MAX_ACTIVE_CANVASES);
                    max_canvases.set(doc_max_canvases);
                    if total_pages > dims.len() {
                        truncated_total.set(Some(total_pages));
                    }
                    let initial = pdf_active_window(
                        dims.len(),
                        &BTreeSet::new(),
                        0,
                        PDF_PAGE_BUFFER,
                        PDF_MAX_ACTIVE_CANVASES,
                    );
                    scheduler.update_value(|s| {
                        s.update_viewport_layers(
                            initial.clone(),
                            BTreeSet::new(),
                            BTreeSet::new(),
                            0,
                        )
                    });
                    active_window.set(initial);
                    pages.set(
                        dims.into_iter()
                            .enumerate()
                            .map(|(index, (width, height))| (next_gen, index, width, height))
                            .collect(),
                    );
                    pump_renders(scheduler);
                }
                Ok(None) => {}
                Err(e) => {
                    if here.try_get_value().is_some()
                        && !next_cancel.is_cancelled()
                        && doc_gen.try_get_untracked() == Some(next_gen)
                    {
                        let _ = failed.try_set(Some(format_pdf_open_error(&e)));
                    }
                }
            }
        });
    };

    open_document();

    on_cleanup(move || {
        if let Some(sig) = doc_cancel.try_get_value() {
            sig.cancel();
        }
        scheduler.try_update_value(PdfRenderScheduler::clear);
        if let Some(shared) = viewport_observer.try_update_value(Option::take).flatten() {
            shared.disconnect();
            shared.take_records();
        }
        if let Some(shared) = prefetch_observer.try_update_value(Option::take).flatten() {
            shared.disconnect();
            shared.take_records();
        }
        if let Some(pdf) = pdf_handle.try_update_value(Option::take).flatten() {
            workers::close_pdf(pdf);
        }
    });

    let reopen_cb = Callback::new(move |()| open_document());

    view! {
        <div class="pdf" node_ref=container>
            {move || {
                truncated_total.get().map(|total| {
                    view! {
                        <p class="preview-note">
                            {format!("Showing the first {MAX_PDF_PAGES} of {total} pages.")}
                        </p>
                    }
                })
            }}
            <For
                each=move || pages.get()
                key=|(generation, index, _, _)| (*generation, *index)
                children=move |(_, index, width, height)| {
                    let pdf = pdf_handle.get_value().expect("the PDF is open before its pages are listed");
                    let doc_max_canvases = max_canvases.get_untracked();
                    view! {
                        <PdfPageSlot
                            pdf
                            index
                            width
                            height
                            max_canvases=doc_max_canvases
                            active_window
                            visible_pages
                            scheduler
                            viewport_observer
                            prefetch_observer
                            observer_ready
                            on_reopen=reopen_cb
                        />
                    }
                }
            />
        </div>
        {move || {
            failed.get().map(|msg| {
                view! {
                    <div class="pdf-open-error" role="status">
                        <p class="no-preview">{msg}</p>
                        <button
                            type="button"
                            class="btn small"
                            on:click=move |_| reopen_cb.run(())
                        >
                            "Reopen PDF"
                        </button>
                    </div>
                }
            })
        }}
    }
}

#[component]
fn PdfPageSlot(
    pdf: workers::Pdf,
    index: usize,
    width: f64,
    height: f64,
    max_canvases: usize,
    active_window: RwSignal<Range<usize>>,
    visible_pages: RwSignal<BTreeSet<usize>>,
    scheduler: RenderQueue,
    viewport_observer: StoredValue<Option<IntersectionObserver>, LocalStorage>,
    prefetch_observer: StoredValue<Option<IntersectionObserver>, LocalStorage>,
    observer_ready: RwSignal<bool>,
    on_reopen: Callback<()>,
) -> impl IntoView {
    let slot_ref = NodeRef::<html::Div>::new();
    let (vb_w, vb_h) = pdf_slot_viewbox_dims(width, height);
    let view_box = format!("0 0 {vb_w} {vb_h}");
    let is_active = Memo::new(move |_| active_window.with(|w| w.contains(&index)));
    let is_visible =
        Memo::new(move |_| visible_pages.with(|vis| vis.is_empty() || vis.contains(&index)));
    Effect::new(move || {
        if observer_ready.get()
            && let Some(el) = slot_ref.get()
        {
            if let Some(vp) = viewport_observer.get_value() {
                vp.observe(&el);
            }
            if let Some(pf) = prefetch_observer.get_value() {
                pf.observe(&el);
            }
        }
    });
    on_cleanup(move || {
        if let Some(el) = slot_ref.try_get_untracked().flatten() {
            if let Some(vp) = viewport_observer.try_get_value().flatten() {
                vp.unobserve(&el);
            }
            if let Some(pf) = prefetch_observer.try_get_value().flatten() {
                pf.unobserve(&el);
            }
        }
    });
    view! {
        // Strict CSP zero-inline-style intrinsic aspect sizer: the invisible `<svg viewBox>`
        // sizes `.pdf-page` to the exact page ratio without any `[style]` attribute (`P2-07`).
        <div
            class="pdf-page"
            node_ref=slot_ref
            data-page=index.to_string()
        >
            <svg class="pdf-page-sizer" viewBox=view_box aria-hidden="true"></svg>
            <Show when=move || is_active.get()>
                <PdfPageCanvas
                    pdf
                    index
                    page_w=width
                    page_h=height
                    max_canvases
                    is_visible
                    scheduler
                    on_reopen
                />
            </Show>
        </div>
    }
}

#[component]
fn PdfPageCanvas(
    pdf: workers::Pdf,
    index: usize,
    page_w: f64,
    page_h: f64,
    max_canvases: usize,
    is_visible: Memo<bool>,
    scheduler: RenderQueue,
    on_reopen: Callback<()>,
) -> impl IntoView {
    let canvas = NodeRef::<html::Canvas>::new();
    let element = StoredValue::new_local(None::<HtmlCanvasElement>);
    let resize_guard = StoredValue::new_local(None::<ResizeObserverGuard>);
    let mounted = StoredValue::new(true);
    let request_token = StoredValue::new(None::<u64>);
    let active_cancel = StoredValue::new_local(None::<CancelSignal>);
    // Track in-flight and painted `(css_width, high_res)` specs separately so failed renders never
    // block retries, resize reversals cancel obsolete renders before deduplication, and 1.25×
    // prefetched pages promote cleanly to 2× when scrolled into the viewport (`P2-09`, `P2-10`).
    let requested_spec = StoredValue::new(None::<RenderSpec>);
    let rendered_spec = StoredValue::new(None::<RenderSpec>);
    let drawn = RwSignal::new(false);
    let error = RwSignal::new(None::<String>);

    let cancel_in_flight = move || {
        let _ = requested_spec.try_set_value(None);
        if let Some(prev) = request_token.try_update_value(Option::take).flatten() {
            scheduler.try_update_value(|s| s.cancel(index, prev));
        }
        if let Some(Some(prev_cancel)) = active_cancel.try_update_value(Option::take) {
            prev_cancel.cancel();
        }
    };

    let enqueue_if_sized = move |canvas_el: &HtmlCanvasElement, force_retry: bool| {
        if mounted.try_get_value() != Some(true) || !canvas_el.is_connected() {
            return;
        }
        let css_width = canvas_el.client_width();
        if css_width <= 0 {
            return;
        }
        let need_high_res = is_visible.try_get_untracked().unwrap_or(true) || max_canvases <= 3;
        match decide_pdf_render_action(
            requested_spec.try_get_value().flatten(),
            rendered_spec.try_get_value().flatten(),
            css_width,
            need_high_res,
            force_retry,
        ) {
            PdfRenderAction::KeepInFlight => return,
            PdfRenderAction::CancelInFlightAndKeepRendered => {
                cancel_in_flight();
                return;
            }
            PdfRenderAction::CancelInFlightAndDispatch => {
                cancel_in_flight();
            }
        }
        let _ = requested_spec.try_set_value(Some((css_width, need_high_res)));
        let _ = error.try_set(None);
        let cancel = CancelSignal::default();
        let _ = active_cancel.try_set_value(Some(cancel.clone()));
        let job = RenderJob {
            pdf,
            page_w,
            page_h,
            target_css_width: css_width,
            target_high_res: need_high_res,
            max_canvases,
            canvas: canvas_el.clone(),
            mounted,
            request_token,
            requested_spec,
            rendered_spec,
            cancel,
            drawn,
            error,
        };
        if let Some(token) = scheduler
            .try_update_value(|s| s.enqueue(index, job))
            .flatten()
        {
            let _ = request_token.try_set_value(Some(token));
            pump_renders(scheduler);
        } else {
            let _ = requested_spec.try_set_value(None);
        }
    };

    let retry_page = move |_| {
        let _ = rendered_spec.try_set_value(None);
        cancel_in_flight();
        if let Some(canvas_el) = canvas.try_get_untracked().flatten() {
            enqueue_if_sized(&canvas_el, true);
        }
    };

    // Promote any 1.25× prefetched canvas to full 2× DPR when it scrolls into the real viewport.
    Effect::new(move || {
        if is_visible.get()
            && let Some(canvas_el) = canvas.try_get_untracked().flatten()
        {
            enqueue_if_sized(&canvas_el, false);
        }
    });

    Effect::new(move || {
        resize_guard.set_value(None);
        let Some(canvas_el) = canvas.get() else {
            return;
        };
        element.set_value(Some(canvas_el.clone()));
        let observed = canvas_el.clone();
        let on_resize = Closure::<dyn FnMut(js_sys::Array)>::new(move |_entries: js_sys::Array| {
            enqueue_if_sized(&observed, false);
        });
        if let Ok(observer) = ResizeObserver::new(on_resize.as_ref().unchecked_ref()) {
            observer.observe(&canvas_el);
            resize_guard.set_value(Some(ResizeObserverGuard {
                observer,
                _callback: on_resize,
            }));
            enqueue_if_sized(&canvas_el, false);
        } else {
            // Fallback when ResizeObserver is unavailable: render once layout settles.
            enqueue_if_sized(&canvas_el, false);
            if requested_spec.try_get_value().flatten().is_none() {
                request_animation_frame(move || enqueue_if_sized(&canvas_el, false));
            }
        }
    });
    on_cleanup(move || {
        mounted.try_set_value(false);
        resize_guard.try_set_value(None);
        cancel_in_flight();
        if let Some(el) = element
            .try_update_value(Option::take)
            .flatten()
            .or_else(|| canvas.try_get_untracked().flatten())
        {
            el.set_width(0);
            el.set_height(0);
        }
    });
    view! {
        <canvas
            node_ref=canvas
            data-page=index.to_string()
            data-drawn=move || drawn.get().then_some("yes")
            data-error=move || error.get()
        ></canvas>
        {move || {
            error.get().map(|err| {
                let offer_reopen = should_offer_pdf_reopen(&err, workers::is_pdf_handle_live(pdf));
                view! {
                    <div class="pdf-page-error" role="status">
                        <strong>{format!("Page {} failed to render", index + 1)}</strong>
                        <span>{err}</span>
                        <div class="pdf-page-error-actions">
                            <button type="button" class="btn small" on:click=retry_page>
                                "Retry"
                            </button>
                            {offer_reopen.then(|| {
                                view! {
                                    <button
                                        type="button"
                                        class="btn small primary"
                                        on:click=move |_| on_reopen.run(())
                                    >
                                        "Reopen PDF"
                                    </button>
                                }
                            })}
                        </div>
                    </div>
                }
            })
        }}
    }
}

/// Draw page `index` of `pdf` onto `canvas`, sharp up to 2× DPR while honoring the aggregate
/// canvas backing-pixel budget (`P2-10`). Returns `Ok(Some((css_width, high_res)))` when pixels
/// were painted, or `Ok(None)` when skipped due to zero width, resize, cancellation, or
/// supersession.
#[allow(clippy::too_many_arguments)]
async fn draw_page(
    pdf: workers::Pdf,
    index: usize,
    page_w: f64,
    page_h: f64,
    target_css_width: i32,
    target_high_res: bool,
    max_canvases: usize,
    canvas: &HtmlCanvasElement,
    mounted: StoredValue<bool>,
    request_token: StoredValue<Option<u64>>,
    token: u64,
    cancel: &CancelSignal,
) -> Result<Option<RenderSpec>, String> {
    let live_width = canvas.client_width();
    if live_width <= 0 || live_width != target_css_width {
        return Ok(None);
    }
    let dpr = web_sys::window().map_or(1.0, |window| window.device_pixel_ratio());
    let Some(width) = pdf_target_render_width(
        target_css_width,
        dpr,
        page_w,
        page_h,
        target_high_res,
        max_canvases,
    ) else {
        return Ok(None);
    };
    let Some(image) = workers::render_pdf_cancellable(pdf, index, width, cancel).await? else {
        return Ok(None);
    };
    if cancel.is_cancelled()
        || mounted.try_get_value() != Some(true)
        || !canvas.is_connected()
        || request_token.try_get_value().flatten() != Some(token)
        || canvas.client_width() != target_css_width
    {
        return Ok(None);
    }
    canvas.set_width(image.width());
    canvas.set_height(image.height());
    let context: CanvasRenderingContext2d = canvas
        .get_context("2d")
        .map_err(js_error)?
        .ok_or("no 2D context")?
        .unchecked_into();
    context.put_image_data(&image, 0.0, 0.0).map_err(js_error)?;
    Ok(Some((target_css_width, target_high_res)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatch_respects_the_worker_budget_until_a_render_finishes() {
        for limit in [1, 2] {
            let mut scheduler = PdfRenderScheduler::new(limit);
            scheduler.update_viewport(0..5, BTreeSet::new(), 0);
            let tokens: Vec<_> = (0..5)
                .map(|page| scheduler.enqueue(page, page).unwrap())
                .collect();
            for (page, &token) in tokens.iter().take(limit).enumerate() {
                assert_eq!(scheduler.next_dispatch(), Some((page, token, page)));
            }
            scheduler.finish(tokens[4]); // A queued token cannot release a worker slot.
            assert_eq!(scheduler.next_dispatch(), None);
            scheduler.finish(tokens[0]);
            assert_eq!(
                scheduler.next_dispatch(),
                Some((limit, tokens[limit], limit))
            );
            assert_eq!(scheduler.next_dispatch(), None);
        }
    }

    #[test]
    fn scrolling_prunes_old_requests_and_rejects_late_mounts() {
        let mut scheduler = PdfRenderScheduler::new(1);
        scheduler.update_viewport(0..3, BTreeSet::from([1]), 1);
        let active = scheduler.enqueue(1, ()).unwrap();
        scheduler.next_dispatch().unwrap();
        scheduler.enqueue(2, ()).unwrap();
        scheduler.update_viewport(10..13, BTreeSet::from([11]), 11);
        assert!(scheduler.pending.is_empty());
        assert_eq!(scheduler.enqueue(1, ()), None);
        let new = scheduler.enqueue(11, ()).unwrap();
        assert_eq!(scheduler.next_dispatch(), None);
        scheduler.finish(active);
        assert_eq!(scheduler.next_dispatch(), Some((11, new, ())));
        scheduler.finish(new);
        assert_eq!(scheduler.next_dispatch(), None);
    }

    #[test]
    fn dispatch_uses_current_visibility_distance_and_page_order() {
        let mut scheduler = PdfRenderScheduler::new(1);
        scheduler.update_viewport(0..10, BTreeSet::new(), 0);
        for page in [7, 1, 4, 8, 3, 5, 9] {
            scheduler.enqueue(page, ()).unwrap();
        }
        scheduler.update_viewport(0..10, BTreeSet::from([3, 7, 9]), 5);
        for expected in [3, 7, 9, 5, 4, 8, 1] {
            let (page, token, ()) = scheduler.next_dispatch().unwrap();
            assert_eq!(page, expected);
            scheduler.finish(token);
        }
        assert_eq!(scheduler.next_dispatch(), None);
    }

    #[test]
    fn canvas_cleanup_only_cancels_its_own_token_and_close_discards_the_queue() {
        let mut scheduler = PdfRenderScheduler::new(1);
        scheduler.update_viewport(0..3, BTreeSet::new(), 0);
        let old = scheduler.enqueue(0, "old canvas").unwrap();
        let new = scheduler.enqueue(0, "new canvas").unwrap();
        assert!(new > old);
        let cancelled = scheduler.enqueue(1, "unmounted").unwrap();
        scheduler.cancel(0, old);
        scheduler.cancel(1, cancelled);
        assert_eq!(scheduler.next_dispatch(), Some((0, new, "new canvas")));
        scheduler.finish(new);
        assert_eq!(scheduler.next_dispatch(), None);
        scheduler.enqueue(0, "pending").unwrap();
        scheduler.enqueue(2, "pending").unwrap();
        scheduler.clear();
        assert_eq!(scheduler.enqueue(0, "late frame"), None);
        assert_eq!(scheduler.next_dispatch(), None);
    }

    fn window(
        total: usize,
        visible: impl IntoIterator<Item = usize>,
        anchor: usize,
    ) -> Range<usize> {
        pdf_active_window(
            total,
            &visible.into_iter().collect(),
            anchor,
            PDF_PAGE_BUFFER,
            PDF_MAX_ACTIVE_CANVASES,
        )
    }

    #[test]
    fn empty_document_or_zero_canvas_budget_has_an_empty_window() {
        assert_eq!(window(0, [0], 0), 0..0);
        assert_eq!(pdf_active_window(20, &BTreeSet::from([7]), 7, 2, 0), 0..0);
    }

    #[test]
    fn small_documents_stay_within_their_page_count() {
        assert_eq!(window(1, [], 0), 0..1);
        assert_eq!(window(4, [1, 2], 0), 0..4);
    }

    #[test]
    fn visible_pages_are_buffered_and_clamped_at_either_end() {
        assert_eq!(window(200, [50], 0), 48..53);
        assert_eq!(window(200, [50, 52], 0), 48..55);
        assert_eq!(window(200, [199], 0), 197..200);
        assert_eq!(window(200, [0], 199), 0..3);
    }

    #[test]
    fn many_visible_pages_share_a_capped_window_at_their_midpoint() {
        assert_eq!(window(200, 10..=30, 0), 16..25);
        assert_eq!(window(200, 0..=8, 0), 0..9);
        assert_eq!(window(200, 191..200, 0), 191..200);
    }

    #[test]
    fn gaps_use_the_last_anchor_with_the_same_buffer_and_cap() {
        assert_eq!(window(200, [], 0), 0..3);
        assert_eq!(window(200, [], 50), 48..53);
        assert_eq!(pdf_active_window(200, &BTreeSet::new(), 50, 10, 9), 46..55);
        assert_eq!(
            pdf_active_window(200, &BTreeSet::new(), 199, 10, 9),
            191..200
        );
    }

    #[test]
    fn invalid_indices_and_oversized_buffers_stay_in_bounds() {
        assert_eq!(window(200, [50, 200, usize::MAX], usize::MAX), 48..53);
        assert_eq!(window(200, [200, usize::MAX], 7), 5..10);
        assert_eq!(window(200, [], usize::MAX), 197..200);
        let total = usize::MAX;
        assert_eq!(
            pdf_active_window(total, &BTreeSet::from([total - 1]), total, usize::MAX, 9),
            total - 9..total
        );
    }

    #[test]
    fn page_aspect_ratio_uses_letter_only_for_invalid_dimensions() {
        assert_eq!(pdf_aspect_ratio(595.5, 842.0), "595.5 / 842");
        for invalid in [0.0, -1.0, f64::NAN, f64::INFINITY] {
            assert_eq!(pdf_aspect_ratio(invalid, 842.0), "612 / 792");
            assert_eq!(pdf_aspect_ratio(595.5, invalid), "612 / 792");
        }
    }

    #[test]
    fn prioritized_window_anchors_top_visible_pages_over_prefetch_margin() {
        // Short landscape pages at top of document: pages 0..=15 visible in viewport and 0..=19
        // in 200 px prefetch margin MUST start at page 0..9 rather than leaving 0..4 blank (`P2-08`).
        let real_vis: BTreeSet<usize> = (0..=15).collect();
        let prefetch: BTreeSet<usize> = (0..=19).collect();
        assert_eq!(
            pdf_active_window_prioritized(
                30,
                &real_vis,
                &prefetch,
                0,
                PDF_PAGE_BUFFER,
                PDF_MAX_ACTIVE_CANVASES,
            ),
            0..9
        );

        // When fewer than 9 pages are genuinely visible, buffer stays bounded <= 9.
        let real_vis = BTreeSet::from([0, 1]);
        let prefetch: BTreeSet<usize> = (0..=14).collect();
        assert_eq!(
            pdf_active_window_prioritized(
                30,
                &real_vis,
                &prefetch,
                0,
                PDF_PAGE_BUFFER,
                PDF_MAX_ACTIVE_CANVASES,
            ),
            0..4
        );

        // Bottom of document anchors trailing pages when > 9 intersect so final pages stay reachable.
        let bottom_vis: BTreeSet<usize> = (15..=29).collect();
        assert_eq!(
            pdf_active_window_prioritized(
                30,
                &bottom_vis,
                &bottom_vis,
                22,
                PDF_PAGE_BUFFER,
                PDF_MAX_ACTIVE_CANVASES,
            ),
            21..30
        );

        // During fast-scroll gap (empty real_vis), falls back to prefetch set.
        assert_eq!(
            pdf_active_window_prioritized(
                30,
                &BTreeSet::new(),
                &BTreeSet::from([10, 11]),
                10,
                PDF_PAGE_BUFFER,
                PDF_MAX_ACTIVE_CANVASES,
            ),
            8..14
        );
    }

    #[test]
    fn pdf_target_render_width_enforces_aggregate_pixel_budget_and_copy_helpers() {
        // Ordinary Letter page at 860 CSS px, 2× DPR, 9 max canvases stays sharp at 1720 px.
        assert_eq!(
            pdf_target_render_width(860, 2.0, 612.0, 792.0, true, 9),
            Some(1720)
        );
        // Prefetch-only page when > 3 max canvases caps DPR at 1.25× to save raster budget.
        assert_eq!(
            pdf_target_render_width(860, 2.0, 612.0, 792.0, false, 9),
            Some(1075)
        );
        // Tall 1:4.75 and 1:10 portrait pages strictly obey the aggregate ceiling across all 9
        // active canvases without requiring canvas rebalancing on window expansion.
        for (pw, ph) in [(100.0, 475.0), (100.0, 1000.0)] {
            let aspect = pw / ph;
            let w = pdf_target_render_width(860, 2.0, pw, ph, true, 9).unwrap() as u64;
            let h = ((w as f64) / aspect).ceil() as u64;
            assert!(
                w * h * 9 <= PDF_MAX_AGGREGATE_PIXELS,
                "9x {w}x{h} exceeded aggregate ceiling"
            );
        }
        assert_eq!(pdf_target_render_width(0, 2.0, 612.0, 792.0, true, 9), None);

        assert!(
            format_pdf_open_error("PDF has too many pages (limit 200)")
                .contains(&format!("more than {MAX_PDF_PAGES} pages"))
        );
        assert!(is_pdf_worker_restart_error(
            "the preview restarted: open the file again"
        ));
        assert!(!is_pdf_worker_restart_error("corrupt page stream"));
        // Worker crashes/timeouts with dead handle and LRU-evicted handles offer Reopen PDF.
        assert!(should_offer_pdf_reopen("the preview failed", false));
        assert!(should_offer_pdf_reopen("the preview took too long", false));
        assert!(should_offer_pdf_reopen(
            e2ee_chat_preview::rpc::PDF_NO_SUCH_DOCUMENT_ERROR,
            true
        ));
        assert!(!should_offer_pdf_reopen("corrupt page stream", true));
    }

    #[test]
    fn pdf_render_decision_cancels_resize_reversals_and_promotes_prefetched_pages() {
        // Resize reversal A(860) -> B(600) in flight -> back to A(860) cancels B and keeps A.
        assert_eq!(
            decide_pdf_render_action(Some((600, true)), Some((860, true)), 860, true, false),
            PdfRenderAction::CancelInFlightAndKeepRendered
        );
        // Matching in-flight render is preserved without re-dispatching.
        assert_eq!(
            decide_pdf_render_action(Some((600, true)), Some((860, true)), 600, true, false),
            PdfRenderAction::KeepInFlight
        );
        // Prefetched 1.25× canvas promotes to 2× DPR when scrolled into the viewport.
        assert_eq!(
            decide_pdf_render_action(None, Some((860, false)), 860, true, false),
            PdfRenderAction::CancelInFlightAndDispatch
        );
        // Already-crisp 2× canvas does not downgrade when scrolling back into the prefetch margin.
        assert_eq!(
            decide_pdf_render_action(None, Some((860, true)), 860, false, false),
            PdfRenderAction::CancelInFlightAndKeepRendered
        );
        // Explicit Retry always cancels and dispatches even when width/quality match.
        assert_eq!(
            decide_pdf_render_action(Some((860, true)), Some((860, true)), 860, true, true),
            PdfRenderAction::CancelInFlightAndDispatch
        );
    }
}
