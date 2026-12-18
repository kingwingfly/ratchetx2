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

use crate::{util::js_error, workers};

pub(super) const MAX_PDF_PAGES: usize = e2ee_chat_preview::rpc::MAX_PAGES;
const PDF_MIN_ASPECT_RATIO: f64 = 0.1;
const PDF_MAX_ASPECT_RATIO: f64 = 10.0;
const PDF_PAGE_BUFFER: usize = 2;
const PDF_MAX_ACTIVE_CANVASES: usize = 9;
const PDF_MAX_IN_FLIGHT_RENDERS: usize = 1;

struct PdfRenderScheduler<T> {
    max_in_flight: usize,
    in_flight: BTreeSet<u64>,
    pending: BTreeMap<usize, (u64, T)>,
    last_token: u64,
    active_window: Range<usize>,
    visible: BTreeSet<usize>,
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
            (
                !self.visible.contains(&page),
                page.abs_diff(self.anchor),
                page,
            )
        })?;
        let (token, job) = self.pending.remove(&page)?;
        self.in_flight.insert(token);
        Some((page, token, job))
    }

    fn finish(&mut self, token: u64) {
        self.in_flight.remove(&token);
    }

    fn clear(&mut self) {
        self.update_viewport(0..0, BTreeSet::new(), 0);
    }
}

struct RenderJob {
    pdf: workers::Pdf,
    canvas: HtmlCanvasElement,
    mounted: StoredValue<bool>,
    request_token: StoredValue<Option<u64>>,
    drawn: RwSignal<bool>,
    error: RwSignal<Option<String>>,
}

impl RenderJob {
    fn is_current(&self, token: u64) -> bool {
        self.mounted.try_get_value() == Some(true)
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
                    &job.canvas,
                    job.mounted,
                    job.request_token,
                    token,
                )
                .await;
                if job.is_current(token) {
                    match result {
                        Ok(true) => {
                            job.error.set(None);
                            job.drawn.set(true);
                        }
                        Ok(false) => {}
                        Err(e) => job.error.set(Some(e)),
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

pub(super) fn pdf_aspect_ratio(width: f64, height: f64) -> String {
    if !width.is_finite() || !height.is_finite() || width <= 0.0 || height <= 0.0 {
        return "612 / 792".to_string();
    }
    let ratio = width / height;
    if !ratio.is_finite() || ratio <= 0.0 {
        return "612 / 792".to_string();
    }
    if ratio < PDF_MIN_ASPECT_RATIO {
        "1 / 10".to_string()
    } else if ratio > PDF_MAX_ASPECT_RATIO {
        "10 / 1".to_string()
    } else {
        format!("{width} / {height}")
    }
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

/// Every page has a sized slot. A single observer selects the slots that need canvases.
#[component]
pub(super) fn PdfView(data: Arc<session::protocol::Zeroizing<Vec<u8>>>) -> impl IntoView {
    let container = NodeRef::<html::Div>::new();
    let pdf_handle = StoredValue::new_local(None::<workers::Pdf>);
    let pages = RwSignal::new(Vec::<(usize, f64, f64)>::new());
    let truncated_total = RwSignal::new(None::<usize>);
    let active_window = RwSignal::new(0..0);
    let scheduler = RenderQueue::new_local(PdfRenderScheduler::new(PDF_MAX_IN_FLIGHT_RENDERS));
    let failed = RwSignal::new(None::<String>);
    let here = StoredValue::new(());

    let observer = StoredValue::new_local(None::<IntersectionObserver>);
    let observer_ready = RwSignal::new(false);
    let on_intersection = StoredValue::new_local(Closure::<dyn FnMut(js_sys::Array)>::new(
        move |entries: js_sys::Array| {
            let Some(total) = pages.try_with_untracked(Vec::len) else {
                return;
            };
            let (mut visible, mut anchor) = scheduler.with_value(|s| (s.visible.clone(), s.anchor));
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
                    visible.insert(index);
                } else {
                    visible.remove(&index);
                }
            }
            if let (Some(&first), Some(&last)) = (visible.first(), visible.last()) {
                anchor = first + (last - first) / 2;
            }
            let next = pdf_active_window(
                total,
                &visible,
                anchor,
                PDF_PAGE_BUFFER,
                PDF_MAX_ACTIVE_CANVASES,
            );
            scheduler.update_value(|s| s.update_viewport(next.clone(), visible, anchor));
            if active_window.with_untracked(|current| *current != next) {
                active_window.set(next);
            }
            pump_renders(scheduler);
        },
    ));
    container.on_load(move |element| {
        let options = IntersectionObserverInit::new();
        let root = element.closest(".viewer-content").ok().flatten();
        options.set_root(root.as_ref());
        options.set_root_margin("200px 0px");
        let result = on_intersection.with_value(|callback| {
            IntersectionObserver::new_with_options(callback.as_ref().unchecked_ref(), &options)
        });
        match result {
            Ok(shared) => {
                observer.set_value(Some(shared));
                observer_ready.set(true);
            }
            Err(e) => failed.set(Some(js_error(e))),
        }
    });

    spawn_local(async move {
        match workers::open_pdf(&data).await {
            Ok((pdf, dims)) => {
                if here.try_get_value().is_none() {
                    workers::close_pdf(pdf);
                    return;
                }
                pdf_handle.set_value(Some(pdf));
                let (dims, total_pages) = cap_pdf_pages(dims);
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
                scheduler.update_value(|s| s.update_viewport(initial.clone(), BTreeSet::new(), 0));
                active_window.set(initial);
                pages.set(
                    dims.into_iter()
                        .enumerate()
                        .map(|(index, (width, height))| (index, width, height))
                        .collect(),
                );
                pump_renders(scheduler);
            }
            Err(e) => {
                failed.try_set(Some(e));
            }
        }
    });
    on_cleanup(move || {
        scheduler.try_update_value(PdfRenderScheduler::clear);
        if let Some(shared) = observer.try_update_value(Option::take).flatten() {
            shared.disconnect();
            // Discard pending entries before the callback is dropped.
            shared.take_records();
        }
        if let Some(pdf) = pdf_handle.try_update_value(Option::take).flatten() {
            workers::close_pdf(pdf);
        }
    });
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
                key=|(index, _, _)| *index
                children=move |(index, width, height)| {
                    let pdf = pdf_handle.get_value().expect("the PDF is open before its pages are listed");
                    view! {
                        <PdfPageSlot pdf index width height active_window scheduler observer observer_ready />
                    }
                }
            />
        </div>
        {move || {
            failed.get().map(|e| view! { <p class="no-preview">{format!("The PDF does not show: {e}")}</p> })
        }}
    }
}

#[component]
fn PdfPageSlot(
    pdf: workers::Pdf,
    index: usize,
    width: f64,
    height: f64,
    active_window: RwSignal<Range<usize>>,
    scheduler: RenderQueue,
    observer: StoredValue<Option<IntersectionObserver>, LocalStorage>,
    observer_ready: RwSignal<bool>,
) -> impl IntoView {
    let slot_ref = NodeRef::<html::Div>::new();
    let aspect = pdf_aspect_ratio(width, height);
    let is_active = Memo::new(move |_| active_window.with(|w| w.contains(&index)));
    Effect::new(move || {
        if observer_ready.get()
            && let Some(el) = slot_ref.get()
            && let Some(shared) = observer.get_value()
        {
            shared.observe(&el);
        }
    });
    on_cleanup(move || {
        if let Some(el) = slot_ref.try_get_untracked().flatten()
            && let Some(shared) = observer.try_get_value().flatten()
        {
            shared.unobserve(&el);
        }
    });
    view! {
        // A flex item's automatic minimum height can otherwise let the initial canvas
        // dimensions stretch short pages.
        <div
            class="pdf-page"
            node_ref=slot_ref
            style:aspect-ratio=aspect
            style:min-height="0"
            data-page=index.to_string()
        >
            <Show when=move || is_active.get()>
                <PdfPageCanvas pdf index scheduler />
            </Show>
        </div>
    }
}

#[component]
fn PdfPageCanvas(pdf: workers::Pdf, index: usize, scheduler: RenderQueue) -> impl IntoView {
    let canvas = NodeRef::<html::Canvas>::new();
    let element = StoredValue::new_local(None::<HtmlCanvasElement>);
    let resize_guard = StoredValue::new_local(None::<ResizeObserverGuard>);
    let mounted = StoredValue::new(true);
    let request_token = StoredValue::new(None::<u64>);
    let last_width = StoredValue::new(0i32);
    let drawn = RwSignal::new(false);
    let error = RwSignal::new(None::<String>);
    let enqueue_if_sized = move |canvas_el: &HtmlCanvasElement| {
        if mounted.try_get_value() != Some(true) || !canvas_el.is_connected() {
            return;
        }
        let css_width = canvas_el.client_width();
        if css_width <= 0 || last_width.try_get_value() == Some(css_width) {
            return;
        }
        last_width.try_set_value(css_width);
        if let Some(prev) = request_token.try_get_value().flatten() {
            scheduler.try_update_value(|s| s.cancel(index, prev));
        }
        let job = RenderJob {
            pdf,
            canvas: canvas_el.clone(),
            mounted,
            request_token,
            drawn,
            error,
        };
        if let Some(token) = scheduler
            .try_update_value(|s| s.enqueue(index, job))
            .flatten()
        {
            request_token.try_set_value(Some(token));
            pump_renders(scheduler);
        }
    };
    Effect::new(move || {
        resize_guard.set_value(None);
        let Some(canvas_el) = canvas.get() else {
            return;
        };
        element.set_value(Some(canvas_el.clone()));
        let observed = canvas_el.clone();
        let on_resize = Closure::<dyn FnMut(js_sys::Array)>::new(move |_entries: js_sys::Array| {
            enqueue_if_sized(&observed);
        });
        if let Ok(observer) = ResizeObserver::new(on_resize.as_ref().unchecked_ref()) {
            observer.observe(&canvas_el);
            resize_guard.set_value(Some(ResizeObserverGuard {
                observer,
                _callback: on_resize,
            }));
            enqueue_if_sized(&canvas_el);
        } else {
            // Fallback when ResizeObserver is unavailable: render once layout settles.
            enqueue_if_sized(&canvas_el);
            if last_width.try_get_value() == Some(0) {
                request_animation_frame(move || enqueue_if_sized(&canvas_el));
            }
        }
    });
    on_cleanup(move || {
        mounted.try_set_value(false);
        resize_guard.try_set_value(None);
        if let Some(token) = request_token.try_get_value().flatten() {
            scheduler.try_update_value(|s| s.cancel(index, token));
        }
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
            style:display="block"
            style:width="100%"
            style:height="100%"
            data-page=index.to_string()
            data-drawn=move || drawn.get().then_some("yes")
            data-error=move || error.get()
        ></canvas>
    }
}

/// Draw page `index` of `pdf` onto `canvas`, as sharp as the screen shows it, at most twice as
/// sharp as CSS pixels. Returns `Ok(true)` when pixels were painted, or `Ok(false)` when skipped
/// due to zero width or supersession.
async fn draw_page(
    pdf: workers::Pdf,
    index: usize,
    canvas: &HtmlCanvasElement,
    mounted: StoredValue<bool>,
    request_token: StoredValue<Option<u64>>,
    token: u64,
) -> Result<bool, String> {
    let css_width = canvas.client_width();
    if css_width <= 0 {
        return Ok(false);
    }
    let ratio = web_sys::window()
        .map_or(1.0, |window| window.device_pixel_ratio())
        .clamp(1.0, 2.0);
    let width = (f64::from(css_width) * ratio).round().max(1.0) as u32;
    let image = workers::render_pdf(pdf, index, width).await?;
    if mounted.try_get_value() != Some(true)
        || !canvas.is_connected()
        || request_token.try_get_value().flatten() != Some(token)
    {
        return Ok(false);
    }
    canvas.set_width(image.width());
    canvas.set_height(image.height());
    let context: CanvasRenderingContext2d = canvas
        .get_context("2d")
        .map_err(js_error)?
        .ok_or("no 2D context")?
        .unchecked_into();
    context.put_image_data(&image, 0.0, 0.0).map_err(js_error)?;
    Ok(true)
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
}
