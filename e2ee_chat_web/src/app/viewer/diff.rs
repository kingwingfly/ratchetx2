//! Virtualized unified diff viewer with zero inline styles (binary power-of-two CSS spacers),
//! stable document-wide horizontal scroll sentinels, cached probe geometry, `RafSlot`-coalesced
//! scroll updates, and keyboard-focusable viewport (`P2-07`, `P2-11`, `P3-03`).

use std::{ops::Range, sync::Arc};

use leptos::{ev, html, prelude::*};
use wasm_bindgen::{JsCast, closure::Closure};
use web_sys::ResizeObserver;

use crate::{
    preview::{self, DiffLine, Kind},
    search::{VirtualLines, VirtualTextIndex},
};

use super::{super::common::RafSlot, ViewedPreview};

/// Diffs with more than this many lines switch from flat `<pre>` rendering to a fixed-line-height
/// virtualized viewport so up to `DIFF_LINES_MAX` (20,000) lines mount without freezing the UI.
pub(super) const VIRTUAL_THRESHOLD: usize = 500;
/// Extra rows mounted above and below the visible band in a virtualized [`DiffView`].
pub(super) const OVERSCAN: usize = 40;
/// Fallback row height in CSS pixels matching `--diff-line-height` until the DOM probe measures.
pub(super) const DEFAULT_DIFF_LINE_HEIGHT: f64 = 22.0;

/// Binary power-of-two spacer bit classes (`2^0..2^14`, supporting up to 32,767 exact rows with
/// zero inline styles and at most 15 static `<div>`s per padding region) (`P2-07`).
const DIFF_PAD_BITS: [(u32, &str); 15] = [
    (0, "diff-pad diff-pad-1"),
    (1, "diff-pad diff-pad-2"),
    (2, "diff-pad diff-pad-4"),
    (3, "diff-pad diff-pad-8"),
    (4, "diff-pad diff-pad-16"),
    (5, "diff-pad diff-pad-32"),
    (6, "diff-pad diff-pad-64"),
    (7, "diff-pad diff-pad-128"),
    (8, "diff-pad diff-pad-256"),
    (9, "diff-pad diff-pad-512"),
    (10, "diff-pad diff-pad-1024"),
    (11, "diff-pad diff-pad-2048"),
    (12, "diff-pad diff-pad-4096"),
    (13, "diff-pad diff-pad-8192"),
    (14, "diff-pad diff-pad-16384"),
];

fn diff_line_class(kind: DiffLine) -> &'static str {
    match kind {
        DiffLine::File => "diff-file",
        DiffLine::Hunk => "diff-hunk",
        DiffLine::Added => "diff-added",
        DiffLine::Removed => "diff-removed",
        DiffLine::Context => "diff-context",
    }
}

/// CSS `tab-size` applied to `.code` / `.diff` in `style.css`.
const DIFF_TAB_SIZE: usize = 4;

/// Approximate terminal column width of a line, expanding `\t` to `tab-size: 4` tab stops and
/// treating non-ASCII characters as double-width so tab-heavy and CJK/emoji lines are represented
/// in horizontal extent sentinels (`P3-03`).
fn approx_display_cols(line: &str) -> usize {
    let mut cols = 0usize;
    for ch in line.chars() {
        if ch == '\t' {
            cols += DIFF_TAB_SIZE - (cols % DIFF_TAB_SIZE);
        } else if ch.is_ascii() {
            cols += 1;
        } else {
            cols += 2;
        }
    }
    cols
}

/// Select up to two sentinel indices (`longest_by_chars`, `widest_by_cols`) so `.diff-spacer`
/// retains a stable document-wide horizontal scroll width even after long lines scroll out of the
/// virtualized window (`P3-03`).
pub(super) fn widest_diff_sentinel_indices(lines: &[(DiffLine, String)]) -> Vec<usize> {
    let mut best_chars: Option<(usize, usize)> = None;
    let mut best_cols: Option<(usize, usize)> = None;
    for (idx, (_, text)) in lines.iter().enumerate() {
        let chars = text.chars().count();
        if best_chars.is_none_or(|(_, best)| chars > best) {
            best_chars = Some((idx, chars));
        }
        let cols = approx_display_cols(text);
        if best_cols.is_none_or(|(_, best)| cols > best) {
            best_cols = Some((idx, cols));
        }
    }
    let mut out = Vec::with_capacity(2);
    if let Some((idx, len)) = best_chars
        && len > 0
    {
        out.push(idx);
    }
    if let Some((idx, len)) = best_cols
        && len > 0
        && !out.contains(&idx)
    {
        out.push(idx);
    }
    out
}

/// Compute the half-open slice `start..end` of diff rows to mount for a list of `total_lines`
/// fixed-height rows, clamped to `0..total_lines` with `overscan` rows on either side.
pub(super) fn virtual_window(
    total_lines: usize,
    scroll_top: f64,
    viewport_height: f64,
    line_height: f64,
    overscan: usize,
) -> Range<usize> {
    if total_lines == 0 {
        return 0..0;
    }
    let lh = if line_height.is_finite() && line_height > 0.0 {
        line_height
    } else {
        DEFAULT_DIFF_LINE_HEIGHT
    };
    let scroll = if scroll_top.is_finite() && scroll_top > 0.0 {
        scroll_top
    } else {
        0.0
    };
    let height = if viewport_height.is_finite() && viewport_height > 0.0 {
        viewport_height
    } else {
        0.0
    };
    let visible_start = ((scroll / lh).floor() as usize).min(total_lines);
    let visible_end = if height > 0.0 {
        (((scroll + height) / lh).ceil() as usize).min(total_lines)
    } else {
        visible_start
    };
    let start = visible_start.saturating_sub(overscan).min(total_lines);
    let end = visible_end.saturating_add(overscan).min(total_lines);
    start..end
}

/// Compute the viewport `scrollTop` that vertically centers `line_idx` inside a fixed-height
/// virtualized viewport whose line `0` starts at `top_offset` CSS pixels from the top of the
/// scrollable area.
pub(super) fn scroll_top_for_line(
    line_idx: usize,
    line_height: f64,
    viewport_height: f64,
    top_offset: f64,
) -> f64 {
    let lh = if line_height.is_finite() && line_height > 0.0 {
        line_height
    } else {
        DEFAULT_DIFF_LINE_HEIGHT
    };
    let vh = if viewport_height.is_finite() && viewport_height > 0.0 {
        viewport_height
    } else {
        0.0
    };
    let offset = if top_offset.is_finite() && top_offset > 0.0 {
        top_offset
    } else {
        0.0
    };
    let center = offset + (line_idx as f64) * lh + lh * 0.5;
    (center - vh * 0.5).max(0.0)
}

/// RAII wrapper keeping a `ResizeObserver` and its JS callback alive until dropped.
struct DiffResizeGuard {
    observer: ResizeObserver,
    _callback: Closure<dyn FnMut(js_sys::Array)>,
}

impl Drop for DiffResizeGuard {
    fn drop(&mut self) {
        self.observer.disconnect();
    }
}

fn measure_diff_line_height(probe_ref: NodeRef<html::Span>, fallback: f64) -> f64 {
    probe_ref
        .try_get_untracked()
        .flatten()
        .map(|el| el.get_bounding_client_rect().height())
        .filter(|h| h.is_finite() && *h > 1.0)
        .unwrap_or(fallback)
}

fn measure_diff_top_offset(viewport: &web_sys::Element, spacer_ref: NodeRef<html::Div>) -> f64 {
    let Some(spacer) = spacer_ref.try_get_untracked().flatten() else {
        return 0.0;
    };
    let offset = spacer.get_bounding_client_rect().top()
        - viewport.get_bounding_client_rect().top()
        + f64::from(viewport.scroll_top());
    if offset.is_finite() && offset >= 0.0 {
        offset
    } else {
        0.0
    }
}

fn diff_of(preview: &ViewedPreview) -> Option<&preview::Diff> {
    match &preview.kind {
        Kind::Diff(diff) => Some(diff),
        _ => None,
    }
}

/// Zero-inline-style vertical padding block representing exact `rows * var(--diff-line-height)`
/// height via 15 static power-of-two `<div>`s whose `hidden` attribute tracks `rows`'s bits
/// (`P2-07`).
#[component]
fn DiffRowPad(rows: Signal<usize>) -> impl IntoView {
    view! {
        <div class="diff-pad-group" aria-hidden="true">
            {DIFF_PAD_BITS
                .into_iter()
                .map(|(bit, class)| {
                    let mask = 1usize << bit;
                    view! { <div class=class hidden=move || (rows.get() & mask) == 0></div> }
                })
                .collect_view()}
        </div>
    }
}

#[component]
pub(super) fn DiffView(
    preview: Arc<ViewedPreview>,
    virtual_lines: RwSignal<Option<VirtualLines>, LocalStorage>,
) -> impl IntoView {
    let Some(diff) = diff_of(&preview) else {
        return view! { <div class="diff-preview"></div> }.into_any();
    };
    let notice = diff.notice();
    if diff.lines.len() <= VIRTUAL_THRESHOLD {
        return view! {
            <div class="diff-preview">
                {notice.map(|notice| view! { <p class="preview-note">{notice}</p> })}
                <pre class="code diff">
                    {diff
                        .lines
                        .iter()
                        .map(|(kind, line)| {
                            view! { <span class=diff_line_class(*kind)>{line.clone()}</span> }
                        })
                        .collect_view()}
                </pre>
            </div>
        }
        .into_any();
    }

    let total_lines = diff.lines.len();
    let sentinel_lines: Vec<String> = widest_diff_sentinel_indices(&diff.lines)
        .into_iter()
        .map(|idx| diff.lines[idx].1.clone())
        .collect();
    let viewport_ref = NodeRef::<html::Div>::new();
    let spacer_ref = NodeRef::<html::Div>::new();
    let window_ref = NodeRef::<html::Div>::new();
    let probe_ref = NodeRef::<html::Span>::new();
    // Cache probe geometry and only refresh on mount/resize instead of forcing synchronous layout
    // on every scroll tick (`P3-03`).
    let cached_line_height = StoredValue::new(DEFAULT_DIFF_LINE_HEIGHT);
    let cached_top_offset = StoredValue::new(0.0f64);
    let cached_viewport_h = StoredValue::new(800.0f64);
    let initial_window =
        virtual_window(total_lines, 0.0, 800.0, DEFAULT_DIFF_LINE_HEIGHT, OVERSCAN);
    let window = RwSignal::new(initial_window);
    let resize_guard = StoredValue::new_local(None::<DiffResizeGuard>);
    let scroll_raf = RafSlot::new();
    let here = StoredValue::new(());

    let refresh_geometry = move || {
        let Some(viewport) = viewport_ref.try_get_untracked().flatten() else {
            return;
        };
        let viewport_el: &web_sys::Element = viewport.as_ref();
        let lh = measure_diff_line_height(
            probe_ref,
            cached_line_height
                .try_get_value()
                .unwrap_or(DEFAULT_DIFF_LINE_HEIGHT),
        );
        let _ = cached_line_height.try_set_value(lh);
        let top = measure_diff_top_offset(viewport_el, spacer_ref);
        let _ = cached_top_offset.try_set_value(top);
        let vh = f64::from(viewport_el.client_height());
        if vh > 0.0 {
            let _ = cached_viewport_h.try_set_value(vh);
        }
    };

    let sync_viewport_from_cache = move || {
        let Some(viewport) = viewport_ref.try_get_untracked().flatten() else {
            return;
        };
        let viewport_el: &web_sys::Element = viewport.as_ref();
        let vh = cached_viewport_h.try_get_value().unwrap_or(0.0);
        if vh <= 0.0 {
            return;
        }
        let lh = cached_line_height
            .try_get_value()
            .unwrap_or(DEFAULT_DIFF_LINE_HEIGHT);
        let top_offset = cached_top_offset.try_get_value().unwrap_or(0.0);
        let content_scroll = (f64::from(viewport_el.scroll_top()) - top_offset).max(0.0);
        let next = virtual_window(total_lines, content_scroll, vh, lh, OVERSCAN);
        if window.with_untracked(|cur| *cur != next) {
            window.set(next);
        }
    };

    let sync_viewport_full = move || {
        refresh_geometry();
        sync_viewport_from_cache();
    };

    let scroll_to_line = move |target_line: usize| {
        refresh_geometry();
        let Some(viewport) = viewport_ref.try_get_untracked().flatten() else {
            return;
        };
        let viewport_el: &web_sys::Element = viewport.as_ref();
        let lh = cached_line_height
            .try_get_value()
            .unwrap_or(DEFAULT_DIFF_LINE_HEIGHT);
        let top_offset = cached_top_offset.try_get_value().unwrap_or(0.0);
        let vh = f64::from(viewport_el.client_height());
        let clamped_line = target_line.min(total_lines.saturating_sub(1));
        let target_scroll = scroll_top_for_line(clamped_line, lh, vh, top_offset);
        viewport_el.set_scroll_top(target_scroll.round() as i32);
        let actual_scroll = f64::from(viewport_el.scroll_top());
        let mut next = virtual_window(
            total_lines,
            (actual_scroll - top_offset).max(0.0),
            vh,
            lh,
            OVERSCAN,
        );
        if total_lines > 0 && !next.contains(&clamped_line) {
            next = virtual_window(
                total_lines,
                (target_scroll - top_offset).max(0.0),
                vh,
                lh,
                OVERSCAN,
            );
        }
        if window.with_untracked(|cur| *cur != next) {
            window.set(next);
        }
    };

    let search_preview = Arc::clone(&preview);
    let provider = VirtualLines::new(
        move || {
            let lines = diff_of(&search_preview)
                .map(|d| d.lines.as_slice())
                .unwrap_or(&[]);
            VirtualTextIndex::from_lines(lines.iter().map(|(_, line)| line.as_str()))
        },
        viewport_ref,
        window_ref,
        window,
        scroll_to_line,
    );
    let provider_id = provider.id();
    virtual_lines.set(Some(provider));

    Effect::new(move || {
        resize_guard.set_value(None);
        let Some(viewport) = viewport_ref.get() else {
            return;
        };
        let on_resize = Closure::<dyn FnMut(js_sys::Array)>::new(move |_entries: js_sys::Array| {
            sync_viewport_full();
        });
        if let Ok(observer) = ResizeObserver::new(on_resize.as_ref().unchecked_ref()) {
            observer.observe(&viewport);
            resize_guard.set_value(Some(DiffResizeGuard {
                observer,
                _callback: on_resize,
            }));
        }
        sync_viewport_full();
        if viewport.client_height() <= 0 {
            scroll_raf.schedule(move || {
                if here.try_get_value().is_some() {
                    sync_viewport_full();
                }
            });
        }
    });

    let window_resizes = window_event_listener(ev::resize, move |_| sync_viewport_full());

    on_cleanup(move || {
        window_resizes.remove();
        resize_guard.try_set_value(None);
        let _ = virtual_lines.try_update(|slot| {
            if slot.as_ref().is_some_and(|v| v.id() == provider_id) {
                *slot = None;
            }
        });
    });

    let top_pad_rows = Signal::derive(move || window.get().start);
    let bottom_pad_rows = Signal::derive(move || total_lines.saturating_sub(window.get().end));
    let render_preview = Arc::clone(&preview);

    view! {
        <div class="diff-preview virtual">
            {notice.map(|notice| view! { <p class="preview-note">{notice}</p> })}
            <div
                class="diff-viewport"
                node_ref=viewport_ref
                tabindex="0"
                role="region"
                aria-label="Diff preview"
                on:scroll=move |_| {
                    scroll_raf.schedule(move || {
                        if here.try_get_value().is_some() {
                            sync_viewport_from_cache();
                        }
                    });
                }
            >
                <pre class="code diff diff-virtual">
                    <span class="diff-probe" aria-hidden="true" node_ref=probe_ref></span>
                    <div class="diff-spacer" node_ref=spacer_ref>
                        {sentinel_lines
                            .into_iter()
                            .map(|line| {
                                view! {
                                    <span class="diff-width-sentinel" aria-hidden="true">{line}</span>
                                }
                            })
                            .collect_view()}
                        <DiffRowPad rows=top_pad_rows />
                        <div class="diff-window" node_ref=window_ref>
                            <For
                                each=move || window.get()
                                key=|&idx| idx
                                children=move |idx| {
                                    let (kind, line) = diff_of(&render_preview)
                                        .and_then(|d| d.lines.get(idx))
                                        .map(|(k, l)| (*k, l.clone()))
                                        .unwrap_or((DiffLine::Context, String::new()));
                                    view! {
                                        <span class=diff_line_class(kind) data-line=idx.to_string()>
                                            {line}
                                        </span>
                                    }
                                }
                            />
                        </div>
                        <DiffRowPad rows=bottom_pad_rows />
                    </div>
                </pre>
            </div>
        </div>
    }
    .into_any()
}
