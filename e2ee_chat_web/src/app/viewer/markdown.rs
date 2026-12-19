//! Syntax-highlighted code viewer, Markdown preview, and bounded fenced-block enhancement
//! (syntax highlighting & Mermaid diagrams) with cooperative worker cancellation (`P2-05`).

use base64::{Engine as _, prelude::BASE64_STANDARD};
use e2ee_chat_preview::{
    language,
    rpc::{DIAGRAM_SOURCE_MAX, HIGHLIGHT_MAX},
    validate_highlight_html,
};
use leptos::{ev, html, prelude::*, task::spawn_local};
use wasm_bindgen::JsCast;

use crate::{
    icon::{Icon, icon},
    util::{CancelSignal, js_error, percent_decode},
    workers,
};

use super::slides::Slides;

/// Maximum number of fenced code / Mermaid blocks enhanced per Markdown document or slide.
pub(in crate::app) const MAX_ENHANCE_BLOCKS: usize = 64;

/// Per-representation syntax-highlighting lifecycle preventing duplicate queued worker requests
/// and isolating highlighting errors between Formatted and Original JSON views (`Round 7d`).
#[derive(Clone, Default)]
enum HighlightState {
    #[default]
    Idle,
    Pending,
    Ready(String),
    Failed(String),
}

#[component]
pub(super) fn CodeView(
    text: String,
    language: Option<&'static str>,
    #[prop(optional_no_strip)] original: Option<String>,
) -> impl IntoView {
    let has_original = original.is_some();
    let show_original = RwSignal::new(false);
    let formatted_plain = StoredValue::new(text);
    let original_plain = StoredValue::new(original);
    let formatted_state = RwSignal::new(HighlightState::Idle);
    let original_state = RwSignal::new(HighlightState::Idle);
    let here = StoredValue::new(());
    let cancel = StoredValue::new_local(CancelSignal::default());
    on_cleanup(move || {
        if let Some(sig) = cancel.try_get_value() {
            sig.cancel();
        }
    });

    let launch_highlight = move |for_original: bool| {
        let lang_name = language.or_else(|| (for_original && has_original).then_some("json"));
        let Some(lang) = lang_name.and_then(language::of_block) else {
            return;
        };
        let target_signal = if for_original {
            original_state
        } else {
            formatted_state
        };
        if !target_signal.with_untracked(|state| matches!(state, HighlightState::Idle)) {
            return;
        }
        let source = if for_original {
            original_plain.with_value(|opt| opt.clone())
        } else {
            Some(formatted_plain.get_value())
        };
        let Some(source) = source.filter(|s| s.len() <= HIGHLIGHT_MAX) else {
            return;
        };
        target_signal.set(HighlightState::Pending);
        let req_cancel = cancel.get_value();
        spawn_local(async move {
            let result = match workers::highlight_cancellable(lang, &source, &req_cancel).await {
                Ok(Some(html)) => match validate_highlight_html(&html) {
                    Ok(()) => Ok(Some(html)),
                    Err(e) => Err(e),
                },
                Ok(None) => Ok(None),
                Err(e) => Err(e),
            };
            if here.try_get_value().is_some() && !req_cancel.is_cancelled() {
                match result {
                    Ok(Some(html)) => target_signal.set(HighlightState::Ready(html)),
                    Ok(None) => target_signal.set(HighlightState::Idle),
                    Err(e) => target_signal.set(HighlightState::Failed(e)),
                }
            }
        });
    };

    launch_highlight(false);

    let active_error = move || {
        let signal = if show_original.get() {
            original_state
        } else {
            formatted_state
        };
        signal.with(|state| match state {
            HighlightState::Failed(e) => Some(e.clone()),
            _ => None,
        })
    };

    view! {
        <Show when=move || has_original>
            <div class="preview-bar code-view-bar" data-search-exclude="true">
                <span class="code-view-label">
                    {move || if show_original.get() { "Original JSON" } else { "Formatted JSON" }}
                </span>
                <div class="code-view-toggle" role="group" aria-label="JSON view">
                    <button
                        type="button"
                        class="code-view-btn"
                        aria-pressed=move || (!show_original.get()).to_string()
                        on:click=move |_| {
                            show_original.set(false);
                            launch_highlight(false);
                        }
                    >
                        "Formatted"
                    </button>
                    <button
                        type="button"
                        class="code-view-btn"
                        aria-pressed=move || show_original.get().to_string()
                        on:click=move |_| {
                            show_original.set(true);
                            launch_highlight(true);
                        }
                    >
                        "Original"
                    </button>
                </div>
            </div>
        </Show>
        <pre class="code" data-error=active_error>
            {move || {
                let is_orig = show_original.get();
                let active_lang = language.or_else(|| (is_orig && has_original).then_some("json"));
                let state = if is_orig {
                    original_state.get()
                } else {
                    formatted_state.get()
                };
                match state {
                    HighlightState::Ready(html) => {
                        view! { <code data-lang=active_lang inner_html=html></code> }.into_any()
                    }
                    HighlightState::Idle | HighlightState::Pending | HighlightState::Failed(_) => {
                        let raw = if is_orig {
                            original_plain
                                .with_value(|opt| opt.clone())
                                .unwrap_or_else(|| formatted_plain.get_value())
                        } else {
                            formatted_plain.get_value()
                        };
                        view! { <code data-lang=active_lang>{raw}</code> }.into_any()
                    }
                }
            }}
        </pre>
    }
    .into_any()
}

/// Resolve a same-document `#fragment` href into `(raw, percent_decoded)` target ID candidates,
/// matching native HTML fragment lookup without mutating `location.hash`.
pub(in crate::app) fn preview_fragment_candidates(href: &str) -> Option<(String, Option<String>)> {
    let raw = href.strip_prefix('#')?;
    if raw.is_empty() {
        return Some((String::new(), None));
    }
    let decoded = percent_decode(raw).filter(|decoded| decoded != raw);
    Some((raw.to_string(), decoded))
}

/// Highlight fenced code and draw diagrams inside a sanitized Markdown document or slide, and
/// scroll/focus same-document `#…` anchor links (such as footnotes) inside the preview without
/// mutating browser history or `location.hash`. Cancels queued enhancement calls on cleanup
/// (`P2-05`).
#[component]
pub(super) fn Enhanced(children: Children) -> impl IntoView {
    let node = NodeRef::<html::Div>::new();
    let active_cancel = StoredValue::new_local(None::<CancelSignal>);
    Effect::new(move || {
        if let Some(Some(prev)) = active_cancel.try_update_value(Option::take) {
            prev.cancel();
        }
        if let Some(element) = node.get() {
            let cancel = CancelSignal::default();
            let _ = active_cancel.try_set_value(Some(cancel.clone()));
            enhance(&element, cancel);
        }
    });
    on_cleanup(move || {
        if let Some(Some(sig)) = active_cancel.try_update_value(Option::take) {
            sig.cancel();
        }
    });
    let on_click = move |event: ev::MouseEvent| {
        let Some(target) = event
            .target()
            .and_then(|target| target.dyn_into::<web_sys::Element>().ok())
        else {
            return;
        };
        let Ok(Some(anchor)) = target.closest("a[href]") else {
            return;
        };
        let Some(href) = anchor.get_attribute("href") else {
            return;
        };
        let Some((raw_id, decoded_id)) = preview_fragment_candidates(&href) else {
            return;
        };
        event.prevent_default();
        if raw_id.is_empty() {
            return;
        }
        if let Some(container) = node.get_untracked() {
            let candidates = select(&container, "[id]");
            let matched = candidates
                .iter()
                .find(|el| el.get_attribute("id").as_deref() == Some(raw_id.as_str()))
                .or_else(|| {
                    let decoded = decoded_id.as_deref()?;
                    candidates
                        .iter()
                        .find(|el| el.get_attribute("id").as_deref() == Some(decoded))
                });
            if let Some(element) = matched {
                element.scroll_into_view();
                // Move keyboard focus to the target (matching native fragment navigation) without
                // altering Tab order or mutating the URL.
                if let Ok(html_el) = element.clone().dyn_into::<web_sys::HtmlElement>() {
                    if !html_el.has_attribute("tabindex") {
                        let _ = html_el.set_attribute("tabindex", "-1");
                    }
                    let _ = html_el.focus();
                }
            }
        }
    };
    view! {
        <div class="enhanced" node_ref=node on:click=on_click>
            {children()}
        </div>
    }
}

/// The elements in `element` that `selector` selects.
fn select(element: &web_sys::Element, selector: &str) -> Vec<web_sys::Element> {
    let Ok(nodes) = element.query_selector_all(selector) else {
        return Vec::new();
    };
    (0..nodes.length())
        .filter_map(|i| nodes.item(i)?.dyn_into().ok())
        .collect()
}

/// Enhancement decision for a single `pre > code[data-lang]` block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::app) enum EnhancePlan {
    Diagram,
    Highlight(&'static language::Language),
    Skip(&'static str),
}

/// Decide whether a fenced block with language tag `info` and `byte_len` bytes should be sent to
/// a worker, given `scheduled` blocks already queued in this document.
pub(in crate::app) fn plan_enhance_block(
    info: &str,
    byte_len: usize,
    scheduled: usize,
) -> Option<EnhancePlan> {
    if info.eq_ignore_ascii_case("mermaid") {
        if scheduled >= MAX_ENHANCE_BLOCKS {
            return Some(EnhancePlan::Skip("too many enhanced blocks in document"));
        }
        if byte_len > DIAGRAM_SOURCE_MAX {
            return Some(EnhancePlan::Skip("diagram source is too large"));
        }
        return Some(EnhancePlan::Diagram);
    }
    let language = language::of_block(info)?;
    if scheduled >= MAX_ENHANCE_BLOCKS {
        return Some(EnhancePlan::Skip("too many enhanced blocks in document"));
    }
    if byte_len > HIGHLIGHT_MAX {
        return Some(EnhancePlan::Skip("code block is too large to highlight"));
    }
    Some(EnhancePlan::Highlight(language))
}

/// Highlight `pre > code[data-lang]` blocks and draw Mermaid diagrams as images sequentially via a
/// bounded queue (up to [`MAX_ENHANCE_BLOCKS`] per document, enforcing [`HIGHLIGHT_MAX`] and
/// [`DIAGRAM_SOURCE_MAX`]). Validated HTML is required before setting `inner_html`; blocks that
/// fail or exceed limits stay plain text with `data-error`.
fn enhance(element: &web_sys::Element, cancel: CancelSignal) {
    let mut queue = Vec::new();
    for code in select(element, "pre > code[data-lang]") {
        let info = code.get_attribute("data-lang").unwrap_or_default();
        let text = code.text_content().unwrap_or_default();
        match plan_enhance_block(&info, text.len(), queue.len()) {
            Some(EnhancePlan::Skip(reason)) => {
                if let Some(block) = code.parent_element() {
                    let _ = block.set_attribute("data-error", reason);
                }
            }
            Some(plan) => queue.push((code, plan, text)),
            None => {}
        }
    }
    if queue.is_empty() {
        return;
    }
    let container = element.clone();
    spawn_local(async move {
        for (code, plan, text) in queue {
            if cancel.is_cancelled() || !container.is_connected() {
                break;
            }
            if !code.is_connected() {
                continue;
            }
            let shown = match plan {
                EnhancePlan::Diagram => workers::diagram_cancellable(&text, &cancel)
                    .await
                    .and_then(|svg| {
                        let Some(svg) = svg else {
                            return Ok(());
                        };
                        if cancel.is_cancelled() || !code.is_connected() {
                            return Ok(());
                        }
                        // A data: URL, not a blob: one of this origin, which would open as a page.
                        let image = document().create_element("img").map_err(js_error)?;
                        image.set_class_name("diagram");
                        let src =
                            format!("data:image/svg+xml;base64,{}", BASE64_STANDARD.encode(svg));
                        let _ = image.set_attribute("alt", "diagram");
                        let _ = image.set_attribute("src", &src);
                        if let Some(block) = code.parent_element() {
                            block.replace_with_with_node_1(&image).map_err(js_error)?;
                        }
                        Ok(())
                    }),
                EnhancePlan::Highlight(language) => {
                    workers::highlight_cancellable(language, &text, &cancel)
                        .await
                        .and_then(|html| {
                            let Some(html) = html else {
                                return Ok(());
                            };
                            validate_highlight_html(&html)?;
                            if !cancel.is_cancelled() && code.is_connected() {
                                code.set_inner_html(&html);
                            }
                            Ok(())
                        })
                }
                EnhancePlan::Skip(_) => Ok(()),
            };
            if !cancel.is_cancelled()
                && let (Err(e), true, Some(block)) =
                    (shown, code.is_connected(), code.parent_element())
            {
                let _ = block.set_attribute("data-error", &e);
            }
        }
    });
}

/// A Markdown file, rendered asynchronously in `preview_markdown` as a document or reveal.js slides.
#[component]
pub(super) fn MarkdownView(source: String, slides_full: RwSignal<bool>) -> impl IntoView {
    let source = StoredValue::new(source);
    let as_slides = RwSignal::new(false);
    // Cached across Document <-> Slides toggles so switching modes does not re-render.
    let rendered = RwSignal::new(None::<Result<String, String>>);
    let slides_deck = RwSignal::new(None::<Result<Vec<Vec<String>>, String>>);
    let here = StoredValue::new(());
    let generation = StoredValue::new(0u64);
    let cancel = StoredValue::new_local(CancelSignal::default());

    on_cleanup(move || {
        if let Some(sig) = cancel.try_get_value() {
            sig.cancel();
        }
    });

    {
        let render_gen = generation.with_value(|g| g.wrapping_add(1).max(1));
        generation.set_value(render_gen);
        let raw = source.get_value();
        let req_cancel = cancel.get_value();
        spawn_local(async move {
            let result = workers::markdown_cancellable(&raw, &req_cancel).await;
            if here.try_get_value().is_some()
                && !req_cancel.is_cancelled()
                && generation.try_get_value() == Some(render_gen)
            {
                match result {
                    Ok(Some(html)) => rendered.set(Some(Ok(html))),
                    Ok(None) => {}
                    Err(err) => rendered.set(Some(Err(err))),
                }
            }
        });
    }

    view! {
        <div class="preview-bar">
            <button
                type="button"
                class="btn icon small"
                title=move || if as_slides.get() { "View as a document" } else { "View as slides" }
                aria-label=move || if as_slides.get() { "View as a document" } else { "View as slides" }
                on:click=move |_| as_slides.update(|slides| *slides = !*slides)
            >
                {move || icon(if as_slides.get() { Icon::Document } else { Icon::Slides })}
            </button>
        </div>
        {move || {
            if as_slides.get() {
                view! { <Slides source=source.get_value() deck=slides_deck full=slides_full /> }
                    .into_any()
            } else {
                match rendered.get() {
                    None => view! {
                        <div class="markdown">
                            <p class="preview-note">"Rendering…"</p>
                        </div>
                    }
                    .into_any(),
                    Some(Ok(html)) => view! {
                        <Enhanced>
                            <div class="markdown" inner_html=html></div>
                        </Enhanced>
                    }
                    .into_any(),
                    Some(Err(err)) => view! {
                        <div class="markdown-fallback">
                            <p class="preview-note">
                                {format!("Could not render Markdown ({err}). Showing raw source.")}
                            </p>
                            <pre class="code">{source.get_value()}</pre>
                        </div>
                    }
                    .into_any(),
                }
            }
        }}
    }
}
