//! Reveal.js slide deck preview with zero-inline-style quantized fullscreen scaling (`P2-07`),
//! cooperative worker cancellation (`P2-05`), and single-slide reads via `deck.with()` (`P3-10`).

use leptos::{ev, html, prelude::*, task::spawn_local};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;

use crate::{
    icon::{Icon, icon},
    util::CancelSignal,
    workers,
};

use super::markdown::Enhanced;

/// The size reveal.js lays a slide out at, which full screen scales to fill the screen.
const SLIDE_SIZE: (f64, f64) = (960.0, 700.0);
/// The height the slides' bar takes from the screen.
const SLIDES_BAR: f64 = 64.0;
/// Quantized fullscreen zoom bounds (percent, step 5 -> 45 stylesheet rules `[data-slide-scale]`).
const SLIDE_SCALE_MIN_PCT: u16 = 30;
const SLIDE_SCALE_MAX_PCT: u16 = 250;
const SLIDE_SCALE_STEP_PCT: u16 = 5;

/// Keyboard navigation action resolved for a slide deck `keydown` event (`Round 7d #20`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::app) enum SlideKeyAction {
    None,
    Move(isize, isize),
    ToggleFullScreen,
    ExitFullScreen,
}

/// Resolve a slide-deck keyboard shortcut, ignoring already-handled events, IME composition,
/// text inputs, modifier-chorded navigation keys (including Shift), and repeated fullscreen
/// toggle keys (`Round 7d #20`).
pub(in crate::app) fn slide_keydown_action(
    key: &str,
    default_prevented: bool,
    is_composing: bool,
    typing: bool,
    modified: bool,
    repeat: bool,
    full_screen: bool,
) -> SlideKeyAction {
    if default_prevented || is_composing || typing {
        return SlideKeyAction::None;
    }
    match key {
        "ArrowRight" | "PageDown" if !modified => SlideKeyAction::Move(1, 0),
        "ArrowLeft" | "PageUp" if !modified => SlideKeyAction::Move(-1, 0),
        "ArrowDown" if !modified => SlideKeyAction::Move(0, 1),
        "ArrowUp" if !modified => SlideKeyAction::Move(0, -1),
        "f" | "F" if !modified && !repeat => SlideKeyAction::ToggleFullScreen,
        // Leaving full screen, not the viewer, which Esc would close.
        "Escape" if full_screen && !modified && !repeat => SlideKeyAction::ExitFullScreen,
        _ => SlideKeyAction::None,
    }
}

/// Compute the quantized fullscreen slide scale percentage (`30..=250`, step 5) for viewport
/// `(width, height)` so `.slides.full` fits a 960×700 slide without any inline CSS binding
/// (`P2-07`).
pub(in crate::app) fn slide_scale_step(width: f64, height: f64) -> u16 {
    if !width.is_finite() || !height.is_finite() || width <= 0.0 || height <= SLIDES_BAR {
        return SLIDE_SCALE_MIN_PCT;
    }
    let ratio = (width / SLIDE_SIZE.0).min((height - SLIDES_BAR) / SLIDE_SIZE.1);
    let pct =
        (ratio * 100.0 / f64::from(SLIDE_SCALE_STEP_PCT)).round() * f64::from(SLIDE_SCALE_STEP_PCT);
    (pct as u16).clamp(SLIDE_SCALE_MIN_PCT, SLIDE_SCALE_MAX_PCT)
}

/// Whether the browser shows `.slides` full screen.
pub(super) fn slides_full_screen() -> bool {
    document()
        .fullscreen_element()
        .is_some_and(|element| element.matches(".slides").unwrap_or(false))
}

/// Invoke `element.requestFullscreen()` and return its Promise if the browser returns one, so
/// rejected fullscreen requests are caught cleanly and fall back to window fullscreen.
fn request_fullscreen_promise(
    element: &web_sys::Element,
) -> Result<Option<js_sys::Promise>, JsValue> {
    let method = js_sys::Reflect::get(element, &JsValue::from_str("requestFullscreen"))?
        .dyn_into::<js_sys::Function>()?;
    let result = method.call0(element)?;
    if result.is_undefined() || result.is_null() {
        Ok(None)
    } else {
        Ok(result.dyn_into::<js_sys::Promise>().ok())
    }
}

/// Slide snapshot extracted through `deck.with()` so navigation clones only the single active slide
/// instead of the entire up-to-200-slide deck (`P3-10`).
enum ActiveSlide {
    Loading,
    Ready(String),
    Error(String),
}

/// reveal.js slides: lazily rendered in `preview_markdown` on toggle. The arrow keys go to the
/// next column, left and right, and to the next slide in it, up and down. F shows them full
/// screen, the browser's, or, where a page may not have it, as on iPhones, the window's, scaled
/// via stylesheet-defined `[data-slide-scale]` steps; F or Esc leaves it.
#[component]
pub(super) fn Slides(
    source: String,
    deck: RwSignal<Option<Result<Vec<Vec<String>>, String>>>,
    full: RwSignal<bool>,
) -> impl IntoView {
    let raw_source = StoredValue::new(source);
    let position = RwSignal::new((0, 0));
    let node = NodeRef::<html::Div>::new();
    let here = StoredValue::new(());
    let generation = StoredValue::new(0u64);
    let cancel = StoredValue::new_local(CancelSignal::default());

    // Lazily render slides on first toggle (or retry if a prior worker attempt errored).
    let needs_render = deck.with_untracked(|state| !matches!(state, Some(Ok(_))));
    if needs_render {
        deck.set(None);
        let req_gen = generation.with_value(|g| g.wrapping_add(1).max(1));
        generation.set_value(req_gen);
        let raw = raw_source.get_value();
        let req_cancel = cancel.get_value();
        spawn_local(async move {
            let result = workers::slides_cancellable(&raw, &req_cancel).await;
            if here.try_get_value().is_some()
                && !req_cancel.is_cancelled()
                && generation.try_get_value() == Some(req_gen)
            {
                match result {
                    Ok(Some(cols)) => deck.set(Some(Ok(cols))),
                    Ok(None) => {}
                    Err(err) => deck.set(Some(Err(err))),
                }
            }
        });
    }

    let toggle = move || {
        let document = document();
        if slides_full_screen() {
            document.exit_fullscreen();
        } else if full.get_untracked() {
            full.set(false);
        } else if document.fullscreen_enabled()
            && let Some(slides) = node.get_untracked()
        {
            match request_fullscreen_promise(&slides) {
                Ok(Some(promise)) => {
                    spawn_local(async move {
                        if JsFuture::from(promise).await.is_err() && here.try_get_value().is_some()
                        {
                            full.set(true);
                        }
                    });
                }
                Ok(None) => {}
                Err(_) => full.set(true),
            }
        } else {
            full.set(true);
        }
    };
    // The browser's full screen also ends as it decides, e.g. on Esc.
    let changes = window_event_listener_untyped("fullscreenchange", move |_| {
        full.set(slides_full_screen());
    });
    // Quantized fullscreen scale attribute (`data-slide-scale="30".."250"`) with zero inline CSS.
    let scale_attr = RwSignal::new(None::<String>);
    let fit = move || {
        if full.get_untracked() {
            let window = window();
            let size = |size: Result<JsValue, JsValue>| size.ok()?.as_f64();
            let (Some(width), Some(height)) =
                (size(window.inner_width()), size(window.inner_height()))
            else {
                return;
            };
            scale_attr.set(Some(slide_scale_step(width, height).to_string()));
        } else {
            scale_attr.set(None);
        }
    };
    Effect::new(move || {
        full.track();
        fit();
    });
    let resizes = window_event_listener(ev::resize, move |_| fit());
    let go = move |right: isize, down: isize| {
        deck.with_untracked(|state| {
            let Some(Ok(cols)) = state else {
                return;
            };
            if cols.is_empty() {
                return;
            }
            position.update(|(column, row)| {
                let last = |len: usize| len.saturating_sub(1) as isize;
                if right != 0 {
                    let next = (*column as isize + right).clamp(0, last(cols.len())) as usize;
                    if next != *column {
                        (*column, *row) = (next, 0);
                    }
                } else if let Some(col) = cols.get(*column) {
                    *row = (*row as isize + down).clamp(0, last(col.len())) as usize;
                }
            });
        });
    };
    let keys = window_event_listener(ev::keydown, move |event| {
        // Typing, e.g. in the viewer's search box, is not for the slides.
        let typing = event
            .target()
            .and_then(|target| target.dyn_into::<web_sys::HtmlElement>().ok())
            .is_some_and(|element| {
                element.is_content_editable()
                    || matches!(element.tag_name().as_str(), "INPUT" | "TEXTAREA" | "SELECT")
            });
        let modified = event.ctrl_key() || event.meta_key() || event.alt_key() || event.shift_key();
        match slide_keydown_action(
            &event.key(),
            event.default_prevented(),
            event.is_composing(),
            typing,
            modified,
            event.repeat(),
            full.get_untracked(),
        ) {
            SlideKeyAction::None => {}
            SlideKeyAction::ToggleFullScreen => {
                event.prevent_default();
                toggle();
            }
            SlideKeyAction::ExitFullScreen => {
                event.prevent_default();
                toggle();
            }
            SlideKeyAction::Move(right, down) => {
                // Guard arrow-key navigation until the slide deck finishes loading.
                if deck.with_untracked(|state| matches!(state, Some(Ok(cols)) if !cols.is_empty()))
                {
                    event.prevent_default();
                    go(right, down);
                }
            }
        }
    });
    on_cleanup(move || {
        if let Some(sig) = cancel.try_get_value() {
            sig.cancel();
        }
        keys.remove();
        changes.remove();
        resizes.remove();
        let _ = full.try_set(false);
        if slides_full_screen() {
            document().exit_fullscreen();
        }
    });
    // Whether `go(right, down)` goes anywhere.
    let can = move |right: isize, down: isize| {
        let (column, row) = position.get();
        deck.with(|state| {
            let Some(Ok(cols)) = state else {
                return false;
            };
            let Some(col) = cols.get(column) else {
                return false;
            };
            match (right, down) {
                (-1, _) => column > 0,
                (1, _) => column + 1 < cols.len(),
                (_, -1) => row > 0,
                _ => row + 1 < col.len(),
            }
        })
    };
    let counter = move || {
        let (column, row) = position.get();
        deck.with(|state| match state {
            None => "…".to_string(),
            Some(Err(_)) => String::new(),
            Some(Ok(cols)) => {
                let Some(col) = cols.get(column) else {
                    return String::new();
                };
                match col.len() {
                    1 => format!("{} / {}", column + 1, cols.len()),
                    rows => format!("{} / {} · {} / {rows}", column + 1, cols.len(), row + 1),
                }
            }
        })
    };
    view! {
        <div
            class="slides"
            class:full=move || full.get()
            data-slide-scale=move || scale_attr.get()
            node_ref=node
        >
            {move || {
                // Read both `deck` and `position` via `deck.with()` so navigation clones only the
                // active slide HTML rather than the entire deck (`P3-10`).
                let (column, row) = position.get();
                let current = deck.with(|state| match state {
                    None => ActiveSlide::Loading,
                    Some(Ok(cols)) => ActiveSlide::Ready(
                        cols.get(column)
                            .and_then(|col| col.get(row))
                            .cloned()
                            .unwrap_or_default(),
                    ),
                    Some(Err(err)) => ActiveSlide::Error(err.clone()),
                });
                match current {
                    ActiveSlide::Loading => view! {
                        <div class="enhanced">
                            <div class="slide markdown">
                                <p class="preview-note">"Rendering…"</p>
                            </div>
                        </div>
                    }
                    .into_any(),
                    ActiveSlide::Ready(html) => view! {
                        <Enhanced>
                            <div class="slide markdown" inner_html=html></div>
                        </Enhanced>
                    }
                    .into_any(),
                    ActiveSlide::Error(err) => view! {
                        <div class="markdown-fallback">
                            <p class="preview-note">
                                {format!("Could not render slides ({err}). Showing raw source.")}
                            </p>
                            <pre class="code">{raw_source.get_value()}</pre>
                        </div>
                    }
                    .into_any(),
                }
            }}
            <div class="slides-bar">
                <button
                    type="button"
                    class="btn icon small"
                    title="Previous (←)"
                    aria-label="Previous"
                    disabled=move || !can(-1, 0)
                    on:click=move |_| go(-1, 0)
                >
                    {icon(Icon::Previous)}
                </button>
                <button
                    type="button"
                    class="btn icon small"
                    title="Up (↑)"
                    aria-label="Up"
                    disabled=move || !can(0, -1)
                    on:click=move |_| go(0, -1)
                >
                    {icon(Icon::Up)}
                </button>
                <span>{counter}</span>
                <button
                    type="button"
                    class="btn icon small"
                    title="Down (↓)"
                    aria-label="Down"
                    disabled=move || !can(0, 1)
                    on:click=move |_| go(0, 1)
                >
                    {icon(Icon::Down)}
                </button>
                <button
                    type="button"
                    class="btn icon small"
                    title="Next (→)"
                    aria-label="Next"
                    disabled=move || !can(1, 0)
                    on:click=move |_| go(1, 0)
                >
                    {icon(Icon::Next)}
                </button>
                <button
                    type="button"
                    class="btn icon small"
                    title=move || if full.get() { "Leave full screen (F)" } else { "Full screen (F)" }
                    aria-label=move || if full.get() { "Leave full screen" } else { "Full screen" }
                    on:click=move |_| toggle()
                >
                    {move || icon(if full.get() { Icon::LeaveFullScreen } else { Icon::FullScreen })}
                </button>
            </div>
        </div>
    }
}
