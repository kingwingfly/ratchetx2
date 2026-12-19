//! Coordinated standard and WebKit-prefixed Fullscreen API controller for the call overlay (`P2.12`).

use leptos::{html, prelude::*, task::spawn_local};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;

use crate::{
    app::{Ui, ui},
    util::Timeout,
};

/// Recovery timeout for legacy event-only fullscreen requests (e.g. void-returning WebKit) so a
/// silent failure can never permanently lock the fullscreen toggle (`Round 8a diff #7`).
const EVENT_ONLY_FULLSCREEN_TIMEOUT_MS: i32 = 1_500;
/// Duration an in-overlay fullscreen error banner stays visible before auto-clearing (`Round 8a diff #8`).
const FULLSCREEN_BANNER_TIMEOUT_MS: i32 = 4_000;

/// Pure capability gate for showing the Fullscreen toggle button (requires either standard or
/// prefixed WebKit fullscreen support AND a matching requestFullscreen method).
pub(in crate::app) fn is_fullscreen_supported(
    std_enabled: bool,
    webkit_enabled: bool,
    has_request_method: bool,
) -> bool {
    (std_enabled || webkit_enabled) && has_request_method
}

/// Serialization state for an active fullscreen transition (`Round 8a #13`).
/// Promise-backed transitions own completion via their awaited `Promise` so unrelated
/// `fullscreenerror` events cannot prematurely release the guard; legacy event-only WebKit
/// transitions settle via correlated `fullscreenchange`/`fullscreenerror` events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::app) enum FullscreenInFlight {
    Idle,
    Promise { gen_id: u64, entering: bool },
    EventOnly { gen_id: u64, entering: bool },
}

impl FullscreenInFlight {
    pub(in crate::app) fn is_busy(self) -> bool {
        !matches!(self, Self::Idle)
    }
}

/// Pure correlation check deciding whether a window-level `fullscreenerror` /
/// `webkitfullscreenerror` event should settle and report the current fullscreen operation
/// (`Round 8a #13`, `Round 8a diff #7`).
pub(in crate::app) fn should_settle_fullscreen_error_event(
    in_flight: FullscreenInFlight,
    target_is_overlay: bool,
    target_is_document: bool,
) -> Option<bool> {
    let FullscreenInFlight::EventOnly { entering, .. } = in_flight else {
        return None;
    };
    (target_is_overlay || target_is_document).then_some(entering)
}

/// Matched standard vs WebKit fullscreen API backend selected consistently for enable check,
/// entry, and exit (`P2.12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FullscreenBackend {
    Standard,
    WebKit,
}

fn detect_backend(doc: &web_sys::Document) -> Option<FullscreenBackend> {
    let root = doc.document_element()?;
    let has_std_req = js_sys::Reflect::get(&root, &JsValue::from_str("requestFullscreen"))
        .ok()
        .is_some_and(|v| v.is_function());
    if doc.fullscreen_enabled() && has_std_req {
        return Some(FullscreenBackend::Standard);
    }
    let webkit_enabled = js_sys::Reflect::get(doc, &JsValue::from_str("webkitFullscreenEnabled"))
        .ok()
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let has_webkit_req = js_sys::Reflect::get(&root, &JsValue::from_str("webkitRequestFullscreen"))
        .ok()
        .is_some_and(|v| v.is_function());
    if webkit_enabled && has_webkit_req {
        return Some(FullscreenBackend::WebKit);
    }
    None
}

pub(super) fn document_fullscreen_enabled(doc: &web_sys::Document) -> bool {
    let std_enabled = doc.fullscreen_enabled();
    let webkit_enabled = js_sys::Reflect::get(doc, &JsValue::from_str("webkitFullscreenEnabled"))
        .ok()
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let has_matched_method = detect_backend(doc).is_some();
    is_fullscreen_supported(std_enabled, webkit_enabled, has_matched_method)
}

fn current_fullscreen_element(doc: &web_sys::Document) -> Option<web_sys::Element> {
    if let Some(el) = doc.fullscreen_element() {
        return Some(el);
    }
    js_sys::Reflect::get(doc, &JsValue::from_str("webkitFullscreenElement"))
        .ok()
        .and_then(|v| v.dyn_into::<web_sys::Element>().ok())
}

pub(super) fn overlay_in_fullscreen(element: &web_sys::Element) -> bool {
    current_fullscreen_element(&document()).is_some_and(|fs| fs == *element)
}

fn call_exit_fullscreen_promise(
    doc: &web_sys::Document,
) -> Result<Option<js_sys::Promise>, JsValue> {
    let method_name = if doc.fullscreen_element().is_some() {
        "exitFullscreen"
    } else if js_sys::Reflect::get(doc, &JsValue::from_str("webkitFullscreenElement"))
        .ok()
        .is_some_and(|v| !v.is_null() && !v.is_undefined())
    {
        "webkitExitFullscreen"
    } else {
        return Ok(None);
    };
    let func = js_sys::Reflect::get(doc, &JsValue::from_str(method_name))
        .ok()
        .and_then(|v| v.dyn_into::<js_sys::Function>().ok())
        .ok_or_else(|| JsValue::from_str("Fullscreen exit API is unavailable"))?;
    let result = func.call0(doc)?;
    if result.is_undefined() || result.is_null() {
        Ok(None)
    } else {
        Ok(result.dyn_into::<js_sys::Promise>().ok())
    }
}

fn call_request_fullscreen_promise(
    element: &web_sys::Element,
    backend: FullscreenBackend,
) -> Result<Option<js_sys::Promise>, JsValue> {
    let method_name = match backend {
        FullscreenBackend::Standard => "requestFullscreen",
        FullscreenBackend::WebKit => "webkitRequestFullscreen",
    };
    let method = js_sys::Reflect::get(element, &JsValue::from_str(method_name))
        .ok()
        .and_then(|v| v.dyn_into::<js_sys::Function>().ok())
        .ok_or_else(|| JsValue::from_str("Fullscreen API is unavailable"))?;
    let result = method.call0(element)?;
    if result.is_undefined() || result.is_null() {
        Ok(None)
    } else {
        Ok(result.dyn_into::<js_sys::Promise>().ok())
    }
}

/// Lifecycle-owned fullscreen controller with operation-generation serialization, explicit Promise
/// rejection handling, correlated change/error listeners, recovery timeouts for event-only WebKit,
/// in-overlay failure banners when fullscreen obscures the root toast, and idempotent cleanup
/// (`P2.12`, `Round 8a #13`, `Round 8a diff #7`, `#8`).
#[derive(Clone, Copy)]
pub(super) struct FullscreenController {
    overlay_ref: NodeRef<html::Section>,
    ui: Ui,
    pub(super) supported: bool,
    pub(super) is_fullscreen: RwSignal<bool>,
    /// Visible inside `.call-stage-banners` when fullscreen top-layer stacking would hide `.toast`.
    pub(super) error_notice: RwSignal<Option<String>>,
    op_gen: StoredValue<u64>,
    in_flight: StoredValue<FullscreenInFlight>,
    event_timeout: StoredValue<Option<Timeout>, LocalStorage>,
    banner_timeout: StoredValue<Option<Timeout>, LocalStorage>,
    disposed: StoredValue<bool>,
}

impl FullscreenController {
    pub(super) fn install(overlay_ref: NodeRef<html::Section>) -> Self {
        let ctrl = Self {
            overlay_ref,
            ui: ui(),
            supported: document_fullscreen_enabled(&document()),
            is_fullscreen: RwSignal::new(false),
            error_notice: RwSignal::new(None),
            op_gen: StoredValue::new(0),
            in_flight: StoredValue::new(FullscreenInFlight::Idle),
            event_timeout: StoredValue::new_local(None),
            banner_timeout: StoredValue::new_local(None),
            disposed: StoredValue::new(false),
        };
        let fs_change = window_event_listener_untyped("fullscreenchange", move |_| {
            ctrl.reconcile();
        });
        let webkit_fs_change = window_event_listener_untyped("webkitfullscreenchange", move |_| {
            ctrl.reconcile();
        });
        let fs_err = window_event_listener_untyped("fullscreenerror", move |event| {
            ctrl.handle_error_event(&event);
        });
        let webkit_fs_err = window_event_listener_untyped("webkitfullscreenerror", move |event| {
            ctrl.handle_error_event(&event);
        });
        on_cleanup(move || {
            let _ = ctrl.disposed.try_set_value(true);
            let _ = ctrl.event_timeout.try_set_value(None);
            let _ = ctrl.banner_timeout.try_set_value(None);
            fs_change.remove();
            webkit_fs_change.remove();
            fs_err.remove();
            webkit_fs_err.remove();
            ctrl.exit_if_owned();
        });
        ctrl
    }

    fn arm_event_only_timeout(self, gen_id: u64, entering: bool, silent: bool) {
        let _ = self.event_timeout.try_set_value(Some(Timeout::new(
            EVENT_ONLY_FULLSCREEN_TIMEOUT_MS,
            move || {
                if self.disposed.try_get_value() == Some(true)
                    || self.op_gen.try_get_value() != Some(gen_id)
                {
                    return;
                }
                if !matches!(
                    self.in_flight.try_get_value(),
                    Some(FullscreenInFlight::EventOnly { gen_id: cur, .. }) if cur == gen_id
                ) {
                    return;
                }
                let _ = self.in_flight.try_set_value(FullscreenInFlight::Idle);
                let _ = self.event_timeout.try_set_value(None);
                self.reconcile();
                let active = self.is_fullscreen.try_get_untracked().unwrap_or(false);
                if !silent && active != entering {
                    self.notify_failure(entering);
                }
            },
        )));
    }

    fn handle_error_event(self, event: &web_sys::Event) {
        let target = event.target();
        let target_is_overlay = self
            .overlay_ref
            .try_get_untracked()
            .flatten()
            .is_some_and(|el| {
                target
                    .as_ref()
                    .and_then(|t| t.dyn_ref::<web_sys::Element>())
                    .is_some_and(|t| *t == *el)
            });
        let doc = document();
        let target_is_document = target
            .as_ref()
            .and_then(|t| t.dyn_ref::<web_sys::Document>())
            .is_some_and(|t| *t == doc);
        let current = self
            .in_flight
            .try_get_value()
            .unwrap_or(FullscreenInFlight::Idle);
        if let Some(entering) =
            should_settle_fullscreen_error_event(current, target_is_overlay, target_is_document)
        {
            let _ = self.event_timeout.try_set_value(None);
            let _ = self.in_flight.try_set_value(FullscreenInFlight::Idle);
            self.reconcile();
            self.notify_failure(entering);
        }
    }

    fn notify_failure(self, entering: bool) {
        if self.disposed.try_get_value() == Some(true) {
            return;
        }
        let message = if entering {
            "Could not enter fullscreen."
        } else {
            "Could not exit fullscreen."
        };
        let overlay_fullscreen = self
            .overlay_ref
            .try_get_untracked()
            .flatten()
            .is_some_and(|el| overlay_in_fullscreen(&el));
        if overlay_fullscreen {
            // Root `.toast` sits behind the browser's fullscreen top layer; surface the failure
            // inside the overlay banner instead without duplicating live announcements (`Round 8a diff #8`).
            let _ = self.error_notice.try_set(Some(message.to_string()));
            let _ = self.banner_timeout.try_set_value(Some(Timeout::new(
                FULLSCREEN_BANNER_TIMEOUT_MS,
                move || {
                    let _ = self.error_notice.try_set(None);
                },
            )));
        } else {
            let _ = self.banner_timeout.try_set_value(None);
            let _ = self.error_notice.try_set(None);
            self.ui.notify(message);
        }
    }

    pub(super) fn reconcile(self) {
        let active = self
            .overlay_ref
            .try_get_untracked()
            .flatten()
            .is_some_and(|el| overlay_in_fullscreen(&el));
        let _ = self.is_fullscreen.try_set(active);
        if !active {
            let _ = self.banner_timeout.try_set_value(None);
            let _ = self.error_notice.try_set(None);
        }
        if let Some(FullscreenInFlight::EventOnly { entering, .. }) = self.in_flight.try_get_value()
            && active == entering
        {
            let _ = self.event_timeout.try_set_value(None);
            let _ = self.in_flight.try_set_value(FullscreenInFlight::Idle);
        }
    }

    pub(super) fn toggle(self) {
        if self
            .in_flight
            .try_get_value()
            .is_some_and(FullscreenInFlight::is_busy)
        {
            return;
        }
        let Some(el) = self.overlay_ref.try_get_untracked().flatten() else {
            return;
        };
        let doc = document();
        let next_gen = self
            .op_gen
            .try_update_value(|g| {
                *g = g.wrapping_add(1).max(1);
                *g
            })
            .unwrap_or(1);

        if overlay_in_fullscreen(&el) {
            self.exit_internal(&doc, next_gen, false);
            return;
        }
        // Reconcile stale signal if fullscreen was exited externally without an event.
        if self.is_fullscreen.try_get_untracked() == Some(true) {
            let _ = self.is_fullscreen.try_set(false);
        }
        let Some(backend) = detect_backend(&doc) else {
            self.notify_failure(true);
            return;
        };
        match call_request_fullscreen_promise(&el, backend) {
            Ok(Some(promise)) => {
                let _ = self.in_flight.try_set_value(FullscreenInFlight::Promise {
                    gen_id: next_gen,
                    entering: true,
                });
                spawn_local(async move {
                    let res = JsFuture::from(promise).await;
                    let is_current = self.op_gen.try_get_value() == Some(next_gen);
                    if is_current {
                        let _ = self.in_flight.try_set_value(FullscreenInFlight::Idle);
                    }
                    self.reconcile();
                    if res.is_err() && is_current {
                        self.notify_failure(true);
                    }
                });
            }
            Ok(None) => {
                // Legacy event-only WebKit backend: settle via correlated fullscreenchange /
                // webkitfullscreenerror or recover after `EVENT_ONLY_FULLSCREEN_TIMEOUT_MS`
                // unless the transition already applied synchronously (`Round 8a diff #7`).
                if !overlay_in_fullscreen(&el) {
                    let _ = self.in_flight.try_set_value(FullscreenInFlight::EventOnly {
                        gen_id: next_gen,
                        entering: true,
                    });
                    self.arm_event_only_timeout(next_gen, true, false);
                }
                self.reconcile();
            }
            Err(_) => {
                let _ = self.in_flight.try_set_value(FullscreenInFlight::Idle);
                self.reconcile();
                self.notify_failure(true);
            }
        }
    }

    /// Exit fullscreen idempotently ONLY when this call overlay is the active fullscreen element.
    pub(super) fn exit_if_owned(self) {
        let Some(el) = self.overlay_ref.try_get_untracked().flatten() else {
            return;
        };
        if !overlay_in_fullscreen(&el) {
            let _ = self.is_fullscreen.try_set(false);
            return;
        }
        let next_gen = self
            .op_gen
            .try_update_value(|g| {
                *g = g.wrapping_add(1).max(1);
                *g
            })
            .unwrap_or(1);
        self.exit_internal(&document(), next_gen, true);
    }

    fn exit_internal(self, doc: &web_sys::Document, gen_id: u64, silent: bool) {
        match call_exit_fullscreen_promise(doc) {
            Ok(Some(promise)) => {
                let _ = self.in_flight.try_set_value(FullscreenInFlight::Promise {
                    gen_id,
                    entering: false,
                });
                spawn_local(async move {
                    // Explicitly consume any exitFullscreen rejection so no unhandledrejection fires.
                    let res = JsFuture::from(promise).await;
                    let is_current = self.op_gen.try_get_value() == Some(gen_id);
                    if is_current {
                        let _ = self.in_flight.try_set_value(FullscreenInFlight::Idle);
                    }
                    self.reconcile();
                    if !silent && res.is_err() && is_current {
                        self.notify_failure(false);
                    }
                });
            }
            Ok(None) => {
                if current_fullscreen_element(doc).is_some() {
                    let _ = self.in_flight.try_set_value(FullscreenInFlight::EventOnly {
                        gen_id,
                        entering: false,
                    });
                    self.arm_event_only_timeout(gen_id, false, silent);
                }
                self.reconcile();
            }
            Err(_) => {
                let _ = self.in_flight.try_set_value(FullscreenInFlight::Idle);
                self.reconcile();
                if !silent {
                    self.notify_failure(false);
                }
            }
        }
    }
}
