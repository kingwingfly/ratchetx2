//! Coordinated standard and WebKit-prefixed Fullscreen API controller for the call overlay (`P2.12`).

use leptos::{html, prelude::*, task::spawn_local};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;

/// Pure capability gate for showing the Fullscreen toggle button (requires either standard or
/// prefixed WebKit fullscreen support AND a matching requestFullscreen method).
pub(in crate::app) fn is_fullscreen_supported(
    std_enabled: bool,
    webkit_enabled: bool,
    has_request_method: bool,
) -> bool {
    (std_enabled || webkit_enabled) && has_request_method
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

fn call_exit_fullscreen_promise(doc: &web_sys::Document) -> Option<js_sys::Promise> {
    let method_name = if doc.fullscreen_element().is_some() {
        "exitFullscreen"
    } else if js_sys::Reflect::get(doc, &JsValue::from_str("webkitFullscreenElement"))
        .ok()
        .is_some_and(|v| !v.is_null() && !v.is_undefined())
    {
        "webkitExitFullscreen"
    } else {
        return None;
    };
    let func = js_sys::Reflect::get(doc, &JsValue::from_str(method_name))
        .ok()
        .and_then(|v| v.dyn_into::<js_sys::Function>().ok())?;
    func.call0(doc)
        .ok()
        .and_then(|val| val.dyn_into::<js_sys::Promise>().ok())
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
/// rejection handling, change/error listeners, and idempotent overlay-scoped cleanup (`P2.12`).
#[derive(Clone, Copy)]
pub(super) struct FullscreenController {
    overlay_ref: NodeRef<html::Section>,
    pub(super) supported: bool,
    pub(super) is_fullscreen: RwSignal<bool>,
    op_gen: StoredValue<u64>,
    in_flight: StoredValue<bool>,
}

impl FullscreenController {
    pub(super) fn install(overlay_ref: NodeRef<html::Section>) -> Self {
        let ctrl = Self {
            overlay_ref,
            supported: document_fullscreen_enabled(&document()),
            is_fullscreen: RwSignal::new(false),
            op_gen: StoredValue::new(0),
            in_flight: StoredValue::new(false),
        };
        let fs_change = window_event_listener_untyped("fullscreenchange", move |_| {
            ctrl.reconcile();
        });
        let webkit_fs_change = window_event_listener_untyped("webkitfullscreenchange", move |_| {
            ctrl.reconcile();
        });
        let fs_err = window_event_listener_untyped("fullscreenerror", move |_| {
            let _ = ctrl.in_flight.try_set_value(false);
            ctrl.reconcile();
        });
        let webkit_fs_err = window_event_listener_untyped("webkitfullscreenerror", move |_| {
            let _ = ctrl.in_flight.try_set_value(false);
            ctrl.reconcile();
        });
        on_cleanup(move || {
            fs_change.remove();
            webkit_fs_change.remove();
            fs_err.remove();
            webkit_fs_err.remove();
            ctrl.exit_if_owned();
        });
        ctrl
    }

    pub(super) fn reconcile(self) {
        let active = self
            .overlay_ref
            .try_get_untracked()
            .flatten()
            .is_some_and(|el| overlay_in_fullscreen(&el));
        let _ = self.is_fullscreen.try_set(active);
    }

    pub(super) fn toggle(self) {
        if self.in_flight.try_get_value() == Some(true) {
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
            self.exit_internal(&doc, next_gen);
            return;
        }
        // Reconcile stale signal if fullscreen was exited externally without an event.
        if self.is_fullscreen.try_get_untracked() == Some(true) {
            let _ = self.is_fullscreen.try_set(false);
        }
        let Some(backend) = detect_backend(&doc) else {
            return;
        };
        match call_request_fullscreen_promise(&el, backend) {
            Ok(Some(promise)) => {
                let _ = self.in_flight.try_set_value(true);
                spawn_local(async move {
                    let _ = JsFuture::from(promise).await;
                    if self.op_gen.try_get_value() == Some(next_gen) {
                        let _ = self.in_flight.try_set_value(false);
                    }
                    self.reconcile();
                });
            }
            Ok(None) => {
                self.reconcile();
            }
            Err(_) => {
                let _ = self.in_flight.try_set_value(false);
                self.reconcile();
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
        self.exit_internal(&document(), next_gen);
    }

    fn exit_internal(self, doc: &web_sys::Document, gen_id: u64) {
        if let Some(promise) = call_exit_fullscreen_promise(doc) {
            let _ = self.in_flight.try_set_value(true);
            spawn_local(async move {
                // Explicitly consume any exitFullscreen rejection so no unhandledrejection fires.
                let _ = JsFuture::from(promise).await;
                if self.op_gen.try_get_value() == Some(gen_id) {
                    let _ = self.in_flight.try_set_value(false);
                }
                self.reconcile();
            });
        } else {
            self.reconcile();
        }
    }
}
