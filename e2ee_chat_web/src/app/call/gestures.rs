//! DOM bounds measurement, rAF-coalesced drag/resize bindings, resize handles, and stage geometry
//! invalidation observers for floating PiP windows (`P2.1`, `P2.2`, `P3`).

use leptos::{ev, html, prelude::*};
use wasm_bindgen::{JsCast, closure::Closure};
use web_sys::{MutationObserver, MutationObserverInit, ResizeObserver};

use crate::app::common::RafSlot;

use super::{
    compositor::{CallCompositorState, PREVIEW_WINDOW_COUNT},
    geometry::{
        MiniPipGeometry, PIP_GRID_STEPS, PIP_W_STEPS, PipBounds, PipDragAction, PipDragState,
        PipResizeAction, PipResizeCorner, PipResizeState, StageRect, compute_mini_pip_inset_steps,
        effective_pip_width_bounds, parse_css_px, pip_aspect_for_attrs,
    },
};

fn viewport_size() -> (f64, f64) {
    let win = window();
    let w = win
        .inner_width()
        .ok()
        .and_then(|v| v.as_f64())
        .filter(|v| v.is_finite() && *v > 0.0)
        .unwrap_or(1280.0);
    let h = win
        .inner_height()
        .ok()
        .and_then(|v| v.as_f64())
        .filter(|v| v.is_finite() && *v > 0.0)
        .unwrap_or(800.0);
    (w, h)
}

fn read_computed_pip_pads(
    tile: &web_sys::Element,
    stage: Option<&web_sys::Element>,
    fallback: (f64, f64, f64, f64),
) -> (f64, f64, f64, f64) {
    let win = window();
    let tile_style = win.get_computed_style(tile).ok().flatten();
    let stage_style = stage.and_then(|el| win.get_computed_style(el).ok().flatten());
    let resolve = |var_name: &str, stage_prop: &str, default: f64| -> f64 {
        if let Some(val) = tile_style
            .as_ref()
            .and_then(|s| s.get_property_value(var_name).ok())
            .and_then(|v| parse_css_px(&v))
        {
            return val;
        }
        if let Some(val) = stage_style
            .as_ref()
            .and_then(|s| s.get_property_value(stage_prop).ok())
            .and_then(|v| parse_css_px(&v))
        {
            return val;
        }
        default
    };
    (
        resolve("--pip-pad-l", "padding-left", fallback.0),
        resolve("--pip-pad-r", "padding-right", fallback.1),
        resolve("--pip-pad-t", "padding-top", fallback.2),
        resolve("--pip-pad-b", "padding-bottom", fallback.3),
    )
}

fn read_computed_pip_width_range(
    tile: &web_sys::Element,
    stage_box: StageRect,
    is_mini: bool,
) -> (f64, f64) {
    let orient = tile.get_attribute("data-pip-orient");
    let aspect_attr = tile.get_attribute("data-pip-aspect");
    let is_portrait = orient.as_deref() == Some("portrait");
    let aspect = pip_aspect_for_attrs(orient.as_deref(), aspect_attr.as_deref());
    let (vw, vh) = viewport_size();
    let (fallback_min, fallback_max) = if is_portrait {
        if is_mini {
            if vw <= 720.0 {
                (68.0, (vw * 0.40).min(148.0))
            } else {
                (76.0, (vw * 0.42).min(220.0))
            }
        } else if vh <= 500.0 && vw > vh {
            (64.0, (vw * 0.28).min(160.0))
        } else if vw <= 720.0 {
            (72.0, (vw * 0.40).min(160.0))
        } else {
            (76.0, (vw * 0.42).min(260.0))
        }
    } else if is_mini {
        if vw <= 720.0 {
            (92.0, (vw * 0.58).min(220.0))
        } else {
            (112.0, (vw * 0.60).min(360.0))
        }
    } else if vh <= 500.0 && vw > vh {
        (88.0, (vw * 0.42).min(260.0))
    } else if vw <= 720.0 {
        (76.0, (vw * 0.55).min(204.0))
    } else {
        (120.0, (vw * 0.55).min(460.0))
    };
    let tile_style = window().get_computed_style(tile).ok().flatten();
    let resolve = |var_name: &str, default: f64| -> f64 {
        tile_style
            .as_ref()
            .and_then(|s| s.get_property_value(var_name).ok())
            .and_then(|v| parse_css_px(&v))
            .filter(|v| *v > 0.0)
            .unwrap_or(default)
    };
    let min_w = resolve("--pip-w-min", fallback_min);
    let max_w = resolve("--pip-w-max", fallback_max).max(min_w);
    effective_pip_width_bounds(stage_box, aspect, min_w, max_w)
}

fn stage_pip_rect(
    stage: &web_sys::Element,
    tile: &web_sys::Element,
) -> (web_sys::DomRect, StageRect) {
    let stage_rect = stage.get_bounding_client_rect();
    let tile_rect = tile.get_bounding_client_rect();
    let (vw, vh) = viewport_size();
    let fallback = if vh <= 500.0 && vw > vh {
        (12.0, 12.0, 8.0, 10.0)
    } else if vw <= 720.0 {
        (10.0, 10.0, 10.0, 10.0)
    } else {
        (16.0, 16.0, 16.0, 16.0)
    };
    let (pad_l, pad_r, pad_t, pad_b) = read_computed_pip_pads(tile, Some(stage), fallback);
    let box_rect = StageRect {
        left: stage_rect.left() + pad_l,
        right: stage_rect.right() - pad_r,
        top: stage_rect.top() + pad_t,
        bottom: stage_rect.bottom() - pad_b,
    };
    (tile_rect, box_rect)
}

/// Measure usable viewport bounds for the minimized PiP using the exact same CSS padding custom
/// properties (`--pip-pad-l/r/t/b`) that CSS renders with so quantization and visual rendering
/// share one 1:1 coordinate system (`P2` diff review #2).
fn viewport_pip_rect(tile: &web_sys::Element) -> (web_sys::DomRect, StageRect) {
    let tile_rect = tile.get_bounding_client_rect();
    let (vw, vh) = viewport_size();
    let fallback = if vw <= 720.0 {
        (12.0, 12.0, 58.0, 88.0)
    } else {
        (16.0, 16.0, 64.0, 78.0)
    };
    let (pad_l, pad_r, pad_t, pad_b) = read_computed_pip_pads(tile, None, fallback);
    let box_rect = StageRect {
        left: pad_l,
        right: vw - pad_r,
        top: pad_t,
        bottom: vh - pad_b,
    };
    (tile_rect, box_rect)
}

fn stage_pip_bounds(stage: &web_sys::Element, tile: &web_sys::Element) -> (f64, f64, PipBounds) {
    let (tile_rect, box_rect) = stage_pip_rect(stage, tile);
    let bounds = PipBounds {
        min_x: box_rect.left,
        max_x: box_rect.right - tile_rect.width(),
        min_y: box_rect.top,
        max_y: box_rect.bottom - tile_rect.height(),
    };
    (tile_rect.left(), tile_rect.top(), bounds)
}

fn viewport_pip_bounds(tile: &web_sys::Element) -> (f64, f64, PipBounds) {
    let (tile_rect, box_rect) = viewport_pip_rect(tile);
    let bounds = PipBounds {
        min_x: box_rect.left,
        max_x: box_rect.right - tile_rect.width(),
        min_y: box_rect.top,
        max_y: box_rect.bottom - tile_rect.height(),
    };
    (tile_rect.left(), tile_rect.top(), bounds)
}

/// RAII stage/viewport geometry observer that coalesces resize & orientation invalidations via
/// `RafSlot` and invokes `on_invalidate` so active PiP drag/resize gestures never use stale
/// coordinate systems (`P2.1`).
struct StageObserverGuard {
    observer: Option<ResizeObserver>,
    _on_resize: Option<Closure<dyn FnMut(js_sys::Array, ResizeObserver)>>,
}

impl Drop for StageObserverGuard {
    fn drop(&mut self) {
        if let Some(obs) = &self.observer {
            obs.disconnect();
        }
    }
}

/// Observe stage element resize (if provided) plus window `resize` and `orientationchange`,
/// coalescing invalidations through `RafSlot` and cleaning up automatically on unmount (`P2.1`).
pub(super) fn install_geometry_invalidation(
    stage_ref: Option<NodeRef<html::Div>>,
    on_invalidate: impl Fn() + Copy + 'static,
) {
    let invalidate_raf = RafSlot::new();
    let schedule_invalidate = move || {
        invalidate_raf.schedule(on_invalidate);
    };

    let resize_listener = window_event_listener(ev::resize, move |_| schedule_invalidate());
    let orient_listener =
        window_event_listener_untyped("orientationchange", move |_| schedule_invalidate());

    let observer_slot = StoredValue::new_local(None::<StageObserverGuard>);
    if let Some(stage_node) = stage_ref {
        Effect::new(move || {
            let Some(el) = stage_node.get() else {
                return;
            };
            if observer_slot.try_with_value(Option::is_some) == Some(true) {
                return;
            }
            let cb = Closure::<dyn FnMut(js_sys::Array, ResizeObserver)>::new(
                move |_: js_sys::Array, _| {
                    schedule_invalidate();
                },
            );
            let observer = ResizeObserver::new(cb.as_ref().unchecked_ref()).ok();
            if let Some(ref obs) = observer {
                obs.observe(el.as_ref());
            }
            observer_slot.set_value(Some(StageObserverGuard {
                observer,
                _on_resize: Some(cb),
            }));
        });
    }

    on_cleanup(move || {
        invalidate_raf.cancel();
        let _ = observer_slot.try_set_value(None);
        resize_listener.remove();
        orient_listener.remove();
    });
}

/// Snapshot of viewport dimensions and quantized mini-PiP safe insets used to detect genuine
/// bounds changes without cancelling active drags on unrelated DOM mutations (`Round 8g diff P2-6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct MiniPipLayoutSnapshot {
    pub viewport_w: i32,
    pub viewport_h: i32,
    pub pad_t_step: u8,
    pub pad_b_step: u8,
}

/// Measure live upper-chrome (`.topbar`, `.call-mini-bar`, `.update-banner`, `.pane-head`) and
/// lower-chrome (`.composer`) clearances so `.call-mini-pip` stays strictly inside the usable
/// content region without covering call controls or an expanded multiline composer (`Round 8g M2`).
pub(super) fn measure_mini_pip_layout() -> MiniPipLayoutSnapshot {
    let (vw, vh) = viewport_size();
    let margin = if vw <= 720.0 { 8.0 } else { 12.0 };
    let doc = document();

    let mut upper_bottom = 0.0_f64;
    for sel in [".topbar", ".call-mini-bar", ".update-banner", ".pane-head"] {
        if let Ok(Some(el)) = doc.query_selector(sel) {
            let rect = el.get_bounding_client_rect();
            if rect.height() > 0.5 && rect.bottom().is_finite() {
                upper_bottom = upper_bottom.max(rect.bottom());
            }
        }
    }

    let mut lower_top: Option<f64> = None;
    if let Ok(Some(el)) = doc.query_selector(".composer") {
        let rect = el.get_bounding_client_rect();
        if rect.height() > 0.5 && rect.top().is_finite() {
            lower_top = Some(rect.top());
        }
    }

    let (pad_t_step, pad_b_step) =
        compute_mini_pip_inset_steps(vh, upper_bottom, lower_top, margin);
    MiniPipLayoutSnapshot {
        viewport_w: vw.round() as i32,
        viewport_h: vh.round() as i32,
        pad_t_step,
        pad_b_step,
    }
}

struct MiniPipLayoutObserversGuard {
    resize: Option<ResizeObserver>,
    _on_resize: Option<Closure<dyn FnMut(js_sys::Array, ResizeObserver)>>,
    mutation: Option<MutationObserver>,
    _on_mutate: Option<Closure<dyn FnMut(js_sys::Array, MutationObserver)>>,
}

impl Drop for MiniPipLayoutObserversGuard {
    fn drop(&mut self) {
        if let Some(obs) = &self.resize {
            obs.disconnect();
        }
        if let Some(obs) = &self.mutation {
            obs.disconnect();
        }
    }
}

/// Observe surrounding chrome elements (`.topbar`, `.call-mini-bar`, `.update-banner`,
/// `.pane-head`, `.composer`) plus subtree mounts and viewport resize/orientation so
/// `.call-mini-pip` recalculates its safe bounds whenever headers wrap or the composer grows,
/// reconnecting `ResizeObserver` ONLY when the watched chrome element identities actually change
/// (`Round 8g diff P2-6`).
pub(super) fn install_mini_pip_layout_observer(
    mini_bar_ref: NodeRef<html::Div>,
    on_layout: impl Fn() + Copy + 'static,
) {
    let layout_raf = RafSlot::new();
    let schedule_layout = move || {
        layout_raf.schedule(on_layout);
    };
    let resize_listener = window_event_listener(ev::resize, move |_| schedule_layout());
    let orient_listener =
        window_event_listener_untyped("orientationchange", move |_| schedule_layout());
    let guard_slot = StoredValue::new_local(None::<MiniPipLayoutObserversGuard>);
    let watched_targets = StoredValue::new_local(Vec::<web_sys::Element>::new());

    let sync_resize_targets = move |obs: &ResizeObserver| -> bool {
        let doc = document();
        let mut next = Vec::with_capacity(5);
        for sel in [
            ".topbar",
            ".call-mini-bar",
            ".update-banner",
            ".pane-head",
            ".composer",
        ] {
            if let Ok(Some(el)) = doc.query_selector(sel) {
                next.push(el);
            }
        }
        let changed = watched_targets
            .try_with_value(|prev| {
                prev.len() != next.len()
                    || prev
                        .iter()
                        .zip(next.iter())
                        .any(|(a, b)| !js_sys::Object::is(a.as_ref(), b.as_ref()))
            })
            .unwrap_or(true);
        if changed {
            obs.disconnect();
            for el in &next {
                obs.observe(el);
            }
            let _ = watched_targets.try_set_value(next);
        }
        changed
    };

    Effect::new(move || {
        if mini_bar_ref.get().is_none() {
            return;
        }
        if guard_slot.try_with_value(Option::is_some) == Some(true) {
            schedule_layout();
            return;
        }
        let resize_cb =
            Closure::<dyn FnMut(js_sys::Array, ResizeObserver)>::new(move |_: js_sys::Array, _| {
                schedule_layout();
            });
        let resize = ResizeObserver::new(resize_cb.as_ref().unchecked_ref()).ok();
        if let Some(ref obs) = resize {
            let _ = sync_resize_targets(obs);
        }
        let resize_for_mut = resize.clone();
        let mut_cb = Closure::<dyn FnMut(js_sys::Array, MutationObserver)>::new(
            move |_: js_sys::Array, _| {
                if let Some(ref obs) = resize_for_mut
                    && sync_resize_targets(obs)
                {
                    schedule_layout();
                }
            },
        );
        let mutation = MutationObserver::new(mut_cb.as_ref().unchecked_ref()).ok();
        if let Some(ref obs) = mutation
            && let Ok(Some(app_el)) = document().query_selector(".app")
        {
            let init = MutationObserverInit::new();
            init.set_child_list(true);
            init.set_subtree(true);
            let _ = obs.observe_with_options(&app_el, &init);
        }
        guard_slot.set_value(Some(MiniPipLayoutObserversGuard {
            resize,
            _on_resize: Some(resize_cb),
            mutation,
            _on_mutate: Some(mut_cb),
        }));
        schedule_layout();
    });

    on_cleanup(move || {
        layout_raf.cancel();
        let _ = watched_targets.try_set_value(Vec::new());
        let _ = guard_slot.try_set_value(None);
        resize_listener.remove();
        orient_listener.remove();
    });
}

#[derive(Clone, Copy)]
enum PipDragTarget {
    Standalone {
        geometry: RwSignal<MiniPipGeometry>,
    },
    CompositorSlot {
        compositor: RwSignal<CallCompositorState>,
        slot: usize,
    },
}

/// Reusable strict-CSP draggable PiP state bound to `data-pip-x`/`data-pip-y` attributes,
/// coalescing move writes to one animation frame and flushing final coordinates on pointerup (`P3`).
#[derive(Clone, Copy)]
pub(super) struct PipDragBinding {
    pub(super) tile_ref: NodeRef<html::Div>,
    target: PipDragTarget,
    pub(super) dragging: RwSignal<bool>,
    state: StoredValue<PipDragState>,
    pending_pos: StoredValue<Option<(u8, u8)>>,
    move_raf: RafSlot,
    suppress_click: StoredValue<bool>,
    shared_drags: Option<RwSignal<u8>>,
}

impl PipDragBinding {
    pub(super) fn new_standalone(
        tile_ref: NodeRef<html::Div>,
        geometry: RwSignal<MiniPipGeometry>,
        shared_drags: Option<RwSignal<u8>>,
    ) -> Self {
        Self {
            tile_ref,
            target: PipDragTarget::Standalone { geometry },
            dragging: RwSignal::new(false),
            state: StoredValue::new(PipDragState::Idle),
            pending_pos: StoredValue::new(None),
            move_raf: RafSlot::new(),
            suppress_click: StoredValue::new(false),
            shared_drags,
        }
    }

    pub(super) fn for_slot(
        tile_ref: NodeRef<html::Div>,
        compositor: RwSignal<CallCompositorState>,
        slot: usize,
        shared_drags: Option<RwSignal<u8>>,
    ) -> Self {
        Self {
            tile_ref,
            target: PipDragTarget::CompositorSlot { compositor, slot },
            dragging: RwSignal::new(false),
            state: StoredValue::new(PipDragState::Idle),
            pending_pos: StoredValue::new(None),
            move_raf: RafSlot::new(),
            suppress_click: StoredValue::new(false),
            shared_drags,
        }
    }

    fn apply_position_now(self, next_x: u8, next_y: u8) {
        let clamped_x = next_x.min(PIP_GRID_STEPS);
        let clamped_y = next_y.min(PIP_GRID_STEPS);
        match self.target {
            PipDragTarget::Standalone { geometry } => {
                let changed = geometry
                    .try_with_untracked(|g| g.x != clamped_x || g.y != clamped_y)
                    .unwrap_or(false);
                if changed {
                    let _ = geometry.try_update(|g| {
                        g.x = clamped_x;
                        g.y = clamped_y;
                    });
                }
            }
            PipDragTarget::CompositorSlot { compositor, slot } => {
                let changed = compositor
                    .try_with_untracked(|c| {
                        let p = c.previews[slot];
                        p.x != clamped_x
                            || p.y != clamped_y
                            || p.z_rank != PREVIEW_WINDOW_COUNT as u8
                    })
                    .unwrap_or(false);
                if changed {
                    let _ = compositor.try_update(|c| c.move_preview(slot, clamped_x, clamped_y));
                }
            }
        }
    }

    fn schedule_position(self, next_x: u8, next_y: u8) {
        let _ = self.pending_pos.try_set_value(Some((next_x, next_y)));
        self.move_raf.schedule(move || {
            if let Some((x, y)) = self.pending_pos.try_update_value(Option::take).flatten() {
                self.apply_position_now(x, y);
            }
        });
    }

    fn flush_pending_position(self) {
        self.move_raf.cancel();
        if let Some((x, y)) = self.pending_pos.try_update_value(Option::take).flatten() {
            self.apply_position_now(x, y);
        }
    }

    fn raise_if_slotted(self) {
        if let PipDragTarget::CompositorSlot { compositor, slot } = self.target {
            let needs_raise = compositor
                .try_with_untracked(|c| c.previews[slot].z_rank != PREVIEW_WINDOW_COUNT as u8)
                .unwrap_or(false);
            if needs_raise {
                let _ = compositor.try_update(|c| c.raise_preview(slot));
            }
        }
    }

    fn release_capture(self, pointer_id: i32) {
        if let Some(tile) = self.tile_ref.try_get_untracked().flatten()
            && tile.has_pointer_capture(pointer_id)
        {
            let _ = tile.release_pointer_capture(pointer_id);
        }
    }

    pub(super) fn cancel_active_drag(self) {
        self.move_raf.cancel();
        let _ = self.pending_pos.try_set_value(None);
        let active_pid = self
            .state
            .try_update_value(|state| {
                let pid = state.active_pointer_id();
                state.reset();
                pid
            })
            .flatten();
        if let Some(pid) = active_pid {
            // Preserve click suppression whenever cancellation interrupts an active gesture so a
            // follow-up browser `click` never expands/swaps unintentionally (`P2` diff review #9).
            let _ = self.suppress_click.try_set_value(true);
            self.release_capture(pid);
        }
        self.set_dragging(false);
    }

    fn set_dragging(self, active: bool) {
        let prev = self.dragging.try_get_untracked().unwrap_or(false);
        if prev == active {
            return;
        }
        let _ = self.dragging.try_set(active);
        if let Some(shared) = self.shared_drags {
            let _ = shared.try_update(|count| {
                if active {
                    *count = count.saturating_add(1);
                } else {
                    *count = count.saturating_sub(1);
                }
            });
        }
    }

    fn recover_stale_drag(self) {
        let Some(old_pid) = self
            .state
            .try_with_value(|state| state.active_pointer_id())
            .flatten()
        else {
            return;
        };
        let still_captured = self
            .tile_ref
            .try_get_untracked()
            .flatten()
            .is_some_and(|tile| tile.has_pointer_capture(old_pid));
        if !still_captured {
            self.move_raf.cancel();
            let _ = self.pending_pos.try_set_value(None);
            let _ = self.state.try_update_value(PipDragState::reset);
            self.set_dragging(false);
        }
    }

    pub(super) fn handle_pointerdown(
        self,
        event: ev::PointerEvent,
        stage_ref: Option<NodeRef<html::Div>>,
    ) {
        if !event.is_primary() || event.button() != 0 {
            return;
        }
        let Some(tile) = self.tile_ref.try_get_untracked().flatten() else {
            return;
        };
        self.recover_stale_drag();
        let (el_left, el_top, bounds) = match stage_ref {
            Some(stage_node) => {
                let Some(stage) = stage_node.try_get_untracked().flatten() else {
                    return;
                };
                stage_pip_bounds(&stage, &tile)
            }
            None => viewport_pip_bounds(&tile),
        };
        let pointer_id = event.pointer_id();
        let started = self
            .state
            .try_update_value(|state| {
                if state.active_pointer_id().is_some() {
                    return false;
                }
                state.on_pointerdown(
                    pointer_id,
                    event.is_primary(),
                    event.button(),
                    f64::from(event.client_x()),
                    f64::from(event.client_y()),
                    el_left,
                    el_top,
                    bounds,
                );
                state.active_pointer_id() == Some(pointer_id)
            })
            .unwrap_or(false);
        if started {
            // Mirror resize binding: reset cleanly if pointer capture fails so the drag cannot
            // become orphaned when the pointer leaves the element (`P2.2`).
            if tile.set_pointer_capture(pointer_id).is_ok() {
                let _ = self.suppress_click.try_set_value(false);
                self.raise_if_slotted();
            } else {
                let _ = self.state.try_update_value(PipDragState::reset);
                self.set_dragging(false);
            }
        }
    }

    pub(super) fn handle_pointermove(self, event: ev::PointerEvent) {
        let pointer_id = event.pointer_id();
        let buttons = event.buttons();
        let (action, was_active) = self
            .state
            .try_update_value(|state| {
                let was_active = state.active_pointer_id() == Some(pointer_id);
                let action = state.on_pointermove(
                    pointer_id,
                    buttons,
                    f64::from(event.client_x()),
                    f64::from(event.client_y()),
                );
                (action, was_active)
            })
            .unwrap_or((PipDragAction::None, false));
        match action {
            PipDragAction::StartDrag { x, y } => {
                event.prevent_default();
                let _ = self.suppress_click.try_set_value(true);
                self.set_dragging(true);
                self.apply_position_now(x, y);
            }
            PipDragAction::Move { x, y } => {
                event.prevent_default();
                self.schedule_position(x, y);
            }
            PipDragAction::EndDrag => {
                self.flush_pending_position();
                let _ = self.suppress_click.try_set_value(true);
                self.set_dragging(false);
                self.release_capture(pointer_id);
            }
            PipDragAction::None if was_active && (buttons & 1) == 0 => {
                self.move_raf.cancel();
                let _ = self.pending_pos.try_set_value(None);
                self.release_capture(pointer_id);
            }
            _ => {}
        }
    }

    pub(super) fn handle_pointerup(self, event: ev::PointerEvent) {
        let pointer_id = event.pointer_id();
        let (action, was_active) = self
            .state
            .try_update_value(|state| {
                let was_active = state.active_pointer_id() == Some(pointer_id);
                let action = state.on_pointerup(
                    pointer_id,
                    f64::from(event.client_x()),
                    f64::from(event.client_y()),
                );
                (action, was_active)
            })
            .unwrap_or((PipDragAction::None, false));
        // Commit final release coordinates synchronously when an active drag settles (`Round 8a #14`),
        // or flush any queued rAF coordinates otherwise, and suppress synthetic `click` whenever
        // a tracked pointer gesture did NOT conclude as a clean `Click` (`P2.2`).
        if was_active {
            match action {
                PipDragAction::EndDragAt { x, y } => {
                    self.move_raf.cancel();
                    let _ = self.pending_pos.try_set_value(None);
                    self.apply_position_now(x, y);
                    let _ = self.suppress_click.try_set_value(true);
                    self.set_dragging(false);
                }
                PipDragAction::EndDrag => {
                    self.flush_pending_position();
                    let _ = self.suppress_click.try_set_value(true);
                    self.set_dragging(false);
                }
                PipDragAction::Click => {
                    self.flush_pending_position();
                }
                _ => {
                    self.flush_pending_position();
                    let _ = self.suppress_click.try_set_value(true);
                }
            }
            self.release_capture(pointer_id);
        }
    }

    pub(super) fn handle_pointercancel(self, event: ev::PointerEvent) {
        let pointer_id = event.pointer_id();
        let (action, was_active) = self
            .state
            .try_update_value(|state| {
                let was_active = state.active_pointer_id() == Some(pointer_id);
                let action = state.on_pointercancel(pointer_id);
                (action, was_active)
            })
            .unwrap_or((PipDragAction::None, false));
        // Ignore normal `lostpointercapture` arriving right after `pointerup` already settled the
        // gesture (`was_active == false`); cancel only genuinely interrupted active gestures (`P2.2`).
        if !was_active {
            return;
        }
        self.move_raf.cancel();
        let _ = self.pending_pos.try_set_value(None);
        let _ = self.suppress_click.try_set_value(true);
        if action == PipDragAction::EndDrag {
            self.set_dragging(false);
        }
        self.release_capture(pointer_id);
    }

    /// Consume click suppression after a completed/cancelled drag (`true` = skip click action).
    pub(super) fn consume_suppressed_click(self) -> bool {
        let was_drag = self.suppress_click.try_get_value().unwrap_or(false);
        let _ = self.suppress_click.try_set_value(false);
        was_drag
    }
}

#[derive(Clone, Copy)]
enum PipResizeTarget {
    Standalone {
        geometry: RwSignal<MiniPipGeometry>,
    },
    CompositorSlot {
        compositor: RwSignal<CallCompositorState>,
        slot: usize,
    },
}

/// Reusable strict-CSP corner resize binding synced to `data-pip-w`, `data-pip-x`, and `data-pip-y`,
/// coalescing resize writes to one animation frame and flushing final coordinates on pointerup.
#[derive(Clone, Copy)]
pub(super) struct PipResizeBinding {
    tile_ref: NodeRef<html::Div>,
    handle_refs: [NodeRef<html::Span>; 4],
    target: PipResizeTarget,
    pub(super) resizing: RwSignal<bool>,
    state: StoredValue<PipResizeState>,
    pending_resize: StoredValue<Option<(u8, u8, u8)>>,
    resize_raf: RafSlot,
    suppress_click: StoredValue<bool>,
    shared_drags: Option<RwSignal<u8>>,
}

impl PipResizeBinding {
    pub(super) fn new_standalone(
        tile_ref: NodeRef<html::Div>,
        geometry: RwSignal<MiniPipGeometry>,
        shared_drags: Option<RwSignal<u8>>,
    ) -> Self {
        Self {
            tile_ref,
            handle_refs: [
                NodeRef::new(),
                NodeRef::new(),
                NodeRef::new(),
                NodeRef::new(),
            ],
            target: PipResizeTarget::Standalone { geometry },
            resizing: RwSignal::new(false),
            state: StoredValue::new(PipResizeState::Idle),
            pending_resize: StoredValue::new(None),
            resize_raf: RafSlot::new(),
            suppress_click: StoredValue::new(false),
            shared_drags,
        }
    }

    pub(super) fn for_slot(
        tile_ref: NodeRef<html::Div>,
        compositor: RwSignal<CallCompositorState>,
        slot: usize,
        shared_drags: Option<RwSignal<u8>>,
    ) -> Self {
        Self {
            tile_ref,
            handle_refs: [
                NodeRef::new(),
                NodeRef::new(),
                NodeRef::new(),
                NodeRef::new(),
            ],
            target: PipResizeTarget::CompositorSlot { compositor, slot },
            resizing: RwSignal::new(false),
            state: StoredValue::new(PipResizeState::Idle),
            pending_resize: StoredValue::new(None),
            resize_raf: RafSlot::new(),
            suppress_click: StoredValue::new(false),
            shared_drags,
        }
    }

    fn handle_ref(self, corner: PipResizeCorner) -> NodeRef<html::Span> {
        self.handle_refs[corner.index()]
    }

    fn release_handle_capture(self, corner: PipResizeCorner, pointer_id: i32) {
        if let Some(handle) = self.handle_ref(corner).try_get_untracked().flatten()
            && handle.has_pointer_capture(pointer_id)
        {
            let _ = handle.release_pointer_capture(pointer_id);
        }
    }

    fn set_resizing(self, active: bool) {
        let prev = self.resizing.try_get_untracked().unwrap_or(false);
        if prev == active {
            return;
        }
        let _ = self.resizing.try_set(active);
        if let Some(shared) = self.shared_drags {
            let _ = shared.try_update(|count| {
                if active {
                    *count = count.saturating_add(1);
                } else {
                    *count = count.saturating_sub(1);
                }
            });
        }
    }

    pub(super) fn cancel_active_resize(self) {
        self.resize_raf.cancel();
        let _ = self.pending_resize.try_set_value(None);
        let active = self
            .state
            .try_update_value(|state| {
                let info = state.active_corner_and_pointer();
                state.reset();
                info
            })
            .flatten();
        if let Some((corner, pid)) = active {
            // Preserve click suppression when cancellation interrupts an active resize (`P2` #9).
            let _ = self.suppress_click.try_set_value(true);
            self.release_handle_capture(corner, pid);
        }
        self.set_resizing(false);
    }

    pub(super) fn recover_stale_resize(self) {
        let Some((old_corner, old_pid)) = self
            .state
            .try_with_value(|state| state.active_corner_and_pointer())
            .flatten()
        else {
            return;
        };
        let still_captured = self
            .handle_ref(old_corner)
            .try_get_untracked()
            .flatten()
            .is_some_and(|handle| handle.has_pointer_capture(old_pid));
        if !still_captured {
            self.resize_raf.cancel();
            let _ = self.pending_resize.try_set_value(None);
            let _ = self.state.try_update_value(PipResizeState::reset);
            self.set_resizing(false);
        }
    }

    fn raise_if_slotted(self) {
        if let PipResizeTarget::CompositorSlot { compositor, slot } = self.target {
            let needs_raise = compositor
                .try_with_untracked(|c| c.previews[slot].z_rank != PREVIEW_WINDOW_COUNT as u8)
                .unwrap_or(false);
            if needs_raise {
                let _ = compositor.try_update(|c| c.raise_preview(slot));
            }
        }
    }

    fn apply_resize_now(self, next_w: u8, next_x: u8, next_y: u8) {
        let clamped_w = next_w.min(PIP_W_STEPS);
        let clamped_x = next_x.min(PIP_GRID_STEPS);
        let clamped_y = next_y.min(PIP_GRID_STEPS);
        match self.target {
            PipResizeTarget::Standalone { geometry } => {
                let next = MiniPipGeometry {
                    x: clamped_x,
                    y: clamped_y,
                    w_step: clamped_w,
                };
                if geometry.try_get_untracked() != Some(next) {
                    let _ = geometry.try_set(next);
                }
            }
            PipResizeTarget::CompositorSlot { compositor, slot } => {
                let changed = compositor
                    .try_with_untracked(|c| {
                        let p = c.previews[slot];
                        p.w_step != clamped_w
                            || p.x != clamped_x
                            || p.y != clamped_y
                            || p.z_rank != PREVIEW_WINDOW_COUNT as u8
                    })
                    .unwrap_or(false);
                if changed {
                    let _ = compositor
                        .try_update(|c| c.resize_preview(slot, clamped_w, clamped_x, clamped_y));
                }
            }
        }
    }

    fn schedule_resize(self, next_w: u8, next_x: u8, next_y: u8) {
        let _ = self
            .pending_resize
            .try_set_value(Some((next_w, next_x, next_y)));
        self.resize_raf.schedule(move || {
            if let Some((w, x, y)) = self.pending_resize.try_update_value(Option::take).flatten() {
                self.apply_resize_now(w, x, y);
            }
        });
    }

    fn flush_pending_resize(self) {
        self.resize_raf.cancel();
        if let Some((w, x, y)) = self.pending_resize.try_update_value(Option::take).flatten() {
            self.apply_resize_now(w, x, y);
        }
    }

    fn handle_pointerdown(
        self,
        corner: PipResizeCorner,
        event: ev::PointerEvent,
        stage_ref: Option<NodeRef<html::Div>>,
    ) {
        event.stop_propagation();
        if !event.is_primary() || event.button() != 0 {
            return;
        }
        let Some(tile) = self.tile_ref.try_get_untracked().flatten() else {
            return;
        };
        let Some(handle) = self.handle_ref(corner).try_get_untracked().flatten() else {
            return;
        };
        self.recover_stale_resize();
        let (tile_rect, stage_box, is_mini) = match stage_ref {
            Some(stage_node) => {
                let Some(stage) = stage_node.try_get_untracked().flatten() else {
                    return;
                };
                let (tr, sb) = stage_pip_rect(&stage, &tile);
                (tr, sb, false)
            }
            None => {
                let (tr, sb) = viewport_pip_rect(&tile);
                (tr, sb, true)
            }
        };
        let (min_w, max_w) = read_computed_pip_width_range(&tile, stage_box, is_mini);
        let pointer_id = event.pointer_id();
        let started = self
            .state
            .try_update_value(|state| {
                state.on_pointerdown(
                    corner,
                    pointer_id,
                    event.is_primary(),
                    event.button(),
                    f64::from(event.client_x()),
                    f64::from(event.client_y()),
                    tile_rect.left(),
                    tile_rect.top(),
                    tile_rect.width(),
                    tile_rect.height(),
                    stage_box,
                    min_w,
                    max_w,
                )
            })
            .unwrap_or(false);
        if started {
            if handle.set_pointer_capture(pointer_id).is_ok() {
                event.prevent_default();
                let _ = self.suppress_click.try_set_value(false);
                self.raise_if_slotted();
                self.set_resizing(true);
            } else {
                let _ = self.state.try_update_value(PipResizeState::reset);
                self.set_resizing(false);
            }
        }
    }

    fn handle_pointermove(self, event: ev::PointerEvent) {
        event.stop_propagation();
        let pointer_id = event.pointer_id();
        let buttons = event.buttons();
        let (action, active_corner) = self
            .state
            .try_update_value(|state| {
                let active_corner = state
                    .active_corner_and_pointer()
                    .and_then(|(c, pid)| (pid == pointer_id).then_some(c));
                let action = state.on_pointermove(
                    pointer_id,
                    buttons,
                    f64::from(event.client_x()),
                    f64::from(event.client_y()),
                );
                (action, active_corner)
            })
            .unwrap_or((PipResizeAction::None, None));
        match action {
            PipResizeAction::Resize { w_step, x, y } => {
                event.prevent_default();
                let _ = self.suppress_click.try_set_value(true);
                self.schedule_resize(w_step, x, y);
            }
            PipResizeAction::EndResize => {
                self.flush_pending_resize();
                let _ = self.suppress_click.try_set_value(true);
                self.set_resizing(false);
                if let Some(corner) = active_corner {
                    self.release_handle_capture(corner, pointer_id);
                }
            }
            PipResizeAction::EndResizeAt { .. } | PipResizeAction::None => {}
        }
    }

    fn handle_pointerup(self, event: ev::PointerEvent) {
        event.stop_propagation();
        let pointer_id = event.pointer_id();
        let (action, active_corner) = self
            .state
            .try_update_value(|state| {
                let active_corner = state
                    .active_corner_and_pointer()
                    .and_then(|(c, pid)| (pid == pointer_id).then_some(c));
                let action = state.on_pointerup(
                    pointer_id,
                    f64::from(event.client_x()),
                    f64::from(event.client_y()),
                );
                (action, active_corner)
            })
            .unwrap_or((PipResizeAction::None, None));
        match action {
            PipResizeAction::EndResizeAt { w_step, x, y } => {
                self.resize_raf.cancel();
                let _ = self.pending_resize.try_set_value(None);
                self.apply_resize_now(w_step, x, y);
                let _ = self.suppress_click.try_set_value(true);
                self.set_resizing(false);
                if let Some(corner) = active_corner {
                    self.release_handle_capture(corner, pointer_id);
                }
            }
            PipResizeAction::EndResize => {
                self.flush_pending_resize();
                let _ = self.suppress_click.try_set_value(true);
                self.set_resizing(false);
                if let Some(corner) = active_corner {
                    self.release_handle_capture(corner, pointer_id);
                }
            }
            _ => {}
        }
    }

    fn handle_pointercancel(self, event: ev::PointerEvent) {
        event.stop_propagation();
        let pointer_id = event.pointer_id();
        let (action, active_corner) = self
            .state
            .try_update_value(|state| {
                let active_corner = state
                    .active_corner_and_pointer()
                    .and_then(|(c, pid)| (pid == pointer_id).then_some(c));
                let action = state.on_pointercancel(pointer_id);
                (action, active_corner)
            })
            .unwrap_or((PipResizeAction::None, None));
        if action == PipResizeAction::EndResize {
            self.resize_raf.cancel();
            let _ = self.pending_resize.try_set_value(None);
            let _ = self.suppress_click.try_set_value(true);
            self.set_resizing(false);
            if let Some(corner) = active_corner {
                self.release_handle_capture(corner, pointer_id);
            }
        }
    }

    /// Consume click suppression after a completed resize (`true` = was a resize, skip click action).
    pub(super) fn consume_suppressed_click(&self) -> bool {
        let was_resize = self.suppress_click.try_get_value().unwrap_or(false);
        let _ = self.suppress_click.try_set_value(false);
        was_resize
    }

    pub(super) fn clear_suppressed_click(self) {
        let _ = self.suppress_click.try_set_value(false);
    }
}

pub(super) fn render_resize_handles(
    resize: PipResizeBinding,
    stage_ref: Option<NodeRef<html::Div>>,
    slot_suffix: Option<usize>,
) -> impl IntoView {
    PipResizeCorner::ALL
        .into_iter()
        .map(move |corner| {
            let suffix = corner.suffix();
            let testid = match slot_suffix {
                Some(slot) => format!("call-preview-resize-{suffix}-{slot}"),
                None => format!("call-mini-pip-resize-{suffix}"),
            };
            view! {
                <span
                    class=format!("call-pip-resize call-pip-resize-{suffix}")
                    node_ref=resize.handle_ref(corner)
                    data-testid=testid
                    aria-hidden="true"
                    title="Drag corner to resize"
                    on:pointerdown=move |ev: ev::PointerEvent| {
                        resize.handle_pointerdown(corner, ev, stage_ref);
                    }
                    on:pointermove=move |ev: ev::PointerEvent| {
                        resize.handle_pointermove(ev);
                    }
                    on:pointerup=move |ev: ev::PointerEvent| {
                        resize.handle_pointerup(ev);
                    }
                    on:pointercancel=move |ev: ev::PointerEvent| {
                        resize.handle_pointercancel(ev);
                    }
                    on:lostpointercapture=move |ev: ev::PointerEvent| {
                        resize.handle_pointercancel(ev);
                    }
                    on:click=move |ev: ev::MouseEvent| {
                        ev.stop_propagation();
                        let _ = resize.consume_suppressed_click();
                    }
                ></span>
            }
        })
        .collect_view()
}
