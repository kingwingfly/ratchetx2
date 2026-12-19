//! Top-layer incoming call popover, host-layer ownership resolution, modal coordination, and
//! focus lifecycle (`P2.9`).

use std::cell::Cell;

use leptos::{ev, html, prelude::*};
use wasm_bindgen::{JsCast, JsValue};

use crate::{
    icon::{Icon, icon},
    state::{Dialog, Phase, Ui},
};

use crate::app::{
    common::{RafSlot, act_while, avatar_letters},
    engine, history,
    media::cancel_pending_previews,
    ui,
};

thread_local! {
    /// Tracks an `Escape` press already consumed by the incoming-call popover until the matching
    /// `keyup` or window `blur`, preventing held `Escape` repeats from dismissing an underlying
    /// modal `<dialog>` right after the popover unmounts (`Round 8a diff #5`).
    static INCOMING_ESCAPE_HELD: Cell<bool> = const { Cell::new(false) };
}

pub(in crate::app) fn mark_incoming_escape_consumed() {
    INCOMING_ESCAPE_HELD.with(|held| held.set(true));
}

pub(in crate::app) fn is_incoming_escape_held() -> bool {
    INCOMING_ESCAPE_HELD.with(Cell::get)
}

pub(in crate::app) fn release_incoming_escape_hold() {
    INCOMING_ESCAPE_HELD.with(|held| held.set(false));
}

/// Which top-layer host should mount [`IncomingCallPopover`] so the incoming call card is always a
/// DOM descendant of the topmost active modal `<dialog>` (preventing modal inertness from blocking
/// Accept/Decline clicks) and strictly one `[data-testid="incoming-call-card"]` exists at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::app) enum IncomingCallLayer {
    Root,
    Dialog,
    Viewer,
}

/// Determine which layer should host [`IncomingCallPopover`] given unlock and modal state.
pub(in crate::app) fn active_incoming_call_layer(
    unlocked: bool,
    viewer_open: bool,
    dialog_open: bool,
) -> Option<IncomingCallLayer> {
    if !unlocked {
        None
    } else if viewer_open {
        Some(IncomingCallLayer::Viewer)
    } else if dialog_open {
        Some(IncomingCallLayer::Dialog)
    } else {
        Some(IncomingCallLayer::Root)
    }
}

fn is_popover_open(element: &web_sys::Element) -> bool {
    element.matches(":popover-open").unwrap_or(false)
}

fn call_popover_method(element: &web_sys::Element, method_name: &str) -> bool {
    let Ok(prop) = js_sys::Reflect::get(element, &JsValue::from_str(method_name)) else {
        return false;
    };
    let Ok(func) = prop.dyn_into::<js_sys::Function>() else {
        return false;
    };
    func.call0(element).is_ok()
}

fn show_popover(element: &web_sys::Element) -> bool {
    if is_popover_open(element) {
        return true;
    }
    call_popover_method(element, "showPopover") && is_popover_open(element)
}

fn hide_popover(element: &web_sys::Element) {
    if is_popover_open(element) {
        let _ = call_popover_method(element, "hidePopover");
    }
}

/// Dismiss any unlocked modal `<dialog>` or file viewer when accepting a call so the newly opened
/// `ActiveCallOverlay` (`z-index: 80`) is never obscured by a top-layer modal.
///
/// Vault-scoped settings operations (`ui.settings_ops`) live independently of `Dialog::Settings`,
/// so dismissing Settings to accept an incoming call never aborts in-flight key rotations or sign-out.
fn dismiss_unlocked_modals(ui: Ui) {
    cancel_pending_previews();
    if ui.viewer.with_untracked(Option::is_some) {
        ui.viewer.set(None);
    }
    if ui.opening.with_untracked(Option::is_some) {
        ui.opening.set(None);
    }
    if ui.streaming.with_untracked(Option::is_some) {
        ui.streaming.set(None);
    }
    if ui.phase.get_untracked() == Phase::Unlocked {
        let (is_startup, is_sign_in) = ui.dialog.with_untracked(|d| {
            (
                matches!(d, Some(Dialog::NewChat { .. } | Dialog::SignIn)),
                matches!(d, Some(Dialog::SignIn)),
            )
        });
        if is_startup {
            engine().cancel_active_startup_submission();
            if is_sign_in {
                engine().decline_sign_in_prompts();
            }
            history::cancel_active_reservation();
        }
        if ui.dialog.with_untracked(Option::is_some) {
            ui.dialog.set(None);
        }
    }
}

/// Top-layer floating incoming call card (`popover="manual"`), mounted inside whichever layer
/// (`Viewer`, `VaultDialog`, or root `App`) is currently topmost so it is never made inert by an
/// open modal `<dialog>` and strictly one `[data-testid="incoming-call-card"]` exists in the DOM.
#[component]
pub(in crate::app) fn IncomingCallPopover(layer: IncomingCallLayer) -> impl IntoView {
    let ui = ui();
    let active_here = Memo::new(move |_| {
        let unlocked = ui.phase.get() == Phase::Unlocked;
        let has_incoming = ui.incoming_call.with(Option::is_some);
        if !unlocked || !has_incoming {
            return false;
        }
        let viewer_open = ui.viewer.with(Option::is_some)
            || ui.opening.with(Option::is_some)
            || ui.streaming.with(Option::is_some);
        let dialog_open = ui.dialog.with(Option::is_some);
        active_incoming_call_layer(unlocked, viewer_open, dialog_open) == Some(layer)
    });

    view! {
        <Show when=move || active_here.get()>
            <IncomingCallPopoverHost layer=layer />
        </Show>
    }
}

#[component]
fn IncomingCallPopoverHost(layer: IncomingCallLayer) -> impl IntoView {
    let ui = ui();
    let popover_ref = NodeRef::<html::Div>::new();
    let heading_ref = NodeRef::<html::Strong>::new();
    let action_busy = RwSignal::new(false);
    let popover_fallback = RwSignal::new(false);
    let promote_raf = RafSlot::new();
    let prev_focus = StoredValue::new_local(
        document()
            .active_element()
            .and_then(|el| el.dyn_into::<web_sys::HtmlElement>().ok()),
    );

    let focus_heading = move || {
        if let Some(el) = heading_ref.try_get_untracked().flatten() {
            let _ = el.focus();
        }
    };

    Effect::new(move || {
        let Some(el) = popover_ref.get() else {
            return;
        };
        let shown = show_popover(&el);
        let _ = popover_fallback.try_set(!shown);
        promote_raf.schedule(move || {
            if let Some(el) = popover_ref.try_get_untracked().flatten() {
                // When hosted inside a modal `<dialog>`, re-promote once after the current frame so
                // if the dialog called `showModal()` in the same reactive flush this popover sits
                // above it in the top layer (`calls-and-voice.spec.ts:599-645`).
                if layer != IncomingCallLayer::Root && is_popover_open(&el) {
                    hide_popover(&el);
                }
                let ok = show_popover(&el);
                let _ = popover_fallback.try_set(!ok);
                focus_heading();
            }
        });
    });

    on_cleanup(move || {
        promote_raf.cancel();
        let active = document().active_element();
        let focus_owned_by_popover = match (popover_ref.try_get_untracked().flatten(), active) {
            (_, None) => true,
            (Some(el), Some(act)) => {
                el.contains(Some(&act))
                    || document().body().is_some_and(|b| {
                        <web_sys::HtmlElement as AsRef<web_sys::Element>>::as_ref(&b) == &act
                    })
            }
            (None, Some(act)) => document().body().is_some_and(|b| {
                <web_sys::HtmlElement as AsRef<web_sys::Element>>::as_ref(&b) == &act
            }),
        };
        if let Some(el) = popover_ref.try_get_untracked().flatten() {
            hide_popover(&el);
        }
        // Restore focus to the previously active element only when the incoming call ended
        // (declined or timed out) without transitioning into an active call or migrating layers,
        // AND only when the incoming-call UI still owned focus (`P3` diff review #11).
        let no_active_call = ui.call.try_with_untracked(Option::is_none) == Some(true);
        let no_incoming = ui.incoming_call.try_with_untracked(Option::is_none) == Some(true);
        if focus_owned_by_popover
            && no_active_call
            && no_incoming
            && let Some(Some(prev)) = prev_focus.try_get_value()
            && prev.is_connected()
        {
            let _ = prev.focus();
        }
    });

    view! {
        <div
            class="incoming-call-popover"
            class:popover-fallback=move || popover_fallback.get()
            popover="manual"
            node_ref=popover_ref
            role="alertdialog"
            aria-labelledby="incoming-call-heading"
            aria-describedby="incoming-call-desc"
            data-testid="incoming-call-card"
            on:keydown=move |ev: ev::KeyboardEvent| {
                // Explicit Escape dismissal declines without accidentally accepting a call.
                // Always consume Escape inside the incoming-call popover and mark the hold active
                // until keyup/blur so holding Escape after unmount never leaks into a parent
                // `<dialog>` (`Round 8a #15`, `Round 8a diff #5`).
                if ev.key() == "Escape" && !ev.is_composing() {
                    ev.prevent_default();
                    ev.stop_propagation();
                    mark_incoming_escape_consumed();
                    if !ev.repeat() && !action_busy.get_untracked() {
                        act_while(action_busy, async move { engine().decline_call().await });
                    }
                }
            }
        >
            {move || {
                let incoming = ui.incoming_call.get()?;
                let peer = incoming.peer;
                let letters = ui
                    .contact(&peer)
                    .map(|c| avatar_letters(&c.name, &peer))
                    .unwrap_or_else(|| avatar_letters(&incoming.peer_label, &peer));
                let peer_label = incoming.peer_label.clone();
                let is_video = incoming.video;
                let kind_text = if is_video {
                    "Incoming video call"
                } else {
                    "Incoming voice call"
                };
                Some(view! {
                    <div class="incoming-call-inner">
                        <div class="incoming-call-head">
                            <span class="incoming-call-avatar-wrap">
                                <span class="avatar">{letters}</span>
                            </span>
                            <div class="incoming-call-meta">
                                <strong
                                    id="incoming-call-heading"
                                    node_ref=heading_ref
                                    tabindex="-1"
                                    class="incoming-call-name"
                                >
                                    {peer_label}
                                </strong>
                                <div id="incoming-call-desc" class="incoming-call-kind">
                                    {icon(Icon::PhoneIncoming)}
                                    <span>{kind_text}</span>
                                </div>
                                <span class="sec-badge pq incoming-call-badge">
                                    {icon(Icon::ShieldCheck)}
                                    <span>"Pure-PQC E2EE"</span>
                                </span>
                            </div>
                        </div>
                        <div class="incoming-call-actions">
                            <button
                                type="button"
                                class="btn danger"
                                data-testid="call-decline-btn"
                                aria-label="Decline call"
                                disabled=move || action_busy.get()
                                on:click=move |_| {
                                    act_while(action_busy, async move {
                                        engine().decline_call().await
                                    });
                                }
                            >
                                {icon(Icon::PhoneOff)}
                                <span>"Decline"</span>
                            </button>
                            {if is_video {
                                view! {
                                    <button
                                        type="button"
                                        class="btn"
                                        data-testid="call-accept-audio-btn"
                                        aria-label="Accept voice only"
                                        disabled=move || action_busy.get()
                                        on:click=move |_| {
                                            act_while(action_busy, async move {
                                                dismiss_unlocked_modals(ui);
                                                engine().accept_call(false).await
                                            });
                                        }
                                    >
                                        {icon(Icon::Phone)}
                                        <span>"Audio"</span>
                                    </button>
                                    <button
                                        type="button"
                                        class="btn primary"
                                        data-testid="call-accept-video-btn"
                                        aria-label="Accept video call"
                                        disabled=move || action_busy.get()
                                        on:click=move |_| {
                                            act_while(action_busy, async move {
                                                dismiss_unlocked_modals(ui);
                                                engine().accept_call(true).await
                                            });
                                        }
                                    >
                                        {icon(Icon::Video)}
                                        <span>"Accept"</span>
                                    </button>
                                }
                                .into_any()
                            } else {
                                view! {
                                    <button
                                        type="button"
                                        class="btn primary"
                                        data-testid="call-accept-audio-btn"
                                        aria-label="Accept voice call"
                                        disabled=move || action_busy.get()
                                        on:click=move |_| {
                                            act_while(action_busy, async move {
                                                dismiss_unlocked_modals(ui);
                                                engine().accept_call(false).await
                                            });
                                        }
                                    >
                                        {icon(Icon::Phone)}
                                        <span>"Accept"</span>
                                    </button>
                                }
                                .into_any()
                            }}
                        </div>
                    </div>
                })
            }}
        </div>
    }
}
