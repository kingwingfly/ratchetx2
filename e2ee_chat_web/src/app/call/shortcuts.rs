//! In-call keyboard shortcut policy, event-target filtering, Escape layering, and click-focus helpers.

use leptos::ev;
use wasm_bindgen::JsCast;

use crate::call::bridge::MediaDeviceKind;

/// Actions triggered by in-call keyboard shortcuts inside [`ActiveCallOverlay`](super::ActiveCallOverlay).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::app) enum CallShortcutAction {
    CloseDrawer,
    ToggleMute,
    ToggleCamera,
    ToggleScreenShare,
    ToggleFullscreen,
    PushToTalkDown,
}

/// Layer `Escape` dismissal across the stats drawer, an expanded device dropdown, and the
/// devices panel itself so `Escape` collapses an open device list before closing the panel.
pub(in crate::app) fn next_escape_panel_state(
    stats_open: bool,
    devices_open: bool,
    open_picker: Option<MediaDeviceKind>,
) -> (bool, bool, Option<MediaDeviceKind>) {
    if stats_open {
        (false, devices_open, open_picker)
    } else if devices_open && open_picker.is_some() {
        (false, true, None)
    } else {
        (false, false, None)
    }
}

/// Actions handled locally by a focused floating preview swap target (`call-preview-swap-hit-*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::app) enum PreviewSwapKeyAction {
    /// Activate the preview swap with the main stage (`Enter` or `Space`, non-repeat).
    Swap,
    /// Consume repeated `Enter`/`Space` without double-swapping, scrolling, or leaking to PTT (`Round 8a #1`).
    ConsumeOnly,
    /// Step preview width (`Shift + Arrow`).
    ResizeWidth(i16),
    /// Nudge preview position (`Arrow`).
    Nudge(i16, i16),
}

/// Classify a `keydown` event on `.call-pip-swap-hit` (`role="button"`).
pub(in crate::app) fn classify_preview_swap_key(
    key: &str,
    shift: bool,
    repeat: bool,
    nudge_steps: i16,
    resize_steps: i16,
) -> Option<PreviewSwapKeyAction> {
    match key {
        "Enter" | " " => Some(if repeat {
            PreviewSwapKeyAction::ConsumeOnly
        } else {
            PreviewSwapKeyAction::Swap
        }),
        "ArrowRight" | "ArrowUp" if shift => Some(PreviewSwapKeyAction::ResizeWidth(resize_steps)),
        "ArrowLeft" | "ArrowDown" if shift => {
            Some(PreviewSwapKeyAction::ResizeWidth(-resize_steps))
        }
        "ArrowLeft" if !shift => Some(PreviewSwapKeyAction::Nudge(-nudge_steps, 0)),
        "ArrowRight" if !shift => Some(PreviewSwapKeyAction::Nudge(nudge_steps, 0)),
        "ArrowUp" if !shift => Some(PreviewSwapKeyAction::Nudge(0, -nudge_steps)),
        "ArrowDown" if !shift => Some(PreviewSwapKeyAction::Nudge(0, nudge_steps)),
        _ => None,
    }
}

/// Pure focus-transfer guard for call preview hide/restore/promote/reset transitions (`Round 8a #9`):
/// only moves focus to a replacement control when keyboard focus was lost, stranded on `<body>`,
/// disconnected, or remained trapped on the retiring/hidden trigger element.
pub(in crate::app) fn should_transfer_call_focus(
    active_is_none_or_body: bool,
    active_is_disconnected: bool,
    active_is_previous_trigger: bool,
    active_inside_hidden: bool,
) -> bool {
    active_is_none_or_body
        || active_is_disconnected
        || active_is_previous_trigger
        || active_inside_hidden
}

/// Whether a button's `data-testid` identifies the in-call Mute button eligible for focused-button
/// Space push-to-talk while muted.
pub(in crate::app) fn is_call_mute_button_testid(testid: Option<&str>) -> bool {
    testid == Some("call-mute-btn")
}

/// Whether an in-call keyboard shortcut must be ignored (modal dialog/viewer open, modifier keys
/// held, or focus inside an editable / interactive form control).
///
/// Space is exempted on focused `<button>` targets EXCEPT strictly for the Mute button
/// (`data-testid="call-mute-btn"`) while muted (or actively holding push-to-talk), so clicking or
/// focusing Mute and holding Space triggers push-to-talk instead of activating Mute on `keyup`,
/// while Space on all other call buttons preserves standard accessible button activation.
#[allow(clippy::too_many_arguments)]
pub(in crate::app) fn should_ignore_call_shortcut(
    key: &str,
    dialog_open: bool,
    ctrl_key: bool,
    meta_key: bool,
    alt_key: bool,
    target_tag: Option<&str>,
    target_content_editable: bool,
    target_is_mute_button: bool,
    audio_muted_or_ptt: bool,
) -> bool {
    if dialog_open || ctrl_key || meta_key || alt_key || target_content_editable {
        return true;
    }
    let tag = target_tag.unwrap_or_default();
    if tag.eq_ignore_ascii_case("INPUT")
        || tag.eq_ignore_ascii_case("TEXTAREA")
        || tag.eq_ignore_ascii_case("SELECT")
    {
        return true;
    }
    if key == " " {
        if tag.eq_ignore_ascii_case("A") || tag.eq_ignore_ascii_case("SUMMARY") {
            return true;
        }
        if tag.eq_ignore_ascii_case("BUTTON") && !(target_is_mute_button && audio_muted_or_ptt) {
            return true;
        }
    }
    false
}

/// Extended event-level shortcut guard adding `default_prevented`, IME `is_composing`, and
/// viewer/opening/streaming top-layer checks (`P1.5`).
#[allow(clippy::too_many_arguments)]
pub(in crate::app) fn should_ignore_call_shortcut_event(
    key: &str,
    top_layer_open: bool,
    default_prevented: bool,
    is_composing: bool,
    ctrl_key: bool,
    meta_key: bool,
    alt_key: bool,
    target_tag: Option<&str>,
    target_content_editable: bool,
    target_is_mute_button: bool,
    audio_muted_or_ptt: bool,
) -> bool {
    if default_prevented || is_composing {
        return true;
    }
    should_ignore_call_shortcut(
        key,
        top_layer_open,
        ctrl_key,
        meta_key,
        alt_key,
        target_tag,
        target_content_editable,
        target_is_mute_button,
        audio_muted_or_ptt,
    )
}

/// Map a keyboard event's `key` and `repeat` flag to an in-call shortcut action.
pub(in crate::app) fn map_call_shortcut_key(key: &str, repeat: bool) -> Option<CallShortcutAction> {
    match key {
        "Escape" if !repeat => Some(CallShortcutAction::CloseDrawer),
        "m" | "M" if !repeat => Some(CallShortcutAction::ToggleMute),
        "v" | "V" if !repeat => Some(CallShortcutAction::ToggleCamera),
        "s" | "S" if !repeat => Some(CallShortcutAction::ToggleScreenShare),
        "f" | "F" if !repeat => Some(CallShortcutAction::ToggleFullscreen),
        " " if !repeat => Some(CallShortcutAction::PushToTalkDown),
        _ => None,
    }
}

pub(super) fn event_target_shortcut_info(
    event: &ev::KeyboardEvent,
) -> (Option<String>, bool, bool) {
    let Some(target) = event.target() else {
        return (None, false, false);
    };
    let Ok(el) = target.dyn_into::<web_sys::Element>() else {
        return (None, false, false);
    };
    let tag = el.tag_name();
    let editable = el
        .dyn_ref::<web_sys::HtmlElement>()
        .is_some_and(|html| html.is_content_editable())
        || el
            .closest(
                "[contenteditable=\"\"], [contenteditable=\"true\"], [contenteditable=\"plaintext-only\"]",
            )
            .ok()
            .flatten()
            .is_some();
    let closest_btn = el.closest("button, [role=\"button\"]").ok().flatten();
    let effective_tag = if closest_btn.is_some()
        && !tag.eq_ignore_ascii_case("INPUT")
        && !tag.eq_ignore_ascii_case("TEXTAREA")
        && !tag.eq_ignore_ascii_case("SELECT")
    {
        "BUTTON".to_string()
    } else {
        tag
    };
    let is_mute_button = closest_btn
        .as_ref()
        .is_some_and(|btn| is_call_mute_button_testid(btn.get_attribute("data-testid").as_deref()));
    (Some(effective_tag), editable, is_mute_button)
}

pub(super) fn blur_clicked_button(event: &ev::MouseEvent) {
    if event.detail() > 0
        && let Some(target) = event.target()
        && let Ok(el) = target.dyn_into::<web_sys::Element>()
        && let Ok(Some(btn)) = el.closest("button")
        && let Ok(html_btn) = btn.dyn_into::<web_sys::HtmlElement>()
    {
        let _ = html_btn.blur();
    }
}
