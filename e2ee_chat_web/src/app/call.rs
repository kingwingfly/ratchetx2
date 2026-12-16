//! 1:1 Pure-PQC WebRTC Call UI: persistent remote audio sink, top-layer incoming call popover,
//! full active call overlay (with E2EE SAS verification & live stats drawer, device picker,
//! speaking rings, local PiP, and fullscreen toggle), and minimized call top bar.

use leptos::{ev, html, prelude::*, task::spawn_local};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;

use crate::{
    call::bridge::{CallCapabilities, MediaDeviceInfo, MediaDeviceKind},
    icon::{Icon, icon},
    state::{CallPhase, ContactView, Dialog, Phase, Ui, format_duration_secs},
};

use super::{
    common::{act_while, avatar_letters},
    composer::is_touch_device,
    engine, history,
    media::cancel_pending_previews,
    ui,
};

/// Which top-layer host should mount [`IncomingCallPopover`] so the incoming call card is always a
/// DOM descendant of the topmost active modal `<dialog>` (preventing modal inertness from blocking
/// Accept/Decline clicks) and strictly one `[data-testid="incoming-call-card"]` exists at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum IncomingCallLayer {
    Root,
    Dialog,
    Viewer,
}

/// Determine which layer should host [`IncomingCallPopover`] given unlock and modal state.
pub(super) fn active_incoming_call_layer(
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

/// Resolve the `<select>` value for a device list: returns `selected` when it matches one of
/// `devices`, otherwise defaults to the first device's `device_id` so dropdowns never open blank.
pub(super) fn resolved_device_selection(
    devices: &[MediaDeviceInfo],
    selected: Option<&str>,
) -> String {
    if let Some(sel) = selected
        && !sel.is_empty()
        && devices.iter().any(|d| d.device_id == sel)
    {
        return sel.to_string();
    }
    devices
        .first()
        .map(|d| d.device_id.clone())
        .unwrap_or_default()
}

/// Return a human-readable tooltip explaining why calling `contact` is currently unavailable,
/// or `None` when audio/video calls can be started.
pub(super) fn call_disabled_reason(
    contact: Option<&ContactView>,
    has_active_or_incoming: bool,
    caps: &CallCapabilities,
) -> Option<String> {
    if !caps.supported {
        return Some(caps.reason.clone().unwrap_or_else(|| {
            "End-to-end encrypted calls are not supported in this browser.".to_string()
        }));
    }
    if has_active_or_incoming {
        return Some("Another call is already in progress.".to_string());
    }
    let Some(contact) = contact else {
        return Some("Chat is unavailable.".to_string());
    };
    if contact.request {
        return Some("Accept this chat request before calling.".to_string());
    }
    if contact.greeting_unsent || contact.greeting_uncertain {
        return Some("Chat request is still sending.".to_string());
    }
    if contact.awaiting_acceptance {
        return Some("Waiting for peer to accept chat request.".to_string());
    }
    if contact.has_critical_alert() {
        return Some("Calls are disabled while a critical security alert is active.".to_string());
    }
    if !contact.has_active_session {
        return Some("Send a message first to start an encrypted session.".to_string());
    }
    None
}

/// Concise status text for an active call phase (switching to `M:SS` timer once connected).
pub(super) fn call_phase_label(phase: CallPhase, elapsed_secs: u64) -> String {
    match phase {
        CallPhase::Calling => "Calling…".to_string(),
        CallPhase::Ringing => "Ringing…".to_string(),
        CallPhase::Connecting => "Connecting…".to_string(),
        CallPhase::Connected => format_duration_secs(elapsed_secs),
        CallPhase::Reconnecting => "Reconnecting…".to_string(),
        CallPhase::Ended => "Ended".to_string(),
    }
}

/// Friendly label for a media device when the browser omits device labels.
pub(super) fn device_display_label(kind: MediaDeviceKind, label: &str, index: usize) -> String {
    let trimmed = label.trim();
    if !trimmed.is_empty() {
        return trimmed.to_string();
    }
    match kind {
        MediaDeviceKind::AudioInput => format!("Microphone {}", index + 1),
        MediaDeviceKind::VideoInput => format!("Camera {}", index + 1),
        MediaDeviceKind::AudioOutput => format!("Speaker {}", index + 1),
    }
}

/// Display text for the active ICE candidate pair type.
pub(super) fn candidate_pair_label(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        "Negotiating…".to_string()
    } else {
        trimmed.to_string()
    }
}

fn is_popover_open(element: &web_sys::Element) -> bool {
    element.matches(":popover-open").unwrap_or(false)
}

fn call_popover_method(element: &web_sys::Element, method_name: &str) {
    if let Ok(prop) = js_sys::Reflect::get(element, &JsValue::from_str(method_name))
        && let Ok(func) = prop.dyn_into::<js_sys::Function>()
    {
        let _ = func.call0(element);
    }
}

fn show_popover(element: &web_sys::Element) {
    if !is_popover_open(element) {
        call_popover_method(element, "showPopover");
    }
}

fn hide_popover(element: &web_sys::Element) {
    if is_popover_open(element) {
        call_popover_method(element, "hidePopover");
    }
}

/// Whether any camera hardware transition (toggle, front/rear flip, or device switch) is in
/// flight, so all camera controls cross-disable together and never open concurrent `getUserMedia`
/// streams on single-camera mobile hardware.
pub(super) fn is_camera_busy(video_busy: bool, flip_busy: bool, device_busy: bool) -> bool {
    video_busy || flip_busy || device_busy
}

/// Whether call media controls that may renegotiate SDP or switch active video tracks
/// (camera toggle, camera flip, screen share) are permitted in `phase`.
pub(super) fn can_toggle_call_media(phase: CallPhase) -> bool {
    phase == CallPhase::Connected
}

/// Whether the camera dock toggle (`call-camera-btn`) must be disabled.
///
/// Turning the camera **OFF** (`video_enabled == true`) needs no SDP renegotiation and is
/// permitted during `Calling`/`Ringing`/`Connecting`/`Connected`/`Reconnecting` once initial local
/// media is ready (`media_ready == true`). Turning the camera **ON** remains strictly gated on
/// `CallPhase::Connected`.
pub(super) fn is_camera_control_disabled(
    phase: CallPhase,
    video_enabled: bool,
    media_ready: bool,
    video_busy: bool,
    flip_busy: bool,
    device_busy: bool,
) -> bool {
    if !media_ready || is_camera_busy(video_busy, flip_busy, device_busy) {
        return true;
    }
    if video_enabled {
        !matches!(
            phase,
            CallPhase::Calling
                | CallPhase::Ringing
                | CallPhase::Connecting
                | CallPhase::Connected
                | CallPhase::Reconnecting
        )
    } else {
        !can_toggle_call_media(phase)
    }
}

/// Whether the Flip Camera dock control (`call-flip-camera-btn`) must be disabled.
pub(super) fn is_flip_camera_disabled(
    phase: CallPhase,
    media_ready: bool,
    video_busy: bool,
    flip_busy: bool,
    device_busy: bool,
) -> bool {
    !can_toggle_call_media(phase)
        || !media_ready
        || is_camera_busy(video_busy, flip_busy, device_busy)
}

/// Whether the screen-share dock control (`call-screen-share-btn`) must be disabled.
pub(super) fn is_screen_share_disabled(
    phase: CallPhase,
    media_ready: bool,
    share_busy: bool,
) -> bool {
    !can_toggle_call_media(phase) || !media_ready || share_busy
}

/// Whether an audio/video device `<select>` picker must be disabled (locked until initial
/// `start_local_media` resolves so device switches cannot race with initial track setup).
pub(super) fn is_device_picker_disabled(media_ready: bool, busy: bool) -> bool {
    !media_ready || busy
}

/// Whether the manual "Rekey now" control (`call-rekey-btn`) must be disabled.
pub(super) fn is_rekey_button_disabled(
    phase: CallPhase,
    rekey_busy: bool,
    rekey_in_flight: bool,
) -> bool {
    phase != CallPhase::Connected || rekey_busy || rekey_in_flight
}

/// Whether the dedicated one-tap Flip Camera control should be shown in `.call-dock`.
///
/// Shown whenever the local camera is active (not screen sharing) AND either the browser reports
/// at least two video inputs or the device is touch-first (so phones/iOS Safari always get a
/// one-tap front/rear flip button even before full multi-camera enumeration completes).
pub(super) fn should_show_flip_camera(
    video_enabled: bool,
    screen_sharing: bool,
    video_input_count: usize,
    touch_device: bool,
) -> bool {
    video_enabled && !screen_sharing && (video_input_count >= 2 || touch_device)
}

/// Accessible label and tooltip for the Flip Camera button based on the current facing mode.
pub(super) fn flip_camera_label(camera_facing: &str, local_video_mirrored: bool) -> &'static str {
    if camera_facing.eq_ignore_ascii_case("environment") || !local_video_mirrored {
        "Switch to front camera"
    } else {
        "Switch to rear camera"
    }
}

/// Whether the local preview `<video>` should be horizontally mirrored (front camera only; never
/// mirrored for rear `environment` camera or screen share).
pub(super) fn should_mirror_local_video(screen_sharing: bool, local_video_mirrored: bool) -> bool {
    !screen_sharing && local_video_mirrored
}

/// Whether the Speaker `<select>` picker should render inside `.call-devices-panel`.
pub(super) fn should_show_speaker_picker(can_set_audio_output: bool, speaker_count: usize) -> bool {
    can_set_audio_output && speaker_count > 0
}

/// Pure capability gate for showing the Fullscreen toggle button (requires either standard or
/// prefixed WebKit fullscreen support AND a requestFullscreen method).
pub(super) fn is_fullscreen_supported(
    std_enabled: bool,
    webkit_enabled: bool,
    has_request_method: bool,
) -> bool {
    (std_enabled || webkit_enabled) && has_request_method
}

fn document_fullscreen_enabled(doc: &web_sys::Document) -> bool {
    let std_enabled = doc.fullscreen_enabled();
    let webkit_enabled = js_sys::Reflect::get(doc, &JsValue::from_str("webkitFullscreenEnabled"))
        .ok()
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let has_request_method = doc.document_element().is_some_and(|el| {
        js_sys::Reflect::get(&el, &JsValue::from_str("requestFullscreen"))
            .ok()
            .is_some_and(|v| v.is_function())
            || js_sys::Reflect::get(&el, &JsValue::from_str("webkitRequestFullscreen"))
                .ok()
                .is_some_and(|v| v.is_function())
    });
    is_fullscreen_supported(std_enabled, webkit_enabled, has_request_method)
}

fn current_fullscreen_element(doc: &web_sys::Document) -> Option<web_sys::Element> {
    if let Some(el) = doc.fullscreen_element() {
        return Some(el);
    }
    js_sys::Reflect::get(doc, &JsValue::from_str("webkitFullscreenElement"))
        .ok()
        .and_then(|v| v.dyn_into::<web_sys::Element>().ok())
}

fn overlay_in_fullscreen(element: &web_sys::Element) -> bool {
    current_fullscreen_element(&document()).is_some_and(|fs| fs == *element)
}

fn exit_fullscreen_any(doc: &web_sys::Document) {
    if doc.fullscreen_element().is_some()
        && let Ok(prop) = js_sys::Reflect::get(doc, &JsValue::from_str("exitFullscreen"))
        && let Ok(func) = prop.dyn_into::<js_sys::Function>()
    {
        let _ = func.call0(doc);
        return;
    }
    if let Ok(prop) = js_sys::Reflect::get(doc, &JsValue::from_str("webkitExitFullscreen"))
        && let Ok(func) = prop.dyn_into::<js_sys::Function>()
    {
        let _ = func.call0(doc);
        return;
    }
    if let Ok(prop) = js_sys::Reflect::get(doc, &JsValue::from_str("exitFullscreen"))
        && let Ok(func) = prop.dyn_into::<js_sys::Function>()
    {
        let _ = func.call0(doc);
    }
}

fn request_fullscreen_promise(
    element: &web_sys::Element,
) -> Result<Option<js_sys::Promise>, JsValue> {
    let method = js_sys::Reflect::get(element, &JsValue::from_str("requestFullscreen"))
        .ok()
        .and_then(|v| v.dyn_into::<js_sys::Function>().ok())
        .or_else(|| {
            js_sys::Reflect::get(element, &JsValue::from_str("webkitRequestFullscreen"))
                .ok()
                .and_then(|v| v.dyn_into::<js_sys::Function>().ok())
        })
        .ok_or_else(|| JsValue::from_str("Fullscreen API is unavailable"))?;
    let result = method.call0(element)?;
    if result.is_undefined() || result.is_null() {
        Ok(None)
    } else {
        Ok(result.dyn_into::<js_sys::Promise>().ok())
    }
}

fn devices_of_kind(devices: &[MediaDeviceInfo], kind: MediaDeviceKind) -> Vec<MediaDeviceInfo> {
    devices.iter().filter(|d| d.kind == kind).cloned().collect()
}

/// Dismiss any unlocked modal `<dialog>` or file viewer when accepting a call so the newly opened
/// `ActiveCallOverlay` (`z-index: 80`) is never obscured by a top-layer modal.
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

/// Persistent remote audio sink mounted at root level whenever a call is active so audio never
/// drops across minimize/expand or chat navigation transitions, plus the memoized media-binding
/// `Effect` keeping `<video>` and `<audio>` elements attached to `CallBridge` without 1-second
/// stats/speaking churn.
#[component]
pub(super) fn CallMediaSink() -> impl IntoView {
    let ui = ui();
    let attach_gen = StoredValue::new(0u64);
    let media_key = Memo::new(move |_| {
        if ui.phase.get() != Phase::Unlocked {
            return None;
        }
        ui.call.with(|call| {
            call.as_ref().map(|c| {
                (
                    c.call_id_hex.clone(),
                    c.minimized,
                    c.video_enabled,
                    c.screen_sharing,
                    c.has_remote_video,
                    c.remote_video_enabled,
                    c.remote_screen_sharing,
                )
            })
        })
    });

    Effect::new(move || {
        let current = media_key.get();
        let req_gen = attach_gen.with_value(|g| g.wrapping_add(1).max(1));
        attach_gen.set_value(req_gen);
        let Some((
            _call_id,
            minimized,
            video_enabled,
            screen_sharing,
            has_remote_video,
            remote_video_enabled,
            remote_screen_sharing,
        )) = current
        else {
            return;
        };
        let show_remote = has_remote_video && (remote_video_enabled || remote_screen_sharing);
        let attach = move || {
            let eng = engine();
            if minimized {
                let _ = eng.attach_call_local_video("");
                let mini_video = show_remote.then_some("call-mini-video");
                let _ = eng.attach_call_remote_media(mini_video, Some("call-remote-audio"));
            } else {
                let local_id = if video_enabled || screen_sharing {
                    "call-local-video"
                } else {
                    ""
                };
                let _ = eng.attach_call_local_video(local_id);
                let _ = eng
                    .attach_call_remote_media(Some("call-remote-video"), Some("call-remote-audio"));
            }
        };
        attach();
        request_animation_frame(move || {
            if attach_gen.try_get_value() == Some(req_gen)
                && ui.phase.try_get_untracked() == Some(Phase::Unlocked)
            {
                attach();
            }
        });
    });

    view! {
        <Show when=move || ui.phase.get() == Phase::Unlocked && ui.call.with(Option::is_some)>
            <audio
                id="call-remote-audio"
                class="call-audio-sink"
                autoplay
            ></audio>
        </Show>
    }
}

/// Top-layer floating incoming call card (`popover="manual"`), mounted inside whichever layer
/// (`Viewer`, `VaultDialog`, or root `App`) is currently topmost so it is never made inert by an
/// open modal `<dialog>` and strictly one `[data-testid="incoming-call-card"]` exists in the DOM.
#[component]
pub(super) fn IncomingCallPopover(layer: IncomingCallLayer) -> impl IntoView {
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
            <IncomingCallPopoverHost />
        </Show>
    }
}

#[component]
fn IncomingCallPopoverHost() -> impl IntoView {
    let ui = ui();
    let popover_ref = NodeRef::<html::Div>::new();
    let action_busy = RwSignal::new(false);
    let alive = StoredValue::new(true);

    Effect::new(move || {
        let Some(el) = popover_ref.get() else {
            return;
        };
        show_popover(&el);
        // Re-promote after the current frame so if the hosting `<dialog>` called `show_modal()`
        // in the same reactive flush, this popover always sits above it in the top layer.
        request_animation_frame(move || {
            if alive.try_get_value() == Some(true)
                && let Some(el) = popover_ref.try_get_untracked().flatten()
            {
                if is_popover_open(&el) {
                    hide_popover(&el);
                }
                show_popover(&el);
            }
        });
    });

    on_cleanup(move || {
        let _ = alive.try_set_value(false);
        if let Some(el) = popover_ref.try_get_untracked().flatten() {
            hide_popover(&el);
        }
    });

    view! {
        <div
            class="incoming-call-popover"
            popover="manual"
            node_ref=popover_ref
            role="alertdialog"
            aria-label="Incoming call"
            data-testid="incoming-call-card"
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
                                <strong class="incoming-call-name">{peer_label}</strong>
                                <div class="incoming-call-kind">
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

/// Slim live call strip rendered directly beneath `<TopBar />` when a call is minimized so users
/// can keep messaging and switching chats without dropping call audio or controls.
#[component]
pub(super) fn MinimizedCallBar() -> impl IntoView {
    let ui = ui();
    let is_minimized = move || {
        ui.phase.get() == Phase::Unlocked
            && ui
                .call
                .with(|call| call.as_ref().is_some_and(|c| c.minimized))
    };

    view! {
        <Show when=is_minimized>
            <MinimizedCallBarBody />
        </Show>
    }
}

#[component]
fn MinimizedCallBarBody() -> impl IntoView {
    let ui = ui();
    let hangup_busy = RwSignal::new(false);

    let peer_label = move || {
        ui.call
            .with(|c| c.as_ref().map(|c| c.peer_label.clone()).unwrap_or_default())
    };
    let phase_text = move || {
        ui.call.with(|c| {
            c.as_ref()
                .map(|c| call_phase_label(c.phase, c.elapsed_secs))
                .unwrap_or_default()
        })
    };
    let sas_text = move || {
        ui.call.with(|c| {
            c.as_ref()
                .and_then(|c| c.sas_digits.clone())
                .unwrap_or_else(|| "Pure-PQC E2EE".to_string())
        })
    };
    let audio_muted = move || ui.call.with(|c| c.as_ref().is_some_and(|c| c.audio_muted));
    let show_mini_video = move || {
        ui.call.with(|c| {
            c.as_ref().is_some_and(|c| {
                c.has_remote_video && (c.remote_video_enabled || c.remote_screen_sharing)
            })
        })
    };

    view! {
        <div
            class="call-mini-bar"
            role="region"
            aria-label="Minimized call"
            data-testid="call-minimized-bar"
        >
            <button
                type="button"
                class="call-mini-info"
                aria-label="Expand call"
                title="Expand call"
                on:click=move |_| engine().set_call_minimized(false)
            >
                <span class="dot call-live-dot" aria-hidden="true"></span>
                <strong class="call-mini-peer">{peer_label}</strong>
                <span class="call-mini-timer" data-testid="call-mini-timer">
                    {phase_text}
                </span>
                <span
                    class="sec-badge pq call-mini-sas"
                    title="Pure-PQC end-to-end encrypted call"
                >
                    {icon(Icon::ShieldCheck)}
                    <span>{sas_text}</span>
                </span>
            </button>
            <div class="call-mini-actions">
                <button
                    type="button"
                    class="btn icon small call-mini-ctrl"
                    class:off=audio_muted
                    data-testid="call-mini-mute-btn"
                    aria-pressed=move || audio_muted().to_string()
                    aria-label=move || {
                        if audio_muted() {
                            "Unmute microphone"
                        } else {
                            "Mute microphone"
                        }
                    }
                    title=move || {
                        if audio_muted() {
                            "Unmute microphone"
                        } else {
                            "Mute microphone"
                        }
                    }
                    on:click=move |_| {
                        if let Err(err) = engine().toggle_call_mute() {
                            ui.notify(err);
                        }
                    }
                >
                    {move || icon(if audio_muted() { Icon::MicOff } else { Icon::Mic })}
                </button>
                <button
                    type="button"
                    class="btn small primary"
                    data-testid="call-expand-btn"
                    aria-label="Expand call"
                    title="Expand call"
                    on:click=move |_| engine().set_call_minimized(false)
                >
                    {icon(Icon::Maximize)}
                    <span>"Expand"</span>
                </button>
                <button
                    type="button"
                    class="btn icon small danger"
                    data-testid="call-mini-hangup-btn"
                    aria-label="Hang up"
                    title="Hang up"
                    disabled=move || hangup_busy.get()
                    on:click=move |_| {
                        act_while(hangup_busy, async move {
                            engine().hangup_call().await
                        });
                    }
                >
                    {icon(Icon::PhoneOff)}
                </button>
            </div>
        </div>
        <div
            class="call-mini-pip"
            hidden=move || !show_mini_video()
            data-testid="call-mini-pip"
            on:click=move |_| engine().set_call_minimized(false)
        >
            <video
                id="call-mini-video"
                class="call-mini-video"
                autoplay
                playsinline
                webkit-playsinline=""
                muted
            ></video>
            <button
                type="button"
                class="call-mini-pip-expand"
                aria-label="Expand video call"
                title="Expand call"
                on:click=move |ev: ev::MouseEvent| {
                    ev.stop_propagation();
                    engine().set_call_minimized(false);
                }
            >
                {icon(Icon::Maximize)}
            </button>
        </div>
    }
}

/// Full-viewport non-modal active call overlay (`z-index: 80`), visible whenever a call is active
/// and not minimized.
#[component]
pub(super) fn ActiveCallOverlay() -> impl IntoView {
    let ui = ui();
    let is_expanded = move || {
        ui.phase.get() == Phase::Unlocked
            && ui
                .call
                .with(|call| call.as_ref().is_some_and(|c| !c.minimized))
    };

    view! {
        <Show when=is_expanded>
            <ActiveCallOverlayBody />
        </Show>
    }
}

#[component]
fn ActiveCallOverlayBody() -> impl IntoView {
    let ui = ui();
    let overlay_ref = NodeRef::<html::Section>::new();
    let stats_open = RwSignal::new(false);
    let devices_open = RwSignal::new(false);
    let is_fullscreen = RwSignal::new(false);
    let rekey_busy = RwSignal::new(false);
    let video_busy = RwSignal::new(false);
    let flip_busy = RwSignal::new(false);
    let share_busy = RwSignal::new(false);
    let hangup_busy = RwSignal::new(false);
    let device_busy = RwSignal::new(false);
    let camera_busy = move || is_camera_busy(video_busy.get(), flip_busy.get(), device_busy.get());
    let fullscreen_supported = StoredValue::new(document_fullscreen_enabled(&document()));
    let touch_device = StoredValue::new(is_touch_device());

    // Reset sub-panels if a different call takes over.
    Effect::new(move |prev_id: Option<Option<String>>| {
        let cur_id = ui.call.with(|c| c.as_ref().map(|c| c.call_id_hex.clone()));
        if prev_id.as_ref().is_some_and(|prev| *prev != cur_id) {
            stats_open.set(false);
            devices_open.set(false);
        }
        cur_id
    });

    // Track browser fullscreen transitions (standard + Safari <16.4 prefixed events).
    let sync_fullscreen = move || {
        let active = overlay_ref
            .try_get_untracked()
            .flatten()
            .is_some_and(|el| overlay_in_fullscreen(&el));
        let _ = is_fullscreen.try_set(active);
    };
    let fs_listener = window_event_listener_untyped("fullscreenchange", move |_| {
        sync_fullscreen();
    });
    let webkit_fs_listener = window_event_listener_untyped("webkitfullscreenchange", move |_| {
        sync_fullscreen();
    });

    // Escape closes inline stats or device picker drawers without ending the call.
    let key_listener = window_event_listener(ev::keydown, move |event: ev::KeyboardEvent| {
        if event.key() != "Escape" || ui.dialog.with_untracked(Option::is_some) {
            return;
        }
        if stats_open.get_untracked() {
            event.prevent_default();
            stats_open.set(false);
        } else if devices_open.get_untracked() {
            event.prevent_default();
            devices_open.set(false);
        }
    });

    on_cleanup(move || {
        fs_listener.remove();
        webkit_fs_listener.remove();
        key_listener.remove();
        if let Some(el) = overlay_ref.try_get_untracked().flatten()
            && overlay_in_fullscreen(&el)
        {
            exit_fullscreen_any(&document());
        }
    });

    let toggle_fullscreen = move |_| {
        let Some(el) = overlay_ref.get_untracked() else {
            return;
        };
        let doc = document();
        if overlay_in_fullscreen(&el) {
            exit_fullscreen_any(&doc);
        } else if is_fullscreen.get_untracked() {
            is_fullscreen.set(false);
        } else if document_fullscreen_enabled(&doc) {
            match request_fullscreen_promise(&el) {
                Ok(Some(promise)) => {
                    spawn_local(async move {
                        let _ = JsFuture::from(promise).await;
                        let active = overlay_ref
                            .try_get_untracked()
                            .flatten()
                            .is_some_and(|el| overlay_in_fullscreen(&el));
                        let _ = is_fullscreen.try_set(active);
                    });
                }
                Ok(None) => {
                    is_fullscreen.set(overlay_in_fullscreen(&el));
                }
                Err(_) => is_fullscreen.set(false),
            }
        }
    };

    let minimize_call = move |_| {
        if let Some(el) = overlay_ref.get_untracked()
            && overlay_in_fullscreen(&el)
        {
            exit_fullscreen_any(&document());
        }
        engine().set_call_minimized(true);
    };

    let peer_label = move || {
        ui.call
            .with(|c| c.as_ref().map(|c| c.peer_label.clone()).unwrap_or_default())
    };
    let peer_letters = move || {
        ui.call.with(|c| {
            let Some(c) = c.as_ref() else {
                return String::new();
            };
            ui.contact(&c.peer)
                .map(|contact| avatar_letters(&contact.name, &c.peer))
                .unwrap_or_else(|| avatar_letters(&c.peer_label, &c.peer))
        })
    };
    let phase = move || {
        ui.call
            .with(|c| c.as_ref().map(|c| c.phase).unwrap_or(CallPhase::Ended))
    };
    let elapsed_secs = move || ui.call.with(|c| c.as_ref().map_or(0, |c| c.elapsed_secs));
    let sas_digits = move || {
        ui.call
            .with(|c| c.as_ref().and_then(|c| c.sas_digits.clone()))
    };
    let epoch = move || ui.call.with(|c| c.as_ref().map_or(0, |c| c.epoch));
    let rekey_in_flight = move || {
        ui.call
            .with(|c| c.as_ref().is_some_and(|c| c.rekey_in_flight))
    };
    let media_ready = move || ui.call.with(|c| c.as_ref().is_some_and(|c| c.media_ready));
    let audio_muted = move || ui.call.with(|c| c.as_ref().is_some_and(|c| c.audio_muted));
    let video_enabled = move || {
        ui.call
            .with(|c| c.as_ref().is_some_and(|c| c.video_enabled))
    };
    let screen_sharing = move || {
        ui.call
            .with(|c| c.as_ref().is_some_and(|c| c.screen_sharing))
    };
    let screen_share_supported = move || {
        ui.call
            .with(|c| c.as_ref().is_some_and(|c| c.screen_share_supported))
    };
    let remote_audio_muted = move || {
        ui.call
            .with(|c| c.as_ref().is_some_and(|c| c.remote_audio_muted))
    };
    let remote_screen_sharing = move || {
        ui.call
            .with(|c| c.as_ref().is_some_and(|c| c.remote_screen_sharing))
    };
    let local_speaking = move || {
        ui.call
            .with(|c| c.as_ref().is_some_and(|c| c.local_speaking))
    };
    let remote_speaking = move || {
        ui.call
            .with(|c| c.as_ref().is_some_and(|c| c.remote_speaking))
    };
    let show_remote_video = move || {
        ui.call.with(|c| {
            c.as_ref().is_some_and(|c| {
                c.has_remote_video && (c.remote_video_enabled || c.remote_screen_sharing)
            })
        })
    };
    let show_local_video = move || video_enabled() || screen_sharing();
    let local_video_mirrored = move || {
        ui.call
            .with(|c| c.as_ref().is_some_and(|c| c.local_video_mirrored))
    };
    let camera_facing = move || {
        ui.call.with(|c| {
            c.as_ref()
                .map(|c| c.camera_facing.clone())
                .unwrap_or_default()
        })
    };
    let audio_playback_blocked = move || {
        ui.call
            .with(|c| c.as_ref().is_some_and(|c| c.audio_playback_blocked))
    };
    let can_set_audio_output = Memo::new(move |_| {
        ui.call
            .with(|c| c.as_ref().is_some_and(|c| c.can_set_audio_output))
    });
    let relay_used = move || ui.call.with(|c| c.as_ref().is_some_and(|c| c.relay_used));
    let call_error = move || ui.call.with(|c| c.as_ref().and_then(|c| c.error.clone()));
    // Memoized so 1-second timer/stats updates never remount open `<select>` device dropdowns.
    let devices_memo = Memo::new(move |_| {
        ui.call
            .with(|c| c.as_ref().map(|c| c.devices.clone()).unwrap_or_default())
    });
    let show_flip_camera = move || {
        let cam_count = devices_memo.with(|devs| {
            devs.iter()
                .filter(|d| d.kind == MediaDeviceKind::VideoInput)
                .count()
        });
        should_show_flip_camera(
            video_enabled(),
            screen_sharing(),
            cam_count,
            touch_device.get_value(),
        )
    };
    let dismiss_drawers = move |_| {
        if stats_open.get_untracked() {
            stats_open.set(false);
        }
        if devices_open.get_untracked() {
            devices_open.set(false);
        }
    };
    let sel_mic = Memo::new(move |_| {
        ui.call
            .with(|c| c.as_ref().and_then(|c| c.selected_audio_in.clone()))
    });
    let sel_cam = Memo::new(move |_| {
        ui.call
            .with(|c| c.as_ref().and_then(|c| c.selected_video_in.clone()))
    });
    let sel_spk = Memo::new(move |_| {
        ui.call
            .with(|c| c.as_ref().and_then(|c| c.selected_audio_out.clone()))
    });

    let toggle_devices = move |_| {
        let next = !devices_open.get_untracked();
        devices_open.set(next);
        if next {
            stats_open.set(false);
            spawn_local(async move {
                if let Err(err) = engine().refresh_call_devices().await {
                    ui.notify(err);
                }
            });
        }
    };

    view! {
        <section
            class="call-overlay"
            class:fullscreen=move || is_fullscreen.get()
            node_ref=overlay_ref
            role="region"
            aria-label="Active call"
            data-testid="call-overlay"
        >
            <header class="call-topbar">
                <div class="call-topbar-peer">
                    <span class="avatar call-topbar-avatar">{peer_letters}</span>
                    <div class="call-peer-meta">
                        <strong>{peer_label}</strong>
                        <div class="call-peer-sub">
                            {move || {
                                let p = phase();
                                if p == CallPhase::Connected {
                                    view! {
                                        <span class="call-timer" data-testid="call-timer">
                                            {format_duration_secs(elapsed_secs())}
                                        </span>
                                    }
                                    .into_any()
                                } else {
                                    view! {
                                        <span class="call-phase" data-testid="call-phase">
                                            {call_phase_label(p, elapsed_secs())}
                                        </span>
                                    }
                                    .into_any()
                                }
                            }}
                            <Show when=relay_used>
                                <span
                                    class="call-pill relay"
                                    title="Call media routed through TURN relay"
                                >
                                    "TURN relay"
                                </span>
                            </Show>
                            <Show when=remote_screen_sharing>
                                <span class="call-pill">"Sharing screen"</span>
                            </Show>
                        </div>
                    </div>
                </div>

                <button
                    type="button"
                    class="sec-badge pq call-sas-btn"
                    class:open=move || stats_open.get()
                    data-testid="call-sas-badge"
                    aria-expanded=move || stats_open.get().to_string()
                    aria-label="Pure-PQC E2EE verification and live stats"
                    title="Inspect Pure-PQC E2EE verification code, key epoch, and live stats"
                    on:click=move |_| {
                        let next = !stats_open.get_untracked();
                        stats_open.set(next);
                        if next {
                            devices_open.set(false);
                        }
                    }
                >
                    {icon(Icon::ShieldCheck)}
                    <span>"Pure-PQC E2EE"</span>
                    {move || {
                        sas_digits().map(|sas| {
                            view! {
                                <span class="call-sas-code" data-testid="call-sas-digits">
                                    {sas}
                                </span>
                            }
                        })
                    }}
                </button>

                <div class="call-topbar-actions">
                    <button
                        type="button"
                        class="btn icon"
                        data-testid="call-minimize-btn"
                        aria-label="Minimize call"
                        title="Minimize call"
                        on:click=minimize_call
                    >
                        {icon(Icon::Minimize)}
                    </button>
                    <Show when=move || fullscreen_supported.get_value()>
                        <button
                            type="button"
                            class="btn icon"
                            data-testid="call-fullscreen-btn"
                            aria-label=move || {
                                if is_fullscreen.get() {
                                    "Exit fullscreen"
                                } else {
                                    "Enter fullscreen"
                                }
                            }
                            title=move || {
                                if is_fullscreen.get() {
                                    "Exit fullscreen"
                                } else {
                                    "Fullscreen"
                                }
                            }
                            on:click=toggle_fullscreen
                        >
                            {move || {
                                icon(if is_fullscreen.get() {
                                    Icon::LeaveFullScreen
                                } else {
                                    Icon::FullScreen
                                })
                            }}
                        </button>
                    </Show>
                </div>
            </header>

            <div class="call-stage" on:click=dismiss_drawers>
                <div class="call-stage-banners">
                    {move || {
                        call_error().map(|err| {
                            view! {
                                <div
                                    class="call-error-banner"
                                    role="alert"
                                    on:click=move |ev: ev::MouseEvent| ev.stop_propagation()
                                >
                                    {err}
                                </div>
                            }
                        })
                    }}
                    <Show when=audio_playback_blocked>
                        <button
                            type="button"
                            class="call-resume-audio-banner"
                            data-testid="call-resume-audio-btn"
                            aria-label="Tap to unmute call audio"
                            on:click=move |ev: ev::MouseEvent| {
                                ev.stop_propagation();
                                engine().resume_call_media();
                            }
                        >
                            {icon(Icon::Resume)}
                            <span>"Audio paused — tap to unmute"</span>
                        </button>
                    </Show>
                </div>

                <video
                    id="call-remote-video"
                    class="call-remote-video"
                    class:screen-share=remote_screen_sharing
                    hidden=move || !show_remote_video()
                    autoplay
                    playsinline
                    webkit-playsinline=""
                    muted
                    data-testid="call-remote-video"
                ></video>

                <Show when=move || !show_remote_video()>
                    <div class="call-avatar-stage" data-testid="call-remote-avatar">
                        <div class="call-avatar-ring" class:speaking=remote_speaking>
                            <span class="avatar call-avatar-lg">{peer_letters}</span>
                        </div>
                        <div class="call-avatar-name">{peer_label}</div>
                        <div class="call-avatar-status">
                            {move || {
                                if remote_audio_muted() {
                                    view! {
                                        <span class="call-muted-pill">
                                            {icon(Icon::MicOff)}
                                            <span>"Peer muted"</span>
                                        </span>
                                    }
                                    .into_any()
                                } else {
                                    let p = phase();
                                    let text = match p {
                                        CallPhase::Connected => "Voice connected".to_string(),
                                        other => call_phase_label(other, elapsed_secs()),
                                    };
                                    view! { <span>{text}</span> }.into_any()
                                }
                            }}
                        </div>
                    </div>
                </Show>

                <Show when=move || show_remote_video() && remote_audio_muted()>
                    <div class="call-remote-muted-badge" data-testid="call-remote-muted">
                        {icon(Icon::MicOff)}
                        <span>"Peer muted"</span>
                    </div>
                </Show>

                <div
                    class="call-local-pip"
                    class:speaking=local_speaking
                    hidden=move || !show_local_video()
                    data-testid="call-local-pip"
                >
                    <video
                        id="call-local-video"
                        class="call-local-video"
                        class:mirrored=move || {
                            should_mirror_local_video(screen_sharing(), local_video_mirrored())
                        }
                        autoplay
                        playsinline
                        webkit-playsinline=""
                        muted
                        data-testid="call-local-video"
                    ></video>
                    <div class="call-local-pip-tag">
                        <Show when=audio_muted>
                            {icon(Icon::MicOff)}
                        </Show>
                        <span>
                            {move || if screen_sharing() { "Screen" } else { "You" }}
                        </span>
                    </div>
                </div>

                <Show when=move || !show_local_video() && (local_speaking() || audio_muted())>
                    <div
                        class="call-local-status-pill"
                        class:speaking=local_speaking
                        class:muted=audio_muted
                    >
                        {move || icon(if audio_muted() { Icon::MicOff } else { Icon::Mic })}
                        <span>
                            {move || if audio_muted() { "You (muted)" } else { "Speaking" }}
                        </span>
                    </div>
                </Show>

                <Show when=move || stats_open.get()>
                    <div
                        class="call-stats-drawer"
                        role="region"
                        aria-label="Call encryption verification and live stats"
                        data-testid="call-stats-panel"
                        on:click=move |ev: ev::MouseEvent| ev.stop_propagation()
                    >
                        <div class="call-panel-head">
                            <div class="call-panel-title">
                                {icon(Icon::ShieldCheck)}
                                <strong>"Pure-PQC Call Verification & Telemetry"</strong>
                            </div>
                            <button
                                type="button"
                                class="btn icon small quiet"
                                aria-label="Close verification panel"
                                on:click=move |_| stats_open.set(false)
                            >
                                {icon(Icon::Close)}
                            </button>
                        </div>
                        <div class="call-stats-sas-block">
                            <div class="call-stats-sas-row">
                                <span class="call-stats-label">"Per-call SAS"</span>
                                <span class="call-stats-sas-value" data-testid="call-stats-sas">
                                    {move || {
                                        sas_digits()
                                            .unwrap_or_else(|| "Deriving ML-KEM-1024 keys…".to_string())
                                    }}
                                </span>
                            </div>
                            <p class="call-stats-hint">
                                "Compare these 10 digits aloud with your peer. Matching codes verify \
                                 this call's ML-KEM-1024 frame keys with zero classical fallback."
                            </p>
                            <div class="call-stats-actions">
                                <button
                                    type="button"
                                    class="btn small"
                                    data-testid="call-safety-number-btn"
                                    on:click=move |_| {
                                        if let Some(peer) = ui.call.with_untracked(|c| c.as_ref().map(|c| c.peer)) {
                                            ui.dialog.set(Some(Dialog::Contact(peer)));
                                        }
                                    }
                                >
                                    "View Safety Number"
                                </button>
                                <button
                                    type="button"
                                    class="btn small primary"
                                    data-testid="call-rekey-btn"
                                    disabled=move || {
                                        is_rekey_button_disabled(
                                            phase(),
                                            rekey_busy.get(),
                                            rekey_in_flight(),
                                        )
                                    }
                                    on:click=move |_| {
                                        act_while(rekey_busy, async move {
                                            engine().rekey_call_now().await.map(|_| ())
                                        });
                                    }
                                >
                                    {move || {
                                        if rekey_busy.get() || rekey_in_flight() {
                                            "Rekeying…"
                                        } else {
                                            "Rekey now"
                                        }
                                    }}
                                </button>
                            </div>
                        </div>
                        <dl class="call-stats-grid">
                            <dt>"PQC Key Epoch"</dt>
                            <dd data-testid="call-epoch">{move || format!("Epoch #{}", epoch())}</dd>

                            <dt>"ICE Path"</dt>
                            <dd class="call-stats-ice">
                                <span data-testid="call-ice-type">
                                    {move || {
                                        ui.call.with(|c| {
                                            candidate_pair_label(
                                                c.as_ref()
                                                    .map(|c| c.candidate_pair_type.as_str())
                                                    .unwrap_or_default(),
                                            )
                                        })
                                    }}
                                </span>
                                <Show when=relay_used>
                                    <span class="sec-badge pq">"Relay"</span>
                                </Show>
                            </dd>

                            <dt>"Round-trip time"</dt>
                            <dd data-testid="call-rtt">
                                {move || {
                                    ui.call.with(|c| {
                                        c.as_ref()
                                            .and_then(|c| c.rtt_ms)
                                            .map(|ms| format!("{ms} ms"))
                                            .unwrap_or_else(|| "—".to_string())
                                    })
                                }}
                            </dd>

                            <dt>"Frames encrypted"</dt>
                            <dd data-testid="call-stat-encrypted">
                                {move || {
                                    ui.call.with(|c| {
                                        c.as_ref().map_or(0, |c| c.e2ee_encrypted_frames)
                                    })
                                }}
                            </dd>

                            <dt>"Frames decrypted"</dt>
                            <dd data-testid="call-stat-decrypted">
                                {move || {
                                    ui.call.with(|c| {
                                        c.as_ref().map_or(0, |c| c.e2ee_decrypted_frames)
                                    })
                                }}
                            </dd>

                            <dt>"Frames dropped"</dt>
                            <dd data-testid="call-stat-dropped">
                                {move || {
                                    ui.call.with(|c| {
                                        c.as_ref().map_or(0, |c| c.e2ee_dropped_frames)
                                    })
                                }}
                            </dd>
                        </dl>
                    </div>
                </Show>

                <Show when=move || devices_open.get()>
                    <div
                        class="call-devices-panel"
                        role="region"
                        aria-label="Audio and video devices"
                        data-testid="call-devices-panel"
                        on:click=move |ev: ev::MouseEvent| ev.stop_propagation()
                    >
                        <div class="call-panel-head">
                            <div class="call-panel-title">
                                {icon(Icon::Sliders)}
                                <strong>"Devices"</strong>
                            </div>
                            <button
                                type="button"
                                class="btn icon small quiet"
                                aria-label="Close device picker"
                                on:click=move |_| devices_open.set(false)
                            >
                                {icon(Icon::Close)}
                            </button>
                        </div>
                        {move || {
                            let all_devices = devices_memo.get();
                            let can_pick_speaker = can_set_audio_output.get();
                            let mics = devices_of_kind(&all_devices, MediaDeviceKind::AudioInput);
                            let cams = devices_of_kind(&all_devices, MediaDeviceKind::VideoInput);
                            let speakers = if can_pick_speaker {
                                devices_of_kind(&all_devices, MediaDeviceKind::AudioOutput)
                            } else {
                                Vec::new()
                            };

                            if mics.is_empty() && cams.is_empty() && speakers.is_empty() {
                                return view! {
                                    <p class="call-devices-empty">
                                        "No selectable devices reported by browser."
                                    </p>
                                }
                                .into_any();
                            }

                            view! {
                                <div class="call-devices-fields">
                                    {(!mics.is_empty()).then(|| {
                                        let mics_for_val = mics.clone();
                                        let mics_for_err = mics.clone();
                                        view! {
                                            <label class="call-device-field">
                                                <span>"Microphone"</span>
                                                <select
                                                    data-testid="call-select-mic"
                                                    disabled=move || {
                                                        is_device_picker_disabled(
                                                            media_ready(),
                                                            device_busy.get(),
                                                        )
                                                    }
                                                    prop:value=move || {
                                                        resolved_device_selection(
                                                            &mics_for_val,
                                                            sel_mic.get().as_deref(),
                                                        )
                                                    }
                                                    on:change=move |event| {
                                                        let select: web_sys::HtmlSelectElement =
                                                            event_target(&event);
                                                        let id = select.value();
                                                        let prev = resolved_device_selection(
                                                            &mics_for_err,
                                                            sel_mic
                                                                .try_get_untracked()
                                                                .flatten()
                                                                .as_deref(),
                                                        );
                                                        act_while(device_busy, async move {
                                                            let res = engine()
                                                                .switch_call_audio_input(id)
                                                                .await;
                                                            if res.is_err() {
                                                                select.set_value(&prev);
                                                            }
                                                            res
                                                        });
                                                    }
                                                >
                                                    {mics
                                                        .into_iter()
                                                        .enumerate()
                                                        .map(|(i, d)| {
                                                            let text = device_display_label(
                                                                d.kind, &d.label, i,
                                                            );
                                                            view! {
                                                                <option value=d.device_id>{text}</option>
                                                            }
                                                        })
                                                        .collect_view()}
                                                </select>
                                            </label>
                                        }
                                    })}
                                    {(!cams.is_empty()).then(|| {
                                        let cams_for_val = cams.clone();
                                        let cams_for_err = cams.clone();
                                        view! {
                                            <label class="call-device-field">
                                                <span>"Camera"</span>
                                                <select
                                                    data-testid="call-select-cam"
                                                    disabled=move || {
                                                        is_device_picker_disabled(
                                                            media_ready(),
                                                            camera_busy(),
                                                        )
                                                    }
                                                    prop:value=move || {
                                                        resolved_device_selection(
                                                            &cams_for_val,
                                                            sel_cam.get().as_deref(),
                                                        )
                                                    }
                                                    on:change=move |event| {
                                                        let select: web_sys::HtmlSelectElement =
                                                            event_target(&event);
                                                        let id = select.value();
                                                        let prev = resolved_device_selection(
                                                            &cams_for_err,
                                                            sel_cam
                                                                .try_get_untracked()
                                                                .flatten()
                                                                .as_deref(),
                                                        );
                                                        act_while(device_busy, async move {
                                                            let res = engine()
                                                                .switch_call_video_input(id)
                                                                .await;
                                                            if res.is_err() {
                                                                select.set_value(&prev);
                                                            }
                                                            res
                                                        });
                                                    }
                                                >
                                                    {cams
                                                        .into_iter()
                                                        .enumerate()
                                                        .map(|(i, d)| {
                                                            let text = device_display_label(
                                                                d.kind, &d.label, i,
                                                            );
                                                            view! {
                                                                <option value=d.device_id>{text}</option>
                                                            }
                                                        })
                                                        .collect_view()}
                                                </select>
                                            </label>
                                        }
                                    })}
                                    {should_show_speaker_picker(can_pick_speaker, speakers.len()).then(|| {
                                        let spk_for_val = speakers.clone();
                                        let spk_for_err = speakers.clone();
                                        view! {
                                            <label class="call-device-field">
                                                <span>"Speaker"</span>
                                                <select
                                                    data-testid="call-select-speaker"
                                                    disabled=move || {
                                                        is_device_picker_disabled(
                                                            media_ready(),
                                                            device_busy.get(),
                                                        )
                                                    }
                                                    prop:value=move || {
                                                        resolved_device_selection(
                                                            &spk_for_val,
                                                            sel_spk.get().as_deref(),
                                                        )
                                                    }
                                                    on:change=move |event| {
                                                        let select: web_sys::HtmlSelectElement =
                                                            event_target(&event);
                                                        let id = select.value();
                                                        let prev = resolved_device_selection(
                                                            &spk_for_err,
                                                            sel_spk
                                                                .try_get_untracked()
                                                                .flatten()
                                                                .as_deref(),
                                                        );
                                                        act_while(device_busy, async move {
                                                            let res = engine()
                                                                .switch_call_audio_output(id)
                                                                .await;
                                                            if res.is_err() {
                                                                select.set_value(&prev);
                                                            }
                                                            res
                                                        });
                                                    }
                                                >
                                                    {speakers
                                                        .into_iter()
                                                        .enumerate()
                                                        .map(|(i, d)| {
                                                            let text = device_display_label(
                                                                d.kind, &d.label, i,
                                                            );
                                                            view! {
                                                                <option value=d.device_id>{text}</option>
                                                            }
                                                        })
                                                        .collect_view()}
                                                </select>
                                            </label>
                                        }
                                    })}
                                </div>
                            }
                            .into_any()
                        }}
                    </div>
                </Show>
            </div>

            <footer class="call-dock-wrap">
                <div class="call-dock" role="toolbar" aria-label="Call controls">
                    <button
                        type="button"
                        class="btn icon call-ctrl"
                        class:off=audio_muted
                        data-testid="call-mute-btn"
                        aria-pressed=move || audio_muted().to_string()
                        aria-label=move || {
                            if audio_muted() {
                                "Unmute microphone"
                            } else {
                                "Mute microphone"
                            }
                        }
                        title=move || {
                            if audio_muted() {
                                "Unmute microphone"
                            } else {
                                "Mute microphone"
                            }
                        }
                        on:click=move |_| {
                            if let Err(err) = engine().toggle_call_mute() {
                                ui.notify(err);
                            }
                        }
                    >
                        {move || icon(if audio_muted() { Icon::MicOff } else { Icon::Mic })}
                    </button>

                    <button
                        type="button"
                        class="btn icon call-ctrl"
                        class:off=move || !video_enabled()
                        data-testid="call-camera-btn"
                        aria-pressed=move || video_enabled().to_string()
                        aria-label=move || {
                            if video_enabled() {
                                "Turn camera off"
                            } else {
                                "Turn camera on"
                            }
                        }
                        title=move || {
                            if video_enabled() {
                                "Turn camera off"
                            } else {
                                "Turn camera on"
                            }
                        }
                        disabled=move || {
                            is_camera_control_disabled(
                                phase(),
                                video_enabled(),
                                media_ready(),
                                video_busy.get(),
                                flip_busy.get(),
                                device_busy.get(),
                            )
                        }
                        on:click=move |_| {
                            act_while(video_busy, async move {
                                engine().toggle_call_video().await.map(|_| ())
                            });
                        }
                    >
                        {move || icon(if video_enabled() { Icon::Video } else { Icon::VideoOff })}
                    </button>

                    <Show when=show_flip_camera>
                        <button
                            type="button"
                            class="btn icon call-ctrl"
                            data-testid="call-flip-camera-btn"
                            aria-label=move || {
                                flip_camera_label(&camera_facing(), local_video_mirrored())
                            }
                            title=move || {
                                flip_camera_label(&camera_facing(), local_video_mirrored())
                            }
                            disabled=move || {
                                is_flip_camera_disabled(
                                    phase(),
                                    media_ready(),
                                    video_busy.get(),
                                    flip_busy.get(),
                                    device_busy.get(),
                                )
                            }
                            on:click=move |_| {
                                act_while(flip_busy, async move {
                                    engine().flip_call_camera().await.map(|_| ())
                                });
                            }
                        >
                            {icon(Icon::SwitchCamera)}
                        </button>
                    </Show>

                    <Show when=screen_share_supported>
                        <button
                            type="button"
                            class="btn icon call-ctrl"
                            class:active=screen_sharing
                            data-testid="call-screen-share-btn"
                            aria-pressed=move || screen_sharing().to_string()
                            aria-label=move || {
                                if screen_sharing() {
                                    "Stop screen sharing"
                                } else {
                                    "Share screen"
                                }
                            }
                            title=move || {
                                if screen_sharing() {
                                    "Stop screen sharing"
                                } else {
                                    "Share screen"
                                }
                            }
                            disabled=move || {
                                is_screen_share_disabled(phase(), media_ready(), share_busy.get())
                            }
                            on:click=move |_| {
                                act_while(share_busy, async move {
                                    engine().toggle_screen_share().await.map(|_| ())
                                });
                            }
                        >
                            {move || {
                                icon(if screen_sharing() {
                                    Icon::ScreenShareOff
                                } else {
                                    Icon::ScreenShare
                                })
                            }}
                        </button>
                    </Show>

                    <button
                        type="button"
                        class="btn icon call-ctrl"
                        class:active=move || devices_open.get()
                        data-testid="call-devices-btn"
                        aria-expanded=move || devices_open.get().to_string()
                        aria-label="Audio and video devices"
                        title="Audio and video devices"
                        on:click=toggle_devices
                    >
                        {icon(Icon::Sliders)}
                    </button>

                    <button
                        type="button"
                        class="btn icon danger call-ctrl call-hangup"
                        data-testid="call-hangup-btn"
                        aria-label="Hang up"
                        title="Hang up"
                        disabled=move || hangup_busy.get()
                        on:click=move |_| {
                            act_while(hangup_busy, async move {
                                engine().hangup_call().await
                            });
                        }
                    >
                        {icon(Icon::PhoneOff)}
                    </button>
                </div>
            </footer>
        </section>
    }
}
