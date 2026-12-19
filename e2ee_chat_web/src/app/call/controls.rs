//! Call capability gates, call-scoped operation locks, screen-share presentation state, and dock UI.

use std::future::Future;

use leptos::{ev, html, prelude::*, task::spawn_local};
use wasm_bindgen::JsCast;

use crate::{
    call::bridge::CallCapabilities,
    icon::{Icon, icon},
    state::{CallPhase, ContactView, format_duration_secs},
};

use crate::app::{common::act, engine, ui};

use super::{chrome::CallUiSlices, shortcuts::blur_clicked_button};

/// Return a human-readable tooltip explaining why calling `contact` is currently unavailable,
/// or `None` when audio/video calls can be started.
pub(in crate::app) fn call_disabled_reason(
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
pub(in crate::app) fn call_phase_label(phase: CallPhase, elapsed_secs: u64) -> String {
    match phase {
        CallPhase::Calling => "Calling…".to_string(),
        CallPhase::Ringing => "Ringing…".to_string(),
        CallPhase::Connecting => "Connecting…".to_string(),
        CallPhase::Connected => format_duration_secs(elapsed_secs),
        CallPhase::Reconnecting => "Reconnecting…".to_string(),
        CallPhase::Ended => "Ended".to_string(),
    }
}

/// Whether any camera hardware transition (toggle, front/rear flip, or camera device switch) is in
/// flight, so camera controls cross-disable together without letting unrelated mic/speaker
/// switches block Camera Off (`P1.2`).
pub(in crate::app) fn is_camera_busy(video_busy: bool, flip_busy: bool, device_busy: bool) -> bool {
    video_busy || flip_busy || device_busy
}

/// Whether call media controls that may renegotiate SDP or switch active video tracks
/// (camera toggle, camera flip, screen share) are permitted in `phase`.
pub(in crate::app) fn can_toggle_call_media(phase: CallPhase) -> bool {
    phase == CallPhase::Connected
}

/// Whether the camera dock toggle (`call-camera-btn`) must be disabled.
///
/// Turning the camera **OFF** (`video_enabled == true`) is a high-priority privacy action that
/// stays enabled across connection phases AND while any camera operation (`video_busy`,
/// `flip_busy`, or `device_busy`) is in flight once initial local media is ready (Round 8f H1).
pub(in crate::app) fn is_camera_control_disabled(
    phase: CallPhase,
    video_enabled: bool,
    media_ready: bool,
    video_busy: bool,
    flip_busy: bool,
    device_busy: bool,
) -> bool {
    if !media_ready {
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
        !can_toggle_call_media(phase) || is_camera_busy(video_busy, flip_busy, device_busy)
    }
}

/// Whether the Flip Camera dock control (`call-flip-camera-btn`) must be disabled.
pub(in crate::app) fn is_flip_camera_disabled(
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
///
/// Stopping an active or starting screen share (`screen_sharing == true`) takes priority
/// independent of connection phase (`Connected` or `Reconnecting`) and any pending start
/// renegotiation (`share_busy`). Starting screen share remains gated on `CallPhase::Connected`.
pub(in crate::app) fn is_screen_share_disabled(
    phase: CallPhase,
    screen_sharing: bool,
    media_ready: bool,
    share_busy: bool,
) -> bool {
    if !media_ready {
        return true;
    }
    if screen_sharing {
        !matches!(
            phase,
            CallPhase::Calling
                | CallPhase::Ringing
                | CallPhase::Connecting
                | CallPhase::Connected
                | CallPhase::Reconnecting
        )
    } else {
        !can_toggle_call_media(phase) || share_busy
    }
}

/// Whether an audio/video device picker must be disabled (locked until initial
/// `start_local_media` resolves so device switches cannot race with initial track setup).
pub(in crate::app) fn is_device_picker_disabled(media_ready: bool, busy: bool) -> bool {
    !media_ready || busy
}

/// Whether the manual "Rekey now" control (`call-rekey-btn`) must be disabled.
pub(in crate::app) fn is_rekey_button_disabled(
    phase: CallPhase,
    rekey_busy: bool,
    rekey_in_flight: bool,
) -> bool {
    phase != CallPhase::Connected || rekey_busy || rekey_in_flight
}

/// Whether the dedicated one-tap Flip Camera control should be shown in `.call-dock`.
pub(in crate::app) fn should_show_flip_camera(
    video_enabled: bool,
    _screen_sharing: bool,
    video_input_count: usize,
    touch_device: bool,
) -> bool {
    video_enabled && (video_input_count >= 2 || touch_device)
}

/// Accessible label and tooltip for the Flip Camera button based on the current facing mode.
pub(in crate::app) fn flip_camera_label(
    camera_facing: &str,
    local_video_mirrored: bool,
) -> &'static str {
    if camera_facing.eq_ignore_ascii_case("environment") || !local_video_mirrored {
        "Switch to front camera"
    } else {
        "Switch to rear camera"
    }
}

/// Accessible label and tooltip for the browser Picture-in-Picture button.
pub(in crate::app) fn browser_pip_label(pip_active: bool) -> &'static str {
    if pip_active {
        "Exit Picture-in-Picture"
    } else {
        "Picture-in-Picture"
    }
}

/// Unified presentation state for local screen sharing (`P1.4`) so icon, accessible label,
/// `aria-pressed`, status pill, and shortcut action never disagree during startup or sharing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::app) enum ScreenShareUiState {
    Inactive,
    Starting,
    Sharing,
    SharingWithAudio,
}

impl ScreenShareUiState {
    pub(in crate::app) const fn from_flags(
        screen_sharing: bool,
        screen_share_starting: bool,
        screen_audio_sharing: bool,
    ) -> Self {
        if screen_sharing {
            if screen_audio_sharing {
                Self::SharingWithAudio
            } else {
                Self::Sharing
            }
        } else if screen_share_starting {
            Self::Starting
        } else {
            Self::Inactive
        }
    }

    pub(in crate::app) const fn is_active_or_starting(self) -> bool {
        !matches!(self, Self::Inactive)
    }

    pub(in crate::app) const fn dock_aria_label(self) -> &'static str {
        match self {
            Self::Inactive => "Share screen",
            Self::Starting | Self::Sharing | Self::SharingWithAudio => "Stop screen sharing",
        }
    }

    pub(in crate::app) const fn dock_title(self) -> &'static str {
        match self {
            Self::Inactive => "Share screen (S)",
            Self::Starting => "Starting screen share — click to stop (S)",
            Self::Sharing | Self::SharingWithAudio => "Stop screen sharing (S)",
        }
    }

    pub(in crate::app) const fn pill_label(self) -> Option<&'static str> {
        match self {
            Self::Inactive => None,
            Self::Starting => Some("Starting screen share…"),
            Self::Sharing => Some("Sharing screen"),
            Self::SharingWithAudio => Some("Sharing screen + audio"),
        }
    }

    pub(in crate::app) const fn dock_icon(self) -> Icon {
        match self {
            Self::Inactive => Icon::ScreenShare,
            Self::Starting | Self::Sharing | Self::SharingWithAudio => Icon::ScreenShareOff,
        }
    }
}

/// Generation-owned async operation lock preventing a delayed completion from a previous call
/// from clearing a newer call's active lock (`P2` diff review #4).
#[derive(Clone, Copy)]
pub(super) struct CallOpLock {
    active_token: RwSignal<u64>,
    next_token: StoredValue<u64>,
}

impl CallOpLock {
    fn new() -> Self {
        Self {
            active_token: RwSignal::new(0),
            next_token: StoredValue::new(0),
        }
    }

    pub(super) fn is_busy(self) -> bool {
        self.active_token.get() != 0
    }

    pub(super) fn is_busy_untracked(self) -> bool {
        self.active_token.get_untracked() != 0
    }

    fn try_acquire(self) -> Option<u64> {
        if self.active_token.try_get_untracked().unwrap_or(1) != 0 {
            return None;
        }
        let tok = self
            .next_token
            .try_update_value(|n| {
                *n = n.wrapping_add(1).max(1);
                *n
            })
            .unwrap_or(1);
        let _ = self.active_token.try_set(tok);
        Some(tok)
    }

    fn release_if_owner(self, tok: u64) {
        if self.active_token.try_get_untracked() == Some(tok) {
            let _ = self.active_token.try_set(0);
        }
    }

    fn clear(self) {
        let _ = self.active_token.try_set(0);
    }
}

/// Call-scoped in-flight UI operation locks surviving minimize -> expand transitions (`P1.2`,
/// `P2.7`, diff review #4), keeping microphone, speaker, and camera device locks isolated and
/// token-checked across call replacements so stale completions never unlock or toast on a new call.
#[derive(Clone, Copy)]
pub(crate) struct CallOpsState {
    call_gen: StoredValue<u64>,
    pub(super) video_busy: CallOpLock,
    pub(super) flip_busy: CallOpLock,
    pub(super) share_busy: CallOpLock,
    pub(super) rekey_busy: CallOpLock,
    pub(super) hangup_busy: CallOpLock,
    pub(super) pip_busy: CallOpLock,
    pub(super) mic_device_busy: CallOpLock,
    pub(super) camera_device_busy: CallOpLock,
    pub(super) speaker_device_busy: CallOpLock,
}

impl CallOpsState {
    pub(crate) fn new() -> Self {
        Self {
            call_gen: StoredValue::new(1),
            video_busy: CallOpLock::new(),
            flip_busy: CallOpLock::new(),
            share_busy: CallOpLock::new(),
            rekey_busy: CallOpLock::new(),
            hangup_busy: CallOpLock::new(),
            pip_busy: CallOpLock::new(),
            mic_device_busy: CallOpLock::new(),
            camera_device_busy: CallOpLock::new(),
            speaker_device_busy: CallOpLock::new(),
        }
    }

    /// Acquire `lock` with a monotonic token bound to the current `call_gen`, releasing `lock`
    /// and notifying errors ONLY if this operation still owns the lock for the same call.
    pub(super) fn run(
        self,
        lock: CallOpLock,
        action: impl Future<Output = Result<(), String>> + 'static,
    ) {
        let Some(tok) = lock.try_acquire() else {
            return;
        };
        let expected_gen = self.call_gen.try_get_value().unwrap_or(0);
        let ui = ui();
        spawn_local(async move {
            let res = action.await;
            let same_call = self.call_gen.try_get_value() == Some(expected_gen);
            if same_call {
                lock.release_if_owner(tok);
                if let Err(err) = res {
                    ui.notify(err);
                }
            }
        });
    }

    /// Whether camera hardware controls are cross-locked (strictly camera ops only, `P1.2`).
    pub(super) fn camera_busy(self) -> bool {
        is_camera_busy(
            self.video_busy.is_busy(),
            self.flip_busy.is_busy(),
            self.camera_device_busy.is_busy(),
        )
    }

    pub(super) fn reset_all(self) {
        let _ = self.call_gen.try_update_value(|g| {
            *g = g.wrapping_add(1).max(1);
        });
        self.video_busy.clear();
        self.flip_busy.clear();
        self.share_busy.clear();
        self.rekey_busy.clear();
        self.hangup_busy.clear();
        self.pip_busy.clear();
        self.mic_device_busy.clear();
        self.camera_device_busy.clear();
        self.speaker_device_busy.clear();
    }
}

/// Trigger a camera toggle (priority stop when turning off; token-guarded start when on).
pub(super) fn dispatch_toggle_camera(ops: CallOpsState, currently_enabled: bool) {
    if currently_enabled {
        act(async move { engine().toggle_call_video().await.map(|_| ()) });
    } else {
        ops.run(ops.video_busy, async move {
            engine().toggle_call_video().await.map(|_| ())
        });
    }
}

/// Trigger a screen-share toggle (priority stop when sharing or starting; token-guarded start).
pub(super) fn dispatch_toggle_screen_share(ops: CallOpsState, active_or_starting: bool) {
    if active_or_starting {
        // Round 8f M8: Immediately clear the UI start-busy lock so cancelling a pending browser
        // capture prompt lets the user start a fresh share without waiting for the old promise.
        ops.share_busy.clear();
        act(async move { engine().toggle_screen_share().await.map(|_| ()) });
    } else {
        ops.run(ops.share_busy, async move {
            engine().toggle_screen_share().await.map(|_| ())
        });
    }
}

/// Move toolbar focus along enabled buttons inside `.call-dock` for `ArrowLeft`, `ArrowRight`,
/// `Home`, and `End` (`P2.10`).
fn handle_dock_toolbar_keydown(dock_ref: NodeRef<html::Div>, ev: &ev::KeyboardEvent) {
    let key = ev.key();
    if !matches!(key.as_str(), "ArrowLeft" | "ArrowRight" | "Home" | "End") {
        return;
    }
    let Some(dock) = dock_ref.try_get_untracked().flatten() else {
        return;
    };
    let Ok(nodes) = dock.query_selector_all("button:not(:disabled)") else {
        return;
    };
    let mut buttons = Vec::new();
    for i in 0..nodes.length() {
        if let Some(node) = nodes.item(i)
            && let Ok(btn) = node.dyn_into::<web_sys::HtmlElement>()
        {
            buttons.push(btn);
        }
    }
    if buttons.is_empty() {
        return;
    }
    let active = document().active_element();
    let cur = active.as_ref().and_then(|a| {
        buttons.iter().position(|b| {
            let el: &web_sys::Element = b.as_ref();
            el == a
        })
    });
    let target_idx = match key.as_str() {
        "Home" => 0,
        "End" => buttons.len().saturating_sub(1),
        "ArrowRight" => cur.map_or(0, |i| (i + 1) % buttons.len()),
        "ArrowLeft" => cur.map_or(buttons.len().saturating_sub(1), |i| {
            if i == 0 { buttons.len() - 1 } else { i - 1 }
        }),
        _ => return,
    };
    ev.prevent_default();
    let _ = buttons[target_idx].focus();
}

#[component]
pub(super) fn CallDock<FChat, FDev>(
    slices: CallUiSlices,
    ops: CallOpsState,
    show_flip_camera: Signal<bool>,
    chat_unread: Memo<u32>,
    devices_open: RwSignal<bool>,
    devices_trigger_ref: NodeRef<html::Button>,
    on_open_chat: FChat,
    on_toggle_devices: FDev,
) -> impl IntoView
where
    FChat: Fn(ev::MouseEvent) + Copy + 'static,
    FDev: Fn(ev::MouseEvent) + Copy + 'static,
{
    let ui = ui();
    let dock_ref = NodeRef::<html::Div>::new();
    let share_state = Memo::new(move |_| {
        ScreenShareUiState::from_flags(
            slices.screen_sharing.get(),
            slices.screen_share_starting.get(),
            slices.screen_audio_sharing.get(),
        )
    });

    view! {
        <footer class="call-dock-wrap">
            <div
                node_ref=dock_ref
                class="call-dock"
                role="toolbar"
                aria-label="Call controls"
                on:keydown=move |ev: ev::KeyboardEvent| handle_dock_toolbar_keydown(dock_ref, &ev)
                on:click=move |ev: ev::MouseEvent| blur_clicked_button(&ev)
            >
                <button
                    type="button"
                    class="btn icon call-ctrl"
                    class:off=move || slices.audio_muted.get()
                    data-testid="call-mute-btn"
                    aria-pressed=move || slices.audio_muted.get().to_string()
                    aria-label=move || {
                        if slices.audio_muted.get() {
                            "Unmute microphone"
                        } else {
                            "Mute microphone"
                        }
                    }
                    title=move || {
                        if slices.audio_muted.get() {
                            "Unmute microphone (M) · Hold Space to talk"
                        } else {
                            "Mute microphone (M)"
                        }
                    }
                    on:click=move |_| {
                        if let Err(err) = engine().toggle_call_mute() {
                            ui.notify(err);
                        }
                    }
                >
                    {move || icon(if slices.audio_muted.get() { Icon::MicOff } else { Icon::Mic })}
                </button>

                <button
                    type="button"
                    class="btn icon call-ctrl"
                    class:off=move || !slices.video_enabled.get()
                    data-testid="call-camera-btn"
                    aria-pressed=move || slices.video_enabled.get().to_string()
                    aria-label=move || {
                        if slices.video_enabled.get() {
                            "Turn camera off"
                        } else {
                            "Turn camera on"
                        }
                    }
                    title=move || {
                        if slices.video_enabled.get() {
                            "Turn camera off (V)"
                        } else {
                            "Turn camera on (V)"
                        }
                    }
                    disabled=move || {
                        is_camera_control_disabled(
                            slices.phase.get(),
                            slices.video_enabled.get(),
                            slices.media_ready.get(),
                            ops.video_busy.is_busy(),
                            ops.flip_busy.is_busy(),
                            ops.camera_device_busy.is_busy(),
                        )
                    }
                    on:click=move |_| {
                        dispatch_toggle_camera(ops, slices.video_enabled.get_untracked());
                    }
                >
                    {move || {
                        icon(if slices.video_enabled.get() {
                            Icon::Video
                        } else {
                            Icon::VideoOff
                        })
                    }}
                </button>

                <Show when=move || show_flip_camera.get()>
                    <button
                        type="button"
                        class="btn icon call-ctrl"
                        data-testid="call-flip-camera-btn"
                        aria-label=move || {
                            flip_camera_label(
                                &slices.camera_facing.get(),
                                slices.local_video_mirrored.get(),
                            )
                        }
                        title=move || {
                            flip_camera_label(
                                &slices.camera_facing.get(),
                                slices.local_video_mirrored.get(),
                            )
                        }
                        disabled=move || {
                            is_flip_camera_disabled(
                                slices.phase.get(),
                                slices.media_ready.get(),
                                ops.video_busy.is_busy(),
                                ops.flip_busy.is_busy(),
                                ops.camera_device_busy.is_busy(),
                            )
                        }
                        on:click=move |_| {
                            ops.run(ops.flip_busy, async move {
                                engine().flip_call_camera().await.map(|_| ())
                            });
                        }
                    >
                        {icon(Icon::SwitchCamera)}
                    </button>
                </Show>

                <Show when=move || slices.screen_share_supported.get()>
                    <button
                        type="button"
                        class="btn icon call-ctrl"
                        class:active=move || share_state.get().is_active_or_starting()
                        data-testid="call-screen-share-btn"
                        aria-pressed=move || {
                            share_state.get().is_active_or_starting().to_string()
                        }
                        aria-label=move || share_state.get().dock_aria_label()
                        title=move || share_state.get().dock_title()
                        disabled=move || {
                            is_screen_share_disabled(
                                slices.phase.get(),
                                share_state.get().is_active_or_starting(),
                                slices.media_ready.get(),
                                ops.share_busy.is_busy(),
                            )
                        }
                        on:click=move |_| {
                            dispatch_toggle_screen_share(
                                ops,
                                share_state.get_untracked().is_active_or_starting(),
                            );
                        }
                    >
                        {move || icon(share_state.get().dock_icon())}
                    </button>
                </Show>

                <span class="call-dock-sep" aria-hidden="true"></span>

                <button
                    type="button"
                    class="btn icon call-ctrl call-chat-btn"
                    data-testid="call-chat-btn"
                    aria-label=move || {
                        let count = chat_unread.get();
                        if count > 0 {
                            format!("Open chat ({count} unread)")
                        } else {
                            "Open chat".to_string()
                        }
                    }
                    title="Open chat"
                    on:click=on_open_chat
                >
                    {icon(Icon::Chat)}
                    <Show when=move || chat_unread.get() != 0>
                        <span class="call-chat-unread" data-testid="call-chat-unread">
                            {move || {
                                let count = chat_unread.get();
                                if count > 99 {
                                    "99+".to_string()
                                } else {
                                    count.to_string()
                                }
                            }}
                        </span>
                    </Show>
                </button>

                <button
                    node_ref=devices_trigger_ref
                    type="button"
                    class="btn icon call-ctrl"
                    class:active=move || devices_open.get()
                    data-testid="call-devices-btn"
                    aria-expanded=move || devices_open.get().to_string()
                    aria-controls=move || devices_open.get().then_some("call-devices-panel")
                    aria-label="Audio and video devices"
                    title="Audio and video devices"
                    on:click=on_toggle_devices
                >
                    {icon(Icon::Sliders)}
                </button>

                <span class="call-dock-sep" aria-hidden="true"></span>

                <button
                    type="button"
                    class="btn icon danger call-ctrl call-hangup"
                    data-testid="call-hangup-btn"
                    aria-label="Hang up"
                    title="Hang up"
                    disabled=move || ops.hangup_busy.is_busy()
                    on:click=move |_| {
                        ops.run(ops.hangup_busy, async move {
                            engine().hangup_call().await
                        });
                    }
                >
                    {icon(Icon::PhoneOff)}
                </button>
            </div>
        </footer>
    }
}
