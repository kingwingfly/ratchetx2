//! Audio/video device selection helpers and WAI-ARIA select-only combobox device panel
//! (`P1.2`, `P1.3`, `P2.7`, `P2.8`, `P2.10`).

use leptos::{ev, html, prelude::*, task::spawn_local};

use crate::{
    call::bridge::{MediaDeviceInfo, MediaDeviceKind},
    icon::{Icon, icon},
    state::Phase,
};

use crate::app::{common::RafSlot, engine, ui};

use super::{
    chrome::CallUiSlices,
    controls::{CallOpsState, is_device_picker_disabled},
};

/// Resolve the active device ID for a device picker: returns `selected` when it matches one of
/// `devices`, otherwise defaults to the first device's `device_id` so pickers never show blank.
pub(in crate::app) fn resolved_device_selection(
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

/// Resolve the visible display label for the currently selected device in `devices`.
pub(in crate::app) fn resolved_device_display_label(
    devices: &[MediaDeviceInfo],
    selected: Option<&str>,
) -> String {
    let resolved_id = resolved_device_selection(devices, selected);
    devices
        .iter()
        .enumerate()
        .find(|(_, d)| d.device_id == resolved_id)
        .or_else(|| devices.first().map(|d| (0, d)))
        .map(|(i, d)| device_display_label(d.kind, &d.label, i))
        .unwrap_or_default()
}

/// Step keyboard focus across `count` options in a custom device listbox, wrapping cleanly.
pub(in crate::app) fn next_device_option_index(
    current: usize,
    count: usize,
    delta: isize,
) -> Option<usize> {
    if count == 0 {
        return None;
    }
    let cur = (current % count) as isize;
    let next = (cur + delta).rem_euclid(count as isize);
    Some(next as usize)
}

/// Friendly label for a media device when the browser omits device labels.
pub(in crate::app) fn device_display_label(
    kind: MediaDeviceKind,
    label: &str,
    index: usize,
) -> String {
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

/// Whether the Speaker picker should render inside `.call-devices-panel`.
pub(in crate::app) fn should_show_speaker_picker(
    can_set_audio_output: bool,
    speaker_count: usize,
) -> bool {
    can_set_audio_output && speaker_count > 0
}

pub(super) fn devices_of_kind(
    devices: &[MediaDeviceInfo],
    kind: MediaDeviceKind,
) -> Vec<MediaDeviceInfo> {
    devices.iter().filter(|d| d.kind == kind).cloned().collect()
}

/// Keyboard actions for the select-only call device combobox (`Round 8a #10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::app) enum DevicePickerKeyAction {
    /// Open the listbox highlighting the current (or first/last) option.
    Open { prefer_last: bool },
    /// Move highlight by `delta` (`+1` or `-1`).
    MoveHighlight(isize),
    /// Move highlight to the first option.
    HighlightFirst,
    /// Move highlight to the last option.
    HighlightLast,
    /// Commit the highlighted option and close the listbox.
    CommitHighlighted,
    /// Close the listbox and keep focus on the trigger.
    Close,
    /// Close the listbox without preventing default Tab navigation.
    CloseAllowTab,
    /// Consume repeated `Enter`/`Space` without opening, re-opening, or switching devices.
    ConsumeOnly,
}

/// Pure keydown policy for [`CallDevicePicker`], ensuring holding `Enter` or `Space` on a closed
/// picker opens it without auto-committing the first device on key repeat (`Round 8a #10`).
pub(in crate::app) fn classify_device_picker_key(
    open: bool,
    key: &str,
    repeat: bool,
) -> Option<DevicePickerKeyAction> {
    if matches!(key, "Enter" | " ") && repeat {
        return Some(DevicePickerKeyAction::ConsumeOnly);
    }
    if !open {
        return match key {
            "ArrowDown" | "Enter" | " " => Some(DevicePickerKeyAction::Open { prefer_last: false }),
            "ArrowUp" => Some(DevicePickerKeyAction::Open { prefer_last: true }),
            _ => None,
        };
    }
    match key {
        "ArrowDown" => Some(DevicePickerKeyAction::MoveHighlight(1)),
        "ArrowUp" => Some(DevicePickerKeyAction::MoveHighlight(-1)),
        "Home" => Some(DevicePickerKeyAction::HighlightFirst),
        "End" => Some(DevicePickerKeyAction::HighlightLast),
        "Enter" | " " => Some(DevicePickerKeyAction::CommitHighlighted),
        "Escape" => Some(DevicePickerKeyAction::Close),
        "Tab" => Some(DevicePickerKeyAction::CloseAllowTab),
        _ => None,
    }
}

/// Build the normalized speaker picker inventory when `setSinkId` output routing is supported
/// (`Round 8h P2-3`, `DR #5`):
/// - Returns empty when `can_set_audio_output` is false or the browser reported zero `audiooutput`
///   devices (allowing the explicit `"Use system default"` recovery button to render).
/// - Otherwise normalizes any redacted/empty-ID browser output entries into a single explicitly
///   labelled `"System default"` (`device_id: ""`) option at index 0, followed by unique non-empty
///   speaker IDs so redacted entries never render as `"Speaker 1"` while clearing saved prefs.
pub(in crate::app) fn speaker_picker_devices(
    all: &[MediaDeviceInfo],
    can_set_audio_output: bool,
) -> Vec<MediaDeviceInfo> {
    if !can_set_audio_output {
        return Vec::new();
    }
    let raw = devices_of_kind(all, MediaDeviceKind::AudioOutput);
    if raw.is_empty() {
        return Vec::new();
    }
    let mut normalized = Vec::with_capacity(raw.len() + 1);
    normalized.push(MediaDeviceInfo {
        device_id: String::new(),
        kind: MediaDeviceKind::AudioOutput,
        label: "System default".to_string(),
    });
    for dev in raw {
        if !dev.device_id.is_empty() && !normalized.iter().any(|d| d.device_id == dev.device_id) {
            normalized.push(dev);
        }
    }
    normalized
}

/// Keep keyboard highlight anchored to a valid option across device plug/unplug (`P2.8`),
/// preserving the explicit `"System default"` (`""`) option across inventory refreshes
/// (`Round 8h DR #5`).
pub(in crate::app) fn reconcile_highlighted_device_id(
    devices: &[MediaDeviceInfo],
    current_highlighted: Option<&str>,
    selected_id: Option<&str>,
) -> Option<String> {
    if let Some(cur) = current_highlighted
        && devices.iter().any(|d| d.device_id == cur)
    {
        return Some(cur.to_string());
    }
    if let Some(sel) = selected_id
        && devices.iter().any(|d| d.device_id == sel)
    {
        return Some(sel.to_string());
    }
    devices.first().map(|d| d.device_id.clone())
}

/// Compare an activated option against the **confirmed** backend selection (`P1.3`) so choosing the
/// first option when the confirmed device is unknown or unplugged still dispatches `setSinkId` /
/// track switch instead of being treated as a no-op against the UI fallback label.
pub(in crate::app) fn should_dispatch_device_switch(
    confirmed_selected: Option<&str>,
    next_id: &str,
) -> bool {
    confirmed_selected != Some(next_id)
}

/// Return the confirmed selected device ID when `require_confirmed` is true (speaker output, so
/// unconfirmed/unplugged speakers are never falsely marked `aria-selected="true"`, `P2` #7, while
/// a confirmed System default route `Some("")` IS marked selected, `Round 8h DR #5`), or fall back
/// to `resolved_device_selection` for input pickers backed by an active capture track.
pub(in crate::app) fn active_selected_device_id(
    devices: &[MediaDeviceInfo],
    selected: Option<&str>,
    require_confirmed: bool,
) -> Option<String> {
    if require_confirmed {
        selected
            .filter(|sel| devices.iter().any(|d| d.device_id == *sel))
            .map(str::to_owned)
    } else {
        let resolved = resolved_device_selection(devices, selected);
        (!resolved.is_empty()).then_some(resolved)
    }
}

/// Visible label for the combobox trigger: displays `"System default"` when `require_confirmed` is
/// true and no enumerated device is confirmed active (`P2` diff review #7).
pub(in crate::app) fn device_trigger_display_label(
    devices: &[MediaDeviceInfo],
    selected: Option<&str>,
    require_confirmed: bool,
) -> String {
    if require_confirmed {
        if let Some(confirmed) = active_selected_device_id(devices, selected, true) {
            return devices
                .iter()
                .enumerate()
                .find(|(_, d)| d.device_id == confirmed)
                .map(|(i, d)| device_display_label(d.kind, &d.label, i))
                .unwrap_or_else(|| "System default".to_string());
        }
        return "System default".to_string();
    }
    resolved_device_display_label(devices, selected)
}

fn focus_button_ref(btn_ref: NodeRef<html::Button>) {
    if let Some(btn) = btn_ref.try_get_untracked().flatten() {
        let _ = btn.focus();
    }
}

fn option_dom_id(listbox_id: &str, idx: usize) -> String {
    format!("{listbox_id}-opt-{idx}")
}

/// Pure nearest-edge scroll calculation for keeping a highlighted option visible inside its
/// scrollable listbox menu without displacing the outer devices panel (`Round 8g M4`).
pub(in crate::app) fn compute_nearest_scroll_top(
    cur_scroll: f64,
    opt_top: f64,
    opt_bottom: f64,
    menu_top: f64,
    menu_bottom: f64,
    pad: f64,
) -> Option<i32> {
    if !cur_scroll.is_finite()
        || !opt_top.is_finite()
        || !opt_bottom.is_finite()
        || !menu_top.is_finite()
        || !menu_bottom.is_finite()
        || menu_bottom <= menu_top
    {
        return None;
    }
    let safe_pad = if pad.is_finite() && pad >= 0.0 {
        pad
    } else {
        0.0
    };
    if opt_top < menu_top + safe_pad {
        let delta = opt_top - (menu_top + safe_pad);
        Some((cur_scroll + delta).max(0.0).floor() as i32)
    } else if opt_bottom > menu_bottom - safe_pad {
        let delta = opt_bottom - (menu_bottom - safe_pad);
        Some((cur_scroll + delta).max(0.0).ceil() as i32)
    } else {
        None
    }
}

fn scroll_option_into_view(dom_id: &str) {
    let Some(el) = document().get_element_by_id(dom_id) else {
        return;
    };
    let Some(menu) = el.parent_element() else {
        el.scroll_into_view();
        return;
    };
    let opt_rect = el.get_bounding_client_rect();
    let menu_rect = menu.get_bounding_client_rect();
    if let Some(next_top) = compute_nearest_scroll_top(
        f64::from(menu.scroll_top()),
        opt_rect.top(),
        opt_rect.bottom(),
        menu_rect.top(),
        menu_rect.bottom(),
        4.0,
    ) {
        menu.set_scroll_top(next_top);
    }
    // Round 8g diff P2-8: In short landscape viewports `.call-devices-panel` scrolls
    // independently of `.call-device-menu`; also scroll the panel minimally if the active option
    // remains clipped outside the panel's visible viewport.
    if let Ok(Some(panel)) = el.closest(".call-devices-panel") {
        let updated_opt = el.get_bounding_client_rect();
        let panel_rect = panel.get_bounding_client_rect();
        if let Some(next_panel_top) = compute_nearest_scroll_top(
            f64::from(panel.scroll_top()),
            updated_opt.top(),
            updated_opt.bottom(),
            panel_rect.top(),
            panel_rect.bottom(),
            8.0,
        ) {
            panel.set_scroll_top(next_panel_top);
        }
    }
}

#[component]
pub(super) fn CallDevicesPanel(
    slices: CallUiSlices,
    ops: CallOpsState,
    devices_open: RwSignal<bool>,
    open_picker: RwSignal<Option<MediaDeviceKind>>,
    devices_trigger_ref: NodeRef<html::Button>,
) -> impl IntoView {
    let ui = ui();
    let heading_ref = NodeRef::<html::Strong>::new();
    let focus_raf = RafSlot::new();
    let panel_alive = StoredValue::new(true);

    // Move focus to the panel heading when opened (`P2.10`) and refresh device inventory gated on
    // live call identity and mounted panel state so stale errors never toast (`P2.7`).
    let expected_call_id = slices.call_id.get_untracked();
    Effect::new(move || {
        if heading_ref.get().is_some() {
            focus_raf.schedule(move || {
                if let Some(el) = heading_ref.try_get_untracked().flatten() {
                    let _ = el.focus();
                }
            });
        }
    });
    spawn_local(async move {
        if let Err(err) = engine().refresh_call_devices().await {
            let same_call = expected_call_id.as_deref().is_some_and(|exp| {
                ui.call
                    .try_with_untracked(|c| c.as_ref().is_some_and(|c| c.call_id_hex == exp))
                    == Some(true)
            });
            if panel_alive.try_get_value() == Some(true)
                && same_call
                && ui.phase.try_get_untracked() == Some(Phase::Unlocked)
                && devices_open.try_get_untracked() == Some(true)
            {
                ui.notify(err);
            }
        }
    });

    on_cleanup(move || {
        let _ = panel_alive.try_set_value(false);
        focus_raf.cancel();
    });

    let mics = Memo::new(move |_| {
        slices
            .devices
            .with(|all| devices_of_kind(all, MediaDeviceKind::AudioInput))
    });
    let cams = Memo::new(move |_| {
        slices
            .devices
            .with(|all| devices_of_kind(all, MediaDeviceKind::VideoInput))
    });
    let speakers = Memo::new(move |_| {
        let can_set = slices.can_set_audio_output.get();
        slices
            .devices
            .with(|all| speaker_picker_devices(all, can_set))
    });

    let has_any_devices = Memo::new(move |_| {
        !mics.with(Vec::is_empty) || !cams.with(Vec::is_empty) || slices.can_set_audio_output.get()
    });

    let mic_disabled = Signal::derive(move || {
        is_device_picker_disabled(slices.media_ready.get(), ops.mic_device_busy.is_busy())
    });
    let cam_disabled = Signal::derive(move || {
        is_device_picker_disabled(slices.media_ready.get(), ops.camera_busy())
    });
    let spk_disabled = Signal::derive(move || {
        is_device_picker_disabled(slices.media_ready.get(), ops.speaker_device_busy.is_busy())
    });

    view! {
        <div
            id="call-devices-panel"
            class="call-devices-panel"
            role="region"
            aria-labelledby="call-devices-heading"
            data-testid="call-devices-panel"
            on:click=move |ev: ev::MouseEvent| {
                ev.stop_propagation();
                open_picker.set(None);
            }
        >
            <div class="call-panel-head">
                <div class="call-panel-title">
                    {icon(Icon::Sliders)}
                    <strong id="call-devices-heading" node_ref=heading_ref tabindex="-1">
                        "Devices"
                    </strong>
                </div>
                <button
                    type="button"
                    class="btn icon small quiet"
                    aria-label="Close device picker"
                    on:click=move |_| {
                        devices_open.set(false);
                        open_picker.set(None);
                        focus_button_ref(devices_trigger_ref);
                    }
                >
                    {icon(Icon::Close)}
                </button>
            </div>
            <Show
                when=move || has_any_devices.get()
                fallback=move || {
                    view! {
                        <p class="call-devices-empty">
                            "No selectable devices reported by browser."
                        </p>
                    }
                }
            >
                <div class="call-devices-fields">
                    <Show when=move || !mics.with(Vec::is_empty)>
                        <DevicePickerField
                            kind=MediaDeviceKind::AudioInput
                            label="Microphone"
                            field_icon=Icon::Mic
                            testid="call-select-mic"
                            menu_testid="call-select-mic-menu"
                            listbox_id="call-device-listbox-mic"
                            label_id="call-device-label-mic"
                            devices=mics
                            selected=slices.selected_audio_in
                            require_confirmed=false
                            disabled=mic_disabled
                            open_picker=open_picker
                            on_select=move |id| {
                                ops.run(ops.mic_device_busy, async move {
                                    engine().switch_call_audio_input(id).await
                                });
                            }
                        />
                    </Show>
                    <Show when=move || !cams.with(Vec::is_empty)>
                        <DevicePickerField
                            kind=MediaDeviceKind::VideoInput
                            label="Camera"
                            field_icon=Icon::Video
                            testid="call-select-cam"
                            menu_testid="call-select-cam-menu"
                            listbox_id="call-device-listbox-cam"
                            label_id="call-device-label-cam"
                            devices=cams
                            selected=slices.selected_video_in
                            require_confirmed=false
                            disabled=cam_disabled
                            open_picker=open_picker
                            on_select=move |id| {
                                ops.run(ops.camera_device_busy, async move {
                                    engine().switch_call_video_input(id).await
                                });
                            }
                        />
                    </Show>
                    <Show when=move || slices.can_set_audio_output.get()>
                        <Show
                            when=move || {
                                should_show_speaker_picker(
                                    slices.can_set_audio_output.get(),
                                    speakers.with(Vec::len),
                                )
                            }
                            fallback=move || {
                                // Round 8h P2-3: Even when `enumerateDevices()` reports zero
                                // audio outputs, keep an explicit "Use system default" recovery
                                // control so a disconnected saved speaker never leaves calls muted.
                                view! {
                                    <div class="call-device-field">
                                        <span class="call-device-label">
                                            {icon(Icon::Speaker)}
                                            <span>"Speaker"</span>
                                        </span>
                                        <button
                                            type="button"
                                            class="btn small"
                                            data-testid="call-reset-speaker-default"
                                            disabled=move || spk_disabled.get()
                                            on:click=move |_| {
                                                ops.run(ops.speaker_device_busy, async move {
                                                    engine()
                                                        .switch_call_audio_output(String::new())
                                                        .await
                                                });
                                            }
                                        >
                                            "Use system default"
                                        </button>
                                    </div>
                                }
                            }
                        >
                            <DevicePickerField
                                kind=MediaDeviceKind::AudioOutput
                                label="Speaker"
                                field_icon=Icon::Speaker
                                testid="call-select-speaker"
                                menu_testid="call-select-speaker-menu"
                                listbox_id="call-device-listbox-speaker"
                                label_id="call-device-label-speaker"
                                devices=speakers
                                selected=slices.selected_audio_out
                                require_confirmed=true
                                disabled=spk_disabled
                                open_picker=open_picker
                                on_select=move |id| {
                                    ops.run(ops.speaker_device_busy, async move {
                                        engine().switch_call_audio_output(id).await
                                    });
                                }
                            />
                        </Show>
                    </Show>
                </div>
            </Show>
        </div>
    }
}

/// WAI-ARIA select-only combobox device picker keeping DOM focus on the trigger button, exposing
/// the active option via `aria-activedescendant`, reconciling highlight on plug/unplug, and
/// dispatching against the confirmed selection (`P1.3`, `P2.8`).
#[component]
fn DevicePickerField<F>(
    kind: MediaDeviceKind,
    label: &'static str,
    field_icon: Icon,
    testid: &'static str,
    menu_testid: &'static str,
    listbox_id: &'static str,
    label_id: &'static str,
    devices: Memo<Vec<MediaDeviceInfo>>,
    selected: Memo<Option<String>>,
    require_confirmed: bool,
    disabled: Signal<bool>,
    open_picker: RwSignal<Option<MediaDeviceKind>>,
    on_select: F,
) -> impl IntoView
where
    F: Fn(String) + Copy + Send + Sync + 'static,
{
    let trigger_ref = NodeRef::<html::Button>::new();
    let highlighted_id = RwSignal::new(None::<String>);
    let scroll_raf = RafSlot::new();

    let is_open = Memo::new(move |_| open_picker.get() == Some(kind) && !disabled.get());
    let selected_id = Memo::new(move |_| {
        devices.with(|list| {
            active_selected_device_id(list, selected.get().as_deref(), require_confirmed)
        })
    });
    let selected_label = Memo::new(move |_| {
        devices.with(|list| {
            device_trigger_display_label(list, selected.get().as_deref(), require_confirmed)
        })
    });

    // Clear `open_picker` if this control becomes disabled while open (`P2.8`).
    Effect::new(move || {
        if disabled.get() && open_picker.get_untracked() == Some(kind) {
            open_picker.set(None);
        }
    });

    // Reconcile highlighted option by stable device ID when devices are plugged/unplugged (`P2.8`).
    let active_option_id = Memo::new(move |_| {
        if !is_open.get() {
            return None;
        }
        let target = highlighted_id.get()?;
        devices.with(|list| {
            list.iter()
                .position(|d| d.device_id == target)
                .map(|idx| option_dom_id(listbox_id, idx))
        })
    });

    let schedule_scroll_active = move || {
        scroll_raf.schedule(move || {
            if let Some(dom_id) = active_option_id.try_get_untracked().flatten() {
                scroll_option_into_view(&dom_id);
            }
        });
    };

    // Reconcile highlighted option whenever the device inventory changes while open AND
    // reschedule nearest-edge scroll adjustment after DOM reconciliation (`Round 8g M4`).
    Effect::new(move || {
        let open = is_open.get();
        let list = devices.get();
        let sel = selected_id.get();
        if !open {
            return;
        }
        let next = reconcile_highlighted_device_id(
            &list,
            highlighted_id.get_untracked().as_deref(),
            sel.as_deref(),
        );
        if highlighted_id.get_untracked() != next {
            highlighted_id.set(next);
        }
        schedule_scroll_active();
    });

    let open_with_highlight = move |prefer_last: bool| {
        let list = devices.get_untracked();
        if list.is_empty() {
            return;
        }
        let sel = selected_id.get_untracked();
        let initial = if let Some(sel) = sel
            && list.iter().any(|d| d.device_id == sel)
        {
            Some(sel)
        } else if prefer_last {
            list.last().map(|d| d.device_id.clone())
        } else {
            list.first().map(|d| d.device_id.clone())
        };
        highlighted_id.set(initial);
        open_picker.set(Some(kind));
        schedule_scroll_active();
    };

    let commit_device_id = move |next_id: String| {
        open_picker.set(None);
        focus_button_ref(trigger_ref);
        let confirmed = selected.get_untracked();
        if should_dispatch_device_switch(confirmed.as_deref(), &next_id) {
            on_select(next_id);
        }
    };

    view! {
        <div
            class="call-device-field"
            class:open=move || is_open.get()
            on:click=move |ev: ev::MouseEvent| ev.stop_propagation()
        >
            <span
                id=label_id
                class="call-device-label"
                on:click=move |_| {
                    if !disabled.get_untracked() {
                        if open_picker.get_untracked() == Some(kind) {
                            open_picker.set(None);
                        } else {
                            open_with_highlight(false);
                        }
                        focus_button_ref(trigger_ref);
                    }
                }
            >
                {icon(field_icon)}
                <span>{label}</span>
            </span>
            <div class="call-device-picker">
                <button
                    node_ref=trigger_ref
                    type="button"
                    class="call-device-trigger"
                    class:open=move || is_open.get()
                    class:disabled=move || disabled.get()
                    data-testid=testid
                    role="combobox"
                    aria-haspopup="listbox"
                    aria-expanded=move || is_open.get().to_string()
                    aria-controls=move || is_open.get().then_some(listbox_id)
                    aria-activedescendant=move || active_option_id.get()
                    aria-labelledby=label_id
                    aria-disabled=move || disabled.get().to_string()
                    title=move || selected_label.get()
                    on:click=move |_| {
                        if disabled.get_untracked() {
                            return;
                        }
                        if open_picker.get_untracked() == Some(kind) {
                            open_picker.set(None);
                        } else {
                            open_with_highlight(false);
                        }
                    }
                    on:keydown=move |ev: ev::KeyboardEvent| {
                        if disabled.get_untracked()
                            || ev.is_composing()
                            || ev.default_prevented()
                            || ev.ctrl_key()
                            || ev.meta_key()
                            || ev.alt_key()
                        {
                            return;
                        }
                        let key = ev.key();
                        let open = is_open.get_untracked();
                        let list = devices.get_untracked();
                        let count = list.len();
                        if count == 0 {
                            return;
                        }

                        let Some(action) = classify_device_picker_key(open, &key, ev.repeat())
                        else {
                            return;
                        };
                        match action {
                            DevicePickerKeyAction::ConsumeOnly => {
                                ev.prevent_default();
                                ev.stop_propagation();
                            }
                            DevicePickerKeyAction::Open { prefer_last } => {
                                ev.prevent_default();
                                ev.stop_propagation();
                                open_with_highlight(prefer_last);
                            }
                            DevicePickerKeyAction::Close => {
                                ev.prevent_default();
                                ev.stop_propagation();
                                open_picker.set(None);
                            }
                            DevicePickerKeyAction::CloseAllowTab => {
                                open_picker.set(None);
                            }
                            DevicePickerKeyAction::MoveHighlight(delta) => {
                                ev.prevent_default();
                                ev.stop_propagation();
                                let cur_idx = highlighted_id
                                    .get_untracked()
                                    .and_then(|cur| list.iter().position(|d| d.device_id == cur))
                                    .or_else(|| {
                                        let sel = selected_id.get_untracked().unwrap_or_default();
                                        list.iter().position(|d| d.device_id == sel)
                                    })
                                    .unwrap_or(0);
                                if let Some(next_idx) =
                                    next_device_option_index(cur_idx, count, delta)
                                {
                                    highlighted_id.set(Some(list[next_idx].device_id.clone()));
                                    schedule_scroll_active();
                                }
                            }
                            DevicePickerKeyAction::HighlightFirst => {
                                ev.prevent_default();
                                ev.stop_propagation();
                                highlighted_id.set(Some(list[0].device_id.clone()));
                                schedule_scroll_active();
                            }
                            DevicePickerKeyAction::HighlightLast => {
                                ev.prevent_default();
                                ev.stop_propagation();
                                highlighted_id
                                    .set(Some(list[count.saturating_sub(1)].device_id.clone()));
                                schedule_scroll_active();
                            }
                            DevicePickerKeyAction::CommitHighlighted => {
                                ev.prevent_default();
                                ev.stop_propagation();
                                let cur_idx = highlighted_id
                                    .get_untracked()
                                    .and_then(|cur| list.iter().position(|d| d.device_id == cur))
                                    .or_else(|| {
                                        let sel = selected_id.get_untracked().unwrap_or_default();
                                        list.iter().position(|d| d.device_id == sel)
                                    })
                                    .unwrap_or(0);
                                let next_id = highlighted_id
                                    .get_untracked()
                                    .filter(|id| list.iter().any(|d| d.device_id == *id))
                                    .unwrap_or_else(|| list[cur_idx].device_id.clone());
                                commit_device_id(next_id);
                            }
                        }
                    }
                >
                    <span class="call-device-trigger-label">
                        {move || selected_label.get()}
                    </span>
                    <span class="call-device-chevron" aria-hidden="true">
                        {icon(Icon::Down)}
                    </span>
                </button>
                <Show when=move || is_open.get()>
                    <div
                        id=listbox_id
                        class="call-device-menu"
                        role="listbox"
                        aria-labelledby=label_id
                        data-testid=menu_testid
                    >
                        {move || {
                            devices.with(|list| {
                                list.iter()
                                    .enumerate()
                                    .map(|(idx, dev)| {
                                        let text = device_display_label(dev.kind, &dev.label, idx);
                                        let dom_id = option_dom_id(listbox_id, idx);
                                        let dev_id_attr = dev.device_id.clone();
                                        let dev_id = StoredValue::new(dev.device_id.clone());
                                        let is_selected = move || {
                                            selected_id.with(|cur| {
                                                dev_id.with_value(|id| cur.as_deref() == Some(id))
                                            })
                                        };
                                        let is_highlighted = move || {
                                            highlighted_id.with(|cur| {
                                                dev_id.with_value(|id| cur.as_deref() == Some(id))
                                            })
                                        };
                                        view! {
                                            <button
                                                id=dom_id
                                                type="button"
                                                tabindex="-1"
                                                class="call-device-option"
                                                class:selected=is_selected
                                                class:highlighted=is_highlighted
                                                role="option"
                                                aria-selected=move || is_selected().to_string()
                                                data-device-id=dev_id_attr
                                                disabled=move || disabled.get()
                                                on:pointerdown=move |ev: ev::PointerEvent| {
                                                    // Keep DOM focus on the combobox trigger (`P2.8`).
                                                    ev.prevent_default();
                                                }
                                                on:mouseenter=move |_| {
                                                    highlighted_id.set(Some(dev_id.get_value()));
                                                }
                                                on:click=move |_| {
                                                    commit_device_id(dev_id.get_value());
                                                }
                                            >
                                                <span class="call-device-option-label">{text}</span>
                                                <span class="call-device-check" aria-hidden="true">
                                                    {icon(Icon::Tick)}
                                                </span>
                                            </button>
                                        }
                                    })
                                    .collect_view()
                            })
                        }}
                    </div>
                </Show>
            </div>
        </div>
    }
}
