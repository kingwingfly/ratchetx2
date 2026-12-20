//! 1:1 Pure-PQC WebRTC Call UI façade: persistent remote audio sink, top-layer incoming call
//! popover, minimized call top bar with floating PiP, and full active call overlay composing
//! modular sub-panels (`compositor`, `geometry`, `gestures`, `controls`, `shortcuts`, `fullscreen`,
//! `media`, `incoming`, `devices`, `stats`, `chrome`).

mod chrome;
mod compositor;
mod controls;
mod devices;
mod fullscreen;
mod geometry;
mod gestures;
mod incoming;
mod media;
mod shortcuts;
mod stats;

use leptos::{ev, html, prelude::*};
use wasm_bindgen::JsCast;

use crate::{
    call::bridge::MediaDeviceKind,
    icon::{Icon, icon},
    state::{CallPhase, Phase, format_duration_secs},
    util::{Interval, Timeout, monotonic_now_ms},
};

use super::{
    common::{RafSlot, act_while, ignore_repeated_activation},
    composer::is_touch_device,
    engine, history, ui,
};

pub(super) use controls::{CallOpsState, call_disabled_reason};
pub(super) use incoming::{
    IncomingCallLayer, IncomingCallPopover, is_incoming_escape_held, release_incoming_escape_hold,
};
pub(super) use media::CallMediaSink;

#[cfg(test)]
pub(super) use chrome::{
    CALL_CHROME_AUTO_HIDE_MS, can_auto_hide_call_chrome, in_call_chat_unread_count,
};
#[cfg(test)]
pub(super) use compositor::{
    AvailableVideoSources, CallCompositorState, CallVideoSource, MAIN_VIDEO_ELEMENT_ID,
    PREVIEW_VIDEO_ELEMENT_IDS, PREVIEW_WINDOW_COUNT, StreamElementIds, default_main_source,
    default_preview_corner, local_share_pill_label, resolve_minimized_video_source,
    resolve_video_fit_contain, resolve_video_fit_contain_dims, should_mirror_source,
    sync_call_compositor_state,
};
#[cfg(test)]
pub(super) use controls::{
    ScreenShareUiState, browser_pip_label, call_phase_label, can_toggle_call_media,
    flip_camera_label, is_camera_busy, is_camera_control_disabled, is_device_picker_disabled,
    is_flip_camera_disabled, is_rekey_button_disabled, is_screen_share_disabled,
    should_show_flip_camera,
};
#[cfg(test)]
pub(super) use devices::{
    DevicePickerKeyAction, active_selected_device_id, classify_device_picker_key,
    compute_nearest_scroll_top, device_display_label, device_trigger_display_label,
    next_device_option_index, reconcile_highlighted_device_id, resolved_device_display_label,
    resolved_device_selection, should_dispatch_device_switch, should_show_speaker_picker,
    speaker_picker_devices,
};
#[cfg(test)]
pub(super) use fullscreen::{
    FullscreenInFlight, is_fullscreen_supported, should_settle_fullscreen_error_event,
};
#[cfg(test)]
pub(super) use geometry::{
    ClientPoint, DEFAULT_PIP_W_STEP, MINI_PIP_PAD_STEP_PX, MiniPipGeometry, PIP_DRAG_THRESHOLD_PX,
    PIP_GRID_STEPS, PIP_W_STEPS, PipBounds, PipDragAction, PipDragState, PipResizeAction,
    PipResizeCorner, PipResizeState, RESIZE_STEP_TOLERANCE_PX, StageRect, VideoAspectPreset,
    classify_video_aspect_preset, classify_video_portrait, compute_corner_resize,
    compute_mini_pip_inset_steps, effective_pip_width_bounds, is_portrait_stage_dimensions,
    is_portrait_video_dimensions, parse_css_px, pip_aspect_for_attrs, pip_aspect_for_orient,
    quantize_pip_step,
};
#[cfg(test)]
pub(super) use incoming::active_incoming_call_layer;
#[cfg(test)]
pub(super) use shortcuts::{
    CallShortcutAction, PreviewSwapKeyAction, classify_preview_swap_key,
    is_call_mute_button_testid, map_call_shortcut_key, next_escape_panel_state,
    should_ignore_call_shortcut, should_ignore_call_shortcut_event, should_transfer_call_focus,
};
#[cfg(test)]
pub(super) use stats::{candidate_pair_label, connection_quality_label};

use chrome::{
    CALL_CHROME_AUTO_HIDE_MS as CHROME_AUTO_HIDE_MS, CHROME_MOVE_THROTTLE_MS, CallTopBar,
    CallUiSlices, can_auto_hide_call_chrome as check_can_auto_hide_call_chrome,
    in_call_chat_unread_count as compute_chat_unread_count,
};
use compositor::{
    AvailableVideoSources as LiveVideoSources, CallCompositorState as CompositorState,
    CallVideoSource as VideoSource, PREVIEW_VIDEO_ELEMENT_IDS as PREVIEW_EL_IDS,
    PREVIEW_WINDOW_COUNT as PREVIEW_SLOTS, resolve_minimized_video_source as resolve_mini_source,
    resolve_video_fit_contain_dims as resolve_fit_contain_dims,
    should_mirror_source as check_mirror_source,
    sync_call_compositor_state as sync_compositor_state,
};
use controls::{
    CallDock, ScreenShareUiState as ShareUiState, call_phase_label as phase_label,
    dispatch_toggle_camera, dispatch_toggle_screen_share,
    is_camera_control_disabled as check_camera_disabled,
    is_screen_share_disabled as check_share_disabled, should_show_flip_camera as check_show_flip,
};
use devices::{
    CallDevicesPanel, devices_of_kind, should_show_speaker_picker as check_show_speaker,
};
use fullscreen::FullscreenController;
use geometry::{
    MiniPipGeometry as MiniGeometry, PIP_KEY_NUDGE_STEPS, PIP_KEY_RESIZE_STEPS,
    VideoAspectPreset as AspectPreset, classify_video_aspect_preset as classify_video_aspect,
    classify_video_portrait as classify_video_dims_portrait,
    is_portrait_stage_dimensions as stage_dims_are_portrait,
};
use gestures::{
    MiniPipLayoutSnapshot, PipDragBinding, PipResizeBinding, install_geometry_invalidation,
    install_mini_pip_layout_observer, measure_mini_pip_layout, render_resize_handles,
};
use media::attach_streams_coordinated;
use shortcuts::{
    CallShortcutAction as ShortcutAction, PreviewSwapKeyAction as SwapKeyAction,
    blur_clicked_button, classify_preview_swap_key as classify_swap_key,
    event_target_shortcut_info, map_call_shortcut_key as map_shortcut_key,
    next_escape_panel_state as next_escape_state,
    should_ignore_call_shortcut_event as ignore_shortcut_event,
    should_transfer_call_focus as check_transfer_call_focus,
};
use stats::CallStatsDrawer;

/// Polling interval (ms) for active `<video>` intrinsic pixel dimension changes (`videoWidth ×
/// videoHeight`), guaranteeing Safari and CVO mid-stream orientation changes always update layout
/// even when the browser omits the DOM `resize` event.
const VIDEO_DIM_POLL_MS: i32 = 250;

fn read_video_dims(video_ref: NodeRef<html::Video>) -> Option<(u32, u32)> {
    video_ref.try_get_untracked().flatten().and_then(|v| {
        let w = v.video_width();
        let h = v.video_height();
        (w > 0 && h > 0).then_some((w, h))
    })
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
    let ops = use_context::<CallOpsState>().unwrap_or_else(CallOpsState::new);
    let hangup_busy = RwSignal::new(false);
    let mini_bar_ref = NodeRef::<html::Div>::new();
    let mini_pip_ref = NodeRef::<html::Div>::new();
    let mini_video_ref = NodeRef::<html::Video>::new();
    let mini_video_dims = RwSignal::new(None::<(u32, u32)>);
    let mini_video_preset = Memo::new(move |_| {
        mini_video_dims
            .get()
            .and_then(|(w, h)| classify_video_aspect(w, h))
    });
    let mini_dim_poll = StoredValue::new_local(None::<Interval>);
    let mini_geometry = RwSignal::new(MiniGeometry::default());
    let mini_pad_steps = RwSignal::new((4u8, 5u8));
    let last_mini_layout = StoredValue::new(None::<MiniPipLayoutSnapshot>);
    let mini_pip = PipDragBinding::new_standalone(mini_pip_ref, mini_geometry, None);
    let mini_pip_resize = PipResizeBinding::new_standalone(mini_pip_ref, mini_geometry, None);

    let cancel_mini_gestures = move || {
        mini_pip.cancel_active_drag();
        mini_pip_resize.cancel_active_resize();
    };
    let refresh_mini_bounds = move || {
        let next = measure_mini_pip_layout();
        let prev = last_mini_layout.get_value();
        if prev == Some(next) {
            return;
        }
        last_mini_layout.set_value(Some(next));
        if prev.is_some() {
            cancel_mini_gestures();
        }
        let next_steps = (next.pad_t_step, next.pad_b_step);
        if mini_pad_steps.get_untracked() != next_steps {
            mini_pad_steps.set(next_steps);
        }
    };
    install_mini_pip_layout_observer(mini_bar_ref, refresh_mini_bounds);
    let blur_listener = window_event_listener(ev::blur, move |_| cancel_mini_gestures());
    let vis_listener = window_event_listener(ev::visibilitychange, move |_| {
        if document().hidden() {
            cancel_mini_gestures();
        }
    });
    on_cleanup(move || {
        let _ = mini_dim_poll.try_set_value(None);
        cancel_mini_gestures();
        blur_listener.remove();
        vis_listener.remove();
    });

    let peer_label = Memo::new(move |_| {
        ui.call
            .with(|c| c.as_ref().map(|c| c.peer_label.clone()).unwrap_or_default())
    });
    let phase = Memo::new(move |_| {
        ui.call
            .with(|c| c.as_ref().map(|c| c.phase).unwrap_or(CallPhase::Ended))
    });
    let elapsed_secs =
        Memo::new(move |_| ui.call.with(|c| c.as_ref().map_or(0, |c| c.elapsed_secs)));
    let sas_text = Memo::new(move |_| {
        ui.call.with(|c| {
            c.as_ref()
                .and_then(|c| c.sas_digits.clone())
                .unwrap_or_else(|| "Pure-PQC E2EE".to_string())
        })
    });
    let audio_muted =
        Memo::new(move |_| ui.call.with(|c| c.as_ref().is_some_and(|c| c.audio_muted)));
    let share_state = Memo::new(move |_| {
        ui.call.with(|c| {
            c.as_ref().map_or(ShareUiState::Inactive, |c| {
                ShareUiState::from_flags(
                    c.screen_sharing,
                    c.screen_share_starting,
                    c.screen_audio_sharing,
                )
            })
        })
    });
    let mini_video_source = Memo::new(move |_| {
        ui.call.with(|c| {
            c.as_ref().and_then(|c| {
                resolve_mini_source(
                    c.has_remote_video,
                    c.remote_video_enabled,
                    c.has_remote_screen,
                    c.remote_screen_sharing,
                )
            })
        })
    });
    let show_mini_video = Memo::new(move |_| mini_video_source.get().is_some());

    let sync_mini_video_orient = move || {
        if let Some(dims) = read_video_dims(mini_video_ref)
            && mini_video_dims.try_get_untracked() != Some(Some(dims))
        {
            let _ = mini_video_dims.try_set(Some(dims));
        }
    };

    Effect::new(move || {
        let _open = ui.open.get();
        let _sharing = share_state.get();
        let _source = mini_video_source.get();
        if !show_mini_video.get() {
            let _ = mini_dim_poll.try_set_value(None);
            cancel_mini_gestures();
            if mini_video_dims.try_get_untracked() != Some(None) {
                let _ = mini_video_dims.try_set(None);
            }
        } else {
            refresh_mini_bounds();
            sync_mini_video_orient();
            if mini_dim_poll.try_with_value(Option::is_some) != Some(true) {
                let _ = mini_dim_poll
                    .try_set_value(Some(Interval::new(VIDEO_DIM_POLL_MS, move || {
                        sync_mini_video_orient()
                    })));
            }
        }
    });

    view! {
        <div
            class="call-mini-bar"
            node_ref=mini_bar_ref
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
                <strong class="call-mini-peer">{move || peer_label.get()}</strong>
                <span class="call-mini-timer" data-testid="call-mini-timer">
                    {move || {
                        let p = phase.get();
                        if p == CallPhase::Connected {
                            format_duration_secs(elapsed_secs.get())
                        } else {
                            phase_label(p, 0)
                        }
                    }}
                </span>
                <span
                    class="sec-badge pq call-mini-sas"
                    title="Pure-PQC end-to-end encrypted call"
                >
                    {icon(Icon::ShieldCheck)}
                    <span>{move || sas_text.get()}</span>
                </span>
            </button>
            <Show when=move || share_state.get().is_active_or_starting()>
                <div class="call-mini-share-wrap">
                    <span class="call-pill sharing call-mini-share-pill">
                        {move || share_state.get().pill_label().unwrap_or("Sharing screen")}
                    </span>
                    <button
                        type="button"
                        class="btn small danger call-mini-stop-share"
                        data-testid="call-mini-stop-share-btn"
                        aria-label="Stop screen sharing"
                        title="Stop screen sharing"
                        on:click=move |_| {
                            dispatch_toggle_screen_share(ops, true);
                        }
                    >
                        {icon(Icon::ScreenShareOff)}
                        <span>"Stop"</span>
                    </button>
                </div>
            </Show>
            <div class="call-mini-actions">
                <button
                    type="button"
                    class="btn icon small call-mini-ctrl"
                    class:off=move || audio_muted.get()
                    data-testid="call-mini-mute-btn"
                    aria-pressed=move || audio_muted.get().to_string()
                    aria-label=move || {
                        if audio_muted.get() {
                            "Unmute microphone"
                        } else {
                            "Mute microphone"
                        }
                    }
                    title=move || {
                        if audio_muted.get() {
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
                    {move || icon(if audio_muted.get() { Icon::MicOff } else { Icon::Mic })}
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
            class="call-mini-pip call-pip-draggable"
            class:dragging=move || mini_pip.dragging.get()
            class:resizing=move || mini_pip_resize.resizing.get()
            node_ref=mini_pip.tile_ref
            data-pip-x=move || mini_geometry.with(|g| g.x.to_string())
            data-pip-y=move || mini_geometry.with(|g| g.y.to_string())
            data-pip-w=move || mini_geometry.with(|g| g.w_step.to_string())
            data-pip-pad-t=move || mini_pad_steps.get().0.to_string()
            data-pip-pad-b=move || mini_pad_steps.get().1.to_string()
            data-pip-orient=move || {
                if mini_video_preset
                    .get()
                    .is_some_and(AspectPreset::is_portrait)
                {
                    "portrait"
                } else {
                    "landscape"
                }
            }
            data-pip-aspect=move || {
                mini_video_preset
                    .get()
                    .map(AspectPreset::as_attr)
                    .unwrap_or("16-9")
            }
            hidden=move || !show_mini_video.get()
            data-testid="call-mini-pip"
            title="Click to expand · Drag to move · Drag corners to resize"
            on:pointerdown=move |ev: ev::PointerEvent| {
                if ev.is_primary() && ev.button() == 0 {
                    mini_pip_resize.recover_stale_resize();
                    mini_pip_resize.clear_suppressed_click();
                }
                mini_pip.handle_pointerdown(ev, None);
            }
            on:pointermove=move |ev: ev::PointerEvent| mini_pip.handle_pointermove(ev)
            on:pointerup=move |ev: ev::PointerEvent| mini_pip.handle_pointerup(ev)
            on:pointercancel=move |ev: ev::PointerEvent| mini_pip.handle_pointercancel(ev)
            on:lostpointercapture=move |ev: ev::PointerEvent| mini_pip.handle_pointercancel(ev)
            on:click=move |_| {
                let drag_suppressed = mini_pip.consume_suppressed_click();
                let resize_suppressed = mini_pip_resize.consume_suppressed_click();
                if !drag_suppressed && !resize_suppressed {
                    engine().set_call_minimized(false);
                }
            }
        >
            <video
                id="call-mini-video"
                node_ref=mini_video_ref
                class="call-mini-video"
                class:screen-share=move || mini_video_source.get() == Some(VideoSource::RemoteScreen)
                autoplay
                playsinline
                webkit-playsinline=""
                muted
                on:loadedmetadata=move |_| sync_mini_video_orient()
                on:loadeddata=move |_| sync_mini_video_orient()
                on:canplay=move |_| sync_mini_video_orient()
                on:resize=move |_| sync_mini_video_orient()
                on:playing=move |_| sync_mini_video_orient()
                on:emptied=move |_| {
                    if mini_video_dims.try_get_untracked() != Some(None) {
                        let _ = mini_video_dims.try_set(None);
                    }
                }
            ></video>
            {render_resize_handles(mini_pip_resize, None, None)}
            <div class="call-pip-controls">
                <button
                    type="button"
                    class="call-pip-btn call-mini-pip-expand"
                    aria-label="Expand video call (Arrow keys move preview, Shift+Arrows resize)"
                    title="Expand call · Arrow keys move · Shift+Arrows resize"
                    on:pointerdown=move |ev: ev::PointerEvent| ev.stop_propagation()
                    on:keydown=move |ev: ev::KeyboardEvent| {
                        if ev.ctrl_key() || ev.meta_key() || ev.alt_key() {
                            return;
                        }
                        if ev.shift_key() {
                            match ev.key().as_str() {
                                "ArrowRight" | "ArrowUp" => {
                                    ev.prevent_default();
                                    ev.stop_propagation();
                                    mini_geometry.update(|g| *g = g.step_width(PIP_KEY_RESIZE_STEPS));
                                }
                                "ArrowLeft" | "ArrowDown" => {
                                    ev.prevent_default();
                                    ev.stop_propagation();
                                    mini_geometry
                                        .update(|g| *g = g.step_width(-PIP_KEY_RESIZE_STEPS));
                                }
                                _ => {}
                            }
                        } else {
                            match ev.key().as_str() {
                                "ArrowLeft" => {
                                    ev.prevent_default();
                                    ev.stop_propagation();
                                    mini_geometry.update(|g| *g = g.nudge(-PIP_KEY_NUDGE_STEPS, 0));
                                }
                                "ArrowRight" => {
                                    ev.prevent_default();
                                    ev.stop_propagation();
                                    mini_geometry.update(|g| *g = g.nudge(PIP_KEY_NUDGE_STEPS, 0));
                                }
                                "ArrowUp" => {
                                    ev.prevent_default();
                                    ev.stop_propagation();
                                    mini_geometry.update(|g| *g = g.nudge(0, -PIP_KEY_NUDGE_STEPS));
                                }
                                "ArrowDown" => {
                                    ev.prevent_default();
                                    ev.stop_propagation();
                                    mini_geometry.update(|g| *g = g.nudge(0, PIP_KEY_NUDGE_STEPS));
                                }
                                _ => {}
                            }
                        }
                    }
                    on:click=move |ev: ev::MouseEvent| {
                        ev.stop_propagation();
                        engine().set_call_minimized(false);
                    }
                >
                    {icon(Icon::Maximize)}
                </button>
            </div>
        </div>
    }
}

/// Ordered fallback focus targets when hiding or restoring a preview slot via keyboard (`Round 8a #9`).
const HIDE_FOCUS_TARGETS: [&[&str]; PREVIEW_SLOTS] = [
    &["call-preview-show-btn-0", "call-reset-layout-btn"],
    &["call-preview-show-btn-1", "call-reset-layout-btn"],
    &["call-preview-show-btn-2", "call-reset-layout-btn"],
];
const RESTORE_FOCUS_TARGETS: [&[&str]; PREVIEW_SLOTS] = [
    &["call-preview-swap-hit-0", "call-reset-layout-btn"],
    &["call-preview-swap-hit-1", "call-reset-layout-btn"],
    &["call-preview-swap-hit-2", "call-reset-layout-btn"],
];
const VACATED_PREVIEW_FOCUS_TARGETS: &[&str] = &[
    "call-reset-layout-btn",
    "call-preview-swap-hit-0",
    "call-preview-swap-hit-1",
    "call-preview-swap-hit-2",
];
const RESET_LAYOUT_FOCUS_TARGETS: &[&str] = &[
    "call-preview-swap-hit-0",
    "call-preview-swap-hit-1",
    "call-preview-swap-hit-2",
];

/// Unified persistent floating preview window tile used identically for all 3 preview slots.
/// Position (`x`, `y`), width (`w_step`), `hidden`, and `z_rank` belong to the window slot itself
/// while media content swaps cleanly with the main stage.
#[component]
fn PreviewWindowTile<F, G>(
    window_slot: usize,
    slices: CallUiSlices,
    compositor: RwSignal<CompositorState>,
    avail: Memo<LiveVideoSources>,
    drag: PipDragBinding,
    resize: PipResizeBinding,
    stage_ref: NodeRef<html::Div>,
    on_activity: F,
    on_transfer_focus: G,
) -> impl IntoView
where
    F: Fn() + Copy + 'static,
    G: Fn(Option<web_sys::Element>, &'static [&'static str]) + Copy + 'static,
{
    let slot = window_slot;
    let slot_source = Memo::new(move |_| compositor.with(|c| c.previews[slot].source));
    let slot_visible = Memo::new(move |_| compositor.with(|c| c.previews[slot].is_visible()));
    let source_label = Memo::new(move |_| {
        let peer = slices.peer_label.get();
        let share_audio = slices.screen_audio_sharing.get();
        slot_source
            .get()
            .map(|src| src.display_label(&peer, share_audio))
            .unwrap_or_default()
    });

    let swap_hit_ref = NodeRef::<html::Div>::new();
    let video_ref = NodeRef::<html::Video>::new();
    let preview_video_dims = RwSignal::new(None::<(u32, u32)>);
    let preview_video_preset = Memo::new(move |_| {
        preview_video_dims
            .get()
            .and_then(|(w, h)| classify_video_aspect(w, h))
    });
    let preview_dim_poll = StoredValue::new_local(None::<Interval>);
    let sync_preview_orient = move || {
        if let Some(dims) = read_video_dims(video_ref)
            && preview_video_dims.try_get_untracked() != Some(Some(dims))
        {
            let _ = preview_video_dims.try_set(Some(dims));
        }
    };
    on_cleanup(move || {
        let _ = preview_dim_poll.try_set_value(None);
    });
    Effect::new(move |prev_src: Option<Option<VideoSource>>| {
        let cur_src = slot_source.get();
        let visible = slot_visible.get();
        if cur_src.is_none() || !visible {
            let _ = preview_dim_poll.try_set_value(None);
            if preview_video_dims.try_get_untracked() != Some(None) {
                let _ = preview_video_dims.try_set(None);
            }
        } else {
            if prev_src.is_some_and(|prev| prev != cur_src)
                && preview_video_dims.try_get_untracked() != Some(None)
            {
                let _ = preview_video_dims.try_set(None);
            }
            sync_preview_orient();
            if preview_dim_poll.try_with_value(Option::is_some) != Some(true) {
                let _ = preview_dim_poll
                    .try_set_value(Some(Interval::new(VIDEO_DIM_POLL_MS, move || {
                        sync_preview_orient()
                    })));
            }
        }
        cur_src
    });
    let do_swap = move |keyboard: bool| {
        let prev_focus = keyboard.then(|| document().active_element()).flatten();
        let cur_avail = avail.get_untracked();
        compositor.update(|state| {
            state.swap_with_main(slot);
            state.reconcile(cur_avail);
        });
        if keyboard && compositor.with_untracked(|c| !c.previews[slot].is_visible()) {
            on_transfer_focus(prev_focus, VACATED_PREVIEW_FOCUS_TARGETS);
        }
        on_activity();
    };

    view! {
        <div
            class="call-stage-pip call-preview-window call-pip-draggable"
            class:is-screen=move || slot_source.get().is_some_and(VideoSource::is_screen)
            class:speaking=move || match slot_source.get() {
                Some(VideoSource::LocalCamera) => slices.local_speaking.get(),
                Some(VideoSource::RemoteCamera) => slices.remote_speaking.get(),
                _ => false,
            }
            class:dragging=move || drag.dragging.get()
            class:resizing=move || resize.resizing.get()
            node_ref=drag.tile_ref
            role="group"
            aria-label=move || {
                let label = source_label.get();
                if label.is_empty() {
                    "Preview video".to_string()
                } else {
                    format!("{label} preview")
                }
            }
            data-testid=format!("call-preview-{slot}")
            data-preview-slot=slot.to_string()
            data-video-source=move || {
                slot_source.get().map(VideoSource::as_attr).unwrap_or("")
            }
            data-pip-x=move || compositor.with(|c| c.previews[slot].x.to_string())
            data-pip-y=move || compositor.with(|c| c.previews[slot].y.to_string())
            data-pip-w=move || compositor.with(|c| c.previews[slot].w_step.to_string())
            data-pip-z=move || compositor.with(|c| c.previews[slot].z_rank.to_string())
            data-pip-orient=move || {
                if preview_video_preset
                    .get()
                    .is_some_and(AspectPreset::is_portrait)
                {
                    "portrait"
                } else {
                    "landscape"
                }
            }
            data-pip-aspect=move || {
                preview_video_preset
                    .get()
                    .map(AspectPreset::as_attr)
                    .unwrap_or("16-9")
            }
            hidden=move || !slot_visible.get()
            on:pointerdown=move |ev: ev::PointerEvent| {
                if ev.is_primary() && ev.button() == 0 {
                    resize.recover_stale_resize();
                    resize.clear_suppressed_click();
                }
                drag.handle_pointerdown(ev, Some(stage_ref));
            }
            on:pointermove=move |ev: ev::PointerEvent| {
                drag.handle_pointermove(ev);
            }
            on:pointerup=move |ev: ev::PointerEvent| {
                drag.handle_pointerup(ev);
            }
            on:pointercancel=move |ev: ev::PointerEvent| {
                drag.handle_pointercancel(ev);
            }
            on:lostpointercapture=move |ev: ev::PointerEvent| {
                drag.handle_pointercancel(ev);
            }
            on:click=move |ev: ev::MouseEvent| {
                ev.stop_propagation();
                if ev.detail() > 0
                    && let Some(hit) = swap_hit_ref.try_get_untracked().flatten()
                {
                    let _ = hit.blur();
                }
                let drag_suppressed = drag.consume_suppressed_click();
                let resize_suppressed = resize.consume_suppressed_click();
                if !drag_suppressed && !resize_suppressed {
                    do_swap(ev.detail() == 0);
                }
            }
        >
            <video
                id=PREVIEW_EL_IDS[slot]
                node_ref=video_ref
                data-testid=PREVIEW_EL_IDS[slot]
                class="call-pip-video"
                class:mirrored=move || {
                    check_mirror_source(slot_source.get(), slices.local_video_mirrored.get())
                }
                class:screen-share=move || slot_source.get().is_some_and(VideoSource::is_screen)
                autoplay
                playsinline
                webkit-playsinline=""
                disablepictureinpicture=""
                muted
                on:loadedmetadata=move |_| sync_preview_orient()
                on:loadeddata=move |_| sync_preview_orient()
                on:canplay=move |_| sync_preview_orient()
                on:resize=move |_| sync_preview_orient()
                on:playing=move |_| sync_preview_orient()
                on:emptied=move |_| {
                    if preview_video_dims.try_get_untracked() != Some(None) {
                        let _ = preview_video_dims.try_set(None);
                    }
                }
            ></video>
            <div
                class="call-pip-swap-hit"
                node_ref=swap_hit_ref
                data-testid=format!("call-preview-swap-hit-{slot}")
                role="button"
                tabindex="0"
                aria-label=move || {
                    let label = source_label.get();
                    if label.is_empty() {
                        "Swap preview with main view".to_string()
                    } else {
                        format!("Swap {label} with main view")
                    }
                }
                aria-describedby="call-pip-kbd-hint"
                aria-keyshortcuts="Enter Space"
                title="Click to swap to main stage · Drag to move · Drag corners to resize"
                on:keydown=move |ev: ev::KeyboardEvent| {
                    if ev.is_composing()
                        || ev.default_prevented()
                        || ev.ctrl_key()
                        || ev.meta_key()
                        || ev.alt_key()
                    {
                        return;
                    }
                    let Some(action) = classify_swap_key(
                        ev.key().as_str(),
                        ev.shift_key(),
                        ev.repeat(),
                        PIP_KEY_NUDGE_STEPS,
                        PIP_KEY_RESIZE_STEPS,
                    ) else {
                        return;
                    };
                    ev.prevent_default();
                    ev.stop_propagation();
                    match action {
                        SwapKeyAction::Swap => do_swap(true),
                        SwapKeyAction::ConsumeOnly => {}
                        SwapKeyAction::ResizeWidth(delta) => {
                            compositor.update(|c| c.step_preview_width(slot, delta));
                            on_activity();
                        }
                        SwapKeyAction::Nudge(dx, dy) => {
                            compositor.update(|c| c.nudge_preview(slot, dx, dy));
                            on_activity();
                        }
                    }
                }
            ></div>
            {render_resize_handles(resize, Some(stage_ref), Some(slot))}
            <div class="call-pip-controls">
                <button
                    type="button"
                    class="call-pip-btn call-pip-hide-btn"
                    data-testid=format!("call-preview-hide-btn-{slot}")
                    aria-label="Hide preview"
                    title="Hide preview"
                    on:pointerdown=move |ev: ev::PointerEvent| ev.stop_propagation()
                    on:keydown=ignore_repeated_activation
                    on:click=move |ev: ev::MouseEvent| {
                        ev.stop_propagation();
                        let keyboard = ev.detail() == 0;
                        let prev_focus = keyboard.then(|| document().active_element()).flatten();
                        blur_clicked_button(&ev);
                        compositor.update(|c| c.set_preview_hidden(slot, true));
                        if keyboard {
                            on_transfer_focus(prev_focus, HIDE_FOCUS_TARGETS[slot]);
                        }
                        on_activity();
                    }
                >
                    {icon(Icon::EyeOff)}
                </button>
            </div>
            <div class="call-local-pip-tag">
                <Show when=move || match slot_source.get() {
                    Some(src) if src.is_local() => slices.audio_muted.get(),
                    Some(_) => slices.remote_audio_muted.get(),
                    None => false,
                }>
                    {icon(Icon::MicOff)}
                </Show>
                <span>{move || source_label.get()}</span>
            </div>
        </div>
    }
}

/// Full-viewport active call overlay (`z-index: 80`), visible whenever a call is active and not
/// minimized.
///
/// Owns per-call compositor state and in-flight operation locks (`CallOpsState`) so custom preview
/// positions, sizes, hidden flags, swapped main stage, and active media-operation guards survive
/// minimize -> expand cycles within the same call, resetting only when `ui.call` transitions to a
/// different `call_id` or `None` (`P1.2`, `P2.7`).
#[component]
pub(super) fn ActiveCallOverlay() -> impl IntoView {
    let ui = ui();
    let compositor = RwSignal::new(CompositorState::default());
    let compositor_call_id = StoredValue::new(None::<String>);
    let ops = use_context::<CallOpsState>().unwrap_or_else(CallOpsState::new);
    let ops_call_id = StoredValue::new(None::<String>);

    let call_media_key = Memo::new(move |_| {
        if ui.phase.get() != Phase::Unlocked {
            return None;
        }
        ui.call.with(|c| {
            c.as_ref().map(|c| {
                (
                    c.call_id_hex.clone(),
                    LiveVideoSources::from_call_flags(
                        c.has_remote_video,
                        c.remote_video_enabled,
                        c.has_remote_screen,
                        c.remote_screen_sharing,
                        c.video_enabled,
                        c.screen_sharing,
                    ),
                )
            })
        })
    });

    // Reset compositor & call-scoped op locks ONLY when `ui.call` transitions to a different
    // `call_id` or `None`, reconciling live streams continuously including while minimized.
    Effect::new(move || {
        let current = call_media_key.get();
        let cur_id = current.as_ref().map(|(id, _)| id.as_str());
        let cur_avail = current
            .as_ref()
            .map_or_else(LiveVideoSources::default, |(_, avail)| *avail);

        let ops_changed = ops_call_id
            .try_update_value(|tracked| {
                if tracked.as_deref() != cur_id {
                    *tracked = cur_id.map(str::to_owned);
                    true
                } else {
                    false
                }
            })
            .unwrap_or(false);
        if ops_changed {
            ops.reset_all();
        }

        let mut next_state = compositor.get_untracked();
        let changed = compositor_call_id
            .try_update_value(|tracked| {
                sync_compositor_state(&mut next_state, tracked, cur_id, cur_avail)
            })
            .unwrap_or(false);
        if changed {
            compositor.set(next_state);
        }
    });

    let is_expanded = move || {
        ui.phase.get() == Phase::Unlocked
            && ui
                .call
                .with(|call| call.as_ref().is_some_and(|c| !c.minimized))
    };

    view! {
        <Show when=is_expanded>
            <ActiveCallOverlayBody
                compositor=compositor
                compositor_call_id=compositor_call_id
                ops=ops
                call_media_key=call_media_key
            />
        </Show>
    }
}

#[component]
fn ActiveCallOverlayBody(
    compositor: RwSignal<CompositorState>,
    compositor_call_id: StoredValue<Option<String>>,
    ops: CallOpsState,
    call_media_key: Memo<Option<(String, LiveVideoSources)>>,
) -> impl IntoView {
    let ui = ui();
    let slices = CallUiSlices::new(ui);
    let overlay_ref = NodeRef::<html::Section>::new();
    let stage_ref = NodeRef::<html::Div>::new();
    let main_video_ref = NodeRef::<html::Video>::new();
    let stats_trigger_ref = NodeRef::<html::Button>::new();
    let devices_trigger_ref = NodeRef::<html::Button>::new();

    let stats_open = RwSignal::new(false);
    let devices_open = RwSignal::new(false);
    let open_picker = RwSignal::new(None::<MediaDeviceKind>);
    let video_fit_override = RwSignal::new(None::<bool>);
    let main_video_dims = RwSignal::new(None::<(u32, u32)>);
    let main_video_preset = Memo::new(move |_| {
        main_video_dims
            .get()
            .and_then(|(w, h)| classify_video_aspect(w, h))
    });
    let main_dim_poll = StoredValue::new_local(None::<Interval>);
    let (initial_stage_dims, initial_stage_portrait) = {
        let win = window();
        let w = win
            .inner_width()
            .ok()
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        let h = win
            .inner_height()
            .ok()
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        let dims = (w.is_finite() && h.is_finite() && w > 0.0 && h > 0.0).then_some((w, h));
        (dims, stage_dims_are_portrait(w, h).unwrap_or(false))
    };
    let stage_dims = RwSignal::new(initial_stage_dims);
    let stage_portrait = RwSignal::new(initial_stage_portrait);
    let chrome_hidden = RwSignal::new(false);
    let active_drags = RwSignal::new(0u8);
    let is_dragging = move || active_drags.get() > 0;

    let sync_stage_orient = move || {
        let measured = stage_ref
            .try_get_untracked()
            .flatten()
            .and_then(|el| {
                let rect = el.get_bounding_client_rect();
                let w = rect.width();
                let h = rect.height();
                (w.is_finite() && h.is_finite() && w > 0.0 && h > 0.0).then_some((w, h))
            })
            .or_else(|| {
                let win = window();
                let w = win
                    .inner_width()
                    .ok()
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0);
                let h = win
                    .inner_height()
                    .ok()
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0);
                (w.is_finite() && h.is_finite() && w > 0.0 && h > 0.0).then_some((w, h))
            });
        if stage_dims.try_get_untracked() != Some(measured) {
            let _ = stage_dims.try_set(measured);
        }
        let portrait = measured
            .and_then(|(w, h)| stage_dims_are_portrait(w, h))
            .unwrap_or(false);
        if stage_portrait.try_get_untracked() != Some(portrait) {
            let _ = stage_portrait.try_set(portrait);
        }
    };
    let sync_main_video_orient = move || {
        let Some(dims) = read_video_dims(main_video_ref) else {
            return;
        };
        let prev = main_video_dims.try_get_untracked().flatten();
        if prev != Some(dims) {
            let prev_portrait = prev.and_then(|(w, h)| classify_video_dims_portrait(w, h));
            let next_portrait = classify_video_dims_portrait(dims.0, dims.1);
            if prev_portrait.is_some()
                && next_portrait.is_some()
                && prev_portrait != next_portrait
                && video_fit_override.try_get_untracked() != Some(None)
            {
                let _ = video_fit_override.try_set(None);
            }
            let _ = main_video_dims.try_set(Some(dims));
        }
    };
    Effect::new(move || {
        if stage_ref.get().is_some() {
            sync_stage_orient();
        }
    });

    // Move focus into the expanded overlay on mount (while `.app` is inert, `P1.5`) and restore
    // focus to the previously focused background element on unmount (minimize/hangup).
    let prev_focus = StoredValue::new_local(
        document()
            .active_element()
            .and_then(|el| el.dyn_into::<web_sys::HtmlElement>().ok()),
    );
    let mount_focus_raf = RafSlot::new();
    Effect::new(move || {
        if overlay_ref.get().is_some() {
            mount_focus_raf.schedule(move || {
                let focus_inside = overlay_ref
                    .try_get_untracked()
                    .flatten()
                    .zip(document().active_element())
                    .is_some_and(|(ov, active)| ov.contains(Some(&active)));
                if !focus_inside && let Some(ov) = overlay_ref.try_get_untracked().flatten() {
                    let _ = ov.focus();
                }
            });
        }
    });

    // Synchronize the call-scoped compositor immediately on mount before rendering the stage DOM.
    let initial_media = call_media_key.get_untracked();
    let initial_id = initial_media.as_ref().map(|(id, _)| id.as_str());
    let initial_avail = initial_media
        .as_ref()
        .map_or_else(LiveVideoSources::default, |(_, avail)| *avail);
    compositor.update_untracked(|state| {
        compositor_call_id.update_value(|tracked| {
            let _ = sync_compositor_state(state, tracked, initial_id, initial_avail);
        });
    });

    let preview_tile_refs = [
        NodeRef::<html::Div>::new(),
        NodeRef::<html::Div>::new(),
        NodeRef::<html::Div>::new(),
    ];
    let preview_drags = [
        PipDragBinding::for_slot(preview_tile_refs[0], compositor, 0, Some(active_drags)),
        PipDragBinding::for_slot(preview_tile_refs[1], compositor, 1, Some(active_drags)),
        PipDragBinding::for_slot(preview_tile_refs[2], compositor, 2, Some(active_drags)),
    ];
    let preview_resizes = [
        PipResizeBinding::for_slot(preview_tile_refs[0], compositor, 0, Some(active_drags)),
        PipResizeBinding::for_slot(preview_tile_refs[1], compositor, 1, Some(active_drags)),
        PipResizeBinding::for_slot(preview_tile_refs[2], compositor, 2, Some(active_drags)),
    ];

    let cancel_all_gestures = move || {
        for drag in preview_drags {
            drag.cancel_active_drag();
        }
        for resize in preview_resizes {
            resize.cancel_active_resize();
        }
    };

    install_geometry_invalidation(Some(stage_ref), move || {
        cancel_all_gestures();
        sync_stage_orient();
    });
    let fullscreen = FullscreenController::install(overlay_ref);

    let alive = StoredValue::new(true);
    let attach_gen = StoredValue::new(0u64);
    let attach_raf = RafSlot::new();
    let layout_focus_raf = RafSlot::new();
    let chrome_timer = StoredValue::new_local(None::<Timeout>);
    let last_chrome_reset_ms = StoredValue::new(0u64);
    let chrome_revealed_on_pointerdown = StoredValue::new(false);
    let touch_device = StoredValue::new(is_touch_device());

    let schedule_layout_focus =
        move |prev_el: Option<web_sys::Element>, targets: &'static [&'static str]| {
            layout_focus_raf.schedule(move || {
                let doc = document();
                let active = doc.active_element();
                let body = doc.body();
                let active_is_none_or_body = match (&active, &body) {
                    (None, _) => true,
                    (Some(act), Some(b)) => {
                        <web_sys::HtmlElement as AsRef<web_sys::Element>>::as_ref(b) == act
                    }
                    (Some(_), None) => false,
                };
                let active_is_disconnected = active.as_ref().is_some_and(|act| !act.is_connected());
                let active_is_previous_trigger = prev_el
                    .as_ref()
                    .is_some_and(|prev| active.as_ref().is_some_and(|act| act == prev));
                let active_inside_hidden = active
                    .as_ref()
                    .is_some_and(|act| act.closest("[hidden]").ok().flatten().is_some());
                if !check_transfer_call_focus(
                    active_is_none_or_body,
                    active_is_disconnected,
                    active_is_previous_trigger,
                    active_inside_hidden,
                ) {
                    return;
                }
                let Some(overlay) = overlay_ref.try_get_untracked().flatten() else {
                    return;
                };
                for testid in targets {
                    let selector = format!("[data-testid=\"{testid}\"]");
                    if let Ok(Some(el)) = overlay.query_selector(&selector)
                        && el.closest("[hidden]").ok().flatten().is_none()
                        && let Ok(html_el) = el.dyn_into::<web_sys::HtmlElement>()
                    {
                        let _ = html_el.focus();
                        return;
                    }
                }
                let _ = overlay.focus();
            });
        };

    let avail_memo = Memo::new(move |_| {
        call_media_key.with(|k| {
            k.as_ref()
                .map_or_else(LiveVideoSources::default, |(_, avail)| *avail)
        })
    });
    // Cached default layout per availability state so `is_customized_against` avoids rebuilding
    // a default compositor on every signal read (`P3`).
    let default_layout_memo = Memo::new(move |_| CompositorState::default_for(avail_memo.get()));

    // Reset overlay-local ephemeral UI state when a different call takes over while expanded.
    Effect::new(move |prev_id: Option<Option<String>>| {
        let cur_id = slices.call_id.get();
        if prev_id.as_ref().is_some_and(|prev| *prev != cur_id) {
            stats_open.set(false);
            devices_open.set(false);
            open_picker.set(None);
            video_fit_override.set(None);
            main_video_dims.set(None);
            chrome_hidden.set(false);
            layout_focus_raf.cancel();
            cancel_all_gestures();
        }
        cur_id
    });

    let minimize_call = move |_| {
        fullscreen.exit_if_owned();
        engine().set_call_minimized(true);
    };

    let open_call_chat = move |_| {
        fullscreen.exit_if_owned();
        let peer = slices.peer.get_untracked();
        engine().set_call_minimized(true);
        if let Some(peer) = peer
            && ui.open.get_untracked() != Some(peer)
        {
            history::navigate(Some(peer));
        }
    };

    let main_source = Memo::new(move |_| compositor.with(|c| c.main));
    let show_main_video = Memo::new(move |_| main_source.get().is_some());
    Effect::new(move |prev_src: Option<Option<VideoSource>>| {
        let cur_src = main_source.get();
        if cur_src.is_none() {
            let _ = main_dim_poll.try_set_value(None);
            if main_video_dims.try_get_untracked() != Some(None) {
                let _ = main_video_dims.try_set(None);
            }
        } else {
            if prev_src.is_some_and(|prev| prev != cur_src)
                && main_video_dims.try_get_untracked() != Some(None)
            {
                let _ = main_video_dims.try_set(None);
            }
            sync_main_video_orient();
            if main_dim_poll.try_with_value(Option::is_some) != Some(true) {
                let _ = main_dim_poll
                    .try_set_value(Some(Interval::new(VIDEO_DIM_POLL_MS, move || {
                        sync_main_video_orient()
                    })));
            }
        }
        cur_src
    });
    let main_fit_contain = Memo::new(move |_| {
        resolve_fit_contain_dims(
            main_source.get(),
            video_fit_override.get(),
            main_video_dims.get(),
            stage_dims.get(),
            stage_portrait.get(),
        )
    });
    let has_any_local_video =
        Memo::new(move |_| slices.video_enabled.get() || slices.screen_sharing.get());
    let has_hidden_previews = Memo::new(move |_| {
        compositor.with(|c| c.previews.iter().any(|p| p.source.is_some() && p.hidden))
    });
    let preview_visibility = Memo::new(move |_| {
        compositor.with(|c| {
            [
                c.previews[0].is_visible(),
                c.previews[1].is_visible(),
                c.previews[2].is_visible(),
            ]
        })
    });
    let is_customized = Memo::new(move |_| {
        default_layout_memo.with(|def| compositor.with(|c| c.is_customized_against(def)))
    });

    // Memoized on `(call_id, StreamElementIds)` so dragging, resizing, or z-reordering preview
    // windows never churns DOM `<video>` stream attachments (`P2.6`).
    let stream_attach_key = Memo::new(move |_| {
        let call_id = slices.call_id.get()?;
        let ids = compositor.with(CompositorState::stream_element_ids);
        Some((call_id, ids))
    });

    Effect::new(move || {
        let Some((call_id, ids)) = stream_attach_key.get() else {
            attach_raf.cancel();
            return;
        };
        attach_streams_coordinated(ui, attach_gen, attach_raf, call_id, false, ids);
    });

    // Cancel any active preview drag/resize only when its visibility actually transitions false.
    Effect::new(move || {
        let visible = preview_visibility.get();
        for (slot, is_visible) in visible.into_iter().enumerate() {
            if !is_visible {
                preview_drags[slot].cancel_active_drag();
                preview_resizes[slot].cancel_active_resize();
            }
        }
    });

    // Auto-hide call chrome after 4 seconds of inactivity during live video calls.
    let auto_hide_eligible = Memo::new(move |_| {
        check_can_auto_hide_call_chrome(
            slices.phase.get(),
            show_main_video.get(),
            stats_open.get(),
            devices_open.get(),
            slices.call_error.with(Option::is_some),
            slices.audio_playback_blocked.get(),
            is_dragging(),
            slices.ptt_active.get(),
        )
    });

    let reset_chrome_timer = move |force: bool| {
        let was_hidden = chrome_hidden.try_get_untracked() == Some(true);
        if was_hidden {
            let _ = chrome_hidden.try_set(false);
        }
        let eligible = auto_hide_eligible.try_get_untracked() == Some(true);
        if !eligible {
            let _ = chrome_timer.try_set_value(None);
            return;
        }
        let now_ms = monotonic_now_ms();
        let last_ms = last_chrome_reset_ms.try_get_value().unwrap_or(0);
        if !force
            && !was_hidden
            && chrome_timer.try_with_value(Option::is_some) == Some(true)
            && now_ms.saturating_sub(last_ms) < CHROME_MOVE_THROTTLE_MS
        {
            return;
        }
        let _ = last_chrome_reset_ms.try_set_value(now_ms);
        let timer = Timeout::new(CHROME_AUTO_HIDE_MS, move || {
            if alive.try_get_value() == Some(true)
                && auto_hide_eligible.try_get_untracked() == Some(true)
            {
                let _ = chrome_hidden.try_set(true);
            }
        });
        let _ = chrome_timer.try_set_value(Some(timer));
    };

    Effect::new(move || {
        if auto_hide_eligible.get() {
            reset_chrome_timer(true);
        } else {
            let _ = chrome_hidden.try_set(false);
            let _ = chrome_timer.try_set_value(None);
        }
    });

    // In-call keyboard shortcuts (Escape, M, V, S, F, and engine-owned hold Space push-to-talk).
    let keydown_listener = window_event_listener(ev::keydown, move |event: ev::KeyboardEvent| {
        let key = event.key();
        let top_layer_open = ui.dialog.with_untracked(Option::is_some)
            || ui.viewer.with_untracked(Option::is_some)
            || ui.opening.with_untracked(Option::is_some)
            || ui.streaming.with_untracked(Option::is_some);
        if key == " " && slices.ptt_active.try_get_untracked() == Some(true) {
            event.prevent_default();
            return;
        }
        let (target_tag, target_editable, target_is_mute_button) =
            event_target_shortcut_info(&event);
        // Only intercept Space on the focused muted Mute button when PTT is actually eligible
        // (`Connected && media_ready`) or already active so pre-connect / reconnecting Space still
        // triggers normal native button activation (`P3` diff review #12).
        let audio_muted_or_ptt = slices.ptt_active.try_get_untracked() == Some(true)
            || (slices.audio_muted.try_get_untracked() == Some(true)
                && slices.phase.try_get_untracked() == Some(CallPhase::Connected)
                && slices.media_ready.try_get_untracked() == Some(true));
        if ignore_shortcut_event(
            &key,
            top_layer_open,
            event.default_prevented(),
            event.is_composing(),
            event.ctrl_key(),
            event.meta_key(),
            event.alt_key(),
            target_tag.as_deref(),
            target_editable,
            target_is_mute_button,
            audio_muted_or_ptt,
        ) {
            return;
        }
        // Keep single-letter call shortcuts from firing while navigating an expanded device list.
        if open_picker.get_untracked().is_some() && key != "Escape" {
            return;
        }
        reset_chrome_timer(true);
        let Some(action) = map_shortcut_key(&key, event.repeat()) else {
            return;
        };
        match action {
            ShortcutAction::CloseDrawer => {
                let cur_stats = stats_open.get_untracked();
                let cur_devices = devices_open.get_untracked();
                let cur_picker = open_picker.get_untracked();
                let (next_stats, next_devices, next_picker) =
                    next_escape_state(cur_stats, cur_devices, cur_picker);
                if (next_stats, next_devices, next_picker) != (cur_stats, cur_devices, cur_picker) {
                    event.prevent_default();
                    stats_open.set(next_stats);
                    devices_open.set(next_devices);
                    open_picker.set(next_picker);
                    if cur_stats && !next_stats {
                        if let Some(btn) = stats_trigger_ref.try_get_untracked().flatten() {
                            let _ = btn.focus();
                        }
                    } else if cur_devices
                        && !next_devices
                        && let Some(btn) = devices_trigger_ref.try_get_untracked().flatten()
                    {
                        let _ = btn.focus();
                    }
                }
            }
            ShortcutAction::ToggleMute => {
                event.prevent_default();
                if let Err(err) = engine().toggle_call_mute() {
                    ui.notify(err);
                }
            }
            ShortcutAction::ToggleCamera => {
                let cur_phase = slices.phase.get_untracked();
                let cur_video = slices.video_enabled.get_untracked();
                let cur_media_ready = slices.media_ready.get_untracked();
                if !check_camera_disabled(
                    cur_phase,
                    cur_video,
                    cur_media_ready,
                    ops.video_busy.is_busy_untracked(),
                    ops.flip_busy.is_busy_untracked(),
                    ops.camera_device_busy.is_busy_untracked(),
                ) {
                    event.prevent_default();
                    dispatch_toggle_camera(ops, cur_video);
                }
            }
            ShortcutAction::ToggleScreenShare => {
                let cur_phase = slices.phase.get_untracked();
                let cur_share = ShareUiState::from_flags(
                    slices.screen_sharing.get_untracked(),
                    slices.screen_share_starting.get_untracked(),
                    slices.screen_audio_sharing.get_untracked(),
                );
                let cur_media_ready = slices.media_ready.get_untracked();
                let cur_supported = slices.screen_share_supported.get_untracked();
                if cur_supported
                    && !check_share_disabled(
                        cur_phase,
                        cur_share.is_active_or_starting(),
                        cur_media_ready,
                        ops.share_busy.is_busy_untracked(),
                    )
                {
                    event.prevent_default();
                    dispatch_toggle_screen_share(ops, cur_share.is_active_or_starting());
                }
            }
            ShortcutAction::ToggleFullscreen => {
                if fullscreen.supported {
                    event.prevent_default();
                    fullscreen.toggle();
                }
            }
            ShortcutAction::PushToTalkDown => {
                let is_muted = slices.audio_muted.get_untracked();
                if is_muted {
                    match engine().start_push_to_talk() {
                        Ok(true) => event.prevent_default(),
                        Ok(false) => {}
                        Err(err) => {
                            event.prevent_default();
                            ui.notify(err);
                        }
                    }
                }
            }
        }
    });

    let keyup_listener = window_event_listener(ev::keyup, move |event: ev::KeyboardEvent| {
        if event.key() == " " && slices.ptt_active.try_get_untracked() == Some(true) {
            event.prevent_default();
            engine().release_push_to_talk();
        }
    });

    let blur_listener = window_event_listener(ev::blur, move |_| {
        cancel_all_gestures();
        engine().release_push_to_talk();
    });

    let vis_listener = window_event_listener(ev::visibilitychange, move |_| {
        if document().hidden() {
            cancel_all_gestures();
            engine().release_push_to_talk();
        }
    });

    on_cleanup(move || {
        let _ = alive.try_set_value(false);
        let _ = chrome_timer.try_set_value(None);
        let _ = main_dim_poll.try_set_value(None);
        mount_focus_raf.cancel();
        attach_raf.cancel();
        layout_focus_raf.cancel();
        cancel_all_gestures();
        engine().release_push_to_talk();
        keydown_listener.remove();
        keyup_listener.remove();
        blur_listener.remove();
        vis_listener.remove();
        // Restore previous background focus when overlay unmounts (minimize or hangup) unless a
        // top-layer dialog/viewer took focus.
        let no_modal = ui.dialog.try_with_untracked(Option::is_none) == Some(true)
            && ui.viewer.try_with_untracked(Option::is_none) == Some(true);
        if no_modal
            && let Some(Some(prev)) = prev_focus.try_get_value()
            && prev.is_connected()
        {
            let _ = prev.focus();
        }
    });

    // Derived from memoized `slices.peer` so 1-second timer/stats updates never scan contacts (`P3`).
    let chat_unread = Memo::new(move |_| {
        let call_peer = slices.peer.get();
        ui.contacts.with(|contacts| {
            let peer_unread = call_peer
                .and_then(|peer| contacts.iter().find(|c| c.peer == peer))
                .map_or(0, |c| c.unread);
            let total_unread = contacts
                .iter()
                .fold(0u32, |acc, c| acc.saturating_add(c.unread));
            compute_chat_unread_count(peer_unread, total_unread)
        })
    });

    Effect::new(move |_| {
        let all_devices = slices.devices.get();
        let can_pick_speaker = slices.can_set_audio_output.get();
        if let Some(kind) = open_picker.get_untracked() {
            let count = devices_of_kind(&all_devices, kind).len();
            let valid = match kind {
                MediaDeviceKind::AudioOutput => check_show_speaker(can_pick_speaker, count),
                MediaDeviceKind::AudioInput | MediaDeviceKind::VideoInput => count > 0,
            };
            if !valid {
                open_picker.set(None);
            }
        }
    });

    let show_flip_camera = Signal::derive(move || {
        let cam_count = slices.devices.with(|devs| {
            devs.iter()
                .filter(|d| d.kind == MediaDeviceKind::VideoInput)
                .count()
        });
        check_show_flip(
            slices.video_enabled.get(),
            slices.screen_sharing.get(),
            cam_count,
            touch_device.get_value(),
        )
    });

    let has_any_video_stage = Memo::new(move |_| {
        show_main_video.get() || preview_visibility.get().into_iter().any(|v| v)
    });

    let on_stage_click = move |_| {
        if chrome_revealed_on_pointerdown.try_get_value() == Some(true)
            || chrome_hidden.try_get_untracked() == Some(true)
        {
            let _ = chrome_revealed_on_pointerdown.try_set_value(false);
            reset_chrome_timer(true);
            return;
        }
        let had_drawer = stats_open.get_untracked() || devices_open.get_untracked();
        if stats_open.get_untracked() {
            stats_open.set(false);
        }
        if devices_open.get_untracked() {
            devices_open.set(false);
            open_picker.set(None);
        }
        if !had_drawer && auto_hide_eligible.try_get_untracked() == Some(true) {
            let _ = chrome_timer.try_set_value(None);
            let _ = chrome_hidden.try_set(true);
        }
    };

    let on_toggle_stats = move |_| {
        let next = !stats_open.get_untracked();
        stats_open.set(next);
        if next {
            devices_open.set(false);
            open_picker.set(None);
        }
    };

    let on_toggle_devices = move |_| {
        let next = !devices_open.get_untracked();
        devices_open.set(next);
        open_picker.set(None);
        if next {
            stats_open.set(false);
        }
    };

    view! {
        <section
            class="call-overlay"
            class:has-video=move || has_any_video_stage.get()
            class:fullscreen=move || fullscreen.is_fullscreen.get()
            class:chrome-hidden=move || chrome_hidden.get()
            class:manipulating=is_dragging
            node_ref=overlay_ref
            tabindex="-1"
            role="region"
            aria-label="Active call"
            data-testid="call-overlay"
            on:pointermove=move |_| reset_chrome_timer(false)
            on:pointerdown=move |_| {
                let was_hidden = chrome_hidden.try_get_untracked() == Some(true);
                let _ = chrome_revealed_on_pointerdown.try_set_value(was_hidden);
                reset_chrome_timer(true);
            }
            on:focusin=move |_| reset_chrome_timer(true)
        >
            <span id="call-pip-kbd-hint" class="sr-only">
                "Press Enter or Space to swap with main stage. Use Arrow keys to move preview and Shift plus Arrow keys to resize."
            </span>

            <CallTopBar
                slices=slices
                ops=ops
                show_main_video=show_main_video
                main_fit_contain=main_fit_contain
                video_fit_override=video_fit_override
                stats_open=stats_open
                stats_trigger_ref=stats_trigger_ref
                fullscreen=fullscreen
                on_toggle_stats=on_toggle_stats
                on_minimize=minimize_call
            />

            <div class="call-stage" node_ref=stage_ref on:click=on_stage_click>
                <div class="call-stage-banners">
                    {move || {
                        slices.call_error.get().or_else(|| fullscreen.error_notice.get()).map(|err| {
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
                    <Show when=move || slices.audio_playback_blocked.get()>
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
                    <Show when=move || slices.ptt_active.get()>
                        <div class="call-ptt-badge" data-testid="call-ptt-badge" role="status">
                            {icon(Icon::Mic)}
                            <span>"Push-to-talk"</span>
                        </div>
                    </Show>
                </div>

                <video
                    id="call-remote-video"
                    node_ref=main_video_ref
                    class="call-remote-video"
                    class:fit-contain=move || main_fit_contain.get()
                    class:fit-cover=move || !main_fit_contain.get()
                    class:mirrored=move || {
                        check_mirror_source(main_source.get(), slices.local_video_mirrored.get())
                    }
                    data-video-source=move || {
                        main_source.get().map(VideoSource::as_attr).unwrap_or("")
                    }
                    data-video-orient=move || {
                        main_video_preset
                            .get()
                            .map(|p| if p.is_portrait() { "portrait" } else { "landscape" })
                            .unwrap_or("")
                    }
                    data-video-aspect=move || {
                        main_video_preset
                            .get()
                            .map(AspectPreset::as_attr)
                            .unwrap_or("")
                    }
                    hidden=move || !show_main_video.get()
                    autoplay
                    playsinline
                    webkit-playsinline=""
                    muted
                    data-testid="call-remote-video"
                    on:loadedmetadata=move |_| sync_main_video_orient()
                    on:loadeddata=move |_| sync_main_video_orient()
                    on:canplay=move |_| sync_main_video_orient()
                    on:resize=move |_| sync_main_video_orient()
                    on:playing=move |_| sync_main_video_orient()
                    on:emptied=move |_| {
                        if main_video_dims.try_get_untracked() != Some(None) {
                            let _ = main_video_dims.try_set(None);
                        }
                    }
                    on:dblclick=move |_| {
                        if fullscreen.supported {
                            fullscreen.toggle();
                        }
                    }
                ></video>

                <Show when=move || !show_main_video.get()>
                    <div class="call-avatar-stage" data-testid="call-remote-avatar">
                        <div class="call-avatar-ring" class:speaking=move || slices.remote_speaking.get()>
                            <span class="avatar call-avatar-lg">
                                {move || slices.peer_letters.get()}
                            </span>
                        </div>
                        <div class="call-avatar-name">{move || slices.peer_label.get()}</div>
                        <div class="call-avatar-status">
                            {move || {
                                if slices.remote_audio_muted.get() {
                                    view! {
                                        <span class="call-muted-pill">
                                            {icon(Icon::MicOff)}
                                            <span>"Peer muted"</span>
                                        </span>
                                    }
                                    .into_any()
                                } else {
                                    let p = slices.phase.get();
                                    let text = match p {
                                        CallPhase::Connected => "Voice connected".to_string(),
                                        other => phase_label(other, 0),
                                    };
                                    view! { <span>{text}</span> }.into_any()
                                }
                            }}
                        </div>
                    </div>
                </Show>

                <Show when=move || show_main_video.get() && slices.remote_audio_muted.get()>
                    <div class="call-remote-muted-badge" data-testid="call-remote-muted">
                        {icon(Icon::MicOff)}
                        <span>"Peer muted"</span>
                    </div>
                </Show>

                <Show when=move || is_customized.get()>
                    <button
                        type="button"
                        class="call-reset-focus-btn call-reset-layout-btn"
                        data-testid="call-reset-layout-btn"
                        aria-label="Reset call layout"
                        title="Reset positions, sizes, visibility, and focus"
                        on:keydown=ignore_repeated_activation
                        on:click=move |ev: ev::MouseEvent| {
                            ev.stop_propagation();
                            let keyboard = ev.detail() == 0;
                            let prev_focus =
                                keyboard.then(|| document().active_element()).flatten();
                            blur_clicked_button(&ev);
                            cancel_all_gestures();
                            let avail = avail_memo.get_untracked();
                            compositor.update(|c| c.reset_all(avail));
                            if keyboard {
                                schedule_layout_focus(prev_focus, RESET_LAYOUT_FOCUS_TARGETS);
                            }
                            reset_chrome_timer(true);
                        }
                    >
                        {icon(Icon::Swap)}
                        <span>"Reset layout"</span>
                    </button>
                </Show>

                {(0..PREVIEW_SLOTS)
                    .map(|window_slot| {
                        view! {
                            <PreviewWindowTile
                                window_slot=window_slot
                                slices=slices
                                compositor=compositor
                                avail=avail_memo
                                drag=preview_drags[window_slot]
                                resize=preview_resizes[window_slot]
                                stage_ref=stage_ref
                                on_activity=move || reset_chrome_timer(true)
                                on_transfer_focus=schedule_layout_focus
                            />
                        }
                    })
                    .collect_view()}

                <Show when=move || has_hidden_previews.get()>
                    <div class="call-hidden-pips-bar" data-testid="call-hidden-pips-bar">
                        {(0..PREVIEW_SLOTS)
                            .map(|slot| {
                                let is_hidden_occupied = move || {
                                    compositor.with(|c| {
                                        let p = c.previews[slot];
                                        p.source.is_some() && p.hidden
                                    })
                                };
                                let restore_label = move || {
                                    let peer = slices.peer_label.get();
                                    let share_audio = slices.screen_audio_sharing.get();
                                    compositor.with(|c| {
                                        c.previews[slot]
                                            .source
                                            .map(|src| {
                                                format!("Show {}", src.display_label(&peer, share_audio))
                                            })
                                            .unwrap_or_default()
                                    })
                                };
                                view! {
                                    <Show when=is_hidden_occupied>
                                        <button
                                            type="button"
                                            class="call-pip-show-btn"
                                            data-testid=format!("call-preview-show-btn-{slot}")
                                            aria-label=restore_label
                                            title=restore_label
                                            on:keydown=ignore_repeated_activation
                                            on:click=move |ev: ev::MouseEvent| {
                                                ev.stop_propagation();
                                                let keyboard = ev.detail() == 0;
                                                let prev_focus = keyboard
                                                    .then(|| document().active_element())
                                                    .flatten();
                                                blur_clicked_button(&ev);
                                                compositor.update(|c| {
                                                    c.set_preview_hidden(slot, false);
                                                });
                                                if keyboard {
                                                    schedule_layout_focus(
                                                        prev_focus,
                                                        RESTORE_FOCUS_TARGETS[slot],
                                                    );
                                                }
                                                reset_chrome_timer(true);
                                            }
                                        >
                                            {icon(Icon::Eye)}
                                            <span>{restore_label}</span>
                                        </button>
                                    </Show>
                                }
                            })
                            .collect_view()}
                    </div>
                </Show>

                <Show when=move || {
                    !has_any_local_video.get()
                        && (slices.local_speaking.get() || slices.audio_muted.get())
                }>
                    <div
                        class="call-local-status-pill"
                        class:speaking=move || slices.local_speaking.get()
                        class:muted=move || slices.audio_muted.get()
                    >
                        {move || {
                            icon(if slices.audio_muted.get() {
                                Icon::MicOff
                            } else {
                                Icon::Mic
                            })
                        }}
                        <span>
                            {move || {
                                if slices.audio_muted.get() {
                                    "You (muted)"
                                } else {
                                    "Speaking"
                                }
                            }}
                        </span>
                    </div>
                </Show>

                <Show when=move || stats_open.get()>
                    <CallStatsDrawer
                        slices=slices
                        ops=ops
                        stats_open=stats_open
                        stats_trigger_ref=stats_trigger_ref
                    />
                </Show>

                <Show when=move || devices_open.get()>
                    <CallDevicesPanel
                        slices=slices
                        ops=ops
                        devices_open=devices_open
                        open_picker=open_picker
                        devices_trigger_ref=devices_trigger_ref
                    />
                </Show>
            </div>

            <CallDock
                slices=slices
                ops=ops
                show_flip_camera=show_flip_camera
                chat_unread=chat_unread
                devices_open=devices_open
                devices_trigger_ref=devices_trigger_ref
                on_open_chat=open_call_chat
                on_toggle_devices=on_toggle_devices
            />
        </section>
    }
}
