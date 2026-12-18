//! Narrow memoized active-call UI slices, chrome auto-hide policy, unread badge helper, and
//! `<CallTopBar />` (`P1.4`, `P2.10`, `P2.12`, `P3`).

use leptos::{ev, html, prelude::*};
use pq_identity::AccountId;

use crate::{
    call::bridge::MediaDeviceInfo,
    icon::{Icon, icon},
    state::{CallPhase, Ui, format_duration_secs},
};

use crate::app::{common::avatar_letters, engine};

use super::{
    compositor::{CallCompositorState, resolve_video_fit_contain},
    controls::{CallOpsState, ScreenShareUiState, browser_pip_label, call_phase_label},
    fullscreen::FullscreenController,
    shortcuts::blur_clicked_button,
};

/// Inactivity delay (ms) before active-call topbar and dock fade away during live video.
pub(in crate::app) const CALL_CHROME_AUTO_HIDE_MS: i32 = 4_000;

/// Minimum interval (ms) between timer resets on continuous pointer movement when chrome is
/// already visible.
pub(super) const CHROME_MOVE_THROTTLE_MS: u64 = 250;

/// Whether the expanded active call overlay may auto-hide its topbar and dock after inactivity.
#[allow(clippy::too_many_arguments)]
pub(in crate::app) fn can_auto_hide_call_chrome(
    phase: CallPhase,
    has_main_video: bool,
    stats_open: bool,
    devices_open: bool,
    has_call_error: bool,
    audio_playback_blocked: bool,
    is_dragging: bool,
    ptt_active: bool,
) -> bool {
    phase == CallPhase::Connected
        && has_main_video
        && !stats_open
        && !devices_open
        && !has_call_error
        && !audio_playback_blocked
        && !is_dragging
        && !ptt_active
}

/// Unread badge count for the in-call Chat button: prioritizes the active call peer's unread
/// messages, falling back to total unread messages across all chats when the peer has none.
pub(in crate::app) fn in_call_chat_unread_count(peer_unread: u32, total_unread: u32) -> u32 {
    if peer_unread > 0 {
        peer_unread
    } else {
        total_unread
    }
}

/// Narrow equality-memoized projections over `ui.call` so 1-second elapsed timer ticks, telemetry
/// polls, and speaking-indicator pulses never invalidate unrelated controls, device lists, peer
/// identity, or contact unread counts (`P3`).
#[derive(Clone, Copy)]
pub(super) struct CallUiSlices {
    pub(super) call_id: Memo<Option<String>>,
    pub(super) peer: Memo<Option<AccountId>>,
    pub(super) peer_label: Memo<String>,
    pub(super) peer_letters: Memo<String>,
    pub(super) phase: Memo<CallPhase>,
    pub(super) elapsed_secs: Memo<u64>,
    pub(super) sas_digits: Memo<Option<String>>,
    pub(super) epoch: Memo<u32>,
    pub(super) rekey_in_flight: Memo<bool>,
    pub(super) media_ready: Memo<bool>,
    pub(super) audio_muted: Memo<bool>,
    pub(super) ptt_active: Memo<bool>,
    pub(super) video_enabled: Memo<bool>,
    pub(super) screen_sharing: Memo<bool>,
    pub(super) screen_share_starting: Memo<bool>,
    pub(super) screen_audio_sharing: Memo<bool>,
    pub(super) screen_share_supported: Memo<bool>,
    pub(super) pip_supported: Memo<bool>,
    pub(super) pip_active: Memo<bool>,
    pub(super) remote_audio_muted: Memo<bool>,
    pub(super) remote_screen_sharing: Memo<bool>,
    pub(super) local_speaking: Memo<bool>,
    pub(super) remote_speaking: Memo<bool>,
    pub(super) local_video_mirrored: Memo<bool>,
    pub(super) camera_facing: Memo<String>,
    pub(super) audio_playback_blocked: Memo<bool>,
    pub(super) can_set_audio_output: Memo<bool>,
    pub(super) relay_used: Memo<bool>,
    pub(super) call_error: Memo<Option<String>>,
    pub(super) stats_stale: Memo<bool>,
    pub(super) devices: Memo<Vec<MediaDeviceInfo>>,
    pub(super) selected_audio_in: Memo<Option<String>>,
    pub(super) selected_video_in: Memo<Option<String>>,
    pub(super) selected_audio_out: Memo<Option<String>>,
    pub(super) candidate_pair_type: Memo<String>,
    pub(super) rtt_ms: Memo<Option<u32>>,
    pub(super) e2ee_encrypted_frames: Memo<u64>,
    pub(super) e2ee_decrypted_frames: Memo<u64>,
    pub(super) e2ee_dropped_frames: Memo<u64>,
}

impl CallUiSlices {
    pub(super) fn new(ui: Ui) -> Self {
        let call_id =
            Memo::new(move |_| ui.call.with(|c| c.as_ref().map(|c| c.call_id_hex.clone())));
        let peer = Memo::new(move |_| ui.call.with(|c| c.as_ref().map(|c| c.peer)));
        let peer_label = Memo::new(move |_| {
            ui.call
                .with(|c| c.as_ref().map(|c| c.peer_label.clone()).unwrap_or_default())
        });
        let peer_letters = Memo::new(move |_| {
            let Some(peer_id) = peer.get() else {
                return String::new();
            };
            let fallback = peer_label.get();
            ui.contact(&peer_id)
                .map(|contact| avatar_letters(&contact.name, &peer_id))
                .unwrap_or_else(|| avatar_letters(&fallback, &peer_id))
        });
        let phase = Memo::new(move |_| {
            ui.call
                .with(|c| c.as_ref().map(|c| c.phase).unwrap_or(CallPhase::Ended))
        });
        let elapsed_secs =
            Memo::new(move |_| ui.call.with(|c| c.as_ref().map_or(0, |c| c.elapsed_secs)));
        let sas_digits = Memo::new(move |_| {
            ui.call
                .with(|c| c.as_ref().and_then(|c| c.sas_digits.clone()))
        });
        let epoch = Memo::new(move |_| ui.call.with(|c| c.as_ref().map_or(0, |c| c.epoch)));
        let rekey_in_flight = Memo::new(move |_| {
            ui.call
                .with(|c| c.as_ref().is_some_and(|c| c.rekey_in_flight))
        });
        let media_ready =
            Memo::new(move |_| ui.call.with(|c| c.as_ref().is_some_and(|c| c.media_ready)));
        let audio_muted =
            Memo::new(move |_| ui.call.with(|c| c.as_ref().is_some_and(|c| c.audio_muted)));
        let ptt_active =
            Memo::new(move |_| ui.call.with(|c| c.as_ref().is_some_and(|c| c.ptt_active)));
        let video_enabled = Memo::new(move |_| {
            ui.call
                .with(|c| c.as_ref().is_some_and(|c| c.video_enabled))
        });
        let screen_sharing = Memo::new(move |_| {
            ui.call
                .with(|c| c.as_ref().is_some_and(|c| c.screen_sharing))
        });
        let screen_share_starting = Memo::new(move |_| {
            ui.call
                .with(|c| c.as_ref().is_some_and(|c| c.screen_share_starting))
        });
        let screen_audio_sharing = Memo::new(move |_| {
            ui.call
                .with(|c| c.as_ref().is_some_and(|c| c.screen_audio_sharing))
        });
        let screen_share_supported = Memo::new(move |_| {
            ui.call
                .with(|c| c.as_ref().is_some_and(|c| c.screen_share_supported))
        });
        let pip_supported = Memo::new(move |_| {
            ui.call
                .with(|c| c.as_ref().is_some_and(|c| c.pip_supported))
        });
        let pip_active =
            Memo::new(move |_| ui.call.with(|c| c.as_ref().is_some_and(|c| c.pip_active)));
        let remote_audio_muted = Memo::new(move |_| {
            ui.call
                .with(|c| c.as_ref().is_some_and(|c| c.remote_audio_muted))
        });
        let remote_screen_sharing = Memo::new(move |_| {
            ui.call
                .with(|c| c.as_ref().is_some_and(|c| c.remote_screen_sharing))
        });
        let local_speaking = Memo::new(move |_| {
            ui.call
                .with(|c| c.as_ref().is_some_and(|c| c.local_speaking))
        });
        let remote_speaking = Memo::new(move |_| {
            ui.call
                .with(|c| c.as_ref().is_some_and(|c| c.remote_speaking))
        });
        let local_video_mirrored = Memo::new(move |_| {
            ui.call
                .with(|c| c.as_ref().is_some_and(|c| c.local_video_mirrored))
        });
        let camera_facing = Memo::new(move |_| {
            ui.call.with(|c| {
                c.as_ref()
                    .map(|c| c.camera_facing.clone())
                    .unwrap_or_default()
            })
        });
        let audio_playback_blocked = Memo::new(move |_| {
            ui.call
                .with(|c| c.as_ref().is_some_and(|c| c.audio_playback_blocked))
        });
        let can_set_audio_output = Memo::new(move |_| {
            ui.call
                .with(|c| c.as_ref().is_some_and(|c| c.can_set_audio_output))
        });
        let relay_used =
            Memo::new(move |_| ui.call.with(|c| c.as_ref().is_some_and(|c| c.relay_used)));
        let call_error =
            Memo::new(move |_| ui.call.with(|c| c.as_ref().and_then(|c| c.error.clone())));
        let stats_stale =
            Memo::new(move |_| ui.call.with(|c| c.as_ref().is_some_and(|c| c.stats_stale)));
        let devices = Memo::new(move |_| {
            ui.call
                .with(|c| c.as_ref().map(|c| c.devices.clone()).unwrap_or_default())
        });
        let selected_audio_in = Memo::new(move |_| {
            ui.call
                .with(|c| c.as_ref().and_then(|c| c.selected_audio_in.clone()))
        });
        let selected_video_in = Memo::new(move |_| {
            ui.call
                .with(|c| c.as_ref().and_then(|c| c.selected_video_in.clone()))
        });
        let selected_audio_out = Memo::new(move |_| {
            ui.call
                .with(|c| c.as_ref().and_then(|c| c.selected_audio_out.clone()))
        });
        let candidate_pair_type = Memo::new(move |_| {
            ui.call.with(|c| {
                c.as_ref()
                    .map(|c| c.candidate_pair_type.clone())
                    .unwrap_or_default()
            })
        });
        let rtt_ms = Memo::new(move |_| ui.call.with(|c| c.as_ref().and_then(|c| c.rtt_ms)));
        let e2ee_encrypted_frames = Memo::new(move |_| {
            ui.call
                .with(|c| c.as_ref().map_or(0, |c| c.e2ee_encrypted_frames))
        });
        let e2ee_decrypted_frames = Memo::new(move |_| {
            ui.call
                .with(|c| c.as_ref().map_or(0, |c| c.e2ee_decrypted_frames))
        });
        let e2ee_dropped_frames = Memo::new(move |_| {
            ui.call
                .with(|c| c.as_ref().map_or(0, |c| c.e2ee_dropped_frames))
        });

        Self {
            call_id,
            peer,
            peer_label,
            peer_letters,
            phase,
            elapsed_secs,
            sas_digits,
            epoch,
            rekey_in_flight,
            media_ready,
            audio_muted,
            ptt_active,
            video_enabled,
            screen_sharing,
            screen_share_starting,
            screen_audio_sharing,
            screen_share_supported,
            pip_supported,
            pip_active,
            remote_audio_muted,
            remote_screen_sharing,
            local_speaking,
            remote_speaking,
            local_video_mirrored,
            camera_facing,
            audio_playback_blocked,
            can_set_audio_output,
            relay_used,
            call_error,
            stats_stale,
            devices,
            selected_audio_in,
            selected_video_in,
            selected_audio_out,
            candidate_pair_type,
            rtt_ms,
            e2ee_encrypted_frames,
            e2ee_decrypted_frames,
            e2ee_dropped_frames,
        }
    }
}

#[component]
pub(super) fn CallTopBar<FStats, FMin>(
    slices: CallUiSlices,
    ops: CallOpsState,
    compositor: RwSignal<CallCompositorState>,
    show_main_video: Memo<bool>,
    main_fit_contain: Memo<bool>,
    video_fit_override: RwSignal<Option<bool>>,
    stats_open: RwSignal<bool>,
    stats_trigger_ref: NodeRef<html::Button>,
    fullscreen: FullscreenController,
    on_toggle_stats: FStats,
    on_minimize: FMin,
) -> impl IntoView
where
    FStats: Fn(ev::MouseEvent) + Copy + 'static,
    FMin: Fn(ev::MouseEvent) + Copy + 'static,
{
    let share_state = Memo::new(move |_| {
        ScreenShareUiState::from_flags(
            slices.screen_sharing.get(),
            slices.screen_share_starting.get(),
            slices.screen_audio_sharing.get(),
        )
    });

    view! {
        <header class="call-topbar" on:click=move |ev: ev::MouseEvent| blur_clicked_button(&ev)>
            <div class="call-topbar-peer">
                <span class="avatar call-topbar-avatar">{move || slices.peer_letters.get()}</span>
                <div class="call-peer-meta">
                    <strong>{move || slices.peer_label.get()}</strong>
                    <div class="call-peer-sub">
                        <Show
                            when=move || slices.phase.get() == CallPhase::Connected
                            fallback=move || {
                                view! {
                                    <span class="call-phase" data-testid="call-phase">
                                        {move || call_phase_label(slices.phase.get(), 0)}
                                    </span>
                                }
                            }
                        >
                            <span class="call-timer" data-testid="call-timer">
                                {move || format_duration_secs(slices.elapsed_secs.get())}
                            </span>
                        </Show>
                        <Show when=move || slices.relay_used.get()>
                            <span
                                class="call-pill relay"
                                title="Call media routed through TURN relay"
                            >
                                "TURN relay"
                            </span>
                        </Show>
                        {move || {
                            share_state.get().pill_label().map(|text| {
                                view! {
                                    <span
                                        class="call-pill sharing"
                                        data-testid="call-local-share-pill"
                                    >
                                        {text}
                                    </span>
                                }
                            })
                        }}
                        <Show when=move || slices.remote_screen_sharing.get()>
                            <span class="call-pill" data-testid="call-remote-share-pill">
                                {move || {
                                    if share_state.get().is_active_or_starting() {
                                        "Peer sharing screen"
                                    } else {
                                        "Sharing screen"
                                    }
                                }}
                            </span>
                        </Show>
                    </div>
                </div>
            </div>

            <button
                node_ref=stats_trigger_ref
                type="button"
                class="sec-badge pq call-sas-btn"
                class:open=move || stats_open.get()
                data-testid="call-sas-badge"
                aria-expanded=move || stats_open.get().to_string()
                aria-controls=move || stats_open.get().then_some("call-stats-drawer")
                aria-label="Pure-PQC E2EE verification and live stats"
                title="Inspect Pure-PQC E2EE verification code, key epoch, and live stats"
                on:click=on_toggle_stats
            >
                {icon(Icon::ShieldCheck)}
                <span>"Pure-PQC E2EE"</span>
                {move || {
                    slices.sas_digits.get().map(|sas| {
                        view! {
                            <span class="call-sas-code" data-testid="call-sas-digits">
                                {sas}
                            </span>
                        }
                    })
                }}
            </button>

            <div class="call-topbar-actions">
                <Show when=move || show_main_video.get()>
                    <button
                        type="button"
                        class="btn icon"
                        data-testid="call-fit-btn"
                        aria-pressed=move || main_fit_contain.get().to_string()
                        aria-label=move || {
                            if main_fit_contain.get() {
                                "Fill frame"
                            } else {
                                "Fit whole frame"
                            }
                        }
                        title=move || {
                            if main_fit_contain.get() {
                                "Fill frame"
                            } else {
                                "Fit whole frame"
                            }
                        }
                        on:click=move |_| {
                            let cur = resolve_video_fit_contain(
                                compositor.with_untracked(|c| c.main),
                                video_fit_override.get_untracked(),
                            );
                            video_fit_override.set(Some(!cur));
                        }
                    >
                        {move || {
                            icon(if main_fit_contain.get() {
                                Icon::FitCover
                            } else {
                                Icon::FitContain
                            })
                        }}
                    </button>
                </Show>
                <Show when=move || slices.pip_supported.get() && show_main_video.get()>
                    <button
                        type="button"
                        class="btn icon"
                        class:active=move || slices.pip_active.get()
                        data-testid="call-browser-pip-btn"
                        aria-pressed=move || slices.pip_active.get().to_string()
                        aria-label=move || browser_pip_label(slices.pip_active.get())
                        title=move || browser_pip_label(slices.pip_active.get())
                        disabled=move || ops.pip_busy.is_busy()
                        on:click=move |_| {
                            ops.run(ops.pip_busy, async move {
                                engine()
                                    .toggle_call_browser_pip("call-remote-video")
                                    .await
                                    .map(|_| ())
                            });
                        }
                    >
                        {icon(Icon::Pip)}
                    </button>
                </Show>
                <button
                    type="button"
                    class="btn icon"
                    data-testid="call-minimize-btn"
                    aria-label="Minimize call"
                    title="Minimize call"
                    on:click=on_minimize
                >
                    {icon(Icon::Minimize)}
                </button>
                <Show when=move || fullscreen.supported>
                    <button
                        type="button"
                        class="btn icon"
                        data-testid="call-fullscreen-btn"
                        aria-pressed=move || fullscreen.is_fullscreen.get().to_string()
                        aria-label=move || {
                            if fullscreen.is_fullscreen.get() {
                                "Exit fullscreen"
                            } else {
                                "Enter fullscreen"
                            }
                        }
                        title=move || {
                            if fullscreen.is_fullscreen.get() {
                                "Exit fullscreen (F)"
                            } else {
                                "Fullscreen (F)"
                            }
                        }
                        on:click=move |_| fullscreen.toggle()
                    >
                        {move || {
                            icon(if fullscreen.is_fullscreen.get() {
                                Icon::LeaveFullScreen
                            } else {
                                Icon::FullScreen
                            })
                        }}
                    </button>
                </Show>
            </div>
        </header>
    }
}
