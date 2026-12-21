//! Pure-PQC call verification & live telemetry drawer (`P2.5`, `P2.10`, `P3`).

use leptos::{ev, html, prelude::*};

use crate::{
    icon::{Icon, icon},
    state::Dialog,
};

use crate::app::{common::RafSlot, engine, ui};

use super::{
    chrome::CallUiSlices,
    controls::{CallOpsState, is_rekey_button_disabled},
};

/// Display text for the active ICE candidate pair type.
pub(in crate::app) fn candidate_pair_label(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        "Negotiating…".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Concise network-quality indicator derived strictly from live RTT and telemetry freshness
/// (deliberately separate from E2EE transform frame counters, `P2.5`, `P3`).
pub(in crate::app) fn connection_quality_label(
    rtt_ms: Option<u32>,
    stats_stale: bool,
) -> (&'static str, &'static str) {
    if stats_stale {
        return ("Telemetry delayed", "stale");
    }
    match rtt_ms {
        Some(ms) if ms <= 80 => ("Excellent", "good"),
        Some(ms) if ms <= 180 => ("Good", "good"),
        Some(ms) if ms <= 350 => ("Fair", "fair"),
        Some(_) => ("Poor", "poor"),
        None => ("Measuring…", "neutral"),
    }
}

#[component]
pub(super) fn CallStatsDrawer(
    slices: CallUiSlices,
    ops: CallOpsState,
    stats_open: RwSignal<bool>,
    stats_trigger_ref: NodeRef<html::Button>,
) -> impl IntoView {
    let ui = ui();
    let heading_ref = NodeRef::<html::Strong>::new();
    let focus_raf = RafSlot::new();

    Effect::new(move || {
        if heading_ref.get().is_some() {
            focus_raf.schedule(move || {
                if let Some(el) = heading_ref.try_get_untracked().flatten() {
                    let _ = el.focus();
                }
            });
        }
    });

    let quality =
        Memo::new(move |_| connection_quality_label(slices.rtt_ms.get(), slices.stats_stale.get()));

    view! {
        <div
            id="call-stats-drawer"
            class="call-stats-drawer"
            role="region"
            aria-labelledby="call-stats-heading"
            data-testid="call-stats-panel"
            on:click=move |ev: ev::MouseEvent| ev.stop_propagation()
        >
            <div class="call-panel-head">
                <div class="call-panel-title">
                    {icon(Icon::ShieldCheck)}
                    <strong id="call-stats-heading" node_ref=heading_ref tabindex="-1">
                        "Pure-PQC Call Verification & Telemetry"
                    </strong>
                </div>
                <button
                    type="button"
                    class="btn icon small quiet"
                    aria-label="Close verification panel"
                    on:click=move |_| {
                        stats_open.set(false);
                        if let Some(btn) = stats_trigger_ref.try_get_untracked().flatten() {
                            let _ = btn.focus();
                        }
                    }
                >
                    {icon(Icon::Close)}
                </button>
            </div>
            <div class="call-stats-body">
                <div class="call-stats-sas-block">
                    <div class="call-stats-sas-row">
                        <span class="call-stats-label">"Per-call SAS"</span>
                        <span class="call-stats-sas-value" data-testid="call-stats-sas">
                            {move || {
                                slices
                                    .sas_digits
                                    .get()
                                    .unwrap_or_else(|| "Deriving ML-KEM-1024 keys…".to_string())
                            }}
                        </span>
                    </div>
                    <p class="call-stats-hint">
                        "Compare these 10 digits aloud with your peer. Matching codes help verify \
                         this call's initial ML-KEM-1024 exchange. The code stays the same when \
                         media keys rotate."
                    </p>
                    <div class="call-stats-actions">
                        <button
                            type="button"
                            class="btn small"
                            data-testid="call-safety-number-btn"
                            on:click=move |_| {
                                if let Some(peer) = slices.peer.get_untracked() {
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
                                    slices.phase.get(),
                                    ops.rekey_busy.is_busy(),
                                    slices.rekey_in_flight.get(),
                                )
                            }
                            on:click=move |_| {
                                ops.run(ops.rekey_busy, async move {
                                    engine().rekey_call_now().await.map(|_| ())
                                });
                            }
                        >
                            {move || {
                                if ops.rekey_busy.is_busy() || slices.rekey_in_flight.get() {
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
                    <dd data-testid="call-epoch">{move || format!("Epoch #{}", slices.epoch.get())}</dd>

                    <dt>"ICE Path"</dt>
                    <dd class="call-stats-ice">
                        <span data-testid="call-ice-type">
                            {move || candidate_pair_label(&slices.candidate_pair_type.get())}
                        </span>
                        <Show when=move || slices.relay_used.get()>
                            <span class="sec-badge pq">"Relay"</span>
                        </Show>
                    </dd>

                    <dt>"Connection quality"</dt>
                    <dd data-testid="call-quality">
                        <span class=move || format!("call-quality-badge {}", quality.get().1)>
                            {move || quality.get().0}
                        </span>
                    </dd>

                    <dt>"Round-trip time"</dt>
                    <dd data-testid="call-rtt">
                        {move || {
                            slices
                                .rtt_ms
                                .get()
                                .map(|ms| format!("{ms} ms"))
                                .unwrap_or_else(|| "—".to_string())
                        }}
                    </dd>

                    <dt>"E2EE frames encrypted"</dt>
                    <dd data-testid="call-stat-encrypted">
                        {move || slices.e2ee_encrypted_frames.get()}
                    </dd>

                    <dt>"E2EE frames decrypted"</dt>
                    <dd data-testid="call-stat-decrypted">
                        {move || slices.e2ee_decrypted_frames.get()}
                    </dd>

                    <dt>"E2EE frames dropped"</dt>
                    <dd data-testid="call-stat-dropped">
                        {move || slices.e2ee_dropped_frames.get()}
                    </dd>
                </dl>
            </div>
        </div>
    }
}
