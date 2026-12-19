//! Waveform bar geometry and the live scrolling SVG recording meter (`P3-10`).

use leptos::prelude::*;

use crate::voice::{VOICE_WAVEFORM_BARS, downsample_waveform};

use super::LIVE_WAVEFORM_BARS;

/// Precomputed SVG rectangle geometry for a single waveform bar (strict CSP: zero inline CSS).
#[derive(Debug, Clone, Copy, PartialEq)]
pub(in crate::app) struct WaveformBar {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
    pub center_ratio: f64,
}

/// Append a live recording level (`0..=255`) into a fixed-length rolling waveform bar buffer.
pub(in crate::app) fn push_live_level(bars: &mut Vec<u8>, level: u8, cap: usize) {
    if cap == 0 {
        bars.clear();
        return;
    }
    if bars.len() < cap {
        bars.resize(cap, 0);
    } else if bars.len() > cap {
        let excess = bars.len() - cap;
        bars.drain(0..excess);
    }
    bars.remove(0);
    bars.push(level);
}

/// Compute `(y, height)` for a single waveform peak (`0..=255`) inside `view_height`.
pub(super) fn waveform_bar_vertical_metrics(peak: u8, view_height: f64) -> (f64, f64) {
    let min_h = (view_height * 0.14).clamp(3.0, 5.0);
    let max_h = (view_height - 4.0).max(min_h);
    let norm = f64::from(peak) / 255.0;
    let height = (min_h + norm * (max_h - min_h)).clamp(min_h, max_h);
    let y = (view_height - height) * 0.5;
    (y, height)
}

/// Compute SVG `<rect>` bar coordinates for `peaks` inside a `(view_width, view_height)` viewBox.
/// Falls back to a clean low-amplitude track when `peaks` is empty.
pub(in crate::app) fn waveform_bar_rects(
    peaks: &[u8],
    view_width: f64,
    view_height: f64,
) -> Vec<WaveformBar> {
    const FALLBACK: [u8; 32] = [44; 32];
    let source = if peaks.is_empty() {
        &FALLBACK[..]
    } else {
        peaks
    };
    let count = source.len();
    let slot = view_width / count as f64;
    let bar_w = (slot * 0.62).clamp(1.6, 4.2);

    source
        .iter()
        .enumerate()
        .map(|(i, &peak)| {
            let (y, height) = waveform_bar_vertical_metrics(peak, view_height);
            let x = i as f64 * slot + (slot - bar_w) * 0.5;
            WaveformBar {
                x,
                y,
                width: bar_w,
                height,
                center_ratio: (i as f64 + 0.5) / count as f64,
            }
        })
        .collect()
}

/// Normalize recorded waveform peaks into a fixed [`VOICE_WAVEFORM_BARS`] (40-bar) slice for
/// preview playback, falling back to a clean low-amplitude track when `peaks` is empty.
pub(in crate::app) fn preview_waveform_peaks(peaks: &[u8]) -> Vec<u8> {
    if peaks.is_empty() {
        vec![44; VOICE_WAVEFORM_BARS]
    } else if peaks.len() == VOICE_WAVEFORM_BARS {
        peaks.to_vec()
    } else {
        downsample_waveform(peaks, VOICE_WAVEFORM_BARS)
    }
}

/// Precomputed `(y, height)` SVG attribute strings for every 8-bit live meter sample (`0..=255`)
/// at the fixed `28.0` live-waveform viewBox height, avoiding per-tick `format!` allocations
/// (`Round 8d L1`).
fn live_bar_attr_table() -> &'static [(String, String)] {
    use std::sync::OnceLock;
    static TABLE: OnceLock<Vec<(String, String)>> = OnceLock::new();
    TABLE.get_or_init(|| {
        (0u8..=255)
            .map(|peak| {
                let (y, h) = waveform_bar_vertical_metrics(peak, 28.0);
                (format!("{y:.2}"), format!("{h:.2}"))
            })
            .collect()
    })
}

/// Live scrolling SVG waveform meter rendered inside the composer recording bar.
///
/// Mounts [`LIVE_WAVEFORM_BARS`] stable `<rect>` elements once and updates only their `y` and
/// `height` attributes on each 100 ms level tick using a precomputed 256-entry lookup table so
/// recording never churns SVG DOM nodes or formats strings per tick (`P3-10`, `Round 8d L1`).
#[component]
pub(in crate::app) fn LiveWaveformMeter(bars: RwSignal<Vec<u8>>) -> impl IntoView {
    const VIEW_WIDTH: f64 = 192.0;
    const FALLBACK_PEAK: u8 = 44;

    let slot = VIEW_WIDTH / LIVE_WAVEFORM_BARS as f64;
    let bar_w = (slot * 0.62).clamp(1.6, 4.2);
    let width_attr = format!("{bar_w:.2}");
    let table = live_bar_attr_table();

    view! {
        <svg
            class="voice-live-wave"
            viewBox="0 0 192 28"
            preserveAspectRatio="none"
            aria-hidden="true"
            data-testid="voice-live-waveform"
        >
            {(0..LIVE_WAVEFORM_BARS)
                .map(|i| {
                    let x = i as f64 * slot + (slot - bar_w) * 0.5;
                    let x_attr = format!("{x:.2}");
                    let width_attr = width_attr.clone();
                    let sample = Memo::new(move |_| {
                        bars.with(|samples| {
                            if samples.is_empty() {
                                FALLBACK_PEAK
                            } else {
                                samples.get(i).copied().unwrap_or(0)
                            }
                        })
                    });
                    view! {
                        <rect
                            class="voice-live-bar"
                            x=x_attr
                            y=move || table[usize::from(sample.get())].0.as_str()
                            width=width_attr
                            height=move || table[usize::from(sample.get())].1.as_str()
                            rx="1.5"
                        />
                    }
                })
                .collect_view()}
        </svg>
    }
}
