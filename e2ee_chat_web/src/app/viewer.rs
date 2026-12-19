//! Full-screen modal file & media viewer (`Viewer`) hosting images, videos, streamed media,
//! tag-enriched audio, PDFs, syntax-highlighted code, Markdown/Mermaid/slides, tables, archives,
//! contact/event cards, and virtualized unified diffs.

mod diff;
mod download;
mod markdown;
mod media;
mod slides;
mod structured;

use std::{collections::HashMap, sync::Arc};

use leptos::{ev, html, prelude::*};
use pq_identity::AccountId;
use wasm_bindgen::JsCast;

use crate::{
    icon::{Icon, icon},
    preview::{self, Kind},
    search::{Search, VirtualLines},
    state::Attachment,
    util::{CancelSignal, sanitize_filename, size_u64},
};

use super::{
    Toast,
    call::{IncomingCallLayer, IncomingCallPopover},
    common::RafSlot,
    media::{blob_url, cancel_pending_previews, image_url, release},
    pdf::PdfView,
    ui,
};

use self::{
    diff::DiffView,
    download::{download, download_whole},
    markdown::{CodeView, MarkdownView},
    media::{AudioView, ImageView, StreamedView, VideoView},
    slides::slides_full_screen,
    structured::{archive_view, cards_view, table_view},
};

#[cfg(test)]
pub(super) use self::{
    markdown::{
        EnhanceLane, EnhancePlan, MAX_ENHANCE_BLOCKS, enhance_lane, mermaid_diagram_caption,
        plan_enhance_block, preview_fragment_candidates,
    },
    slides::{SlideKeyAction, slide_keydown_action, slide_scale_step},
    structured::{
        ARCHIVE_CHUNK_ENTRIES, ARCHIVE_INITIAL_ENTRIES, TABLE_CHUNK_ROWS, TABLE_INITIAL_ROWS,
        archive_summary_note, next_structured_chunk_end, sanitize_archive_path,
        table_rows_per_chunk,
    },
};

/// Accessible ID of the viewer title heading referenced by `<dialog aria-labelledby>` (`P2-13`).
const VIEWER_HEADING_ID: &str = "viewer-heading";

pub(super) struct ViewedPreview {
    attachment: Attachment,
    kind: Kind,
}

impl PartialEq for ViewedPreview {
    fn eq(&self, other: &Self) -> bool {
        self.attachment == other.attachment && self.attachment.mime == other.attachment.mime
    }
}

pub(super) fn no_preview() -> AnyView {
    view! {
        <div class="media">
            <p class="no-preview">"No preview for this kind of file. Download it to open it."</p>
        </div>
    }
    .into_any()
}

/// How far opening an attachment got: how much of it is decrypted, on a labelled native
/// `<progress>` bar, and whether it waits for its sender to upload the rest (`P2-13`).
fn opening_view() -> AnyView {
    let ui = ui();
    let fraction = move || {
        ui.opening.with(|opening| {
            opening.as_ref().map_or(0.0, |opening| match opening.size {
                0 => 1.0,
                total => opening.done as f64 / total as f64,
            })
        })
    };
    let note = move || {
        ui.opening.with(|opening| {
            opening.as_ref().map_or_else(String::new, |opening| {
                let done = format!("{} of {}", size_u64(opening.done), size_u64(opening.size));
                if opening.waiting {
                    format!("{done}, waiting for its sender to upload the rest")
                } else {
                    done
                }
            })
        })
    };
    let waiting_sender = move || {
        ui.opening
            .with(|opening| opening.as_ref().is_some_and(|o| o.waiting))
    };
    view! {
        <div class="media">
            <div class="opening">
                <div class="opening-bar">
                    <progress
                        class="bar"
                        max="1"
                        aria-label="Opening attachment"
                        aria-valuetext=note
                        prop:value=fraction
                    ></progress>
                </div>
                <span class="opening-note">{note}</span>
                <span class="sr-only" role="status" aria-live="polite" aria-atomic="true">
                    {move || {
                        if waiting_sender() {
                            "Waiting for sender to finish uploading attachment."
                        } else {
                            "Opening attachment."
                        }
                    }}
                </span>
            </div>
        </div>
    }
    .into_any()
}

#[component]
pub(super) fn Viewer() -> impl IntoView {
    let ui = ui();
    let dialog = NodeRef::<html::Dialog>::new();
    let heading_ref = NodeRef::<html::Span>::new();
    let download_anchor = NodeRef::<html::A>::new();
    let focus_raf = RafSlot::new();
    let prev_focus = StoredValue::new_local(None::<web_sys::HtmlElement>);
    // Whether it waits for an attachment, which shows how far it got until it opens.
    let waiting = Memo::new(move |_| ui.opening.with(Option::is_some));
    // What it shows, and whether that is text, which can be searched.
    let shown_content = NodeRef::<html::Div>::new();
    // Active virtualized search provider (set by large `DiffView`, `None` for DOM-walked views).
    let virtual_lines = RwSignal::new_local(None::<VirtualLines>);
    let slides_full = RwSignal::new(false);
    // Shared immutable `Arc<ViewedPreview>` so reactive reads clone an 8-byte pointer rather than
    // duplicating up to 20,000 diff lines / table cells / archive entries (`P2-11`).
    let preview_kind = Memo::new(move |_| {
        ui.viewer.with(|attachment| {
            attachment.as_ref().map(|a| {
                Arc::new(ViewedPreview {
                    attachment: a.clone(),
                    kind: preview::kind(&a.name, &a.mime, &a.data),
                })
            })
        })
    });
    let searchable = Memo::new(move |_| {
        preview_kind.with(|entry| {
            entry.as_ref().is_some_and(|entry| {
                matches!(
                    entry.kind,
                    Kind::Code { .. }
                        | Kind::Markdown { .. }
                        | Kind::Diff(_)
                        | Kind::Table(_)
                        | Kind::Archive(_)
                        | Kind::Cards(_)
                )
            })
        })
    });
    // The streamed attachments being downloaded whole, keyed by `(peer, id)` -> generation token
    // (with matching cooperative `CancelSignal`s in `download_cancels`) so closing the viewer or
    // switching streams cancels in-flight downloads immediately (`P2-16`).
    let downloading = RwSignal::new(HashMap::<(AccountId, Vec<u8>), u64>::new());
    let download_cancels = StoredValue::new_local(HashMap::<u64, CancelSignal>::new());
    let next_download_id = StoredValue::new(0u64);
    let cancel_all_whole_downloads = move || {
        let _ = download_cancels.try_update_value(|map| {
            for (_, sig) in map.drain() {
                sig.cancel();
            }
        });
        let _ = downloading.try_update(HashMap::clear);
    };
    let fetching_whole = move || {
        ui.streaming.with(|streamed| {
            streamed.as_ref().is_some_and(|streamed| {
                downloading.with(|downloading| {
                    downloading
                        .contains_key(&(streamed.remote.peer, streamed.remote.pointer.id.clone()))
                })
            })
        })
    };
    let close = move || {
        // Only invalidate pending previews when closing an active viewer/opening/stream so a
        // queued native `close` event firing after a new file read starts cannot cancel it.
        let was_open = ui.viewer.with_untracked(Option::is_some)
            || ui.opening.with_untracked(Option::is_some)
            || ui.streaming.with_untracked(Option::is_some);
        if was_open {
            cancel_pending_previews();
        }
        if slides_full_screen() {
            document().exit_fullscreen();
        }
        slides_full.set(false);
        cancel_all_whole_downloads();
        ui.viewer.set(None);
        ui.opening.set(None);
        ui.streaming.set(None);
    };
    // Clear `ui.opening` once a file shows, and stop any active stream when something else shows.
    Effect::new(move || {
        let has_viewer = ui.viewer.with(Option::is_some);
        let has_opening = ui.opening.with(Option::is_some);
        if has_viewer && has_opening {
            ui.opening.set(None);
        }
        if (has_viewer || has_opening) && ui.streaming.with_untracked(Option::is_some) {
            ui.streaming.set(None);
        }
    });
    Effect::new(move |played: Option<Option<String>>| {
        let playing = ui
            .streaming
            .with(|streamed| streamed.as_ref().map(|streamed| streamed.url.clone()));
        if let Some(Some(played)) = played
            && playing.as_ref() != Some(&played)
        {
            cancel_all_whole_downloads();
            release(&played);
        }
        playing
    });
    // Native modal open/close lifecycle with invoking-control focus capture & restoration (including
    // stacked Viewer-over-Files modal transitions) (`P2-13`).
    Effect::new(move || {
        let open =
            ui.viewer.with(Option::is_some) || waiting.get() || ui.streaming.with(Option::is_some);
        if let Some(dialog_el) = dialog.get() {
            if open && !dialog_el.open() {
                if let Some(active) = document()
                    .active_element()
                    .and_then(|el| el.dyn_into::<web_sys::HtmlElement>().ok())
                {
                    let inside_viewer = dialog_el.contains(Some(active.as_ref()));
                    if !inside_viewer {
                        let _ = prev_focus.try_set_value(Some(active));
                    }
                }
                let _ = dialog_el.show_modal();
                focus_raf.schedule(move || {
                    if let Some(heading) = heading_ref.try_get_untracked().flatten() {
                        let _ = heading.focus();
                    }
                });
            } else if !open && dialog_el.open() {
                dialog_el.close();
                if let Some(target) = prev_focus.try_update_value(Option::take).flatten() {
                    focus_raf.schedule(move || {
                        if target.is_connected() {
                            let _ = target.focus();
                        }
                    });
                }
            }
        }
    });
    let content = move || {
        let Some(entry) = preview_kind.get() else {
            if let Some(streamed) = ui.streaming.get() {
                return Some(view! { <StreamedView streamed /> }.into_any());
            }
            return waiting.get().then(opening_view);
        };
        let safe_name = sanitize_filename(&entry.attachment.name);
        Some(match &entry.kind {
            Kind::Image(mime) => match image_url(&entry.attachment.data, mime) {
                Some(url) => view! { <ImageView url alt=safe_name /> }.into_any(),
                None => no_preview(),
            },
            Kind::Video(mime) => match blob_url(&entry.attachment.data, mime) {
                Some(url) => view! { <VideoView url /> }.into_any(),
                None => no_preview(),
            },
            Kind::Audio(mime) => match blob_url(&entry.attachment.data, mime) {
                Some(url) => view! {
                    <AudioView url name=safe_name data=entry.attachment.data.clone() own_url=true />
                }
                .into_any(),
                None => no_preview(),
            },
            Kind::Pdf => view! { <PdfView data=entry.attachment.data.clone() /> }.into_any(),
            Kind::Markdown { source } => {
                view! { <MarkdownView source=source.clone() slides_full /> }.into_any()
            }
            Kind::Code {
                text,
                language,
                original,
            } => view! {
                <CodeView text=text.clone() language=*language original=original.clone() />
            }
            .into_any(),
            Kind::Table(_) => table_view(Arc::clone(&entry)),
            Kind::Archive(_) => archive_view(Arc::clone(&entry)),
            Kind::Cards(cards) => cards_view(cards),
            Kind::Diff(_) => {
                view! { <DiffView preview=Arc::clone(&entry) virtual_lines /> }.into_any()
            }
            Kind::None => no_preview(),
        })
    };
    let title = move || {
        ui.viewer
            .with(|attachment| {
                attachment.as_ref().map(|a| {
                    format!(
                        "{} · {}",
                        sanitize_filename(&a.name),
                        size_u64(a.data.len() as u64)
                    )
                })
            })
            .or_else(|| {
                ui.streaming.with(|streamed| {
                    streamed.as_ref().map(|streamed| {
                        let pointer = &streamed.remote.pointer;
                        format!(
                            "{} · {}",
                            sanitize_filename(&pointer.name),
                            size_u64(pointer.size)
                        )
                    })
                })
            })
            .or_else(|| {
                ui.opening.with(|opening| {
                    opening
                        .as_ref()
                        .map(|o| format!("{} · {}", sanitize_filename(&o.name), size_u64(o.size)))
                })
            })
            .unwrap_or_default()
    };
    let on_cancel = move |event: ev::Event| {
        // Exit slide fullscreen first on Escape instead of closing the entire Viewer.
        if slides_full.get_untracked() || slides_full_screen() {
            event.prevent_default();
            if slides_full_screen() {
                document().exit_fullscreen();
            }
            slides_full.set(false);
            return;
        }
        // Invalidate pending previews immediately when native cancellation (e.g. Escape) begins,
        // before the queued `close` event runs, so an in-flight download finishing in that gap
        // cannot reopen the viewer and make `on_close` skip cleanup.
        close();
    };
    let on_close = move |_| {
        // Ignore stale queued native `close` events if the viewer has already reopened.
        if dialog.get_untracked().is_some_and(|d| !d.open()) {
            close();
            if let Some(target) = prev_focus.try_update_value(Option::take).flatten() {
                focus_raf.schedule(move || {
                    if target.is_connected() {
                        let _ = target.focus();
                    }
                });
            }
        }
    };
    view! {
        <dialog
            class="viewer"
            node_ref=dialog
            aria-labelledby=VIEWER_HEADING_ID
            on:cancel=on_cancel
            on:close=on_close
        >
            <div class="viewer-bar">
                <span id=VIEWER_HEADING_ID node_ref=heading_ref tabindex="-1">{title}</span>
                <div>
                    <Show when=move || searchable.get()>
                        <Search content=shown_content virtual_lines />
                    </Show>
                    <Show when=move || {
                        ui.viewer.with(Option::is_some) || ui.streaming.with(Option::is_some)
                    }>
                        <button
                            type="button"
                            class="btn icon small"
                            title="Download"
                            aria-label="Download"
                            disabled=fetching_whole
                            on:click=move |_| {
                                if let Some(attachment) = ui.viewer.get_untracked() {
                                    if !download(&attachment, download_anchor) {
                                        let display_name = sanitize_filename(&attachment.name);
                                        ui.notify(format!(
                                            "Could not save {display_name}; please try again."
                                        ));
                                    }
                                } else if let Some(streamed) = ui.streaming.get_untracked() {
                                    download_whole(
                                        streamed.remote,
                                        downloading,
                                        download_cancels,
                                        next_download_id,
                                        download_anchor,
                                    );
                                }
                            }
                        >
                            {icon(Icon::Download)}
                        </button>
                    </Show>
                    <button
                        type="button"
                        class="btn icon small"
                        title="Close"
                        aria-label="Close"
                        on:click=move |_| close()
                    >
                        {icon(Icon::Close)}
                    </button>
                </div>
            </div>
            <div class="viewer-content" node_ref=shown_content>{content}</div>
            <Toast />
            <IncomingCallPopover layer=IncomingCallLayer::Viewer />
        </dialog>
        <a hidden node_ref=download_anchor></a>
    }
}

#[cfg(test)]
mod tests {
    use super::{
        archive_summary_note,
        diff::{
            DEFAULT_DIFF_LINE_HEIGHT, OVERSCAN, VIRTUAL_THRESHOLD, scroll_top_for_line,
            virtual_window, widest_diff_sentinel_indices,
        },
        slide_scale_step,
    };
    use crate::preview::{DiffLine, Entry, Listing};

    #[test]
    fn virtual_window_handles_empty_and_small_inputs() {
        assert_eq!(virtual_window(0, 0.0, 600.0, 22.0, OVERSCAN), 0..0);
        assert_eq!(virtual_window(0, 500.0, 600.0, 22.0, OVERSCAN), 0..0);
        assert_eq!(virtual_window(1, 0.0, 600.0, 22.0, OVERSCAN), 0..1);
        assert_eq!(virtual_window(25, 0.0, 600.0, 22.0, OVERSCAN), 0..25);
    }

    #[test]
    fn virtual_window_clamps_at_start_and_end_with_overscan_40() {
        assert_eq!(OVERSCAN, 40);
        assert_eq!(VIRTUAL_THRESHOLD, 500);

        // Top of a 20,000-line diff: 20 visible rows (440 / 22) + 40 overscan below, clamped at 0.
        assert_eq!(virtual_window(20_000, 0.0, 440.0, 22.0, OVERSCAN), 0..60);

        // Near top (line 20 visible): 40 overscan above clamps to 0.
        assert_eq!(virtual_window(20_000, 440.0, 440.0, 22.0, OVERSCAN), 0..80);

        // Middle (line 15,000 visible): 20 visible + 40 above + 40 below.
        let scroll_15k = 15_000.0 * 22.0;
        assert_eq!(
            virtual_window(20_000, scroll_15k, 440.0, 22.0, OVERSCAN),
            14_960..15_060
        );

        // Bottom (last 20 lines visible): 40 overscan below clamps to 20,000.
        let scroll_end = 19_980.0 * 22.0;
        assert_eq!(
            virtual_window(20_000, scroll_end, 440.0, 22.0, OVERSCAN),
            19_940..20_000
        );

        // Exact partial row boundary: 440.1px exposes 21 rows (0..21) + 40 overscan = 0..61.
        assert_eq!(virtual_window(20_000, 0.0, 440.1, 22.0, OVERSCAN), 0..61);
    }

    #[test]
    fn virtual_window_clamps_negative_overscroll_and_invalid_dimensions() {
        // Negative rubber-band scrollTop clamps to 0.
        assert_eq!(virtual_window(1_000, -120.0, 440.0, 22.0, OVERSCAN), 0..60);

        // Scroll past document end still returns a valid clamped range.
        assert_eq!(
            virtual_window(1_000, 1_000_000.0, 440.0, 22.0, OVERSCAN),
            960..1_000
        );

        // Zero viewport height (pre-layout) mounts overscan around the scroll anchor.
        assert_eq!(virtual_window(1_000, 0.0, 0.0, 22.0, OVERSCAN), 0..40);
        assert_eq!(virtual_window(1_000, 0.0, 0.0, 22.0, 0), 0..0);

        // Non-finite or zero line height falls back cleanly to DEFAULT_DIFF_LINE_HEIGHT.
        let expected = virtual_window(1_000, 0.0, 440.0, DEFAULT_DIFF_LINE_HEIGHT, OVERSCAN);
        assert_eq!(virtual_window(1_000, 0.0, 440.0, 0.0, OVERSCAN), expected);
        assert_eq!(virtual_window(1_000, 0.0, 440.0, -5.0, OVERSCAN), expected);
        assert_eq!(
            virtual_window(1_000, 0.0, 440.0, f64::NAN, OVERSCAN),
            expected
        );
        assert_eq!(
            virtual_window(1_000, f64::NAN, f64::INFINITY, f64::INFINITY, OVERSCAN),
            0..40
        );
    }

    #[test]
    fn scroll_top_for_line_centers_target_and_clamps_top() {
        // Line 0 near top clamps to 0 rather than going negative.
        assert_eq!(scroll_top_for_line(0, 22.0, 600.0, 24.0), 0.0);

        // Line 15,000 centered in a 600px viewport with 24px top padding.
        let target = scroll_top_for_line(15_000, 22.0, 600.0, 24.0);
        assert_eq!(target, 24.0 + 15_000.0 * 22.0 + 11.0 - 300.0);

        // Invalid dimensions fall back safely without NaN.
        let fallback = scroll_top_for_line(100, 0.0, -10.0, f64::NAN);
        assert!(fallback.is_finite());
        assert_eq!(
            fallback,
            100.0 * DEFAULT_DIFF_LINE_HEIGHT + DEFAULT_DIFF_LINE_HEIGHT * 0.5
        );
    }

    #[test]
    fn archive_summary_distinguishes_folders_limits_and_damage() {
        // Directory-only incomplete listing must never report "The first 0 files" (`P3-05`).
        let dirs_only = Listing {
            entries: vec![
                Entry {
                    path: "a/".into(),
                    size: 0,
                    directory: true,
                    note: None,
                },
                Entry {
                    path: "b/".into(),
                    size: 0,
                    directory: true,
                    note: None,
                },
            ],
            complete: false,
            truncated_by_limit: true,
        };
        let note = archive_summary_note(&dirs_only);
        assert!(note.contains("2 folders"), "got: {note}");
        assert!(!note.contains("0 files"), "got: {note}");
        assert!(note.contains("preview limits"), "got: {note}");

        // Damaged listing reports archive interruption separately from preview limits.
        let damaged = Listing {
            entries: vec![Entry {
                path: "x.txt".into(),
                size: 42,
                directory: false,
                note: None,
            }],
            complete: false,
            truncated_by_limit: false,
        };
        let dmg_note = archive_summary_note(&damaged);
        assert!(dmg_note.contains("1 file"), "got: {dmg_note}");
        assert!(dmg_note.contains("ended unexpectedly"), "got: {dmg_note}");
    }

    #[test]
    fn diff_width_sentinels_and_slide_scale_quantize_cleanly() {
        let lines = vec![
            (DiffLine::Context, "short".to_string()),
            (DiffLine::Added, "+".repeat(120)),
            (DiffLine::Removed, "日本語".repeat(50)), // 150 chars, 300 display cols
        ];
        assert_eq!(widest_diff_sentinel_indices(&lines), vec![2]);

        let mixed = vec![
            (DiffLine::Added, "a".repeat(100)),   // 100 chars, 100 cols
            (DiffLine::Removed, "漢".repeat(60)), // 60 chars, 120 cols
        ];
        assert_eq!(widest_diff_sentinel_indices(&mixed), vec![0, 1]);

        // Tab-heavy line with fewer chars expands under `tab-size: 4` and is picked as col sentinel.
        let tabbed = vec![
            (DiffLine::Added, "a".repeat(20)),             // 20 chars, 20 cols
            (DiffLine::Removed, "\t\t\t\t\t\tfoo".into()), // 9 chars, 27 cols
        ];
        assert_eq!(widest_diff_sentinel_indices(&tabbed), vec![0, 1]);

        assert_eq!(slide_scale_step(960.0, 764.0), 100);
        assert_eq!(slide_scale_step(1920.0, 1464.0), 200);
        assert_eq!(slide_scale_step(320.0, 568.0), 35);
        assert_eq!(slide_scale_step(0.0, 0.0), 30);
        assert_eq!(slide_scale_step(5000.0, 5000.0), 250);
    }
}
