//! Structured preview renderers: incrementally chunked tables and archive listings (`Round 7d #11`),
//! and contact/event cards (`P2-11`, `P3-05`).

use std::sync::Arc;

use leptos::prelude::*;
use unicode_general_category::{GeneralCategory, get_general_category};

use crate::{
    app::common::RafSlot,
    preview::{self, Kind},
    util::size_u64,
};

use super::{ViewedPreview, no_preview};

/// Upper bound on rows mounted synchronously on first paint before remaining rows stream in.
pub(in crate::app) const TABLE_INITIAL_ROWS: usize = 120;
/// Upper bound on additional table rows mounted per animation frame for large CSV/TSV files.
pub(in crate::app) const TABLE_CHUNK_ROWS: usize = 150;
/// Target cell budget for the initial table paint so very wide CSVs stay responsive too.
const TABLE_INITIAL_CELLS: usize = 1_600;
/// Target cell budget per animation frame while streaming remaining table rows.
const TABLE_CHUNK_CELLS: usize = 2_400;
/// Archive entries mounted synchronously on first paint before remaining entries stream in.
pub(in crate::app) const ARCHIVE_INITIAL_ENTRIES: usize = 200;
/// Additional archive entries mounted per animation frame for large ZIP/TAR listings.
pub(in crate::app) const ARCHIVE_CHUNK_ENTRIES: usize = 300;

/// Compute a row batch size bounded by both `max_rows` and a per-frame `target_cells` budget so
/// wide tables (e.g. 100 columns) never mount tens of thousands of `<td>` elements in one frame.
pub(in crate::app) fn table_rows_per_chunk(
    cols: usize,
    target_cells: usize,
    max_rows: usize,
) -> usize {
    (target_cells / cols.max(1)).clamp(1, max_rows.max(1))
}

/// Advance an incremental structured-preview render cursor by `batch`, clamped to `total`.
pub(in crate::app) fn next_structured_chunk_end(shown: usize, total: usize, batch: usize) -> usize {
    shown.saturating_add(batch.max(1)).min(total)
}

fn schedule_chunked_growth(shown: RwSignal<usize>, total: usize, batch: usize, raf: RafSlot) {
    if shown.try_get_untracked().unwrap_or(total) >= total {
        return;
    }
    raf.schedule(move || {
        let Some(cur) = shown.try_get_untracked() else {
            return;
        };
        let next = next_structured_chunk_end(cur, total, batch);
        if next > cur {
            let _ = shown.try_set(next);
        }
        if next < total {
            schedule_chunked_growth(shown, total, batch, raf);
        }
    });
}

#[component]
fn TableView(preview: Arc<ViewedPreview>) -> impl IntoView {
    let (notice, header, total_rows, max_cols) = match &preview.kind {
        Kind::Table(table) => {
            let header = table.rows.first().cloned().unwrap_or_default();
            let total_rows = table.rows.len().saturating_sub(1);
            let max_cols = table.rows.iter().map(Vec::len).max().unwrap_or(1).max(1);
            (table.notice(), header, total_rows, max_cols)
        }
        _ => (None, Vec::new(), 0, 1),
    };
    let initial_rows = table_rows_per_chunk(max_cols, TABLE_INITIAL_CELLS, TABLE_INITIAL_ROWS);
    let chunk_rows = table_rows_per_chunk(max_cols, TABLE_CHUNK_CELLS, TABLE_CHUNK_ROWS);
    let preview = StoredValue::new(preview);
    let shown_rows = RwSignal::new(total_rows.min(initial_rows));
    let raf = RafSlot::new();
    if total_rows > initial_rows {
        schedule_chunked_growth(shown_rows, total_rows, chunk_rows, raf);
    }
    on_cleanup(move || raf.cancel());

    view! {
        <div class="table-preview">
            {notice.map(|notice| {
                view! {
                    <p class="preview-note" data-search-exclude="true">{notice}</p>
                }
            })}
            <Show when=move || shown_rows.get() < total_rows>
                <p class="preview-note" data-search-exclude="true" role="status">
                    {move || format!("Rendering {} of {total_rows} rows…", shown_rows.get())}
                </p>
            </Show>
            <table>
                <thead>
                    <tr>
                        {header
                            .into_iter()
                            .map(|cell| {
                                view! {
                                    <th>
                                        <div class="table-head-cell">{cell}</div>
                                    </th>
                                }
                            })
                            .collect_view()}
                    </tr>
                </thead>
                <tbody>
                    <For
                        each=move || 0..shown_rows.get()
                        key=|idx| *idx
                        children=move |idx| {
                            let cells = preview.with_value(|entry| match &entry.kind {
                                Kind::Table(table) => {
                                    table.rows.get(idx + 1).cloned().unwrap_or_default()
                                }
                                _ => Vec::new(),
                            });
                            view! {
                                <tr>
                                    {cells
                                        .into_iter()
                                        .map(|cell| view! { <td>{cell}</td> })
                                        .collect_view()}
                                </tr>
                            }
                        }
                    />
                </tbody>
            </table>
        </div>
    }
}

pub(super) fn table_view(preview: Arc<ViewedPreview>) -> AnyView {
    view! { <TableView preview /> }.into_any()
}

/// Strip control and Unicode format (including BiDi override) characters from an archive entry
/// path for safe display while preserving directory separators.
pub(in crate::app) fn sanitize_archive_path(path: &str) -> String {
    path.chars()
        .filter(|&ch| {
            !matches!(
                get_general_category(ch),
                GeneralCategory::Control | GeneralCategory::Format
            )
        })
        .collect()
}

/// Build an accurate human-readable summary for an archive listing distinguishing files vs
/// folders and separating preview cap truncation from parse/damage interruptions (`P3-05`).
pub(in crate::app) fn archive_summary_note(listing: &preview::Listing) -> String {
    let files = listing
        .entries
        .iter()
        .filter(|entry| !entry.directory)
        .count();
    let dirs = listing
        .entries
        .iter()
        .filter(|entry| entry.directory)
        .count();
    let total: u64 = listing
        .entries
        .iter()
        .fold(0u64, |acc, entry| acc.saturating_add(entry.size));

    let count_phrase = match (files, dirs) {
        (0, 0) => "0 files".to_string(),
        (0, 1) => "1 folder".to_string(),
        (0, d) => format!("{d} folders"),
        (1, 0) => "1 file".to_string(),
        (f, 0) => format!("{f} files"),
        (f, d) => {
            let f_unit = if f == 1 { "file" } else { "files" };
            let d_unit = if d == 1 { "folder" } else { "folders" };
            format!("{f} {f_unit}, {d} {d_unit}")
        }
    };
    let size_part = if files > 0 || total > 0 {
        format!(", {} unpacked", size_u64(total))
    } else {
        String::new()
    };

    if listing.complete {
        format!("{count_phrase}{size_part}")
    } else if listing.truncated_by_limit {
        format!(
            "Showing the first {count_phrase}{size_part}; preview limits were reached before listing the rest."
        )
    } else {
        format!(
            "Showing the first {count_phrase}{size_part}; the archive ended unexpectedly or could not be fully parsed."
        )
    }
}

#[component]
fn ArchiveView(preview: Arc<ViewedPreview>) -> impl IntoView {
    let (note, total_entries) = match &preview.kind {
        Kind::Archive(listing) => (archive_summary_note(listing), listing.entries.len()),
        _ => (String::new(), 0),
    };
    let preview = StoredValue::new(preview);
    let shown_entries = RwSignal::new(total_entries.min(ARCHIVE_INITIAL_ENTRIES));
    let raf = RafSlot::new();
    if total_entries > ARCHIVE_INITIAL_ENTRIES {
        schedule_chunked_growth(shown_entries, total_entries, ARCHIVE_CHUNK_ENTRIES, raf);
    }
    on_cleanup(move || raf.cancel());

    view! {
        <div class="archive">
            <p class="preview-note" data-search-exclude="true">{note}</p>
            <Show when=move || shown_entries.get() < total_entries>
                <p class="preview-note" data-search-exclude="true" role="status">
                    {move || format!("Listing {} of {total_entries} entries…", shown_entries.get())}
                </p>
            </Show>
            <ul>
                <For
                    each=move || 0..shown_entries.get()
                    key=|idx| *idx
                    children=move |idx| {
                        let Some((directory, path, length, badge_tag)) =
                            preview.with_value(|entry| {
                                let Kind::Archive(listing) = &entry.kind else {
                                    return None;
                                };
                                let item = listing.entries.get(idx)?;
                                let length = if item.directory {
                                    String::new()
                                } else {
                                    size_u64(item.size)
                                };
                                let path = sanitize_archive_path(&item.path);
                                let badge_tag = item.note.as_deref().map(sanitize_archive_path);
                                Some((item.directory, path, length, badge_tag))
                            })
                        else {
                            return ().into_any();
                        };
                        let badge = badge_tag.map(|safe_tag| {
                            let tag_title = safe_tag.clone();
                            view! {
                                " "
                                <span class="sec-badge classical" title=tag_title>
                                    {safe_tag}
                                </span>
                            }
                        });
                        view! {
                            <li class:directory=directory>
                                <span>{path}{badge}</span>
                                <span>{length}</span>
                            </li>
                        }
                        .into_any()
                    }
                />
            </ul>
        </div>
    }
}

pub(super) fn archive_view(preview: Arc<ViewedPreview>) -> AnyView {
    view! { <ArchiveView preview /> }.into_any()
}

pub(super) fn cards_view(cards: &preview::Cards) -> AnyView {
    if cards.items.is_empty() {
        return no_preview();
    }
    let notice = cards.notice();
    view! {
        <div class="cards">
            {notice.map(|notice| view! { <p class="preview-note">{notice}</p> })}
            {cards
                .items
                .iter()
                .map(|card| {
                    let title = if card.title.is_empty() {
                        "Untitled".to_string()
                    } else {
                        card.title.clone()
                    };
                    view! {
                        <section class="card">
                            <h3>{title}</h3>
                            <dl>
                                {card
                                    .fields
                                    .iter()
                                    .map(|(label, value)| {
                                        view! { <dt>{*label}</dt><dd>{value.clone()}</dd> }
                                    })
                                    .collect_view()}
                            </dl>
                        </section>
                    }
                })
                .collect_view()}
        </div>
    }
    .into_any()
}
