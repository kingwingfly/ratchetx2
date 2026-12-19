//! Structured preview renderers: tables, archive listings, and contact/event cards (`P2-11`, `P3-05`).

use leptos::prelude::*;
use unicode_general_category::{GeneralCategory, get_general_category};

use crate::{preview, util::size_u64};

use super::no_preview;

pub(super) fn table_view(table: &preview::Table) -> AnyView {
    let notice = table.notice();
    let mut rows = table.rows.iter();
    let header = rows.next();
    view! {
        <div class="table-preview">
            {notice.map(|notice| {
                view! {
                    <p class="preview-note" data-search-exclude="true">{notice}</p>
                }
            })}
            <table>
                <thead>
                    <tr>
                        {header
                            .into_iter()
                            .flat_map(|r| r.iter())
                            .map(|cell| {
                                view! {
                                    <th>
                                        <div class="table-head-cell">{cell.clone()}</div>
                                    </th>
                                }
                            })
                            .collect_view()}
                    </tr>
                </thead>
                <tbody>
                    {rows
                        .map(|row| {
                            view! {
                                <tr>
                                    {row.iter().map(|cell| view! { <td>{cell.clone()}</td> }).collect_view()}
                                </tr>
                            }
                        })
                        .collect_view()}
                </tbody>
            </table>
        </div>
    }
    .into_any()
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

pub(super) fn archive_view(listing: &preview::Listing) -> AnyView {
    let note = archive_summary_note(listing);
    view! {
        <div class="archive">
            <p class="preview-note">{note}</p>
            <ul>
                {listing
                    .entries
                    .iter()
                    .map(|entry| {
                        let length = if entry.directory {
                            String::new()
                        } else {
                            size_u64(entry.size)
                        };
                        let path = sanitize_archive_path(&entry.path);
                        let badge = entry.note.as_ref().map(|tag| {
                            let safe_tag = sanitize_archive_path(tag);
                            let tag_title = safe_tag.clone();
                            view! {
                                " "
                                <span class="sec-badge classical" title=tag_title>
                                    {safe_tag}
                                </span>
                            }
                        });
                        view! {
                            <li class:directory=entry.directory>
                                <span>{path}{badge}</span>
                                <span>{length}</span>
                            </li>
                        }
                    })
                    .collect_view()}
            </ul>
        </div>
    }
    .into_any()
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
