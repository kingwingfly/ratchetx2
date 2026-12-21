use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use leptos::{ev, html, prelude::*, task::spawn_local};
use pq_identity::AccountId;

use crate::{
    content,
    icon::{Icon, icon},
    preview::Sort,
    state::{Body, FileView, Ui},
    util::{CancelSignal, day, month, sanitize_filename, size_u64},
};

use super::{
    common::{ConfirmGuard, RafSlot, close_dialog, extension, ignore_repeated_activation},
    engine,
    media::{MediaThumb, Source, cancel_pending_previews, inline_media},
    ui,
};

/// The shelves of a chat's file browser, each holding files of some sorts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Shelf {
    All,
    Media,
    Documents,
    Code,
    Archives,
    Other,
}

impl Shelf {
    const ALL: [Self; 6] = [
        Self::All,
        Self::Media,
        Self::Documents,
        Self::Code,
        Self::Archives,
        Self::Other,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Media => "Media",
            Self::Documents => "Documents",
            Self::Code => "Code",
            Self::Archives => "Archives",
            Self::Other => "Other",
        }
    }

    /// Classify a [`Sort`] into its concrete (non-`All`) shelf.
    fn of(sort: Sort) -> Self {
        match sort {
            Sort::Image | Sort::Video | Sort::Audio => Self::Media,
            Sort::Document => Self::Documents,
            Sort::Code => Self::Code,
            Sort::Archive => Self::Archives,
            Sort::Other | Sort::Unknown => Self::Other,
        }
    }

    fn matches_item(self, item_shelf: Self) -> bool {
        self == Self::All || self == item_shelf
    }
}

/// Precomputed item counts for each [`Shelf`], calculated once per loaded file list.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ShelfCounts {
    all: usize,
    media: usize,
    documents: usize,
    code: usize,
    archives: usize,
    other: usize,
}

impl ShelfCounts {
    fn from_items(items: &[Arc<FileItemModel>]) -> Self {
        let mut counts = Self::default();
        for item in items {
            counts.all += 1;
            match item.shelf {
                Shelf::Media => counts.media += 1,
                Shelf::Documents => counts.documents += 1,
                Shelf::Code => counts.code += 1,
                Shelf::Archives => counts.archives += 1,
                Shelf::Other | Shelf::All => counts.other += 1,
            }
        }
        counts
    }

    fn get(self, shelf: Shelf) -> usize {
        match shelf {
            Shelf::All => self.all,
            Shelf::Media => self.media,
            Shelf::Documents => self.documents,
            Shelf::Code => self.code,
            Shelf::Archives => self.archives,
            Shelf::Other => self.other,
        }
    }
}

/// Resolve the active shelf after counts change so a selected shelf that dropped to zero
/// entries cleanly resets to [`Shelf::All`] instead of vanishing (`P3-06`).
fn effective_selected_shelf(selected: Shelf, counts: ShelfCounts) -> Shelf {
    if selected != Shelf::All && counts.get(selected) == 0 {
        Shelf::All
    } else {
        selected
    }
}

/// Ignore pointer multi-click bursts (`event.detail > 1`, e.g. accidental double-click) while
/// `DeleteFromServer` is already armed so the second half of a single double-click gesture cannot
/// immediately trigger permanent server deletion, while preserving keyboard activation (`detail == 0`)
/// and deliberate separate clicks (`detail == 1`) (`P3-07`).
pub(super) fn should_ignore_delete_click(is_armed: bool, click_detail: i32) -> bool {
    is_armed && click_detail > 1
}

/// Whether post-delete keyboard focus restoration is allowed given the current active element:
/// restores focus only when focus remained on the removed delete button or fell to the document
/// root (`None`/`<body>`/`<html>`), never stealing focus if the user already moved elsewhere.
fn active_element_allows_focus_restore(
    active_tag: Option<&str>,
    active_is_delete_button: bool,
) -> bool {
    active_is_delete_button
        || active_tag.is_none()
        || active_tag
            .is_some_and(|tag| tag.eq_ignore_ascii_case("body") || tag.eq_ignore_ascii_case("html"))
}

/// Stable `<For>` key for a file row or tile in [`FileBrowser`].
///
/// Tracks attachment identity and structural state so unchanged entries keep their DOM,
/// thumbnails, and observers mounted across refreshes while entries whose upload completes,
/// fails, or changes attachment pointer remount with fresh handlers and delete targets.
/// Pure `deletable -> gone` transitions preserve the same key (`can_delete_or_gone`) and update
/// reactively via `listed_gone`, preventing focus loss right after server deletion.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FileItemKey {
    conversation_gen: u64,
    index: u64,
    sort: Sort,
    is_local: bool,
    failed: bool,
    can_delete_or_gone: bool,
    outgoing: bool,
    has_preview: bool,
    remote_id: Option<Vec<u8>>,
    display_name: String,
    formatted_size: String,
    day_label: String,
}

/// Target metadata for deleting a remote attachment from the server.
#[derive(Debug, Clone, PartialEq)]
struct DeleteTarget {
    peer: AccountId,
    index: u64,
    conversation_gen: u64,
    pointer: content::AttachmentPointer,
}

/// Precomputed view model for a single entry in [`FileBrowser`].
///
/// Built once when the chat's file list loads so switching shelves or updating reactive
/// deletion/gone state never re-sanitizes filenames, re-classifies media, or re-formats sizes and
/// localized dates.
#[derive(Debug, Clone, PartialEq)]
struct FileItemModel {
    /// Stable history-entry index in the chat.
    index: u64,
    /// Conversation generation owning this file entry (paired with `index` as stable `<For>` key).
    conversation_gen: u64,
    sort: Sort,
    /// Concrete non-`All` shelf classification derived from `sort`.
    shelf: Shelf,
    display_name: String,
    extension: String,
    formatted_size: String,
    day_label: String,
    sender_label: String,
    month_label: String,
    is_local: bool,
    listed_gone: bool,
    failed: bool,
    deletable: bool,
    outgoing: bool,
    remote_id: Option<Vec<u8>>,
    source: Source,
    preview_source: Option<Source>,
    delete_target: Option<DeleteTarget>,
}

impl FileItemModel {
    fn from_view(
        file: &FileView,
        from: &str,
        format_month: &impl Fn(u64) -> String,
        format_day: &impl Fn(u64) -> String,
    ) -> Option<Self> {
        let source = Source::of(&file.body)?;
        let display_name = sanitize_filename(&file.name);
        let ext = extension(&display_name);
        let sender_label = if file.outgoing {
            "sent by you".to_string()
        } else {
            format!("from {from}")
        };
        let preview_source = inline_media(&file.body).map(|(src, _)| src);
        let remote_id = match &file.body {
            Body::Remote(remote) => Some(remote.pointer.id.clone()),
            _ => None,
        };
        let delete_target = match &file.body {
            Body::Remote(remote) if file.deletable => Some(DeleteTarget {
                peer: remote.peer,
                index: file.index,
                conversation_gen: file.conversation_gen,
                pointer: remote.pointer.clone(),
            }),
            _ => None,
        };
        Some(Self {
            index: file.index,
            conversation_gen: file.conversation_gen,
            sort: file.sort,
            shelf: Shelf::of(file.sort),
            display_name,
            extension: ext,
            formatted_size: size_u64(file.size),
            day_label: format_day(file.at),
            sender_label,
            month_label: format_month(file.at),
            is_local: matches!(file.body, Body::File(_)),
            listed_gone: file.gone,
            failed: file.failed,
            deletable: file.deletable,
            outgoing: file.outgoing,
            remote_id,
            source,
            preview_source,
            delete_target,
        })
    }

    fn item_key(&self) -> FileItemKey {
        FileItemKey {
            conversation_gen: self.conversation_gen,
            index: self.index,
            sort: self.sort,
            is_local: self.is_local,
            failed: self.failed,
            can_delete_or_gone: self.deletable || self.listed_gone,
            outgoing: self.outgoing,
            has_preview: self.preview_source.is_some(),
            remote_id: self.remote_id.clone(),
            display_name: self.display_name.clone(),
            formatted_size: self.formatted_size.clone(),
            day_label: self.day_label.clone(),
        }
    }

    fn details_base(&self) -> String {
        format!(
            "{} · {} · {}",
            self.formatted_size, self.day_label, self.sender_label
        )
    }

    fn reactive_state(
        &self,
        peer: AccountId,
        deleted: RwSignal<HashSet<(u64, u64)>>,
        listed_gone: Memo<HashSet<(u64, u64)>>,
        ui: Ui,
    ) -> FileItemState {
        let conversation_gen = self.conversation_gen;
        let index = self.index;
        let initial_gone = self.listed_gone;
        let is_local = self.is_local;
        let failed = self.failed;
        let deletable = self.deletable;
        let outgoing = self.outgoing;
        // Memoize the per-item boolean so unrelated file deletions updating shared sets never
        // re-run this row's delete control branch or reset its confirmation/busy state (`Round 8a #6`).
        let gone = Memo::new(move |_| {
            initial_gone
                || listed_gone.with(|gone| gone.contains(&(conversation_gen, index)))
                || deleted.with(|deleted| deleted.contains(&(conversation_gen, index)))
                || ui.gone.with(|gone| gone.contains(&(peer, index)))
        });
        let status = Signal::derive(move || {
            file_status_suffix(is_local, gone.get(), failed, deletable, outgoing)
        });
        FileItemState { gone, status }
    }
}

/// Reactive lifecycle signals shared by [`file_tile`] and [`file_row`].
#[derive(Clone, Copy)]
struct FileItemState {
    gone: Memo<bool>,
    status: Signal<Option<&'static str>>,
}

/// Files belonging to a single month heading in newest-first order.
#[derive(Debug, Clone, PartialEq)]
struct MonthGroup {
    month: String,
    items: Vec<Arc<FileItemModel>>,
}

/// Memoized view snapshot pairing the active [`Shelf`] with its grouped month sections so
/// switching between `All` and `Media` always triggers a layout change (`.file-list` vs
/// `.file-grid`) even when every file in the chat is media.
#[derive(Debug, Clone, PartialEq)]
struct ShelfGroups {
    shelf: Shelf,
    groups: Vec<MonthGroup>,
}

fn build_file_models(
    files: &[FileView],
    from: &str,
    format_month: impl Fn(u64) -> String,
    format_day: impl Fn(u64) -> String,
) -> Vec<Arc<FileItemModel>> {
    files
        .iter()
        .filter_map(|file| FileItemModel::from_view(file, from, &format_month, &format_day))
        .map(Arc::new)
        .collect()
}

/// Filter `items` to `shelf` and group entries by their precomputed month bucket, preserving
/// first-seen newest-first month order and item order while consolidating noncontiguous repeated
/// months so every `<For>` month section key stays unique and no entries are lost.
fn group_by_month(items: &[Arc<FileItemModel>], shelf: Shelf) -> Vec<MonthGroup> {
    let mut groups: Vec<MonthGroup> = Vec::new();
    let mut index_by_month: HashMap<&str, usize> = HashMap::new();
    for item in items.iter().filter(|item| shelf.matches_item(item.shelf)) {
        if let Some(&idx) = index_by_month.get(item.month_label.as_str()) {
            groups[idx].items.push(Arc::clone(item));
        } else {
            let idx = groups.len();
            index_by_month.insert(item.month_label.as_str(), idx);
            groups.push(MonthGroup {
                month: item.month_label.clone(),
                items: vec![Arc::clone(item)],
            });
        }
    }
    groups
}

/// Coarse state of the loaded file list so live refreshes keep the keyed `<For>` sections
/// mounted instead of tearing down thumbnails and observers (`P2-12`).
#[derive(Debug, Clone, PartialEq, Eq)]
enum FilesListStatus {
    Loading,
    Error(String),
    Empty,
    Ready,
}

/// Pure non-starving scan scheduler for [`FileBrowser`] (`Round 8a #7`): lets an active scan
/// finish and publish a valid snapshot while coalescing all revisions that arrived mid-scan into
/// one follow-up pass, canceling immediately ONLY on teardown or conversation invalidation.
#[derive(Debug, Default)]
struct FileScanScheduler {
    in_flight: bool,
    followup_queued: bool,
    active_gen: u64,
}

impl FileScanScheduler {
    /// Record a `files_revision` update. Returns `Some(scan_gen)` if a new scan loop should start,
    /// or `None` if an active scan is already running (which will run one coalesced follow-up).
    fn on_revision(&mut self) -> Option<u64> {
        self.followup_queued = true;
        if self.in_flight {
            return None;
        }
        self.in_flight = true;
        self.followup_queued = false;
        self.active_gen = self.active_gen.wrapping_add(1).max(1);
        Some(self.active_gen)
    }

    /// Whether a completed scan for `scan_gen` should publish its result (true as long as it was
    /// not invalidated by teardown or conversation replacement — even when a follow-up is queued).
    fn should_publish(&self, scan_gen: u64, cancelled: bool) -> bool {
        !cancelled && self.in_flight && self.active_gen == scan_gen
    }

    /// Finish the current scan iteration and return `Some(next_gen)` if a coalesced follow-up is
    /// queued, or `None` to go idle.
    fn finish_iteration(&mut self, scan_gen: u64) -> Option<u64> {
        if !self.in_flight || self.active_gen != scan_gen {
            return None;
        }
        if self.followup_queued {
            self.followup_queued = false;
            self.active_gen = self.active_gen.wrapping_add(1).max(1);
            Some(self.active_gen)
        } else {
            self.in_flight = false;
            None
        }
    }

    /// Immediately invalidate any active scan (on teardown or conversation generation change).
    fn invalidate(&mut self) {
        self.followup_queued = false;
        self.in_flight = false;
        self.active_gen = self.active_gen.wrapping_add(1).max(1);
    }
}

/// The files of the chat with `peer`, on shelves by their sort, which their contents tell as
/// well as their names, and by month, newest first. Media shows as a grid, images as thumbnails;
/// the rest as a list. Each opens in the viewer.
#[component]
pub(super) fn FileBrowser(peer: AccountId) -> impl IntoView {
    let ui = ui();
    let label = ui
        .contact(&peer)
        .map(|contact| contact.label())
        .unwrap_or_default();
    let files = RwSignal::new(None::<Result<Vec<FileView>, String>>);
    let here = StoredValue::new(());
    // Tag the active cancellation handle with its `scan_gen` so an invalidated scan completing
    // late can never clear a successor scan's cancel signal (`Round 8a diff #10`).
    let active_scan_cancel = StoredValue::new_local(None::<(u64, CancelSignal)>);
    let scheduler = StoredValue::new_local(FileScanScheduler::default());
    let current_conv_gen = Memo::new(move |_| ui.contact(&peer).map(|c| c.conversation_gen));

    // Coalesce bursty `files_revision` bumps without starving: let the active paginated scan
    // complete and publish its snapshot, then run one follow-up pass for any accumulated revisions
    // (`P2-12`, `Round 8a #7`). Cancel immediately ONLY on teardown or conversation invalidation.
    Effect::new(move |prev_conv: Option<Option<u64>>| {
        let _rev = ui.files_revision.get();
        let next_conv = current_conv_gen.get();
        let conversation_changed = prev_conv.is_some_and(|prev| prev != next_conv);
        if conversation_changed {
            if let Some(Some((_, sig))) = active_scan_cancel.try_update_value(Option::take) {
                sig.cancel();
            }
            let _ = scheduler.try_update_value(FileScanScheduler::invalidate);
        }
        let Some(first_gen) = scheduler
            .try_update_value(FileScanScheduler::on_revision)
            .flatten()
        else {
            return next_conv;
        };
        spawn_local(async move {
            let mut scan_gen = first_gen;
            loop {
                if here.try_get_value().is_none() {
                    let _ = scheduler.try_update_value(FileScanScheduler::invalidate);
                    break;
                }
                let still_owner = scheduler
                    .try_with_value(|s| s.should_publish(scan_gen, false))
                    .unwrap_or(false);
                if !still_owner {
                    break;
                }
                let cancel = CancelSignal::default();
                let _ = active_scan_cancel.try_set_value(Some((scan_gen, cancel.clone())));
                match engine().files_cancellable(peer, Some(&cancel)).await {
                    Ok(Some(listed)) => {
                        let publish = here.try_get_value().is_some()
                            && scheduler
                                .try_with_value(|s| {
                                    s.should_publish(scan_gen, cancel.is_cancelled())
                                })
                                .unwrap_or(false);
                        if publish {
                            let _ = files.try_set(Some(Ok(listed)));
                        }
                    }
                    Ok(None) => {
                        // Scan cancelled by cleanup or conversation invalidation.
                    }
                    Err(err) => {
                        let publish = here.try_get_value().is_some()
                            && scheduler
                                .try_with_value(|s| {
                                    s.should_publish(scan_gen, cancel.is_cancelled())
                                })
                                .unwrap_or(false);
                        if publish {
                            let _ = files.try_set(Some(Err(err)));
                        }
                    }
                }
                let Some(next_gen) = scheduler
                    .try_update_value(|s| s.finish_iteration(scan_gen))
                    .flatten()
                else {
                    let _ = active_scan_cancel.try_update_value(|slot| {
                        if slot.as_ref().is_some_and(|(gen_id, _)| *gen_id == scan_gen) {
                            *slot = None;
                        }
                    });
                    break;
                };
                scan_gen = next_gen;
            }
        });
        next_conv
    });

    // Closing Files invalidates any in-flight history scan or preview setup started from it.
    on_cleanup(move || {
        let _ = scheduler.try_update_value(FileScanScheduler::invalidate);
        if let Some(Some((_, sig))) = active_scan_cancel.try_update_value(Option::take) {
            sig.cancel();
        }
        cancel_pending_previews();
    });

    // What was deleted from the server since, keyed by `(conversation_gen, index)`, plus active
    // in-flight deletions preserved across shelf switches and unrelated file updates (`Round 8a #6`).
    let deleted = RwSignal::new(HashSet::<(u64, u64)>::new());
    let deleting = RwSignal::new(HashSet::<(u64, u64)>::new());
    let shelf = RwSignal::new(Shelf::All);
    let from = label.clone();

    // Build precomputed `FileItemModel`s once when `files` loads so shelf switches never re-run
    // filename sanitization, media sniffing, or `Intl.DateTimeFormat`.
    let models = Memo::new(move |_| {
        files.with(|listed| {
            listed.as_ref().map(|res| {
                res.as_ref()
                    .map(|files| build_file_models(files, &from, month, day))
                    .map_err(Clone::clone)
            })
        })
    });
    let shelf_counts = Memo::new(move |_| {
        models.with(|listed| match listed {
            Some(Ok(items)) => ShelfCounts::from_items(items),
            _ => ShelfCounts::default(),
        })
    });
    let listed_gone = Memo::new(move |_| {
        models.with(|listed| match listed {
            Some(Ok(items)) => items
                .iter()
                .filter(|item| item.listed_gone)
                .map(|item| (item.conversation_gen, item.index))
                .collect::<HashSet<_>>(),
            _ => HashSet::new(),
        })
    });

    // Reset an unavailable shelf back to `All` if its entries disappear (`P3-06`).
    Effect::new(move || {
        let counts = shelf_counts.get();
        let cur = shelf.get_untracked();
        let next = effective_selected_shelf(cur, counts);
        if next != cur {
            let _ = shelf.try_set(next);
        }
    });

    let month_groups = Memo::new(move |_| {
        let current_shelf = shelf.get();
        models.with(|listed| {
            listed.as_ref().map(|res| {
                res.as_ref()
                    .map(|items| ShelfGroups {
                        shelf: current_shelf,
                        groups: group_by_month(items, current_shelf),
                    })
                    .map_err(Clone::clone)
            })
        })
    });
    let list_status = Memo::new(move |_| {
        month_groups.with(|state| match state {
            None => FilesListStatus::Loading,
            Some(Err(e)) => FilesListStatus::Error(e.clone()),
            Some(Ok(ShelfGroups { groups, .. })) if groups.is_empty() => FilesListStatus::Empty,
            Some(Ok(_)) => FilesListStatus::Ready,
        })
    });
    let month_keys = Memo::new(move |_| {
        month_groups.with(|state| match state {
            Some(Ok(ShelfGroups { shelf, groups })) => groups
                .iter()
                .map(|g| (*shelf, g.month.clone()))
                .collect::<Vec<_>>(),
            _ => Vec::new(),
        })
    });

    let shelves = move || {
        let counts = shelf_counts.get();
        Shelf::ALL
            .into_iter()
            .filter(|of| *of == Shelf::All || counts.get(*of) > 0)
            .map(|of| {
                let count = counts.get(of);
                view! {
                    <button
                        type="button"
                        class="btn small toggle"
                        class:on=move || shelf.get() == of
                        aria-pressed=move || (shelf.get() == of).to_string()
                        on:click=move |_| shelf.set(of)
                    >
                        {format!("{} {count}", of.label())}
                    </button>
                }
            })
            .collect_view()
    };
    let months = move || match list_status.get() {
        FilesListStatus::Loading => view! { <p class="empty">"Reading the chat…"</p> }.into_any(),
        FilesListStatus::Error(e) => view! { <p class="error">{e}</p> }.into_any(),
        FilesListStatus::Empty => view! { <p class="empty">"No files here yet."</p> }.into_any(),
        FilesListStatus::Ready => view! {
            <For
                each=move || month_keys.get()
                key=|pair: &(Shelf, String)| pair.clone()
                children=move |(active_shelf, month_name)| {
                    let heading = month_name.clone();
                    let month_items = Memo::new(move |_| {
                        month_groups.with(|state| match state {
                            Some(Ok(ShelfGroups { shelf: s, groups })) if *s == active_shelf => {
                                groups
                                    .iter()
                                    .find(|g| g.month == month_name)
                                    .map(|g| g.items.clone())
                                    .unwrap_or_default()
                            }
                            _ => Vec::new(),
                        })
                    });
                    let body = if active_shelf == Shelf::Media {
                        view! {
                            <div class="file-grid">
                                <For
                                    each=move || month_items.get()
                                    key=|item| item.item_key()
                                    children=move |item| {
                                        file_tile(peer, item, deleted, deleting, listed_gone)
                                    }
                                />
                            </div>
                        }
                        .into_any()
                    } else {
                        view! {
                            <div class="file-list">
                                <For
                                    each=move || month_items.get()
                                    key=|item| item.item_key()
                                    children=move |item| {
                                        file_row(peer, item, deleted, deleting, listed_gone)
                                    }
                                />
                            </div>
                        }
                        .into_any()
                    };
                    view! {
                        <section>
                            <h3>{heading}</h3>
                            {body}
                        </section>
                    }
                }
            />
        }
        .into_any(),
    };
    view! {
        <div class="files modal-shell">
            <div class="modal-header">
                <h2 id=super::common::MODAL_HEADING_ID tabindex="-1">"Files"</h2>
                <button
                    type="button"
                    class="btn icon quiet modal-close"
                    aria-label="Close"
                    title="Close"
                    on:click=move |_| close_dialog()
                >
                    {icon(Icon::Close)}
                </button>
            </div>
            <div class="files-body">
                <p>
                    {format!(
                        "What you and {label} sent each other, newest first, sorted by what they are."
                    )}
                </p>
                <p class="hint">
                    "All files are sent as end-to-end encrypted attachments stored temporarily on the \
                     server, cached locally once downloaded, and deletable from the server by either \
                     peer."
                </p>
                <div class="shelves" role="group" aria-label="Filter files by type">{shelves}</div>
                <div class="file-months">{months}</div>
            </div>
        </div>
    }
}

/// Compute the concise lifecycle status suffix for a file in `FileBrowser` (list row and tile).
pub(super) fn file_status_suffix(
    is_local: bool,
    gone: bool,
    failed: bool,
    deletable: bool,
    outgoing: bool,
) -> Option<&'static str> {
    if is_local {
        Some(if failed { "not sent" } else { "stored locally" })
    } else if gone {
        Some("no longer on the server")
    } else if failed {
        Some("upload cancelled")
    } else if deletable {
        Some("on server")
    } else if outgoing {
        Some("waiting to upload")
    } else {
        None
    }
}

fn delete_button(
    target: Option<DeleteTarget>,
    gone: Memo<bool>,
    deleted: RwSignal<HashSet<(u64, u64)>>,
    deleting: RwSignal<HashSet<(u64, u64)>>,
    described_by: String,
    return_focus_to: NodeRef<html::Button>,
    restore_focus_raf: RafSlot,
) -> Option<AnyView> {
    target.map(|target| {
        let pointer = StoredValue::new(target.pointer);
        let described_by = StoredValue::new(described_by);
        view! {
            <Show when=move || !gone.get()>
                <DeleteFromServer
                    peer=target.peer
                    index=target.index
                    conversation_gen=target.conversation_gen
                    pointer=pointer.get_value()
                    deleted
                    deleting
                    described_by=described_by.get_value()
                    return_focus_to
                    restore_focus_raf
                />
            </Show>
        }
        .into_any()
    })
}

/// `item` as a tile of the file browser's grid of media: its preview, which for audio, which may
/// have no cover, goes with its name, plus gone/cancelled status and server-delete action matching
/// list rows.
fn file_tile(
    peer: AccountId,
    item: Arc<FileItemModel>,
    deleted: RwSignal<HashSet<(u64, u64)>>,
    deleting: RwSignal<HashSet<(u64, u64)>>,
    listed_gone: Memo<HashSet<(u64, u64)>>,
) -> AnyView {
    let state = item.reactive_state(peer, deleted, listed_gone, ui());
    let open_btn = NodeRef::<html::Button>::new();
    let restore_focus_raf = RafSlot::new();
    let source = item.source.clone();
    let is_local = item.is_local;
    let failed = item.failed;
    let base_name = item.display_name.clone();
    let tile_name = base_name.clone();
    let sr_name = base_name.clone();
    let name_id = format!("file-tile-name-{}-{}", item.conversation_gen, item.index);
    let title = move || match state.status.get() {
        Some(status) => format!("{base_name} ({status})"),
        None => base_name.clone(),
    };
    let delete = delete_button(
        item.delete_target.clone(),
        state.gone,
        deleted,
        deleting,
        name_id.clone(),
        open_btn,
        restore_focus_raf,
    );
    view! {
        <div class="tile" class:gone=move || state.gone.get() || failed>
            <button
                type="button"
                class="tile-open"
                node_ref=open_btn
                title=title
                on:click=move |_| source.open()
            >
                <MediaThumb source=item.preview_source.clone() sort=item.sort />
                {if item.sort == Sort::Audio {
                    view! { <span class="tile-name" id=name_id.clone()>{tile_name}</span> }.into_any()
                } else {
                    view! { <span class="sr-only" id=name_id.clone()>{sr_name}</span> }.into_any()
                }}
            </button>
            {move || {
                if state.gone.get() {
                    Some(
                        view! {
                            <span class="tile-status" title="No longer on the server">"Off server"</span>
                        }
                        .into_any(),
                    )
                } else if failed {
                    Some(
                        view! {
                            <span class="tile-status" title="Upload cancelled or failed">
                                {if is_local { "Not sent" } else { "Cancelled" }}
                            </span>
                        }
                        .into_any(),
                    )
                } else {
                    None
                }
            }}
            {delete}
        </div>
    }
    .into_any()
}

/// `item` as a row of the file browser's list: its extension, name, size and day, and who sent
/// it; whether it is stored locally or on the server (or gone/cancelled).
fn file_row(
    peer: AccountId,
    item: Arc<FileItemModel>,
    deleted: RwSignal<HashSet<(u64, u64)>>,
    deleting: RwSignal<HashSet<(u64, u64)>>,
    listed_gone: Memo<HashSet<(u64, u64)>>,
) -> AnyView {
    let state = item.reactive_state(peer, deleted, listed_gone, ui());
    let open_btn = NodeRef::<html::Button>::new();
    let restore_focus_raf = RafSlot::new();
    let source = item.source.clone();
    let details_base = item.details_base();
    let details = move || match state.status.get() {
        Some(status) => format!("{details_base} · {status}"),
        None => details_base.clone(),
    };
    let display_name = item.display_name.clone();
    let title = display_name.clone();
    let name_id = format!("file-row-name-{}-{}", item.conversation_gen, item.index);
    // Media shows its preview, the rest its extension.
    let mark = if item.shelf == Shelf::Media {
        view! {
            <span class="row-preview">
                <MediaThumb source=item.preview_source.clone() sort=item.sort />
            </span>
        }
        .into_any()
    } else {
        view! { <span class="file-icon">{item.extension.clone()}</span> }.into_any()
    };
    // An attachment on the server, sent or received, which either peer can delete, until it is.
    let delete = delete_button(
        item.delete_target.clone(),
        state.gone,
        deleted,
        deleting,
        name_id.clone(),
        open_btn,
        restore_focus_raf,
    );
    view! {
        <div class="file-entry">
            <button
                type="button"
                class="file-row"
                node_ref=open_btn
                title=title
                on:click=move |_| source.open()
            >
                {mark}
                <span>
                    <strong id=name_id>{display_name}</strong>
                    <span>{details}</span>
                </span>
            </button>
            {delete}
        </div>
    }
    .into_any()
}

/// Deletes the attachment `pointer`, of the history entry `index` of the chat with `peer`, sent
/// or received, from the server, once pressed twice, which a notice asks for, as the button is
/// only an icon: neither of them can download it any more, though what they downloaded stays.
/// Its upload, if still going, stops. Once deleted, it is among `deleted`; the entry keeps it.
#[component]
fn DeleteFromServer(
    peer: AccountId,
    index: u64,
    conversation_gen: u64,
    pointer: content::AttachmentPointer,
    deleted: RwSignal<HashSet<(u64, u64)>>,
    deleting: RwSignal<HashSet<(u64, u64)>>,
    described_by: String,
    return_focus_to: NodeRef<html::Button>,
    restore_focus_raf: RafSlot,
) -> impl IntoView {
    let delete_key = (conversation_gen, index);
    let confirm = ConfirmGuard::new();
    let is_deleting = Memo::new(move |_| deleting.with(|set| set.contains(&delete_key)));
    let btn_ref = NodeRef::<html::Button>::new();
    let safe_name = sanitize_filename(&pointer.name);
    let label = ui()
        .contact(&peer)
        .map(|contact| contact.label())
        .unwrap_or_default();
    let what = move || {
        if is_deleting.get() {
            "Deleting it from the server…".to_string()
        } else if confirm.is_armed() {
            format!("Delete it from the server, for you and {label}?")
        } else {
            "Delete from the server".to_string()
        }
    };
    let click = move |event: ev::MouseEvent| {
        if is_deleting.get_untracked() {
            return;
        }
        // Ignore the second click of an accidental double-click while already armed (`P3-07`).
        if should_ignore_delete_click(confirm.is_armed_untracked(), event.detail()) {
            return;
        }
        if !confirm.confirm_or_arm() {
            ui().notify(format!(
                "Press again to delete {safe_name} from the server: neither of you can download it \
                 any more; what you downloaded stays."
            ));
            return;
        }
        let had_focus = document().active_element().is_some_and(|active| {
            btn_ref
                .try_get_untracked()
                .flatten()
                .is_some_and(|btn| active.is_same_node(Some(btn.as_ref())))
        });
        let inserted = deleting
            .try_update(|set| set.insert(delete_key))
            .unwrap_or(false);
        if !inserted {
            return;
        }
        let pointer = pointer.clone();
        let safe_name = safe_name.clone();
        spawn_local(async move {
            let result = engine()
                .delete_attachment_for_gen(peer, index, conversation_gen, &pointer)
                .await;
            let _ = deleting.try_update(|set| {
                set.remove(&delete_key);
            });
            match result {
                Ok(()) => {
                    let _ = deleted.try_update(|deleted| deleted.insert(delete_key));
                    ui().notify(format!("{safe_name} is deleted from the server"));
                    // Recover focus onto the surviving sibling row/tile trigger via the row's
                    // `RafSlot` when removing this button would otherwise drop focus to `<body>`,
                    // without stealing focus if the user already moved elsewhere (`P2-13`).
                    if had_focus {
                        restore_focus_raf.schedule(move || {
                            let active = document().active_element();
                            let active_tag = active.as_ref().map(|el| el.tag_name());
                            let active_is_btn = active.as_ref().is_some_and(|el| {
                                btn_ref
                                    .try_get_untracked()
                                    .flatten()
                                    .is_some_and(|btn| el.is_same_node(Some(btn.as_ref())))
                            });
                            if active_element_allows_focus_restore(
                                active_tag.as_deref(),
                                active_is_btn,
                            ) && let Some(target) = return_focus_to.try_get_untracked().flatten()
                                && target.is_connected()
                            {
                                let _ = target.focus();
                            }
                        });
                    }
                }
                Err(e) => {
                    ui().notify(e);
                }
            }
        });
    };
    view! {
        <button
            type="button"
            node_ref=btn_ref
            class="btn icon small quiet delete-remote"
            class:asked=move || confirm.is_armed()
            title=what.clone()
            aria-label=what
            aria-describedby=described_by
            disabled=move || is_deleting.get()
            on:keydown=ignore_repeated_activation
            on:click=click
        >
            {icon(Icon::Delete)}
        </button>
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{LocalFile, RemoteFile};

    fn local_file_view(
        index: u64,
        at: u64,
        name: &str,
        sort: Sort,
        media: Option<&str>,
    ) -> FileView {
        let peer = AccountId::from_bytes([0x11; 32]);
        FileView {
            index,
            conversation_gen: 1,
            at,
            outgoing: true,
            deletable: false,
            gone: false,
            failed: false,
            name: name.to_string(),
            size: 2_000,
            sort,
            body: Body::File(LocalFile {
                peer,
                index,
                name: name.to_string(),
                mime: "application/octet-stream".to_string(),
                size: 2_000,
                media: media.map(str::to_string),
                data: None,
            }),
        }
    }

    fn remote_file_view(
        index: u64,
        at: u64,
        name: &str,
        mime: &str,
        size: u64,
        sort: Sort,
        deletable: bool,
    ) -> FileView {
        let peer = AccountId::from_bytes([0x22; 32]);
        let pointer = content::AttachmentPointer {
            id: vec![0xAA; 16],
            key: vec![0xBB; 32],
            size,
            name: name.to_string(),
            mime: mime.to_string(),
            expires: 0,
            voice_note: false,
            duration_ms: 0,
            waveform: Vec::new(),
        };
        FileView {
            index,
            conversation_gen: 1,
            at,
            outgoing: false,
            deletable,
            gone: false,
            failed: false,
            name: name.to_string(),
            size,
            sort,
            body: Body::Remote(RemoteFile {
                peer,
                conversation_gen: 1,
                index,
                pointer,
                clock: index,
                gone: false,
            }),
        }
    }

    fn stub_month(at: u64) -> String {
        match at / 100 {
            3 => "November 2026".to_string(),
            2 => "October 2026".to_string(),
            _ => "September 2026".to_string(),
        }
    }

    fn stub_day(at: u64) -> String {
        format!("Day {}", at % 100)
    }

    #[test]
    fn file_item_model_derives_sanitized_metadata_preview_and_delete_target() {
        let peer = AccountId::from_bytes([0x22; 32]);
        // Remote deletable image within inline preview cap.
        let remote_img = remote_file_view(
            7,
            315,
            "holiday_\u{202E}gnp.PNG",
            "image/png",
            1_300_000,
            Sort::Image,
            true,
        );
        let model = FileItemModel::from_view(&remote_img, "Alice", &stub_month, &stub_day)
            .expect("valid remote file");
        assert_eq!(model.index, 7);
        assert_eq!(model.shelf, Shelf::Media);
        assert_eq!(model.display_name, "holiday_gnp.PNG");
        assert_eq!(model.extension, "png");
        assert_eq!(model.formatted_size, "1.3 MB");
        assert_eq!(model.day_label, "Day 15");
        assert_eq!(model.month_label, "November 2026");
        assert_eq!(model.details_base(), "1.3 MB · Day 15 · from Alice");
        assert!(!model.is_local);
        assert!(model.preview_source.is_some());
        assert_eq!(
            model.delete_target.as_ref().map(|t| (t.peer, t.index)),
            Some((peer, 7))
        );

        // Non-deletable remote document has no delete target and no media preview.
        let remote_doc = remote_file_view(
            8,
            310,
            "report.pdf",
            "application/pdf",
            512,
            Sort::Document,
            false,
        );
        let doc_model = FileItemModel::from_view(&remote_doc, "Alice", &stub_month, &stub_day)
            .expect("valid doc");
        assert_eq!(doc_model.shelf, Shelf::Documents);
        assert_eq!(doc_model.formatted_size, "512 B");
        assert!(doc_model.preview_source.is_none());
        assert!(doc_model.delete_target.is_none());

        // Local outgoing file marks `is_local`, formats `"sent by you"`, and omits delete target.
        let local_code = local_file_view(9, 205, "main.rs", Sort::Code, None);
        let local_model = FileItemModel::from_view(&local_code, "Alice", &stub_month, &stub_day)
            .expect("valid local file");
        assert!(local_model.is_local);
        assert_eq!(local_model.shelf, Shelf::Code);
        assert_eq!(local_model.extension, "rs");
        assert_eq!(local_model.details_base(), "2 KB · Day 5 · sent by you");
        assert!(local_model.delete_target.is_none());

        // Non-file body yields `None`.
        let mut non_file = local_code;
        non_file.body = Body::Unknown;
        assert!(FileItemModel::from_view(&non_file, "Alice", &stub_month, &stub_day).is_none());
    }

    #[test]
    fn shelf_counts_and_filtering_classify_all_sorts_accurately() {
        let views = vec![
            local_file_view(10, 320, "a.png", Sort::Image, Some("image/png")),
            local_file_view(9, 319, "b.mp4", Sort::Video, Some("video/mp4")),
            local_file_view(8, 318, "c.wav", Sort::Audio, Some("audio/wav")),
            local_file_view(7, 317, "d.md", Sort::Document, None),
            local_file_view(6, 316, "e.rs", Sort::Code, None),
            local_file_view(5, 315, "f.zip", Sort::Archive, None),
            local_file_view(4, 314, "g.bin", Sort::Other, None),
            local_file_view(3, 313, "h.dat", Sort::Unknown, None),
        ];
        let models = build_file_models(&views, "Bob", stub_month, stub_day);
        let counts = ShelfCounts::from_items(&models);
        assert_eq!(counts.get(Shelf::All), 8);
        assert_eq!(counts.get(Shelf::Media), 3);
        assert_eq!(counts.get(Shelf::Documents), 1);
        assert_eq!(counts.get(Shelf::Code), 1);
        assert_eq!(counts.get(Shelf::Archives), 1);
        assert_eq!(counts.get(Shelf::Other), 2);

        let media = group_by_month(&models, Shelf::Media);
        assert_eq!(media.len(), 1);
        let media_indices: Vec<u64> = media[0].items.iter().map(|m| m.index).collect();
        assert_eq!(media_indices, vec![10, 9, 8]);

        let other = group_by_month(&models, Shelf::Other);
        let other_indices: Vec<u64> = other[0].items.iter().map(|m| m.index).collect();
        assert_eq!(other_indices, vec![4, 3]);
    }

    #[test]
    fn month_grouping_preserves_newest_first_order_and_arc_identity_across_shelves() {
        let views = vec![
            local_file_view(50, 325, "nov-code.rs", Sort::Code, None),
            local_file_view(49, 320, "nov-pic.png", Sort::Image, Some("image/png")),
            local_file_view(40, 228, "oct-doc.pdf", Sort::Document, None),
            local_file_view(39, 210, "oct-code.rs", Sort::Code, None),
            local_file_view(38, 205, "oct-code-2.rs", Sort::Code, None),
            local_file_view(12, 115, "sep-zip.zip", Sort::Archive, None),
        ];
        let models = build_file_models(&views, "Carol", stub_month, stub_day);

        let all_groups = group_by_month(&models, Shelf::All);
        assert_eq!(
            all_groups
                .iter()
                .map(|g| (
                    g.month.as_str(),
                    g.items.iter().map(|i| i.index).collect::<Vec<_>>()
                ))
                .collect::<Vec<_>>(),
            vec![
                ("November 2026", vec![50, 49]),
                ("October 2026", vec![40, 39, 38]),
                ("September 2026", vec![12]),
            ]
        );

        let code_groups = group_by_month(&models, Shelf::Code);
        assert_eq!(
            code_groups
                .iter()
                .map(|g| (
                    g.month.as_str(),
                    g.items.iter().map(|i| i.index).collect::<Vec<_>>()
                ))
                .collect::<Vec<_>>(),
            vec![("November 2026", vec![50]), ("October 2026", vec![39, 38])]
        );

        // Switching shelves shares the exact precomputed `Arc<FileItemModel>` allocations.
        assert!(Arc::ptr_eq(
            &all_groups[0].items[0],
            &code_groups[0].items[0]
        ));
        assert!(Arc::ptr_eq(
            &all_groups[1].items[1],
            &code_groups[1].items[0]
        ));
        assert!(Arc::ptr_eq(
            &all_groups[1].items[2],
            &code_groups[1].items[1]
        ));

        // Empty shelf returns zero month sections.
        assert!(group_by_month(&models, Shelf::Other).is_empty());
    }

    #[test]
    fn selected_shelf_resets_to_all_when_empty_and_delete_ignores_double_click_bursts() {
        let counts = ShelfCounts {
            all: 2,
            media: 2,
            documents: 0,
            code: 0,
            archives: 0,
            other: 0,
        };
        assert_eq!(effective_selected_shelf(Shelf::Media, counts), Shelf::Media);
        assert_eq!(
            effective_selected_shelf(Shelf::Documents, counts),
            Shelf::All
        );
        assert_eq!(
            effective_selected_shelf(Shelf::All, ShelfCounts::default()),
            Shelf::All
        );

        // First click arms even on any detail; when already armed, keyboard (`0`) and deliberate
        // single click (`1`) confirm while multi-click bursts (`>= 2`) are ignored (`P3-07`).
        assert!(!should_ignore_delete_click(false, 2));
        assert!(!should_ignore_delete_click(true, 0));
        assert!(!should_ignore_delete_click(true, 1));
        assert!(should_ignore_delete_click(true, 2));
        assert!(should_ignore_delete_click(true, 3));
    }

    #[test]
    fn item_key_tracks_upload_completion_while_preserving_identity_across_delete() {
        let mut pending = remote_file_view(
            7,
            315,
            "photo.png",
            "image/png",
            120_000,
            Sort::Image,
            false,
        );
        if let Body::Remote(ref mut remote) = pending.body {
            remote.pointer.id.clear();
        }
        let pending_model =
            FileItemModel::from_view(&pending, "Alice", &stub_month, &stub_day).unwrap();

        let uploaded =
            remote_file_view(7, 315, "photo.png", "image/png", 120_000, Sort::Image, true);
        let uploaded_model =
            FileItemModel::from_view(&uploaded, "Alice", &stub_month, &stub_day).unwrap();
        assert_ne!(pending_model.item_key(), uploaded_model.item_key());

        // Marking an uploaded item `gone` (`deletable: true -> false`, `gone: false -> true`)
        // keeps the same key so reactive `listed_gone` updates without unmounting the row or
        // dropping restored keyboard focus.
        let mut gone = uploaded.clone();
        gone.deletable = false;
        gone.gone = true;
        let gone_model = FileItemModel::from_view(&gone, "Alice", &stub_month, &stub_day).unwrap();
        assert_eq!(uploaded_model.item_key(), gone_model.item_key());

        // Failing a pending upload changes the key so error UI updates cleanly.
        let mut failed = pending;
        failed.failed = true;
        let failed_model =
            FileItemModel::from_view(&failed, "Alice", &stub_month, &stub_day).unwrap();
        assert_ne!(pending_model.item_key(), failed_model.item_key());
    }

    #[test]
    fn noncontiguous_repeated_months_consolidate_without_losing_entries() {
        let views = vec![
            local_file_view(50, 325, "nov-new.rs", Sort::Code, None),
            local_file_view(40, 220, "oct.rs", Sort::Code, None),
            local_file_view(30, 310, "nov-skewed.rs", Sort::Code, None),
        ];
        let models = build_file_models(&views, "Alice", stub_month, stub_day);
        let groups = group_by_month(&models, Shelf::All);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].month, "November 2026");
        assert_eq!(
            groups[0].items.iter().map(|i| i.index).collect::<Vec<_>>(),
            vec![50, 30]
        );
        assert_eq!(groups[1].month, "October 2026");
        assert_eq!(
            groups[1].items.iter().map(|i| i.index).collect::<Vec<_>>(),
            vec![40]
        );
    }

    #[test]
    fn focus_restore_predicate_only_recovers_when_focus_was_not_moved_elsewhere() {
        assert!(active_element_allows_focus_restore(None, false));
        assert!(active_element_allows_focus_restore(Some("BODY"), false));
        assert!(active_element_allows_focus_restore(Some("html"), false));
        assert!(active_element_allows_focus_restore(Some("BUTTON"), true));
        assert!(!active_element_allows_focus_restore(Some("BUTTON"), false));
        assert!(!active_element_allows_focus_restore(Some("INPUT"), false));
    }

    #[test]
    fn file_scan_scheduler_publishes_without_starvation_and_coalesces_followups() {
        let mut sched = FileScanScheduler::default();
        let gen1 = sched
            .on_revision()
            .expect("first revision starts active scan");

        // Continuous revisions arriving mid-scan must NOT start overlapping scans or suppress
        // publishing the completed snapshot (`Round 8a #7`).
        assert_eq!(sched.on_revision(), None);
        assert_eq!(sched.on_revision(), None);
        assert!(sched.should_publish(gen1, false));
        assert!(!sched.should_publish(gen1, true));

        // Finishing gen1 transitions to exactly one coalesced follow-up scan (`gen2`).
        let gen2 = sched
            .finish_iteration(gen1)
            .expect("coalesced follow-up scan scheduled");
        assert_ne!(gen2, gen1);
        assert!(sched.should_publish(gen2, false));
        assert_eq!(sched.finish_iteration(gen2), None);

        // Teardown / conversation invalidation immediately suppresses publishing stale results.
        let gen3 = sched.on_revision().expect("new scan after idle");
        sched.invalidate();
        assert!(!sched.should_publish(gen3, false));
        assert_eq!(sched.finish_iteration(gen3), None);
    }
}
