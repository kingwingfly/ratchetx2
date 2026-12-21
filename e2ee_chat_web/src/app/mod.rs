//! The page: the chat list beside the open chat, the dialogs, the viewer and the dropzone.

mod auth;
mod call;
mod chat;
mod common;
mod composer;
mod dialogs;
mod files;
mod history;
mod media;
mod pdf;
mod settings;
mod sidebar;
#[cfg(test)]
mod tests;
mod viewer;
mod voice;

pub(crate) use composer::{clear_all_voice_commits, clear_voice_commits_for_peer};
pub(crate) use media::{cancel_pending_previews, revoke_all_blob_urls};

use std::{cell::OnceCell, rc::Rc};

use leptos::{ev, prelude::*, task::spawn_local};
use wasm_bindgen::JsValue;

use crate::{
    engine::{AttachmentTarget, Engine, MAX_FILE_SIZE},
    icon::{Icon, icon},
    state::{Link, Phase, Ui, UnavailableReason},
    util::{clock, root_pk_to_text, size_u64},
};

use self::{
    call::{
        ActiveCallOverlay, CallMediaSink, IncomingCallLayer, IncomingCallPopover, MinimizedCallBar,
    },
    chat::ChatPane,
    common::{
        Copyable, InvitationLink, capture_writable_attachment_target, new_chat,
        send_files_to_target,
    },
    dialogs::VaultDialog,
    sidebar::Sidebar,
    viewer::Viewer,
};

thread_local! {
    /// The engine, for event handlers and tasks, which run outside the reactive owner and so
    /// cannot read its context.
    static ENGINE: OnceCell<Rc<Engine>> = const { OnceCell::new() };
}

fn engine() -> Rc<Engine> {
    ENGINE.with(|engine| {
        engine
            .get()
            .expect("the app starts the engine first")
            .clone()
    })
}

/// Panic-free accessor for cleanup hooks that may also run in unit tests without a mounted app
/// (`DR-P2-5`).
pub(super) fn try_engine() -> Option<Rc<Engine>> {
    ENGINE.with(|cell| cell.get().cloned())
}

fn ui() -> Ui {
    engine().ui()
}

pub(super) fn is_shutting_down() -> bool {
    ENGINE.with(|cell| cell.get().is_some_and(|engine| engine.is_shutting_down()))
}

#[component]
pub fn App() -> impl IntoView {
    let ui = Ui::new();
    // Track OS `prefers-color-scheme: dark` changes and keep `html[data-theme]` and
    // `<meta name="theme-color">` synced across every phase (locked, create, unlocked).
    #[cfg(target_arch = "wasm32")]
    {
        let mql_listener = StoredValue::new_local(None::<crate::util::EventListener>);
        if let Some(mql) = window()
            .match_media("(prefers-color-scheme: dark)")
            .ok()
            .flatten()
        {
            ui.os_dark.set(mql.matches());
            let mql_for_cb = mql.clone();
            mql_listener.set_value(Some(crate::util::EventListener::new(
                &mql,
                "change",
                move |_| {
                    let _ = ui.os_dark.try_set(mql_for_cb.matches());
                },
            )));
        }
        on_cleanup(move || {
            let _ = mql_listener.try_set_value(None);
        });
    }
    let viewport_scroll_guard =
        StoredValue::new_local(Some(crate::glue::install_viewport_scroll_guard()));
    on_cleanup(move || {
        let _ = viewport_scroll_guard.try_set_value(None);
    });
    Effect::new(move || {
        crate::theme::apply_preference(ui.theme.get(), ui.os_dark.get());
    });
    // The app mounts once.
    let _ = ENGINE.with(|cell| cell.set(Engine::new(ui)));
    spawn_local(async move { engine().start().await });

    // Unread messages and requests show in the tab's title and OS app badge only while unlocked
    // and live; memoize the last published `(title, badge)` to avoid redundant DOM/badge writes on
    // unrelated contact updates (`Round 8d L6`).
    let last_title = StoredValue::new(String::new());
    let last_badge = StoredValue::new(None::<Option<u32>>);
    Effect::new(move || {
        let (title, badge) = if crate::glue::lock_released()
            || is_shutting_down()
            || ui.phase.get() != Phase::Unlocked
        {
            ("E2EE Chat".to_string(), None)
        } else {
            let unread: u32 = ui.contacts.with(|contacts| {
                contacts.iter().fold(0u32, |acc, contact| {
                    acc.saturating_add(contact.unread)
                        .saturating_add(u32::from(contact.request))
                })
            });
            let title = ui.incoming_call.with(|incoming| {
                if let Some(incoming) = incoming {
                    format!("Incoming call · {} · ratchetx2 chat", incoming.peer_label)
                } else {
                    match unread {
                        0 => "ratchetx2 chat".to_string(),
                        unread => format!("({unread}) ratchetx2 chat"),
                    }
                }
            });
            (title, Some(unread))
        };
        if last_title.try_with_value(|prev| prev != &title) == Some(true) {
            document().set_title(&title);
            let _ = last_title.try_set_value(title);
        }
        if last_badge.try_get_value() != Some(Some(badge)) {
            match badge {
                Some(count) => crate::glue::set_app_badge(count),
                None => crate::glue::clear_app_badge(),
            }
            let _ = last_badge.try_set_value(Some(badge));
        }
    });
    // Capture browser PWA installability quietly (for Settings) and handle `launchQueue` URLs so
    // `focus-existing` relaunches and captured `#chat=` invites reuse this open window.
    crate::glue::install_pwa_listeners(move |available| {
        let _ = ui.install_available.try_set(available);
    });
    crate::glue::set_launch_consumer(move |target_url| {
        spawn_local(async move {
            engine().handle_launch_url(&target_url).await;
        });
    });
    // Back on the page, sync now, recover any paused/backgrounded call media & Wake Lock, and
    // reconcile visible unread entries for the open chat if unobscured (`P2 #4`, `P3 #20`).
    let visibility_listener = window_event_listener(ev::visibilitychange, move |_| {
        if document().hidden() {
            if let Some(engine) = try_engine() {
                engine.release_push_to_talk();
            }
            return;
        }
        if ui.phase.get_untracked() == Phase::Unlocked {
            let engine = engine();
            engine.wake();
            engine.handle_foreground_return();
            if engine.is_open_chat_unobscured()
                && let Some(peer) = ui.open.get_untracked()
            {
                spawn_local(async move { engine.mark_read(peer).await });
            }
        }
    });
    on_cleanup(move || visibility_listener.remove());
    // When a modal dialog, media viewer, or expanded call overlay closes and reveals the open
    // chat behind it, reconcile unread entries that are visible in the viewport (`P2 #4`).
    Effect::new(move |prev_unobscured: Option<bool>| {
        let open = ui.open.get();
        let unobscured = ui.phase.get() == Phase::Unlocked
            && open.is_some()
            && ui.dialog.with(Option::is_none)
            && ui.viewer.with(Option::is_none)
            && ui.opening.with(Option::is_none)
            && ui.streaming.with(Option::is_none)
            && !ui.call.with(|c| c.as_ref().is_some_and(|c| !c.minimized));
        if unobscured && prev_unobscured == Some(false) {
            engine().notify_open_chat_revealed();
        }
        unobscured
    });
    // Entering a chat pushes a browser history entry so Back gestures return to the chat list.
    history::install(ui);
    // Share call-scoped operation locks across BOTH `<MinimizedCallBar />` and
    // `<ActiveCallOverlay />` so priority Stop from the minimized bar clears `ops.share_busy`
    // identically to dock/keyboard Stop (`Round 8f P2-3`).
    provide_context(call::CallOpsState::new());

    // Isolate obscured `.app` content from keyboard/pointer interaction while an expanded active
    // call overlay is covering the viewport (`P1.5`), keeping sibling `<CallMediaSink />`,
    // `<ActiveCallOverlay />`, `<VaultDialog />`, `<Viewer />`, and `<IncomingCallPopover />` live.
    let call_expanded = Memo::new(move |_| {
        ui.phase.get() == Phase::Unlocked
            && ui.call.with(|c| c.as_ref().is_some_and(|c| !c.minimized))
    });

    view! {
        <div class="app" inert=move || call_expanded.get()>
            <TopBar />
            <MinimizedCallBar />
            <UpdateRequiredBanner />
            <Show
                when=move || ui.phase.get() == Phase::Unlocked
                fallback=move || {
                    view! {
                        <div class="locked-screen">
                            {move || match ui.phase.get() {
                                Phase::Loading => "Loading…",
                                Phase::Create => "Create a vault to get started.",
                                Phase::Elsewhere => "The vault is open in another tab.",
                                Phase::Unavailable(UnavailableReason::InsecureContext, _) => {
                                    "A secure context (HTTPS or localhost) is required."
                                }
                                Phase::Unavailable(UnavailableReason::LocksUnavailable, _) => {
                                    "The Web Locks API is not available in this browser."
                                }
                                Phase::Unavailable(UnavailableReason::StorageUnavailable, _) => {
                                    "The browser's storage is not available."
                                }
                                Phase::Unavailable(UnavailableReason::CorruptVault, _) => {
                                    "Vault data in this browser is incomplete or corrupt."
                                }
                                _ => "The vault is locked.",
                            }}
                        </div>
                    }
                }
            >
                <div class="main" class:chat-open=move || ui.open.get().is_some()>
                    <Sidebar />
                    {move || match ui.open.get() {
                        Some(peer) => view! { <ChatPane peer /> }.into_any(),
                        None => view! { <Welcome /> }.into_any(),
                    }}
                </div>
            </Show>
        </div>
        <CallMediaSink />
        <ActiveCallOverlay />
        <VaultDialog />
        <Viewer />
        <IncomingCallPopover layer=IncomingCallLayer::Root />
        <Toast />
        <Dropzone />
    }
}

#[component]
fn UpdateRequiredBanner() -> impl IntoView {
    let ui = ui();
    view! {
        <Show when=move || ui.update_required.with(Option::is_some)>
            <div class="update-banner" role="alert">
                <span>{move || ui.update_required.get().unwrap_or_default()}</span>
                <div class="banner-actions">
                    <button
                        type="button"
                        class="btn primary small"
                        on:click=move |_| {
                            let _ = window().location().reload();
                        }
                    >
                        "Refresh page"
                    </button>
                </div>
            </div>
        </Show>
    }
}

/// Concise non-color text label shown alongside the sync icon when the unlocked connection needs
/// user attention (offline, connecting, active sync, or update required) (`Round 7d #25`).
pub(super) fn topbar_sync_chip_label(
    update_required: bool,
    syncing: bool,
    link: &Link,
) -> Option<&'static str> {
    if update_required {
        Some("Update")
    } else if matches!(link, Link::Offline(_)) {
        Some("Offline")
    } else if matches!(link, Link::Connecting) {
        Some("Connecting…")
    } else if syncing {
        Some("Syncing…")
    } else {
        None
    }
}

/// Coarse connection-health state used to emit restrained live announcements strictly on
/// meaningful transitions (never on routine background polling ticks) (`Round 7d #25`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TopBarHealth {
    Connecting,
    Synced,
    Offline,
    UpdateRequired,
}

impl TopBarHealth {
    pub(super) fn from_state(update_required: bool, link: &Link) -> Self {
        if update_required {
            Self::UpdateRequired
        } else {
            match link {
                Link::Connecting => Self::Connecting,
                Link::Synced(_) => Self::Synced,
                Link::Offline(_) => Self::Offline,
            }
        }
    }
}

pub(super) fn topbar_health_announcement(
    prev: TopBarHealth,
    next: TopBarHealth,
) -> Option<&'static str> {
    if prev == next {
        return None;
    }
    match (prev, next) {
        (_, TopBarHealth::UpdateRequired) => Some("App update required."),
        (_, TopBarHealth::Offline) => Some("Offline, retrying."),
        (TopBarHealth::Offline, TopBarHealth::Synced) => Some("Back online and synced."),
        _ => None,
    }
}

#[component]
fn TopBar() -> impl IntoView {
    let ui = ui();
    let offline = move || {
        matches!(ui.link.get(), Link::Offline(_)) || ui.update_required.with(Option::is_some)
    };
    let unlocked = move || ui.phase.get() == Phase::Unlocked;
    let sync_chip = move || {
        topbar_sync_chip_label(
            ui.update_required.with(Option::is_some),
            ui.syncing.get(),
            &ui.link.get(),
        )
    };
    let live_health_announcement = RwSignal::new("");
    Effect::new(move |prev: Option<Option<TopBarHealth>>| {
        if ui.phase.get() != Phase::Unlocked {
            live_health_announcement.set("");
            return None;
        }
        let next =
            TopBarHealth::from_state(ui.update_required.with(Option::is_some), &ui.link.get());
        if let Some(prev) = prev.flatten()
            && let Some(msg) = topbar_health_announcement(prev, next)
        {
            live_health_announcement.set(msg);
        }
        Some(next)
    });
    let status = move || match ui.phase.get() {
        Phase::Loading => "loading".to_string(),
        Phase::Create => "no vault yet".to_string(),
        Phase::Locked => "locked".to_string(),
        Phase::IncompatibleVault(_) => "incompatible vault".to_string(),
        Phase::Elsewhere => "open in another tab".to_string(),
        Phase::Unavailable(UnavailableReason::InsecureContext, _) => "HTTPS required".to_string(),
        Phase::Unavailable(UnavailableReason::LocksUnavailable, _) => {
            "Web Locks unavailable".to_string()
        }
        Phase::Unavailable(UnavailableReason::StorageUnavailable, _) => {
            "storage unavailable".to_string()
        }
        Phase::Unavailable(UnavailableReason::CorruptVault, _) => "corrupt vault".to_string(),
        Phase::Unlocked if ui.update_required.with(Option::is_some) => {
            "update required".to_string()
        }
        Phase::Unlocked => match ui.link.get() {
            Link::Offline(_) => "offline, retrying".to_string(),
            Link::Connecting => "connecting".to_string(),
            Link::Synced(_) if ui.syncing.get() => "syncing…".to_string(),
            Link::Synced(at) => format!("synced {}", clock(at)),
        },
    };
    let detail = move || {
        if let Some(reason) = ui.update_required.get() {
            return reason;
        }
        match (ui.link.get(), ui.me.get()) {
            (Link::Offline(error), _) => error,
            (_, Some(me)) => format!("server: {}", me.server),
            _ => String::new(),
        }
    };
    view! {
        <header class="topbar">
            <div class="brand">"RATCHETX2" <small>"END-TO-END ENCRYPTED CHAT"</small></div>
            // Unlocked, the status is the button that syncs.
            <Show
                when=unlocked
                fallback=move || {
                    view! {
                        <div class="status">
                            <span class="dot locked"></span>
                            {status}
                        </div>
                    }
                }
            >
                <span class="sr-only" role="status" aria-live="polite" aria-atomic="true">
                    {move || live_health_announcement.get()}
                </span>
                <button
                    class="btn icon quiet sync"
                    class:syncing=move || ui.syncing.get()
                    class:offline=offline
                    class:has-label=move || sync_chip().is_some()
                    title=move || {
                        let notifications = if ui.live.get() {
                            "live"
                        } else if ui.away.get() {
                            "paused while you are away"
                        } else {
                            "polling"
                        };
                        format!(
                            "{}: sync now\n{}\nnotifications: {notifications}",
                            status(),
                            detail(),
                        )
                    }
                    aria-label=move || format!("Sync now; {}", status())
                    on:click=move |_| engine().sync_now()
                >
                    {icon(Icon::Sync)}
                    {move || {
                        sync_chip().map(|label| {
                            view! { <span class="sync-label" aria-hidden="true">{label}</span> }
                        })
                    }}
                </button>
            </Show>
        </header>
    }
}

/// Recent activity log list shared by `Welcome` and the mobile `ActivityDialog`.
#[component]
fn ActivityList() -> impl IntoView {
    let ui = ui();
    view! {
        <ul class="activity">
            <For
                each=move || ui.log.get()
                key=|(id, _, _)| *id
                children=|(_, at, text)| {
                    view! {
                        <li>
                            <time>{clock(at)}</time>
                            {text}
                        </li>
                    }
                }
            />
            <Show when=move || ui.log.with(Vec::is_empty)>
                <li>"No activity yet."</li>
            </Show>
        </ul>
    }
}

/// With no chat open: this client's key, and what happened.
#[component]
fn Welcome() -> impl IntoView {
    let ui = ui();
    let key = Memo::new(move |_| {
        ui.me.with(|me| {
            me.as_ref()
                .map(|me| root_pk_to_text(&me.root_pk))
                .unwrap_or_default()
        })
    });
    view! {
        <section class="pane welcome">
            <div class="welcome-inner">
                <div>
                    <div class="eyebrow">"NIST CATEGORY-5 PURE-PQC"</div>
                    <h1>"Your keys stay in this browser"</h1>
                </div>
                <p>
                    "Messages are encrypted here with NIST Category-5 pure post-quantum \
                     cryptography (SLH-DSA-SHA2-256f, ML-DSA-87, and ML-KEM-1024 continuous \
                     double ratchet) before they leave the page. The server, a Cloudflare Worker, \
                     only relays what it cannot read: prekeys and sealed messages in its Durable \
                     Objects, the large ones in R2."
                </p>
                <div>
                    <div class="section-label">"Your root identity key"</div>
                    <Copyable text=key.into() what="your root identity key" />
                    <div class="section-label">"Your invitation link"</div>
                    <InvitationLink />
                    <div class="row">
                        <button class="btn primary" on:click=move |_| new_chat()>
                            {icon(Icon::Compose)}
                            "New chat"
                        </button>
                    </div>
                </div>
                <div>
                    <div class="section-label">"Activity"</div>
                    <ActivityList />
                </div>
            </div>
        </section>
    }
}

/// The notice. An open modal dialog covers the page, above any z-index, and makes it inert, so
/// each dialog has a notice of its own, in the same place: the one seen and read out while the
/// dialog is open.
#[component]
fn Toast() -> impl IntoView {
    let ui = ui();
    view! {
        <div class="toast" role="status" class:visible=move || ui.notice.with(Option::is_some)>
            {move || ui.notice.get().map(|(_, text)| text).unwrap_or_default()}
        </div>
    }
}

/// Whether a drag event carries files (ignoring text selections or dragged page elements).
fn drag_has_files(event: &ev::DragEvent) -> bool {
    event
        .data_transfer()
        .is_some_and(|transfer| transfer.types().includes(&JsValue::from_str("Files"), 0))
}

/// Pure gesture state for page-wide file drag-and-drop (`P1 #2`).
///
/// Tracks nested element enter/leave `depth` independently from gesture validity so invalidating
/// a drag mid-gesture (due to chat switch, conversation recreation, modal/viewer/call overlay, or
/// lock) keeps the entire physical drag rejected until the pointer exits the page, drops, or ends.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) enum DragGesture {
    #[default]
    Idle,
    Captured {
        target: AttachmentTarget,
        label: String,
    },
    Invalidated,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct DragGestureState {
    depth: usize,
    gesture: DragGesture,
}

impl DragGestureState {
    pub(super) fn on_dragenter(&mut self, live_target: Option<(AttachmentTarget, String)>) {
        let was_idle = self.depth == 0;
        self.depth = self.depth.saturating_add(1);
        match &self.gesture {
            DragGesture::Idle if was_idle => {
                if let Some((target, label)) = live_target {
                    self.gesture = DragGesture::Captured { target, label };
                } else {
                    self.gesture = DragGesture::Invalidated;
                }
            }
            DragGesture::Idle => {
                self.gesture = DragGesture::Invalidated;
            }
            DragGesture::Captured { target, .. } => {
                if !live_target.is_some_and(|(live, _)| live == *target) {
                    self.gesture = DragGesture::Invalidated;
                }
            }
            DragGesture::Invalidated => {}
        }
    }

    pub(super) fn on_dragover(&mut self, live_target: Option<AttachmentTarget>) -> bool {
        if self.depth == 0 {
            return false;
        }
        match &self.gesture {
            DragGesture::Captured { target, .. } if live_target == Some(*target) => true,
            DragGesture::Captured { .. } => {
                self.gesture = DragGesture::Invalidated;
                false
            }
            DragGesture::Idle | DragGesture::Invalidated => false,
        }
    }

    pub(super) fn on_dragleave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
        if self.depth == 0 {
            self.gesture = DragGesture::Idle;
        }
    }

    /// Invalidate an active captured drag without resetting nested element `depth`, preventing
    /// nested `dragenter` events during the same physical drag from acquiring a new destination.
    pub(super) fn invalidate_active(&mut self) {
        if matches!(self.gesture, DragGesture::Captured { .. }) {
            self.gesture = DragGesture::Invalidated;
        }
    }

    /// Handle window blur: invalidate any active drag while preserving nested `depth` and any
    /// existing `Invalidated` rejection so a blur mid-drag cannot re-enable destination capture
    /// on a subsequent nested `dragenter`.
    pub(super) fn on_blur(&mut self) {
        if self.depth > 0 || !matches!(self.gesture, DragGesture::Idle) {
            self.gesture = DragGesture::Invalidated;
        }
    }

    /// Whether no drag gesture is currently active or invalidated.
    pub(super) fn is_idle(&self) -> bool {
        self.depth == 0 && matches!(self.gesture, DragGesture::Idle)
    }

    /// Finish a drop and return the validated destination only if the gesture remained captured
    /// and still matches `live_target`.
    pub(super) fn on_drop(
        &mut self,
        live_target: Option<AttachmentTarget>,
    ) -> Option<AttachmentTarget> {
        let active = self.depth > 0;
        let accepted = match std::mem::replace(&mut self.gesture, DragGesture::Idle) {
            DragGesture::Captured { target, .. } if active && live_target == Some(target) => {
                Some(target)
            }
            _ => None,
        };
        self.depth = 0;
        accepted
    }

    pub(super) fn reset(&mut self) {
        self.depth = 0;
        self.gesture = DragGesture::Idle;
    }

    pub(super) fn captured(&self) -> Option<(AttachmentTarget, &str)> {
        if self.depth == 0 {
            return None;
        }
        match &self.gesture {
            DragGesture::Captured { target, label } => Some((*target, label.as_str())),
            DragGesture::Idle | DragGesture::Invalidated => None,
        }
    }
}

/// Files dropped anywhere on the page go strictly to the conversation captured on the first
/// accepted `dragenter` (`P1 #2`). Any navigation, conversation recreation, modal open, or vault
/// lock invalidates the entire physical drag gesture until exit, drop, or drag end.
#[component]
fn Dropzone() -> impl IntoView {
    let ui = ui();
    let drag_state = RwSignal::new(DragGestureState::default());

    let live_target =
        move || capture_writable_attachment_target(ui, engine().current_vault_gen(), None);
    let dragenter_listener = window_event_listener(ev::dragenter, move |event| {
        if !drag_has_files(&event) {
            return;
        }
        event.prevent_default();
        let live = live_target();
        drag_state.update(|state| state.on_dragenter(live));
    });
    let dragover_listener = window_event_listener(ev::dragover, move |event| {
        if !drag_has_files(&event) {
            return;
        }
        event.prevent_default();
        let live = live_target().map(|(target, _)| target);
        let mut valid = false;
        drag_state.update(|state| {
            valid = state.on_dragover(live);
        });
        if !valid && let Some(transfer) = event.data_transfer() {
            transfer.set_drop_effect("none");
        }
    });
    let dragleave_listener = window_event_listener(ev::dragleave, move |event| {
        if !drag_has_files(&event) {
            return;
        }
        drag_state.update(DragGestureState::on_dragleave);
    });
    let drop_listener = window_event_listener(ev::drop, move |event| {
        let has_files = drag_has_files(&event);
        let live = has_files
            .then(|| live_target().map(|(target, _)| target))
            .flatten();
        let mut accepted = None;
        drag_state.update(|state| {
            accepted = state.on_drop(live);
        });
        if !has_files {
            return;
        }
        event.prevent_default();
        if let Some(target) = accepted
            && let Some(files) = event.data_transfer().and_then(|transfer| transfer.files())
        {
            send_files_to_target(target, files);
        }
    });
    let blur_listener = window_event_listener(ev::blur, move |_| {
        drag_state.update(DragGestureState::on_blur);
    });
    let dragend_listener = window_event_listener(ev::dragend, move |_| {
        drag_state.update(DragGestureState::reset);
    });
    // Native OS file drags suppress pointermove/pointerdown until the physical drag ends, so
    // pointer activity inside the window is a definitive post-drag boundary that recovers from
    // drags abandoned outside the browser window without re-enabling invalidated in-progress drags.
    let pointermove_listener = window_event_listener(ev::pointermove, move |_| {
        if drag_state.try_with_untracked(DragGestureState::is_idle) == Some(false) {
            drag_state.update(DragGestureState::reset);
        }
    });
    let pointerdown_listener = window_event_listener(ev::pointerdown, move |_| {
        if drag_state.try_with_untracked(DragGestureState::is_idle) == Some(false) {
            drag_state.update(DragGestureState::reset);
        }
    });
    on_cleanup(move || {
        dragenter_listener.remove();
        dragover_listener.remove();
        dragleave_listener.remove();
        drop_listener.remove();
        blur_listener.remove();
        dragend_listener.remove();
        pointermove_listener.remove();
        pointerdown_listener.remove();
    });

    // Invalidate an active captured drag immediately if the open chat, conversation generation,
    // modal/viewer/call state, or vault phase changes mid-drag without clearing nested `depth`
    // (`P1 #2`).
    Effect::new(move || {
        // Check active drag state FIRST so this effect subscribes only to `drag_state` when no
        // file drag is active (`Round 8d L6`).
        let Some(target) = drag_state.with(|s| s.captured().map(|(t, _)| t)) else {
            return;
        };
        let open_peer = ui.open.get();
        let phase = ui.phase.get();
        let dialog_open = ui.dialog.with(Option::is_some);
        let viewer_open = ui.viewer.with(Option::is_some);
        let opening = ui.opening.with(Option::is_some);
        let streaming = ui.streaming.with(Option::is_some);
        let call_expanded = ui.call.with(|c| c.as_ref().is_some_and(|c| !c.minimized));
        let contact = open_peer.and_then(|peer| ui.contact(&peer));
        let still_valid = phase == Phase::Unlocked
            && !dialog_open
            && !viewer_open
            && !opening
            && !streaming
            && !call_expanded
            && open_peer == Some(target.peer)
            && engine().current_vault_gen() == target.vault_gen
            && contact.is_some_and(|c| !c.request && c.conversation_gen == target.conversation_gen);
        if !still_valid {
            drag_state.update(DragGestureState::invalidate_active);
        }
    });

    let hidden = move || drag_state.with(|s| s.captured().is_none());
    let to = move || {
        let name = drag_state.with(|s| {
            s.captured()
                .map(|(_, label)| label.to_string())
                .unwrap_or_default()
        });
        format!("to {name} · up to {} each", size_u64(MAX_FILE_SIZE as u64))
    };
    view! {
        <div class="dropzone" hidden=hidden>
            "Drop to encrypt and send"
            <span>{to}</span>
        </div>
    }
}
