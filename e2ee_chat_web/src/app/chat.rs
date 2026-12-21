use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};

use leptos::{ev, html, prelude::*, task::spawn_local};
use pq_identity::AccountId;
use wasm_bindgen::{JsCast, closure::Closure};
use web_sys::{
    IntersectionObserver, IntersectionObserverEntry, IntersectionObserverInit, MutationObserver,
    MutationObserverInit, MutationRecord, ResizeObserver,
};

use crate::{
    icon::{Icon, icon},
    state::{
        Body, CallLogOutcome, ContactView, Delivery, Dialog, MessageRow, MessagesChangeKind,
        SecurityAlert, SharedContact, UploadState, upload_percent as state_upload_percent,
    },
    util::{clock, hex, sanitize_filename, sanitize_shared_name, short},
};

use super::{
    call::call_disabled_reason,
    common::{RafSlot, act, act_while, avatar_letters, extension, open_new_chat_for_shared},
    composer::{Composer, is_touch_device},
    engine, history,
    media::{InlineMedia, Source, file_card, inline_media},
    ui,
    voice::VoiceMessageBubble,
};

/// Compute `(css_class, label, tooltip)` for a contact's security badge (`detailed` shows the full
/// NIST Category-5 pure-PQC suite in `ContactInfo`).
pub(super) fn security_badge_parts(
    contact: &ContactView,
    detailed: bool,
) -> (&'static str, String, String) {
    match contact.alert {
        SecurityAlert::CertRevoked => (
            "sec-badge danger",
            "Certificate revoked".to_string(),
            "This peer's operational signing certificate was compromise-revoked".to_string(),
        ),
        SecurityAlert::CertEquivocation => (
            "sec-badge danger",
            "Cert equivocation".to_string(),
            "Conflicting or rolled-back signing certificate detected for this peer".to_string(),
        ),
        SecurityAlert::DowngradeDetected => (
            "sec-badge danger",
            "Downgrade detected".to_string(),
            "Pure post-quantum protocol verification failed for this chat".to_string(),
        ),
        SecurityAlert::ManifestExpired => (
            "sec-badge warn",
            "Manifest expired".to_string(),
            "This peer's signed post-quantum certificate or capability manifest has expired"
                .to_string(),
        ),
        SecurityAlert::None => {
            if !contact.has_active_session {
                let label = if detailed {
                    "Session ended — next message starts a fresh Pure-PQC v3 session"
                } else {
                    "Session ended"
                };
                (
                    "sec-badge neutral",
                    label.to_string(),
                    "No active session — next message starts a fresh Pure-PQC v3 session"
                        .to_string(),
                )
            } else {
                let label = if detailed {
                    "NIST Cat-5 Pure-PQC (SLH-DSA-SHA2-256f · ML-DSA-87 · ML-KEM-1024)"
                } else {
                    "Pure PQC · Cat-5"
                };
                (
                    "sec-badge pq",
                    label.to_string(),
                    "NIST Category-5 pure post-quantum cryptography (SLH-DSA-SHA2-256f, ML-DSA-87, ML-KEM-1024 continuous ratchet)".to_string(),
                )
            }
        }
    }
}

/// Render a security status badge for `contact` (`detailed` shows the full label in `ContactInfo`).
pub(super) fn security_badge(contact: &ContactView, detailed: bool) -> AnyView {
    let (class, label, title) = security_badge_parts(contact, detailed);
    view! {
        <span class=class title=title>
            {label}
        </span>
    }
    .into_any()
}

#[component]
pub(super) fn ChatPane(peer: AccountId) -> impl IntoView {
    let ui = ui();
    // Memoize the contact projection and scalar flags once per chat so unrelated contact updates
    // do not clone `ContactView` across 6 separate closures (`Round 8d M14`).
    let contact = Memo::new(move |_| ui.contact(&peer));
    let label = Memo::new(move |_| {
        contact.with(|c| c.as_ref().map(ContactView::label).unwrap_or_default())
    });
    let request = Memo::new(move |_| contact.with(|c| c.as_ref().is_some_and(|c| c.request)));
    let greeting_unsent =
        Memo::new(move |_| contact.with(|c| c.as_ref().is_some_and(|c| c.greeting_unsent)));
    let greeting_uncertain =
        Memo::new(move |_| contact.with(|c| c.as_ref().is_some_and(|c| c.greeting_uncertain)));
    let awaiting_acceptance =
        Memo::new(move |_| contact.with(|c| c.as_ref().is_some_and(|c| c.awaiting_acceptance)));
    let composer_placeholder = Memo::new(move |_| {
        if request.get() {
            "Accept the request to write"
        } else if greeting_unsent.get() || greeting_uncertain.get() || awaiting_acceptance.get() {
            "Write a message (delivers once accepted)"
        } else {
            "Write a message"
        }
    });
    let sec_busy = RwSignal::new(false);
    let call_starting = RwSignal::new(false);
    let call_caps = StoredValue::new(crate::call::bridge::check_capabilities());
    let call_disabled = Memo::new(move |_| {
        let has_call = ui.call.with(Option::is_some) || ui.incoming_call.with(Option::is_some);
        contact.with(|current| {
            call_caps.with_value(|caps| call_disabled_reason(current.as_ref(), has_call, caps))
        })
    });
    view! {
        <section class="pane">
            <header class="pane-head">
                <button
                    class="btn icon quiet back"
                    title="Back to the chats"
                    aria-label="Back to the chats"
                    on:click=move |_| history::navigate(None)
                >
                    {icon(Icon::Back)}
                </button>
                <span class="avatar" aria-hidden="true">
                    {move || {
                        contact.with(|c| {
                            c.as_ref()
                                .map(|c| avatar_letters(&c.name, &peer))
                                .unwrap_or_else(|| hex(&peer.as_bytes()[..1]))
                        })
                    }}
                </span>
                <div class="pane-title">
                    <strong dir="auto">{label}</strong>
                    <div class="pane-sub">
                        <span class="pane-peer-id">{short(&peer)}</span>
                        {move || contact.with(|c| c.as_ref().map(|c| security_badge(c, false)))}
                    </div>
                </div>
                <button
                    type="button"
                    class="btn icon"
                    data-testid="call-audio-btn"
                    title=move || {
                        call_disabled.get().unwrap_or_else(|| "Voice call".to_string())
                    }
                    aria-label="Voice call"
                    disabled=move || call_disabled.get().is_some() || call_starting.get()
                    on:click=move |_| {
                        act_while(call_starting, async move {
                            engine().start_call(peer, false).await
                        });
                    }
                >
                    {icon(Icon::Phone)}
                </button>
                <button
                    type="button"
                    class="btn icon"
                    data-testid="call-video-btn"
                    title=move || {
                        call_disabled.get().unwrap_or_else(|| "Video call".to_string())
                    }
                    aria-label="Video call"
                    disabled=move || call_disabled.get().is_some() || call_starting.get()
                    on:click=move |_| {
                        act_while(call_starting, async move {
                            engine().start_call(peer, true).await
                        });
                    }
                >
                    {icon(Icon::Video)}
                </button>
                <button
                    class="btn icon"
                    title="Files of this chat"
                    aria-label="Files of this chat"
                    on:click=move |_| ui.dialog.set(Some(Dialog::Files(peer)))
                >
                    {icon(Icon::Folder)}
                </button>
                <button
                    class="btn icon"
                    title="About this chat"
                    aria-label="About this chat"
                    on:click=move |_| ui.dialog.set(Some(Dialog::Contact(peer)))
                >
                    {icon(Icon::Info)}
                </button>
                <button
                    class="btn icon quiet close"
                    title="Close the chat"
                    aria-label="Close the chat"
                    on:click=move |_| history::navigate(None)
                >
                    {icon(Icon::Close)}
                </button>
            </header>
            {move || {
                let (alert, conv_gen) = contact.with(|c| {
                    c.as_ref()
                        .map(|c| (c.alert, c.conversation_gen))
                        .unwrap_or((SecurityAlert::None, 0))
                });
                let (banner_class, message) = match alert {
                    SecurityAlert::None => return None,
                    SecurityAlert::CertRevoked => (
                        "banner danger",
                        "Security alert: this peer's operational signing certificate was revoked. \
                         Sending is paused until they publish a fresh certificate or you dismiss this alert.",
                    ),
                    SecurityAlert::CertEquivocation => (
                        "banner danger",
                        "Security alert: conflicting or rolled-back signing certificate detected for \
                         this peer. Verify their root identity key out of band before continuing.",
                    ),
                    SecurityAlert::DowngradeDetected => (
                        "banner danger",
                        "Protocol downgrade detected: pure post-quantum v3 verification failed for this peer.",
                    ),
                    SecurityAlert::ManifestExpired => (
                        "banner warn",
                        "This peer's post-quantum signing certificate or capability manifest has expired (they may have been offline for a while).",
                    ),
                };
                Some(
                    view! {
                        <div class=banner_class role="alert">
                            <span>{message}</span>
                            <div class="banner-actions">
                                <button
                                    type="button"
                                    class="btn small"
                                    disabled=move || sec_busy.get()
                                    on:click=move |_| {
                                        act_while(sec_busy, async move {
                                            engine()
                                                .dismiss_security_alert_for_gen(peer, conv_gen)
                                                .await
                                        });
                                    }
                                >
                                    "Dismiss"
                                </button>
                            </div>
                        </div>
                    }
                    .into_any(),
                )
            }}
            <Show when=move || request.get()>
                <div class="banner">
                    <span>
                        {format!(
                            "{} wants to chat. Read what they sent, then accept or delete the request.",
                            short(&peer),
                        )}
                    </span>
                    <button
                        class="btn primary small"
                        on:click=move |_| ui.dialog.set(Some(Dialog::Contact(peer)))
                    >
                        "accept or delete…"
                    </button>
                </div>
            </Show>
            <Show when=move || greeting_unsent.get() && !request.get()>
                <div class="banner awaiting-acceptance" role="status">
                    <span>
                        {move || {
                            format!(
                                "Sending chat request to {}… It hasn't reached the server yet and will retry automatically once connected.",
                                label.get(),
                            )
                        }}
                    </span>
                </div>
            </Show>
            <Show when=move || greeting_uncertain.get() && !request.get()>
                <div class="banner awaiting-acceptance" role="status">
                    <span>
                        {move || {
                            format!(
                                "Sending chat request to {}… Delivery hasn't been confirmed yet. Retrying automatically.",
                                label.get(),
                            )
                        }}
                    </span>
                </div>
            </Show>
            <Show when=move || awaiting_acceptance.get() && !request.get()>
                <div class="banner awaiting-acceptance" role="status">
                    <span>
                        {move || {
                            format!(
                                "Waiting for {} to accept your chat request. Messages you send stay queued here and will deliver automatically once they accept.",
                                label.get(),
                            )
                        }}
                    </span>
                </div>
            </Show>
            <Messages
                peer
                label=Signal::from(label)
                greeting_unsent=Signal::from(greeting_unsent)
                greeting_uncertain=Signal::from(greeting_uncertain)
                awaiting_acceptance=Signal::from(awaiting_acceptance)
                call_disabled=Signal::from(call_disabled)
                call_starting
            />
            <Uploads peer />
            <Composer
                peer
                label=Signal::from(label)
                disabled=Signal::from(request)
                placeholder=Signal::from(composer_placeholder)
            />
        </section>
    }
}

/// Pixels from the bottom of a chat within which it still follows the latest message.
const FOLLOW_SLACK: i32 = 40;

/// RAII wrapper keeping transcript DOM observers (and optional geometry fallback listeners when
/// `IntersectionObserver` is unavailable) alive and disconnecting them cleanly on unmount.
struct TranscriptObservers {
    intersection: Option<IntersectionObserver>,
    _on_intersect: Option<Closure<dyn FnMut(js_sys::Array, IntersectionObserver)>>,
    mutation: Option<MutationObserver>,
    _on_mutate: Option<Closure<dyn FnMut(js_sys::Array, MutationObserver)>>,
    resize: Option<ResizeObserver>,
    _on_resize: Option<Closure<dyn FnMut(js_sys::Array, ResizeObserver)>>,
    _fallback_scroll: Option<crate::util::EventListener>,
    _fallback_resize: Option<crate::util::EventListener>,
    fallback_raf: Option<RafSlot>,
}

impl Drop for TranscriptObservers {
    fn drop(&mut self) {
        if let Some(io) = &self.intersection {
            let _ = io.take_records();
            io.disconnect();
        }
        if let Some(m) = &self.mutation {
            let _ = m.take_records();
            m.disconnect();
        }
        if let Some(r) = &self.resize {
            r.disconnect();
        }
        if let Some(raf) = self.fallback_raf {
            raf.cancel();
        }
    }
}

/// Whether a row's client rect has strictly positive overlap area with its scroll container's
/// client viewport rect (used by the rAF geometry fallback when `IntersectionObserver` is
/// unavailable) (`Round 7d #23`).
pub(super) fn rect_positively_intersects_viewport(
    row: (f64, f64, f64, f64),
    viewport: (f64, f64, f64, f64),
) -> bool {
    let (r_top, r_bottom, r_left, r_right) = row;
    let (v_top, v_bottom, v_left, v_right) = viewport;
    if !(r_top.is_finite()
        && r_bottom.is_finite()
        && r_left.is_finite()
        && r_right.is_finite()
        && v_top.is_finite()
        && v_bottom.is_finite()
        && v_left.is_finite()
        && v_right.is_finite())
    {
        return false;
    }
    let overlap_h = r_bottom.min(v_bottom) - r_top.max(v_top);
    let overlap_w = r_right.min(v_right) - r_left.max(v_left);
    overlap_h > 0.0 && overlap_w > 0.0
}

/// Whether an `IntersectionObserverEntry` represents positive visible intersection area rather
/// than an edge-touching zero-area intersection (`P2 #4`).
fn is_positively_visible(entry: &IntersectionObserverEntry) -> bool {
    if !entry.is_intersecting() || entry.intersection_ratio() <= 0.0 {
        return false;
    }
    let rect = entry.intersection_rect();
    rect.width() > 0.0 && rect.height() > 0.0
}

/// Collapse a sequential stream of `(index, visible)` observer events to the final visibility
/// state per row index and apply disjoint diffs against `visible_set` (`P2 #4`).
pub(super) fn collapse_visibility_batch(
    visible_set: &mut BTreeSet<u64>,
    events: impl IntoIterator<Item = (u64, bool)>,
) -> (Vec<u64>, Vec<u64>) {
    let mut final_states = BTreeMap::new();
    for (idx, visible) in events {
        final_states.insert(idx, visible);
    }
    let mut added = Vec::new();
    let mut removed = Vec::new();
    for (idx, visible) in final_states {
        if visible {
            if visible_set.insert(idx) {
                added.push(idx);
            }
        } else if visible_set.remove(&idx) {
            removed.push(idx);
        }
    }
    (added, removed)
}

fn format_incoming_count_and_latest(
    sender: &str,
    count: usize,
    latest_body: &Body,
) -> Option<String> {
    let latest = incoming_announcement(sender, latest_body)?;
    if count == 1 {
        Some(latest)
    } else {
        Some(format!(
            "{count} new messages from {sender}. Latest: {latest}"
        ))
    }
}

/// Format a screen-reader announcement covering one or more newly arrived incoming messages so
/// multi-message batches are never silently dropped (`P3`, `Round 8d M14`).
#[cfg(test)]
pub(super) fn format_incoming_batch_announcement(sender: &str, items: &[&Body]) -> Option<String> {
    let mut count = 0usize;
    let mut latest_body: Option<&Body> = None;
    for &body in items {
        if is_announceable_incoming(body) {
            count += 1;
            latest_body = Some(body);
        }
    }
    format_incoming_count_and_latest(sender, count, latest_body?)
}

fn is_announceable_incoming(body: &Body) -> bool {
    matches!(
        body,
        Body::Text(_) | Body::File(_) | Body::Remote(_) | Body::Contact(_)
    )
}

/// Capture the topmost visually intersecting `[data-index]` row offset relative to `.messages`
/// using the `IntersectionObserver`-maintained visible set, falling back to a DOM scan only if
/// the set has not populated yet (`P2 #11`, `Round 8d M9`).
fn capture_visible_anchor(
    list: &web_sys::Element,
    visible_rows: &BTreeSet<u64>,
) -> Option<(String, f64)> {
    let list_rect = list.get_bounding_client_rect();
    let list_top = list_rect.top();
    let list_bottom = list_rect.bottom();
    let mut best: Option<(f64, String, f64)> = None;
    for &idx in visible_rows {
        let selector = format!("[data-index=\"{idx}\"]");
        if let Ok(Some(el)) = list.query_selector(&selector) {
            let rect = el.get_bounding_client_rect();
            if rect.bottom() > list_top && rect.top() < list_bottom {
                let offset = rect.top() - list_top;
                if best
                    .as_ref()
                    .is_none_or(|(best_top, _, _)| rect.top() < *best_top)
                {
                    best = Some((rect.top(), idx.to_string(), offset));
                }
            }
        }
    }
    if let Some((_, idx, offset)) = best {
        return Some((idx, offset));
    }
    let nodes = list.query_selector_all("[data-index]").ok()?;
    for i in 0..nodes.length() {
        let Some(node) = nodes.get(i) else {
            continue;
        };
        let Ok(el) = node.dyn_into::<web_sys::Element>() else {
            continue;
        };
        let rect = el.get_bounding_client_rect();
        if rect.bottom() > list_top
            && rect.top() < list_bottom
            && let Some(index) = el.get_attribute("data-index")
        {
            let offset = rect.top() - list_top;
            if best
                .as_ref()
                .is_none_or(|(best_top, _, _)| rect.top() < *best_top)
            {
                best = Some((rect.top(), index, offset));
            }
        }
    }
    best.map(|(_, index, offset)| (index, offset))
}

/// Restore the previously visible message row's offset relative to the scroll viewport after
/// prepending an earlier history page.
fn restore_visible_anchor(list: &web_sys::Element, anchor: &(String, f64)) {
    let selector = format!("[data-index=\"{}\"]", anchor.0);
    if let Ok(Some(el)) = list.query_selector(&selector) {
        let list_top = list.get_bounding_client_rect().top();
        let current_offset = el.get_bounding_client_rect().top() - list_top;
        let delta = (current_offset - anchor.1).round() as i32;
        if delta != 0 {
            list.set_scroll_top(list.scroll_top() + delta);
        }
    }
}

/// Short screen-reader announcement for a newly arrived incoming message (`P2 #9`).
fn incoming_announcement(sender: &str, body: &Body) -> Option<String> {
    match body {
        Body::Text(text) => Some(format!(
            "{sender}: {}",
            crate::util::sanitize_preview_text(text, 160)
        )),
        Body::File(f) => Some(format!(
            "{sender} sent a file: {}",
            sanitize_filename(&f.name)
        )),
        Body::Remote(r) if r.is_voice_note() => Some(format!("{sender} sent a voice message")),
        Body::Remote(r) => Some(format!(
            "{sender} sent a file: {}",
            sanitize_filename(&r.pointer.name)
        )),
        Body::Contact(c) => {
            let name = sanitize_shared_name(&c.name);
            if name.is_empty() {
                Some(format!("{sender} shared a contact"))
            } else {
                Some(format!("{sender} shared contact {name}"))
            }
        }
        _ => None,
    }
}

#[component]
fn Messages(
    peer: AccountId,
    label: Signal<String>,
    greeting_unsent: Signal<bool>,
    greeting_uncertain: Signal<bool>,
    awaiting_acceptance: Signal<bool>,
    call_disabled: Signal<Option<String>>,
    call_starting: RwSignal<bool>,
) -> impl IntoView {
    let ui = ui();
    let list = NodeRef::<html::Div>::new();
    let loading_earlier = RwSignal::new(false);
    // Dedicated polite keyed announcements for newly arriving incoming messages only (`P2 #9`, `P3`).
    let live_announcements = RwSignal::new(Vec::<(u64, String)>::new());
    let next_announcement_seq = StoredValue::new(0u64);
    let announced_max_index = StoredValue::new(None::<u64>);

    // Follow the latest message while at the bottom, and on sending one.
    let follow = StoredValue::new(true);
    let pending_anchor = StoredValue::new(None::<(String, f64)>);
    let pending_restore_anchor = StoredValue::new(None::<(String, f64, u64)>);
    let awaiting_earlier = StoredValue::new(false);
    let scroll_raf = RafSlot::new();
    // Incremented on genuine user scroll events so an obsolete prepend restoration cannot jump
    // back after the user has scrolled again (`P2 #11`, `Round 8d M9`).
    let user_scroll_gen = StoredValue::new(0u64);
    let programmatic_scroll_target = StoredValue::new(None::<i32>);
    let programmatic_scroll_clear_raf = RafSlot::new();
    let record_programmatic_scroll = move |el: &web_sys::Element| {
        let settled = el.scroll_top();
        let _ = programmatic_scroll_target.try_set_value(Some(settled));
        programmatic_scroll_clear_raf.schedule(move || {
            let _ = programmatic_scroll_target.try_set_value(None);
        });
    };
    let visible_rows = StoredValue::new_local(Rc::new(RefCell::new(BTreeSet::<u64>::new())));
    let observers = StoredValue::new_local(None::<TranscriptObservers>);
    let read_flush_scheduled = StoredValue::new(false);
    let active_open_gen = StoredValue::new(engine().current_open_gen());
    let initial_positioned = StoredValue::new(false);

    let trigger_read_flush = move || {
        let eng = engine();
        if initial_positioned.try_get_value() != Some(true)
            || !eng.is_open_chat_unobscured()
            || read_flush_scheduled.try_get_value() != Some(false)
        {
            return;
        }
        let expected_gen = active_open_gen.try_get_value().unwrap_or(0);
        let _ = read_flush_scheduled.try_set_value(true);
        spawn_local(async move {
            let _ = read_flush_scheduled.try_set_value(false);
            let eng = engine();
            if eng.is_open_chat_unobscured()
                && eng.current_open_gen() == expected_gen
                && eng.ui().open.try_get_untracked().flatten() == Some(peer)
            {
                eng.mark_read(peer).await;
            }
        });
    };

    let schedule_scroll_sync = move |restore_anchor: Option<(String, f64, u64)>| {
        if restore_anchor.is_some() {
            let _ = pending_restore_anchor.try_set_value(restore_anchor);
        }
        scroll_raf.schedule(move || {
            let Some(el) = list.try_get_untracked().flatten() else {
                return;
            };
            if !el.is_connected() {
                return;
            }
            let restore = pending_restore_anchor
                .try_update_value(Option::take)
                .flatten();
            match follow.try_get_value() {
                Some(true) => {
                    el.set_scroll_top(el.scroll_height());
                    record_programmatic_scroll(&el);
                }
                Some(false) => {
                    if let Some((idx, offset, captured_gen)) = restore
                        && user_scroll_gen.try_get_value() == Some(captured_gen)
                    {
                        restore_visible_anchor(&el, &(idx, offset));
                        record_programmatic_scroll(&el);
                    }
                }
                None => {}
            }
            if initial_positioned.try_get_value() == Some(false) {
                let _ = initial_positioned.try_set_value(true);
                trigger_read_flush();
            }
        });
    };

    // Observe `.messages` child `[data-index]` rows for genuine per-message read visibility (`P1 #1`,
    // `P2 #4`) and O(1) topmost-visible scroll anchoring, plus viewport resize (`P2 #11`).
    Effect::new(move || {
        let Some(el) = list.get() else {
            return;
        };
        if observers.try_with_value(Option::is_some) == Some(true) {
            return;
        }
        // Position the transcript at the bottom synchronously BEFORE observing rows so the
        // observer's initial intersection pass reflects only actually visible bottom rows (`P1 #1`).
        if follow.try_get_value() == Some(true) {
            el.set_scroll_top(el.scroll_height());
            record_programmatic_scroll(&el);
        }
        let _ = initial_positioned.try_set_value(true);

        let visible_set = visible_rows.get_value();
        let visible_for_io = Rc::clone(&visible_set);
        let on_intersect = Closure::<dyn FnMut(js_sys::Array, IntersectionObserver)>::new(
            move |entries: js_sys::Array, _| {
                let batch = entries.iter().filter_map(|entry| {
                    let entry: IntersectionObserverEntry = entry.unchecked_into();
                    let idx = entry
                        .target()
                        .get_attribute("data-index")
                        .and_then(|s| s.parse::<u64>().ok())?;
                    Some((idx, is_positively_visible(&entry)))
                });
                let (added, removed) = {
                    let mut set = visible_for_io.borrow_mut();
                    collapse_visibility_batch(&mut set, batch)
                };
                if added.is_empty() && removed.is_empty() {
                    return;
                }
                let Some(cur_open_gen) = active_open_gen.try_get_value() else {
                    return;
                };
                let eng = engine();
                let needs_ack = eng.update_visible_message_indices_for_gen(
                    peer,
                    cur_open_gen,
                    &added,
                    &removed,
                );
                if needs_ack {
                    trigger_read_flush();
                }
            },
        );
        let options = IntersectionObserverInit::new();
        options.set_root(Some(el.as_ref()));
        options.set_threshold(&wasm_bindgen::JsValue::from_f64(0.01));
        let intersection =
            IntersectionObserver::new_with_options(on_intersect.as_ref().unchecked_ref(), &options)
                .ok();

        let (fallback_raf, fallback_scroll, fallback_resize, fallback_trigger) =
            if let Some(ref io) = intersection {
                // Observe all existing `[data-index]` rows immediately after initial positioning.
                if let Ok(nodes) = el.query_selector_all("[data-index]") {
                    for i in 0..nodes.length() {
                        if let Some(node) = nodes.get(i)
                            && let Ok(row) = node.dyn_into::<web_sys::Element>()
                        {
                            io.observe(&row);
                        }
                    }
                }
                (None, None, None, None)
            } else {
                // Shared rAF-coalesced geometry fallback when `IntersectionObserver` is unavailable so
                // genuine per-row viewport visibility tracking still works (`Round 7d #23`).
                let raf = RafSlot::new();
                let scan_el: web_sys::Element = el.clone().into();
                let scan_visible = Rc::clone(&visible_set);
                let schedule_geometry_scan: Rc<dyn Fn()> = Rc::new(move || {
                    let scan_el = scan_el.clone();
                    let scan_visible = Rc::clone(&scan_visible);
                    raf.schedule(move || {
                        if !scan_el.is_connected() {
                            return;
                        }
                        let frame = scan_el.get_bounding_client_rect();
                        let v_left = frame.left() + f64::from(scan_el.client_left());
                        let v_right = v_left + f64::from(scan_el.client_width());
                        let v_top = frame.top() + f64::from(scan_el.client_top());
                        let v_bottom = v_top + f64::from(scan_el.client_height());
                        let viewport = (v_top, v_bottom, v_left, v_right);
                        let mut present_events = Vec::new();
                        let mut seen_indices = BTreeSet::new();
                        if let Ok(nodes) = scan_el.query_selector_all("[data-index]") {
                            for i in 0..nodes.length() {
                                if let Some(node) = nodes.get(i)
                                    && let Ok(row) = node.dyn_into::<web_sys::Element>()
                                    && let Some(idx) = row
                                        .get_attribute("data-index")
                                        .and_then(|s| s.parse::<u64>().ok())
                                {
                                    seen_indices.insert(idx);
                                    let rect = row.get_bounding_client_rect();
                                    let vis = rect_positively_intersects_viewport(
                                        (rect.top(), rect.bottom(), rect.left(), rect.right()),
                                        viewport,
                                    );
                                    present_events.push((idx, vis));
                                }
                            }
                        }
                        let (added, removed) = {
                            let mut set = scan_visible.borrow_mut();
                            let stale_removed: Vec<(u64, bool)> = set
                                .iter()
                                .copied()
                                .filter(|idx| !seen_indices.contains(idx))
                                .map(|idx| (idx, false))
                                .collect();
                            collapse_visibility_batch(
                                &mut set,
                                present_events.into_iter().chain(stale_removed),
                            )
                        };
                        if added.is_empty() && removed.is_empty() {
                            return;
                        }
                        let Some(cur_open_gen) = active_open_gen.try_get_value() else {
                            return;
                        };
                        let needs_ack = engine().update_visible_message_indices_for_gen(
                            peer,
                            cur_open_gen,
                            &added,
                            &removed,
                        );
                        if needs_ack {
                            trigger_read_flush();
                        }
                    });
                });
                let on_scroll_scan = Rc::clone(&schedule_geometry_scan);
                let scroll_listener =
                    crate::util::EventListener::new(el.as_ref(), "scroll", move |_| {
                        on_scroll_scan()
                    });
                let on_resize_scan = Rc::clone(&schedule_geometry_scan);
                let resize_listener = web_sys::window().map(|win| {
                    crate::util::EventListener::new(win.as_ref(), "resize", move |_| {
                        on_resize_scan()
                    })
                });
                schedule_geometry_scan();
                (
                    Some(raf),
                    Some(scroll_listener),
                    resize_listener,
                    Some(schedule_geometry_scan),
                )
            };
        engine().set_viewport_read_tracking(true);

        // Keep bottom-follow pinned when composer growth, upload tray, or viewport resize shrinks
        // `.messages` while the user intends to follow (`P2 #11`), and in `IntersectionObserver`
        // fallback mode also observe every `[data-index]` row so image decode / media metadata /
        // placeholder height changes update read visibility without a scroll event (`Round 7d #23`).
        let trigger_for_resize = fallback_trigger.clone();
        let on_resize =
            Closure::<dyn FnMut(js_sys::Array, ResizeObserver)>::new(move |_: js_sys::Array, _| {
                if follow.try_get_value() == Some(true) {
                    schedule_scroll_sync(None);
                }
                if let Some(ref trigger) = trigger_for_resize {
                    trigger();
                }
            });
        let resize = ResizeObserver::new(on_resize.as_ref().unchecked_ref()).ok();
        if let Some(ref r) = resize {
            r.observe(el.as_ref());
            if intersection.is_none()
                && let Ok(nodes) = el.query_selector_all("[data-index]")
            {
                for i in 0..nodes.length() {
                    if let Some(node) = nodes.get(i)
                        && let Ok(row) = node.dyn_into::<web_sys::Element>()
                    {
                        r.observe(&row);
                    }
                }
            }
        }

        // Watch childList mutations so prepended, appended, and removed rows are tracked automatically.
        let io_for_mut = intersection.clone();
        let resize_for_mut = if intersection.is_none() {
            resize.clone()
        } else {
            None
        };
        let visible_for_mut = visible_rows.get_value();
        let trigger_for_mut = fallback_trigger;
        let on_mutate = Closure::<dyn FnMut(js_sys::Array, MutationObserver)>::new(
            move |records: js_sys::Array, _| {
                let mut removed_indices = Vec::new();
                let mut mutated_rows = false;
                for record in records.iter() {
                    let record: MutationRecord = record.unchecked_into();
                    let added_nodes = record.added_nodes();
                    for i in 0..added_nodes.length() {
                        if let Some(node) = added_nodes.get(i)
                            && let Ok(row) = node.dyn_into::<web_sys::Element>()
                            && row.has_attribute("data-index")
                        {
                            mutated_rows = true;
                            if let Some(ref io) = io_for_mut {
                                io.observe(&row);
                            }
                            if let Some(ref ro) = resize_for_mut {
                                ro.observe(&row);
                            }
                        }
                    }
                    let removed_nodes = record.removed_nodes();
                    for i in 0..removed_nodes.length() {
                        if let Some(node) = removed_nodes.get(i)
                            && let Ok(row) = node.dyn_into::<web_sys::Element>()
                            && let Some(idx) = row
                                .get_attribute("data-index")
                                .and_then(|s| s.parse::<u64>().ok())
                        {
                            mutated_rows = true;
                            if let Some(ref io) = io_for_mut {
                                io.unobserve(&row);
                            }
                            if let Some(ref ro) = resize_for_mut {
                                ro.unobserve(&row);
                            }
                            if visible_for_mut.borrow_mut().remove(&idx) {
                                removed_indices.push(idx);
                            }
                        }
                    }
                }
                if !removed_indices.is_empty()
                    && let Some(cur_open_gen) = active_open_gen.try_get_value()
                {
                    let _ = engine().update_visible_message_indices_for_gen(
                        peer,
                        cur_open_gen,
                        &[],
                        &removed_indices,
                    );
                }
                if mutated_rows && let Some(ref trigger) = trigger_for_mut {
                    trigger();
                }
            },
        );
        let mutation = MutationObserver::new(on_mutate.as_ref().unchecked_ref()).ok();
        if let Some(ref m) = mutation {
            let init = MutationObserverInit::new();
            init.set_child_list(true);
            let _ = m.observe_with_options(el.as_ref(), &init);
        }

        let on_intersect = intersection.is_some().then_some(on_intersect);
        observers.set_value(Some(TranscriptObservers {
            intersection,
            _on_intersect: on_intersect,
            mutation,
            _on_mutate: Some(on_mutate),
            resize,
            _on_resize: Some(on_resize),
            _fallback_scroll: fallback_scroll,
            _fallback_resize: fallback_resize,
            fallback_raf,
        }));
    });

    on_cleanup(move || {
        scroll_raf.cancel();
        let _ = observers.try_set_value(None);
        let _ = visible_rows.try_with_value(|set| set.borrow_mut().clear());
        if let Some(eng) = super::try_engine()
            && let Some(cur_open_gen) = active_open_gen.try_get_value()
        {
            // Keep viewport tracking enabled on browser builds so switching chats never briefly
            // drops back to whole-window read acknowledgement (`P1 #1`).
            eng.clear_visible_message_indices_for_gen(peer, cur_open_gen);
        }
    });

    // React to explicit structural message updates without rescanning all rows (`P2 #9`, `P2 #11`).
    Effect::new(move || {
        let change = ui.messages_change.get();
        match change.kind {
            MessagesChangeKind::Reset => {
                // Establish initial max index baseline without announcing historical messages.
                active_open_gen.set_value(engine().current_open_gen());
                let max_idx = ui
                    .messages
                    .with_untracked(|msgs| msgs.iter().map(|m| m.index).max());
                announced_max_index.set_value(max_idx);
                live_announcements.set(Vec::new());
                follow.set_value(true);
                awaiting_earlier.set_value(false);
                pending_anchor.set_value(None);
                pending_restore_anchor.set_value(None);
                if let Some(el) = list.try_get_untracked().flatten() {
                    el.set_scroll_top(el.scroll_height());
                    record_programmatic_scroll(&el);
                    initial_positioned.set_value(true);
                } else {
                    initial_positioned.set_value(false);
                }
                schedule_scroll_sync(None);
            }
            MessagesChangeKind::Refresh => {
                // Same-peer history refresh (e.g. late persistence reconciliation): preserve scroll
                // follow preference and any pending prepend anchor so readers scrolled up are never
                // forced back to the bottom (`P2 #11`).
                let max_idx = ui
                    .messages
                    .with_untracked(|msgs| msgs.iter().map(|m| m.index).max());
                if let Some(max_idx) = max_idx {
                    announced_max_index.update_value(|prev| {
                        *prev = Some(prev.map_or(max_idx, |p| p.max(max_idx)));
                    });
                }
                if follow.get_value() {
                    schedule_scroll_sync(None);
                }
            }
            MessagesChangeKind::Append { outgoing } => {
                if outgoing {
                    follow.set_value(true);
                } else {
                    // Announce all genuinely newly arrived incoming messages in a single borrowed
                    // pass without sorting or formatting intermediate rows (`P2 #9`, `Round 8d M14`).
                    let prev_max = announced_max_index.get_value();
                    let sender_name = label.get_untracked();
                    let announcement = ui.messages.with_untracked(|msgs| {
                        let mut max_idx: Option<u64> = None;
                        let mut count = 0usize;
                        let mut latest: Option<(u64, &Body)> = None;
                        for m in msgs {
                            max_idx = Some(max_idx.map_or(m.index, |p| p.max(m.index)));
                            if !m.outgoing
                                && prev_max.is_none_or(|p| m.index > p)
                                && is_announceable_incoming(m.body.as_ref())
                            {
                                count += 1;
                                if latest.is_none_or(|(best_idx, _)| m.index > best_idx) {
                                    latest = Some((m.index, m.body.as_ref()));
                                }
                            }
                        }
                        let text = latest.and_then(|(_, body)| {
                            format_incoming_count_and_latest(&sender_name, count, body)
                        });
                        (max_idx, text)
                    });
                    if let Some(max_idx) = announcement.0 {
                        announced_max_index.set_value(Some(max_idx));
                    }
                    if let Some(text) = announcement.1 {
                        let mut seq = 0u64;
                        let _ = next_announcement_seq.try_update_value(|n| {
                            *n = n.wrapping_add(1).max(1);
                            seq = *n;
                        });
                        live_announcements.update(|items| {
                            items.push((seq, text));
                            if items.len() > 3 {
                                let excess = items.len() - 3;
                                items.drain(0..excess);
                            }
                        });
                    }
                }
                if follow.get_value() {
                    schedule_scroll_sync(None);
                }
            }
            MessagesChangeKind::Prepend => {
                let restore = if awaiting_earlier.get_value() {
                    awaiting_earlier.set_value(false);
                    let cur_gen = user_scroll_gen.get_value();
                    pending_anchor
                        .try_update_value(Option::take)
                        .flatten()
                        .map(|(idx, offset)| (idx, offset, cur_gen))
                } else {
                    None
                };
                schedule_scroll_sync(restore);
            }
            MessagesChangeKind::Reorder => {
                if follow.get_value() {
                    schedule_scroll_sync(None);
                }
            }
        }
    });

    let scrolled = move |_| {
        if let Some(el) = list.try_get_untracked().flatten() {
            let current_top = el.scroll_top();
            if let Some(expected) = programmatic_scroll_target.try_get_value().flatten()
                && (current_top - expected).abs() <= 2
            {
                let _ = programmatic_scroll_target.try_set_value(None);
                return;
            }
            let _ = programmatic_scroll_target.try_set_value(None);
            let _ = user_scroll_gen.try_update_value(|g| *g = g.wrapping_add(1));
            let below = el.scroll_height() - current_top - el.client_height();
            follow.try_set_value(below < FOLLOW_SLACK);
            if awaiting_earlier.try_get_value() == Some(true) {
                let anchor = visible_rows
                    .try_with_value(|set| capture_visible_anchor(&el, &set.borrow()))
                    .flatten();
                pending_anchor.try_set_value(anchor);
            }
        }
    };

    // Thumbnail `<img>` load events do not bubble, so listen in the capture phase to keep
    // bottom-follow pinned when thumbnails expand from their 120px placeholder (`P2 #11`).
    let on_media_load_capture = move |_| {
        if follow.try_get_value() == Some(true) {
            schedule_scroll_sync(None);
        }
    };

    view! {
        <div
            class="messages"
            node_ref=list
            role="region"
            aria-label=move || format!("Messages with {}", label.get())
            tabindex="0"
            on:scroll=scrolled
            on:load:capture=on_media_load_capture
        >
            <div
                class="sr-only"
                role="log"
                aria-live="polite"
                aria-relevant="additions text"
                aria-atomic="false"
            >
                <For
                    each=move || live_announcements.get()
                    key=|(seq, _)| *seq
                    children=|(_, text)| view! { <span>{text}</span> }
                />
            </div>
            <Show when=move || ui.has_older_messages.get()>
                <button
                    type="button"
                    class="btn small load-earlier"
                    disabled=move || loading_earlier.get()
                    on:click=move |_| {
                        follow.set_value(false);
                        let initial_anchor = list
                            .try_get_untracked()
                            .flatten()
                            .and_then(|el| {
                                visible_rows
                                    .try_with_value(|set| capture_visible_anchor(&el, &set.borrow()))
                                    .flatten()
                            });
                        awaiting_earlier.set_value(initial_anchor.is_some());
                        pending_anchor.set_value(initial_anchor);
                        act_while(loading_earlier, async move {
                            let result = engine().load_earlier(peer).await;
                            // Only clean up when no older rows were prepended or an error
                            // occurred; when rows WERE prepended (`Ok(true)`), leave the anchor
                            // intact so the `MessagesChangeKind::Prepend` effect restores it.
                            if !matches!(result, Ok(true)) {
                                awaiting_earlier.try_set_value(false);
                                let _ = pending_anchor.try_update_value(Option::take);
                            }
                            result.map(|_| ())
                        });
                    }
                >
                    {move || {
                        if loading_earlier.get() {
                            "Loading earlier messages…"
                        } else {
                            "Load earlier messages"
                        }
                    }}
                </button>
            </Show>
            <For
                each=move || ui.messages.get()
                key=|message| (message.index, std::mem::discriminant(&*message.body))
                children=move |message| {
                    message_item(
                        peer,
                        message,
                        label,
                        greeting_unsent,
                        greeting_uncertain,
                        awaiting_acceptance,
                        call_disabled,
                        call_starting,
                    )
                }
            />
        </div>
    }
}

/// A message, as a bubble, an image, a file, a shared contact card, or a note.
/// The notes name the peer by `label`, which changes once a request is accepted.
/// Delivery ticks and held-attachment pointer upgrades update via per-row reactive signals in O(1)
/// without rescanning `ui.messages` or remounting active `<InlineMedia>` players.
#[allow(clippy::too_many_arguments)]
fn message_item(
    chat_peer: AccountId,
    message: MessageRow,
    label: Signal<String>,
    greeting_unsent: Signal<bool>,
    greeting_uncertain: Signal<bool>,
    awaiting_acceptance: Signal<bool>,
    call_disabled: Signal<Option<String>>,
    call_starting: RwSignal<bool>,
) -> AnyView {
    let ui = ui();
    let index = message.index;
    let outgoing = message.outgoing;
    let initial_delivery = message.delivery;
    let delivery_signal = message.delivery_signal;
    let remote_body_signal = message.remote_body_signal;
    let time = clock(message.at);
    let delivery = move || {
        delivery_signal
            .and_then(|signal| signal.try_get())
            .unwrap_or(initial_delivery)
    };
    let content = match &*message.body {
        Body::Text(text) => {
            view! { <div class="bubble" dir="auto">{text.clone()}</div> }.into_any()
        }
        // Small inline files keep stable identity; render directly so delivery ticks never remount them.
        Body::File(_) => match inline_media(&message.body) {
            Some((source, sort)) => view! { <InlineMedia source sort /> }.into_any(),
            None => match Source::of(&message.body) {
                Some(source) => file_card(source),
                None => ().into_any(),
            },
        },
        // Remote attachments track body updates via their per-row signal so held attachments
        // (empty pointer before sign-in) transition seamlessly to live cards/inline media once
        // `start_waiting` populates their pointer, while ordinary delivery ticks never remount them.
        Body::Remote(_) => {
            let initial_body = std::sync::Arc::clone(&message.body);
            (move || {
                let current = remote_body_signal
                    .and_then(|signal| signal.try_get())
                    .unwrap_or_else(|| std::sync::Arc::clone(&initial_body));
                if let Body::Remote(ref remote) = *current
                    && remote.is_voice_note()
                    && !remote.gone
                {
                    return view! { <VoiceMessageBubble remote=remote.clone() /> }.into_any();
                }
                match inline_media(&current) {
                    Some((source, sort)) => view! { <InlineMedia source sort /> }.into_any(),
                    None => match Source::of(&current) {
                        Some(source) => file_card(source),
                        None => ().into_any(),
                    },
                }
            })
            .into_any()
        }
        Body::Contact(card) => {
            let card = card.clone();
            view! { <ContactCard chat_peer card /> }.into_any()
        }
        Body::Hello(name) => {
            let clean_name = sanitize_shared_name(name);
            let note = move || match (outgoing, clean_name.is_empty()) {
                (true, _) => format!("You started this chat · {time}"),
                (false, true) => format!("{} started this chat · {time}", label.get()),
                (false, false) => {
                    format!(
                        "{} started this chat, as “{clean_name}” · {time}",
                        label.get()
                    )
                }
            };
            return view! { <div class="note" data-index=index>{note}</div> }.into_any();
        }
        Body::Deleted => {
            let note = move || format!("{} deleted this chat · {time}", label.get());
            return view! { <div class="note" data-index=index>{note}</div> }.into_any();
        }
        Body::Evicted => {
            let note = move || {
                format!(
                    "A message from {} could not be decrypted (its key expired) · {time}",
                    label.get()
                )
            };
            return view! { <div class="note evicted" data-index=index>{note}</div> }.into_any();
        }
        Body::CallLog(log) => {
            let glyph = match log.outcome {
                CallLogOutcome::Missed
                | CallLogOutcome::Declined
                | CallLogOutcome::Busy
                | CallLogOutcome::Failed => Icon::PhoneMissed,
                CallLogOutcome::Completed => {
                    if log.video {
                        Icon::Video
                    } else {
                        Icon::Phone
                    }
                }
            };
            let missed = matches!(
                log.outcome,
                CallLogOutcome::Missed | CallLogOutcome::Declined | CallLogOutcome::Failed
            );
            let summary = log.summary();
            let is_video = log.video;
            let callback_glyph = if is_video { Icon::Video } else { Icon::Phone };
            let default_title = if is_video {
                "Video call back"
            } else {
                "Voice call back"
            };
            return view! {
                <div
                    class="note call-log-note"
                    class:missed=missed
                    data-index=index
                    data-testid="call-log-note"
                >
                    {icon(glyph)}
                    <span class="call-log-summary">{summary}</span>
                    <span class="call-log-meta">
                        <span class="call-log-sep" aria-hidden="true">"·"</span>
                        <span class="call-log-time">{time}</span>
                    </span>
                    <button
                        type="button"
                        class="btn quiet small call-log-callback"
                        data-testid="call-log-callback-btn"
                        aria-label=default_title
                        title=move || {
                            call_disabled
                                .get()
                                .unwrap_or_else(|| default_title.to_string())
                        }
                        disabled=move || call_disabled.get().is_some() || call_starting.get()
                        on:click=move |_| {
                            act_while(call_starting, async move {
                                engine().start_call(chat_peer, is_video).await
                            });
                        }
                    >
                        {icon(callback_glyph)}
                        <span>"Call back"</span>
                    </button>
                </div>
            }
            .into_any();
        }
        Body::Unavailable { corrupt } => {
            let note = if *corrupt {
                "A message could not be recovered from local storage (corrupt record)"
            } else {
                "A message is missing from local storage"
            };
            return view! { <div class="note evicted unavailable" data-index=index>{note}</div> }
                .into_any();
        }
        Body::Unknown => {
            let note = move || {
                if outgoing {
                    if delivery() == Delivery::Failed {
                        format!("An outgoing message could not be sent · {time}")
                    } else {
                        format!("You sent something this client cannot show · {time}")
                    }
                } else {
                    format!(
                        "{} sent something this client cannot show · {time}",
                        label.get()
                    )
                }
            };
            return view! { <div class="note" data-index=index>{note}</div> }.into_any();
        }
    };
    // How far it got, right of its time, as Telegram shows it: a clock while it waits, one tick
    // once the server has it, two once the peer read it, and three once it downloaded its
    // attachment; what that says, for its tooltip and screen readers; and whether the peer read
    // it.
    let status = move || match delivery() {
        Delivery::Received => None,
        Delivery::Pending => Some((
            Icon::Pending,
            if ui.held.with(|held| held.contains(&(chat_peer, index))) {
                let waits_file = ui
                    .contact(&chat_peer)
                    .map(|c| c.conversation_gen)
                    .is_some_and(|conv_gen| {
                        ui.held_waiting_file
                            .with(|set| set.contains(&(chat_peer, conv_gen, index)))
                    });
                if waits_file {
                    "waiting for file upload"
                } else {
                    "waiting for server sign-in"
                }
            } else if greeting_unsent.get() {
                "waiting to send chat request"
            } else if greeting_uncertain.get() {
                "confirming chat request delivery"
            } else if awaiting_acceptance.get() {
                "waiting for peer to accept"
            } else {
                "waiting to be sent"
            },
            false,
        )),
        Delivery::Failed => Some((Icon::Failed, "could not be sent", false)),
        Delivery::Sent => Some((Icon::Sent, "sent", false)),
        Delivery::Read => Some((Icon::Read, "read", true)),
        Delivery::Downloaded => Some((Icon::Downloaded, "read and downloaded", true)),
    };
    // Held until this browser signs in to the server, which keeps it only for those who do: it
    // can be cancelled, which lets what was sent after it go.
    let held = outgoing.then(|| {
        let cancelling = RwSignal::new(false);
        let row_gen = ui.contact(&chat_peer).map_or(0, |c| c.conversation_gen);
        move || {
            ui.held
                .with(|held| held.contains(&(chat_peer, index)))
                .then(|| {
                    view! {
                        <button
                            type="button"
                            class="btn icon quiet cancel-held"
                            title="Cancel it, so that what was sent after it goes"
                            aria-label="Cancel it"
                            disabled=move || cancelling.get()
                            on:click=move |_| {
                                act_while(cancelling, async move {
                                    engine().cancel_held(chat_peer, index, row_gen).await
                                })
                            }
                        >
                            {icon(Icon::Close)}
                        </button>
                    }
                })
        }
    });
    let sender_sr = move || {
        if outgoing {
            "You: ".to_string()
        } else {
            format!("{}: ", label.get())
        }
    };
    view! {
        <div class="message" class:me=outgoing data-index=index>
            <span class="sr-only">{sender_sr}</span>
            {content}
            <span class="meta" class:failed=move || delivery() == Delivery::Failed>
                {held}
                {time}
                {move || {
                    status().map(|(shown, title, read)| {
                        view! {
                            <span
                                class="status"
                                class:read=read
                                class:downloaded=shown == Icon::Downloaded
                                class:square=matches!(shown, Icon::Pending | Icon::Failed)
                                title=title
                                role="img"
                                aria-label=title
                            >
                                {icon(shown)}
                            </span>
                        }
                    })
                }}
            </span>
        </div>
    }
    .into_any()
}

/// A peer's identity shared in a chat, with a direct action to open or start a chat with them.
#[component]
fn ContactCard(chat_peer: AccountId, card: SharedContact) -> impl IntoView {
    let ui = ui();
    let peer_id = card.account_id();
    let root_pk = card.root_pk;
    let clean_name = sanitize_shared_name(&card.name);
    let letters = avatar_letters(&clean_name, &peer_id);
    let title = if clean_name.is_empty() {
        short(&peer_id)
    } else {
        clean_name.clone()
    };
    let subtitle = if clean_name.is_empty() {
        "Shared contact".to_string()
    } else {
        short(&peer_id)
    };
    view! {
        <div class="contact-card">
            <div class="contact-card-head">
                <span class="avatar" aria-hidden="true">{letters}</span>
                <div class="contact-card-info">
                    <strong dir="auto">{title}</strong>
                    <div class="contact-card-meta">
                        <span>{subtitle}</span>
                    </div>
                </div>
            </div>
            <div class="contact-card-foot">
                {move || {
                    let is_me = ui
                        .me
                        .with(|me| me.as_ref().is_some_and(|me| me.root_pk == root_pk));
                    if is_me {
                        view! { <span class="contact-card-note">"Your identity"</span> }.into_any()
                    } else if peer_id == chat_peer {
                        view! { <span class="contact-card-note">"This chat"</span> }.into_any()
                    } else if let Some(existing) = ui.contact(&peer_id) {
                        let action_label = if existing.request {
                            "View request"
                        } else {
                            "Open chat"
                        };
                        let saved_note = (!existing.name.is_empty() && existing.name != clean_name)
                            .then(|| format!("Saved as {}", existing.name));
                        view! {
                            {saved_note.map(|note| {
                                view! { <span class="contact-card-note saved">{note}</span> }
                            })}
                            <button
                                type="button"
                                class="btn small"
                                on:click=move |_| history::navigate(Some(peer_id))
                            >
                                {action_label}
                            </button>
                        }
                        .into_any()
                    } else {
                        let card = card.clone();
                        view! {
                            <button
                                type="button"
                                class="btn primary small"
                                on:click=move |_| open_new_chat_for_shared(&card)
                            >
                                "Start chat"
                            </button>
                        }
                        .into_any()
                    }
                }}
            </div>
        </div>
    }
}

/// Upload completion percentage clamped to `0..=100` without overflowing for large files.
pub(super) fn upload_percent(done: u64, size: u64) -> u64 {
    state_upload_percent(done, size)
}

/// The uploads to `peer`: ordered by attempt ID with O(1) per-attempt reactive updates so chunk
/// progress never rescans or clones sibling upload cards (`P2 #12`).
#[component]
fn Uploads(peer: AccountId) -> impl IntoView {
    let ui = ui();
    let attempt_ids = Memo::new(move |_| {
        let generation = ui.contact(&peer).map(|contact| contact.conversation_gen);
        ui.upload_order.with(|order| {
            order
                .iter()
                .filter(|(_, upload_peer, conv_gen)| {
                    *upload_peer == peer && generation.is_none_or(|g| *conv_gen == g)
                })
                .map(|(attempt_id, _, _)| *attempt_id)
                .collect::<Vec<_>>()
        })
    });
    view! {
        <div class="uploads">
            <For
                each=move || attempt_ids.get()
                key=|attempt_id| *attempt_id
                children=upload_row
            />
        </div>
    }
}

fn upload_row(attempt_id: [u8; 16]) -> impl IntoView {
    let ui = ui();
    let initial = ui.upload(&attempt_id);
    let initial_name = initial
        .as_ref()
        .map(|u| sanitize_filename(&u.name))
        .unwrap_or_default();
    let live = Memo::new(move |_| ui.upload(&attempt_id));
    let name_signal = Memo::new(move |_| {
        live.with(|u| {
            u.as_ref()
                .map(|u| sanitize_filename(&u.name))
                .unwrap_or_else(|| initial_name.clone())
        })
    });
    let display_state = Memo::new(move |_| {
        live.with(|u| {
            u.as_ref().map(|upload| {
                (
                    upload_percent(upload.done, upload.size),
                    upload.state.clone(),
                )
            })
        })
    });
    let status = move || {
        display_state.with(|entry| match entry {
            Some((percent, UploadState::Running)) => format!("uploading · {percent}%"),
            Some((percent, UploadState::Checking)) => format!("{percent}% · checking the file…"),
            Some((percent, UploadState::Retrying)) => {
                format!("{percent}% · waiting for the server")
            }
            Some((percent, UploadState::Paused(reason))) => format!("{percent}% · {reason}"),
            None => String::new(),
        })
    };
    let paused =
        move || display_state.with(|entry| matches!(entry, Some((_, UploadState::Paused(_)))));
    let resuming = RwSignal::new(false);
    let native_picker_open = StoredValue::new(false);
    let file_input = NodeRef::<html::Input>::new();
    // Without the file, which went with the page that chose it, the file is chosen again via
    // `showOpenFilePicker` on touch devices (avoiding Android camera/mic chooser intents) or the
    // declarative hidden `<input type="file">`.
    let resume = move |_| {
        if resuming.get_untracked() || native_picker_open.try_get_value() == Some(true) {
            return;
        }
        if engine().has_file_for_attempt(&attempt_id) {
            act_while(resuming, async move {
                engine().resume_upload_attempt(attempt_id, None).await
            });
        } else if let Some(promise) = crate::glue::start_open_file_picker(is_touch_device(), false)
        {
            let _ = native_picker_open.try_set_value(true);
            spawn_local(async move {
                let picked = crate::glue::collect_open_file_picker(promise).await;
                let _ = native_picker_open.try_set_value(false);
                match picked {
                    Ok(mut files) => {
                        if !resuming.is_disposed()
                            && let Some(file) = files.drain(..).next()
                        {
                            act_while(resuming, async move {
                                engine().resume_upload_attempt(attempt_id, Some(file)).await
                            });
                        }
                    }
                    Err(crate::glue::OpenFilePickerError::Cancelled) => {}
                    Err(crate::glue::OpenFilePickerError::Unavailable) => {
                        if !resuming.is_disposed() {
                            ui.notify(
                                "Could not open the file picker; tap Resume again to use the browser fallback.",
                            );
                        }
                    }
                }
            });
        } else if let Some(input) = file_input.get_untracked() {
            input.click();
        }
    };
    let on_file_change = move |event: ev::Event| {
        let input: web_sys::HtmlInputElement = event_target(&event);
        if let Some(file) = input.files().and_then(|files| files.get(0)) {
            act_while(resuming, async move {
                engine().resume_upload_attempt(attempt_id, Some(file)).await
            });
        }
        input.set_value("");
    };
    let cancel = move |_| act(async move { engine().cancel_upload_attempt(attempt_id).await });
    view! {
        <div class="upload">
            <span class="file-icon" aria-hidden="true">{move || extension(&name_signal.get())}</span>
            <span class="upload-text">
                <strong dir="auto">{move || name_signal.get()}</strong>
                <span>{status}</span>
            </span>
            <input type="file" hidden node_ref=file_input on:change=on_file_change />
            <Show when=paused>
                <button
                    type="button"
                    class="btn icon small"
                    title=move || format!("Resume upload of {}", name_signal.get())
                    aria-label=move || format!("Resume upload of {}", name_signal.get())
                    disabled=move || resuming.get()
                    on:click=resume
                >
                    {icon(Icon::Resume)}
                </button>
            </Show>
            <button
                type="button"
                class="btn icon small quiet"
                title=move || format!("Cancel upload of {}", name_signal.get())
                aria-label=move || format!("Cancel upload of {}", name_signal.get())
                on:click=cancel
            >
                {icon(Icon::Close)}
            </button>
        </div>
    }
}
