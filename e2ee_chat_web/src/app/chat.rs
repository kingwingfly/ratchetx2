use leptos::{ev, html, prelude::*};
use pq_identity::AccountId;
use wasm_bindgen::JsCast;

use crate::{
    icon::{Icon, icon},
    state::{
        Body, CallLogOutcome, ContactView, Delivery, Dialog, MessageRow, SecurityAlert,
        SharedContact, UploadState, UploadView,
    },
    util::{clock, hex, sanitize_filename, sanitize_shared_name, short},
};

use super::{
    call::call_disabled_reason,
    common::{act, act_while, avatar_letters, extension, open_new_chat_for_shared},
    composer::Composer,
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
    let contact = move || ui.contact(&peer);
    let label = move || contact().map(|contact| contact.label()).unwrap_or_default();
    let request = move || contact().is_some_and(|contact| contact.request);
    let greeting_unsent = move || contact().is_some_and(|contact| contact.greeting_unsent);
    let greeting_uncertain = move || contact().is_some_and(|contact| contact.greeting_uncertain);
    let greeting_unconfirmed = move || greeting_unsent() || greeting_uncertain();
    let awaiting_acceptance = move || contact().is_some_and(|contact| contact.awaiting_acceptance);
    let composer_disabled = request;
    let composer_placeholder = move || {
        if request() {
            "Accept the request to write"
        } else if greeting_unconfirmed() || awaiting_acceptance() {
            "Write a message (delivers once accepted)"
        } else {
            "Write a message"
        }
    };
    let sec_busy = RwSignal::new(false);
    let call_starting = RwSignal::new(false);
    let call_caps = StoredValue::new(crate::call::bridge::check_capabilities());
    let call_disabled = Memo::new(move |_| {
        let has_call = ui.call.with(Option::is_some) || ui.incoming_call.with(Option::is_some);
        let current = contact();
        call_caps.with_value(|caps| call_disabled_reason(current.as_ref(), has_call, caps))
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
                <span class="avatar">
                    {move || {
                        contact()
                            .map(|c| avatar_letters(&c.name, &peer))
                            .unwrap_or_else(|| hex(&peer.as_bytes()[..1]))
                    }}
                </span>
                <div class="pane-title">
                    <strong>{label}</strong>
                    <div class="pane-sub">
                        <span class="pane-peer-id">{short(&peer)}</span>
                        {move || contact().map(|c| security_badge(&c, false))}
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
                let c = contact()?;
                let conv_gen = c.conversation_gen;
                let (banner_class, message) = match c.alert {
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
            <Show when=request>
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
            <Show when=move || greeting_unsent() && !request()>
                <div class="banner awaiting-acceptance" role="status">
                    <span>
                        {move || {
                            format!(
                                "Sending chat request to {}… It hasn't reached the server yet and will retry automatically once connected.",
                                label(),
                            )
                        }}
                    </span>
                </div>
            </Show>
            <Show when=move || greeting_uncertain() && !request()>
                <div class="banner awaiting-acceptance" role="status">
                    <span>
                        {move || {
                            format!(
                                "Sending chat request to {}… Delivery hasn't been confirmed yet. Retrying automatically.",
                                label(),
                            )
                        }}
                    </span>
                </div>
            </Show>
            <Show when=move || awaiting_acceptance() && !request()>
                <div class="banner awaiting-acceptance" role="status">
                    <span>
                        {move || {
                            format!(
                                "Waiting for {} to accept your chat request. Messages you send stay queued here and will deliver automatically once they accept.",
                                label(),
                            )
                        }}
                    </span>
                </div>
            </Show>
            <Messages
                peer
                label=Signal::derive(label)
                greeting_unsent=Signal::derive(greeting_unsent)
                greeting_uncertain=Signal::derive(greeting_uncertain)
                awaiting_acceptance=Signal::derive(awaiting_acceptance)
                call_disabled=Signal::from(call_disabled)
                call_starting
            />
            <Uploads peer />
            <Composer
                peer
                disabled=Signal::derive(composer_disabled)
                placeholder=Signal::derive(composer_placeholder)
            />
        </section>
    }
}

/// Pixels from the bottom of a chat within which it still follows the latest message.
const FOLLOW_SLACK: i32 = 40;

/// Snapshot of the topmost visible message row before prepending earlier history so the scroll
/// position can be restored after the new rows render (even at `scrollTop == 0` or on browsers
/// without CSS scroll anchoring).
fn capture_visible_anchor(list: &web_sys::Element) -> Option<(String, f64)> {
    let list_top = list.get_bounding_client_rect().top();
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
            && let Some(index) = el.get_attribute("data-index")
        {
            return Some((index, rect.top() - list_top));
        }
    }
    None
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
    // Follow the latest message while at the bottom, so that what changes, as a sync goes,
    // does not move the history away from the user reading it; and on sending one.
    let follow = StoredValue::new(true);
    let newest = StoredValue::new(None::<u64>);
    let oldest = StoredValue::new(None::<u64>);
    // Anchor row refreshed on any user scroll while `load_earlier` awaits the engine mutex or
    // IndexedDB; consumed immediately inside the `ui.messages` effect when earlier rows prepend so
    // scroll position is restored before `inner.save_state().await` yields and before any scroll
    // event can overwrite the anchor.
    let pending_anchor = StoredValue::new(None::<(String, f64)>);
    let awaiting_earlier = StoredValue::new(false);
    Effect::new(move || {
        let (sent, prepended) = ui.messages.with(|messages| {
            let mut min_idx: Option<u64> = None;
            let mut max_msg: Option<(u64, bool)> = None;
            for message in messages {
                min_idx = Some(min_idx.map_or(message.index, |m| m.min(message.index)));
                if max_msg.is_none_or(|(idx, _)| message.index > idx) {
                    max_msg = Some((message.index, message.outgoing));
                }
            }
            let sent = max_msg.map(|(idx, outgoing)| {
                let new = newest.get_value().is_some_and(|prev| idx > prev);
                newest.set_value(Some(idx));
                new && outgoing
            });
            let prepended = min_idx.is_some_and(|idx| {
                let grew_older = oldest.get_value().is_some_and(|prev| idx < prev);
                oldest.set_value(Some(idx));
                grew_older
            });
            (sent, prepended)
        });
        if sent == Some(true) {
            follow.set_value(true);
        }
        let restore_anchor = if prepended && awaiting_earlier.get_value() {
            awaiting_earlier.set_value(false);
            pending_anchor.try_update_value(Option::take).flatten()
        } else {
            None
        };
        if let Some(list) = list.get() {
            // Unless the chat went meanwhile.
            request_animation_frame(move || {
                if !list.is_connected() {
                    return;
                }
                match follow.try_get_value() {
                    Some(true) => list.set_scroll_top(list.scroll_height()),
                    Some(false) => {
                        if let Some(anchor) = restore_anchor {
                            restore_visible_anchor(&list, &anchor);
                        }
                    }
                    None => {}
                }
            });
        }
    });
    let scrolled = move |_| {
        if let Some(list) = list.try_get_untracked().flatten() {
            let below = list.scroll_height() - list.scroll_top() - list.client_height();
            follow.try_set_value(below < FOLLOW_SLACK);
            if awaiting_earlier.try_get_value() == Some(true) {
                pending_anchor.try_set_value(capture_visible_anchor(&list));
            }
        }
    };
    view! {
        <div class="messages" node_ref=list aria-live="polite" on:scroll=scrolled>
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
                            .and_then(|el| capture_visible_anchor(&el));
                        awaiting_earlier.set_value(initial_anchor.is_some());
                        pending_anchor.set_value(initial_anchor);
                        act_while(loading_earlier, async move {
                            let result = engine().load_earlier(peer).await;
                            // Only clean up when no older rows were prepended or an error
                            // occurred; when rows WERE prepended (`Ok(true)`), leave the anchor
                            // intact so `Messages`'s microtask `Effect` consumes and restores it
                            // (including when `load_earlier` returns without awaiting `save_state`).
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
        Body::Text(text) => view! { <div class="bubble">{text.clone()}</div> }.into_any(),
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
                    <span class="call-log-sep" aria-hidden="true">"·"</span>
                    <span class="call-log-time">{time}</span>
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
                let generation = ui.contact(&chat_peer).map(|c| c.conversation_gen);
                let waits_file = ui.uploads.with(|uploads| {
                    uploads
                        .iter()
                        .find(|u| {
                            u.peer == chat_peer
                                && u.waiting_sign_in
                                && u.history_index == index
                                && generation.is_none_or(|g| u.conversation_gen == g)
                        })
                        .is_some_and(|u| {
                            matches!(
                                &u.state,
                                UploadState::Paused(reason)
                                    if !reason.contains("sign in") && !reason.contains("sign-in")
                            )
                        })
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
    view! {
        <div class="message" class:me=outgoing data-index=index>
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
                <span class="avatar">{letters}</span>
                <div class="contact-card-info">
                    <strong>{title}</strong>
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
    if size == 0 {
        return 0;
    }
    ((u128::from(done) * 100) / u128::from(size)).min(100) as u64
}

/// The uploads to `peer`: how far each got, and the means to go on with it or cancel it.
#[component]
fn Uploads(peer: AccountId) -> impl IntoView {
    let ui = ui();
    let uploads = move || {
        let generation = ui.contact(&peer).map(|contact| contact.conversation_gen);
        ui.uploads.with(|uploads| {
            uploads
                .iter()
                .filter(|upload| {
                    upload.peer == peer && generation.is_none_or(|g| upload.conversation_gen == g)
                })
                .cloned()
                .collect::<Vec<_>>()
        })
    };
    view! {
        <div class="uploads">
            <For
                each=uploads
                key=|upload| upload.attempt_id
                children=upload_row
            />
        </div>
    }
}

fn upload_row(initial: UploadView) -> impl IntoView {
    let ui = ui();
    let attempt_id = initial.attempt_id;
    let name = sanitize_filename(&initial.name);
    let live = Memo::new(move |_| {
        ui.uploads.with(|uploads| {
            uploads
                .iter()
                .find(|u| u.attempt_id == attempt_id)
                .cloned()
                .unwrap_or_else(|| initial.clone())
        })
    });
    let status = move || {
        let upload = live.get();
        let percent = upload_percent(upload.done, upload.size);
        match &upload.state {
            UploadState::Running => format!("uploading · {percent}%"),
            UploadState::Checking => format!("{percent}% · checking the file…"),
            UploadState::Retrying => format!("{percent}% · waiting for the server"),
            UploadState::Paused(reason) => format!("{percent}% · {reason}"),
        }
    };
    let paused = move || matches!(live.get().state, UploadState::Paused(_));
    let resuming = RwSignal::new(false);
    let file_input = NodeRef::<html::Input>::new();
    // Without the file, which went with the page that chose it, the file is chosen again via a
    // declarative hidden `<input type="file">`.
    let resume = move |_| {
        if resuming.get_untracked() {
            return;
        }
        if engine().has_file_for_attempt(&attempt_id) {
            act_while(resuming, async move {
                engine().resume_upload_attempt(attempt_id, None).await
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
            <span class="file-icon">{extension(&name)}</span>
            <span class="upload-text">
                <strong>{name}</strong>
                <span>{status}</span>
            </span>
            <input type="file" hidden node_ref=file_input on:change=on_file_change />
            <Show when=paused>
                <button
                    class="btn icon small"
                    title="Resume"
                    aria-label="Resume"
                    disabled=move || resuming.get()
                    on:click=resume
                >
                    {icon(Icon::Resume)}
                </button>
            </Show>
            <button
                class="btn icon small quiet"
                title="Cancel the upload"
                aria-label="Cancel the upload"
                on:click=cancel
            >
                {icon(Icon::Close)}
            </button>
        </div>
    }
}
