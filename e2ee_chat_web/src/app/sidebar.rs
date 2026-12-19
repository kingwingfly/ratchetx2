use leptos::prelude::*;
use pq_identity::AccountId;

use crate::{
    icon::{Icon, icon},
    state::{ContactView, Dialog, LastMessage, LastMessageKind, SecurityAlert},
    util::{clock, short},
};

use super::{
    common::{avatar_letters, lock, new_chat},
    history, ui,
};

#[component]
pub(super) fn Sidebar() -> impl IntoView {
    let ui = ui();
    let me = move || ui.me.get();
    let peers = ui.contact_order;
    // Share call-peer projections across all mounted rows instead of subscribing every `ChatItem`
    // directly to `ui.call` / `ui.incoming_call` (`Round 8d M15`).
    let active_call_peer = Memo::new(move |_| ui.call.with(|call| call.as_ref().map(|c| c.peer)));
    let incoming_call_peer =
        Memo::new(move |_| ui.incoming_call.with(|inc| inc.as_ref().map(|c| c.peer)));
    view! {
        <aside class="sidebar">
            <div class="sidebar-head">
                <h2>"Chats"</h2>
                <div class="sidebar-actions">
                    <button
                        class="btn icon small quiet mobile-activity"
                        title="Activity log"
                        aria-label="Activity log"
                        on:click=move |_| ui.dialog.set(Some(Dialog::Activity))
                    >
                        {icon(Icon::Activity)}
                    </button>
                    <button
                        class="btn icon small"
                        title="New chat"
                        aria-label="New chat"
                        on:click=move |_| new_chat()
                    >
                        {icon(Icon::Compose)}
                    </button>
                </div>
            </div>
            <nav class="chats">
                <For
                    each=move || peers.get()
                    key=|peer| *peer
                    children=move |peer| {
                        view! { <ChatItem peer active_call_peer incoming_call_peer /> }
                    }
                />
                <Show when=move || peers.with(Vec::is_empty)>
                    <p class="chats-empty">
                        "No chats yet. Start one with someone's identity key, or share yours."
                    </p>
                </Show>
            </nav>
            <div class="sidebar-foot">
                <span class="avatar" aria-hidden="true">
                    {move || {
                        me().map(|me| avatar_letters(&me.name, &me.account_id))
                            .unwrap_or_default()
                    }}
                </span>
                <div class="whoami">
                    <strong dir="auto">
                        {move || {
                            me().map(|me| if me.name.is_empty() { "you".into() } else { me.name })
                        }}
                    </strong>
                    <span>{move || me().map(|me| short(&me.account_id)).unwrap_or_default()}</span>
                </div>
                <button
                    class="btn icon small"
                    title="Your identity"
                    aria-label="Your identity"
                    on:click=move |_| ui.dialog.set(Some(Dialog::Identity))
                >
                    {icon(Icon::Key)}
                </button>
                <button
                    class="btn icon small"
                    title="Settings"
                    aria-label="Settings"
                    on:click=move |_| ui.dialog.set(Some(Dialog::Settings))
                >
                    {icon(Icon::Settings)}
                </button>
                <button
                    class="btn icon small quiet"
                    title="Lock the vault"
                    aria-label="Lock the vault"
                    on:click=move |_| lock()
                >
                    {icon(Icon::Lock)}
                </button>
            </div>
        </aside>
    }
}

/// Styled non-text badge rendered inside a sidebar chat preview so peers cannot forge media,
/// files, shared contacts, or system events with plain text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct KindBadge {
    pub icon: Option<Icon>,
    pub label: &'static str,
    pub class: &'static str,
}

/// What the second line of a sidebar `ChatItem` displays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ChatItemSubtitle {
    /// Security alert, pending request prompt, or short peer-key fallback.
    Status(String),
    /// Structured preview of the most recent message in the chat.
    Message(LastMessage),
}

/// Computed styling flags and subtitle content for a sidebar `ChatItem`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ChatItemMeta {
    pub request_accent: bool,
    pub warn: bool,
    pub downgrade: bool,
    pub subtitle: ChatItemSubtitle,
}

/// Return the unspoofable UI badge for `msg`, or `None` for ordinary non-empty plain text.
pub(super) fn last_message_badge(msg: &LastMessage) -> Option<KindBadge> {
    match msg.kind {
        LastMessageKind::Text if !msg.text.is_empty() => None,
        LastMessageKind::Text => Some(KindBadge {
            icon: None,
            label: "Empty",
            class: "chat-kind-badge neutral",
        }),
        LastMessageKind::Image => Some(KindBadge {
            icon: Some(Icon::Photo),
            label: "Photo",
            class: "chat-kind-badge",
        }),
        LastMessageKind::Video => Some(KindBadge {
            icon: Some(Icon::Video),
            label: "Video",
            class: "chat-kind-badge",
        }),
        LastMessageKind::Audio => Some(KindBadge {
            icon: Some(Icon::Music),
            label: "Audio",
            class: "chat-kind-badge",
        }),
        LastMessageKind::Voice => Some(KindBadge {
            icon: Some(Icon::Mic),
            label: "Voice message",
            class: "chat-kind-badge",
        }),
        LastMessageKind::Call => Some(KindBadge {
            icon: Some(Icon::Phone),
            label: "Call",
            class: "chat-kind-badge neutral",
        }),
        LastMessageKind::File => Some(KindBadge {
            icon: Some(Icon::Document),
            label: "File",
            class: "chat-kind-badge",
        }),
        LastMessageKind::Contact => Some(KindBadge {
            icon: Some(Icon::ShareContact),
            label: "Contact",
            class: "chat-kind-badge",
        }),
        LastMessageKind::Hello => Some(KindBadge {
            icon: None,
            label: if msg.outgoing {
                "You started"
            } else {
                "Started chat"
            },
            class: "chat-kind-badge neutral",
        }),
        LastMessageKind::Deleted => Some(KindBadge {
            icon: Some(Icon::Delete),
            label: "Deleted chat",
            class: "chat-kind-badge warn",
        }),
        LastMessageKind::Evicted => Some(KindBadge {
            icon: Some(Icon::Info),
            label: "Key expired",
            class: "chat-kind-badge neutral",
        }),
        LastMessageKind::Unknown | LastMessageKind::None => Some(KindBadge {
            icon: Some(Icon::Info),
            label: "Unsupported",
            class: "chat-kind-badge neutral",
        }),
    }
}

fn show_you_prefix(msg: &LastMessage) -> bool {
    msg.outgoing
        && !matches!(
            msg.kind,
            LastMessageKind::Hello
                | LastMessageKind::Deleted
                | LastMessageKind::Evicted
                | LastMessageKind::Call
        )
}

fn subtitle_tooltip(subtitle: &ChatItemSubtitle) -> String {
    match subtitle {
        ChatItemSubtitle::Status(text) => text.clone(),
        ChatItemSubtitle::Message(msg) => {
            let prefix = if show_you_prefix(msg) { "You: " } else { "" };
            match last_message_badge(msg) {
                None => format!("{prefix}{}", msg.text),
                Some(badge) if msg.text.is_empty() => format!("{prefix}{}", badge.label),
                Some(badge) => format!("{prefix}{} · {}", badge.label, msg.text),
            }
        }
    }
}

/// Compute sidebar styling flags and subtitle content for a `ChatItem`.
pub(super) fn chat_item_meta(contact: &ContactView) -> ChatItemMeta {
    let danger = contact.has_critical_alert();
    let warn = !danger && contact.alert == SecurityAlert::ManifestExpired;
    let request_accent = contact.request && !danger && !warn;
    let subtitle = match contact.alert {
        SecurityAlert::CertRevoked => {
            ChatItemSubtitle::Status("signing certificate revoked".to_string())
        }
        SecurityAlert::CertEquivocation => {
            ChatItemSubtitle::Status("certificate equivocation detected".to_string())
        }
        SecurityAlert::DowngradeDetected => {
            ChatItemSubtitle::Status("protocol downgrade detected".to_string())
        }
        SecurityAlert::ManifestExpired => {
            ChatItemSubtitle::Status("peer manifest expired".to_string())
        }
        SecurityAlert::None => {
            if contact.request {
                ChatItemSubtitle::Status("wants to chat".to_string())
            } else if contact.greeting_unsent || contact.greeting_uncertain {
                ChatItemSubtitle::Status("sending request…".to_string())
            } else if contact.awaiting_acceptance {
                ChatItemSubtitle::Status("waiting for acceptance".to_string())
            } else if let Some(msg) = &contact.last_message {
                ChatItemSubtitle::Message(msg.clone())
            } else {
                ChatItemSubtitle::Status(short(&contact.peer))
            }
        }
    };
    ChatItemMeta {
        request_accent,
        warn,
        downgrade: danger,
        subtitle,
    }
}

/// Compact visual badge text for a chat's unread count (`99+` above 99) while preserving the
/// exact accessible count via [`format_unread_label`] (`Round 8d M10`).
pub(super) fn format_unread_badge(count: u32) -> String {
    if count > 99 {
        "99+".to_string()
    } else {
        count.to_string()
    }
}

/// Descriptive accessible label for a chat's unread count badge (`P2 #9`).
pub(super) fn format_unread_label(count: u32) -> String {
    if count == 1 {
        "1 unread message".to_string()
    } else {
        format!("{count} unread messages")
    }
}

#[component]
fn ChatItem(
    peer: AccountId,
    active_call_peer: Memo<Option<AccountId>>,
    incoming_call_peer: Memo<Option<AccountId>>,
) -> impl IntoView {
    let ui = ui();
    let contact = Memo::new(move |_| ui.contact(&peer));
    let label = Memo::new(move |_| contact.with(|c| c.as_ref().map(ContactView::label)));
    let letters =
        Memo::new(move |_| contact.with(|c| c.as_ref().map(|c| avatar_letters(&c.name, &peer))));
    let meta = Memo::new(move |_| contact.with(|c| c.as_ref().map(chat_item_meta)));
    let unread = Memo::new(move |_| contact.with(|c| c.as_ref().map_or(0, |c| c.unread)));
    let when = Memo::new(move |_| {
        contact.with(|c| {
            let at = c.as_ref()?.last_activity;
            (at > 0).then(|| clock(at))
        })
    });
    let ringing = Memo::new(move |_| incoming_call_peer.get() == Some(peer));
    let in_call = Memo::new(move |_| active_call_peer.get() == Some(peer));
    view! {
        <button
            class="chat-item"
            class:unread=move || unread.get() != 0
            class:request=move || meta.with(|m| m.as_ref().is_some_and(|m| m.request_accent))
            class:warn=move || meta.with(|m| m.as_ref().is_some_and(|m| m.warn))
            class:downgrade=move || meta.with(|m| m.as_ref().is_some_and(|m| m.downgrade))
            class:ringing=move || ringing.get()
            class:in-call=move || in_call.get()
            class:active=move || ui.open.get() == Some(peer)
            aria-current=move || (ui.open.get() == Some(peer)).then_some("true")
            on:click=move |_| history::navigate(Some(peer))
        >
            <span class="avatar" aria-hidden="true">{letters}</span>
            <span class="chat-text">
                <span class="chat-name" dir="auto">{label}</span>
                <span
                    class="chat-sub"
                    title=move || meta.with(|m| m.as_ref().map(|m| subtitle_tooltip(&m.subtitle)))
                >
                    {move || {
                        if ringing.get() {
                            return Some(
                                view! {
                                    <span class="chat-kind-badge call-ringing-badge">
                                        {icon(Icon::PhoneIncoming)}
                                        <span>"Incoming call…"</span>
                                    </span>
                                }
                                .into_any(),
                            );
                        }
                        meta.with(|m| {
                            let m = m.as_ref()?;
                            Some(match &m.subtitle {
                                ChatItemSubtitle::Status(text) => {
                                    let text = text.clone();
                                    view! { <span class="chat-sub-text">{text}</span> }.into_any()
                                }
                                ChatItemSubtitle::Message(msg) => {
                                    let you = show_you_prefix(msg);
                                    let badge = last_message_badge(msg);
                                    let text = (!msg.text.is_empty()).then(|| msg.text.clone());
                                    view! {
                                        {you.then(|| view! { <span class="chat-you">"You:"</span> })}
                                        {badge.map(|badge| {
                                            view! {
                                                <span class=badge.class>
                                                    {badge.icon.map(icon)}
                                                    <span>{badge.label}</span>
                                                </span>
                                            }
                                        })}
                                        {text.map(|text| view! { <span class="chat-sub-text" dir="auto">{text}</span> })}
                                    }
                                    .into_any()
                                }
                            })
                        })
                    }}
                </span>
            </span>
            {move || {
                let is_ringing = ringing.get();
                let is_in_call = in_call.get();
                let count = unread.get();
                if is_ringing || is_in_call {
                    // Render call indicator and unread count independently so unread messages
                    // remain visible and screen-reader announced during active/ringing calls
                    // (`Round 8a #20`).
                    view! {
                        <span class="chat-trail">
                            {if is_ringing {
                                view! {
                                    <span
                                        class="chat-call-indicator ringing"
                                        role="img"
                                        aria-label="Incoming call"
                                    >
                                        {icon(Icon::PhoneIncoming)}
                                    </span>
                                }
                                .into_any()
                            } else {
                                view! {
                                    <span
                                        class="chat-call-indicator active"
                                        role="img"
                                        aria-label="In call"
                                    >
                                        {icon(Icon::Phone)}
                                    </span>
                                }
                                .into_any()
                            }}
                            {(count != 0).then(|| {
                                view! {
                                    <span class="badge">
                                        <span aria-hidden="true">{format_unread_badge(count)}</span>
                                        <span class="sr-only">{format_unread_label(count)}</span>
                                    </span>
                                }
                            })}
                        </span>
                    }
                    .into_any()
                } else if count != 0 {
                    view! {
                        <span class="badge">
                            <span aria-hidden="true">{format_unread_badge(count)}</span>
                            <span class="sr-only">{format_unread_label(count)}</span>
                        </span>
                    }
                    .into_any()
                } else {
                    view! { <span class="chat-when">{when}</span> }.into_any()
                }
            }}
        </button>
    }
}
