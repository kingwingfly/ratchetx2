use std::{
    cell::RefCell,
    rc::{Rc, Weak},
    time::Duration,
};

use leptos::{ev, html, leptos_dom::helpers::TimeoutHandle, prelude::*, task::spawn_local};
use pq_identity::{AccountId, RootPublicKey};
use wasm_bindgen::{JsCast, closure::Closure};
use web_sys::{FileList, HtmlInputElement};
use zeroize::Zeroizing;

use crate::{
    content,
    engine::{
        AttachmentTarget, OutboundDraftMeta, OutboundShareMeta, Sending, TrackedContent,
        build_invitation_link, invitation, origin,
    },
    glue::copy,
    icon::{Icon, icon},
    state::{ContactView, Dialog, Me, Phase, SharedContact, Ui},
    util::{
        hex, root_pk_to_text, sanitize_filename, sanitize_shared_name, short, sleep,
        validate_relay_url,
    },
};

use super::{engine, ui};

/// Shared DOM ID for the active modal heading, referenced by `<dialog aria-labelledby>`.
pub(super) const MODAL_HEADING_ID: &str = "modal-heading";

/// Stored modal hook `(registration_id, callback)` for Escape disarming or shared auth cancel.
type ModalHook = StoredValue<Option<(u64, Rc<dyn Fn()>)>, LocalStorage>;

/// Preserved Identity display-name draft tagged with owner instance and revision (`P2 #9`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct IdentityNameDraft {
    pub(super) owner_id: u64,
    pub(super) rev: u64,
    pub(super) value: String,
}

/// Preserved Contact display-name draft tagged with owner, peer, conversation gen, and revision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ContactNameDraft {
    pub(super) owner_id: u64,
    pub(super) rev: u64,
    pub(super) peer: AccountId,
    pub(super) conversation_gen: u64,
    pub(super) value: String,
}

/// Shared controller context provided by `VaultDialog` so Escape, Cancel, backdrop dismissal,
/// destructive confirmation disarming, and parent-screen draft preservation follow one policy.
#[derive(Clone, Copy)]
pub(super) struct ModalControls {
    next_id: StoredValue<u64>,
    confirm_disarm: ModalHook,
    auth_cancel: ModalHook,
    pub(super) identity_name_draft: RwSignal<Option<IdentityNameDraft>>,
    pub(super) contact_name_draft: RwSignal<Option<ContactNameDraft>>,
    pub(super) return_focus_selector: StoredValue<Option<String>>,
    pub(super) return_scroll_top: StoredValue<Option<i32>>,
}

impl ModalControls {
    pub(super) fn new() -> Self {
        Self {
            next_id: StoredValue::new(0),
            confirm_disarm: StoredValue::new_local(None),
            auth_cancel: StoredValue::new_local(None),
            identity_name_draft: RwSignal::new(None),
            contact_name_draft: RwSignal::new(None),
            return_focus_selector: StoredValue::new(None),
            return_scroll_top: StoredValue::new(None),
        }
    }

    pub(super) fn alloc_owner_id(self) -> u64 {
        self.alloc_id()
    }

    fn alloc_id(self) -> u64 {
        let mut allocated = 1;
        let _ = self.next_id.try_update_value(|id| {
            *id = id.wrapping_add(1).max(1);
            allocated = *id;
        });
        allocated
    }

    /// Register `callback` to disarm the newly armed confirmation guard, disarming any previously
    /// armed guard inside this modal outside the borrow so at most one confirmation is ever armed
    /// (`P2 #7`).
    pub(super) fn register_confirm_disarm(self, callback: impl Fn() + 'static) -> u64 {
        let id = self.alloc_id();
        let cb: Rc<dyn Fn()> = Rc::new(callback);
        let previous = self
            .confirm_disarm
            .try_update_value(|slot| slot.replace((id, cb)))
            .flatten()
            .map(|(_, prev_cb)| prev_cb);
        if let Some(prev_cb) = previous {
            prev_cb();
        }
        id
    }

    pub(super) fn clear_confirm_disarm(self, id: u64) {
        let _ = self.confirm_disarm.try_update_value(|slot| {
            if slot.as_ref().is_some_and(|(cur, _)| *cur == id) {
                *slot = None;
            }
        });
    }

    /// Disarm any currently armed destructive confirmation inside the modal, returning `true` if
    /// one was active (so Escape disarms confirmation instead of closing or leaving it armed).
    pub(super) fn try_disarm_confirm(self) -> bool {
        let cb = self
            .confirm_disarm
            .try_update_value(Option::take)
            .flatten()
            .map(|(_, cb)| cb);
        if let Some(cb) = cb {
            cb();
            true
        } else {
            false
        }
    }

    pub(super) fn register_auth_cancel(self, callback: impl Fn() + 'static) -> u64 {
        let id = self.alloc_id();
        let cb: Rc<dyn Fn()> = Rc::new(callback);
        let _ = self.auth_cancel.try_set_value(Some((id, cb)));
        id
    }

    pub(super) fn clear_auth_cancel(self, id: u64) {
        let _ = self.auth_cancel.try_update_value(|slot| {
            if slot.as_ref().is_some_and(|(cur, _)| *cur == id) {
                *slot = None;
            }
        });
    }

    /// Invoke the active auth dialog's shared cancellation function (identical to its Cancel button).
    pub(super) fn invoke_auth_cancel(self) -> bool {
        let cb = self
            .auth_cancel
            .try_with_value(|slot| slot.as_ref().map(|(_, cb)| Rc::clone(cb)))
            .flatten();
        if let Some(cb) = cb {
            cb();
            true
        } else {
            false
        }
    }

    /// Adopt any preserved identity draft for `owner_id` so returning from `InviteQr` owns its
    /// draft cleanly while invalidating any older detached save completion (`P2 #9`).
    pub(super) fn adopt_identity_draft(self, owner_id: u64) -> Option<IdentityNameDraft> {
        let mut adopted = None;
        let _ = self.identity_name_draft.try_update_untracked(|slot| {
            if let Some(draft) = slot.as_mut() {
                draft.owner_id = owner_id;
                adopted = Some(draft.clone());
            }
        });
        adopted
    }

    pub(super) fn set_identity_draft(self, owner_id: u64, value: String) -> u64 {
        let rev = self.alloc_id();
        let _ = self.identity_name_draft.try_set(Some(IdentityNameDraft {
            owner_id,
            rev,
            value,
        }));
        rev
    }

    pub(super) fn clear_identity_draft_if(self, owner_id: u64, rev: Option<u64>) {
        let _ = self.identity_name_draft.try_update(|slot| {
            if slot
                .as_ref()
                .is_some_and(|d| d.owner_id == owner_id && rev.is_none_or(|r| d.rev == r))
            {
                *slot = None;
            }
        });
    }

    pub(super) fn clear_identity_draft(self) {
        let _ = self.identity_name_draft.try_set(None);
    }

    /// Adopt any preserved contact draft matching `(peer, conversation_gen)` for `owner_id`.
    pub(super) fn adopt_contact_draft(
        self,
        owner_id: u64,
        peer: AccountId,
        conversation_gen: u64,
    ) -> Option<ContactNameDraft> {
        let mut adopted = None;
        let _ = self.contact_name_draft.try_update_untracked(|slot| {
            if let Some(draft) = slot
                .as_mut()
                .filter(|d| d.peer == peer && d.conversation_gen == conversation_gen)
            {
                draft.owner_id = owner_id;
                adopted = Some(draft.clone());
            }
        });
        adopted
    }

    pub(super) fn set_contact_draft(
        self,
        owner_id: u64,
        peer: AccountId,
        conversation_gen: u64,
        value: String,
    ) -> u64 {
        let rev = self.alloc_id();
        let _ = self.contact_name_draft.try_set(Some(ContactNameDraft {
            owner_id,
            rev,
            peer,
            conversation_gen,
            value,
        }));
        rev
    }

    pub(super) fn clear_contact_draft_if(
        self,
        owner_id: Option<u64>,
        peer: AccountId,
        conversation_gen: u64,
        rev: Option<u64>,
    ) {
        let _ = self.contact_name_draft.try_update(|slot| {
            if slot.as_ref().is_some_and(|d| {
                d.peer == peer
                    && d.conversation_gen == conversation_gen
                    && owner_id.is_none_or(|owner| d.owner_id == owner)
                    && rev.is_none_or(|r| d.rev == r)
            }) {
                *slot = None;
            }
        });
    }

    pub(super) fn clear_contact_draft(self) {
        let _ = self.contact_name_draft.try_set(None);
    }

    pub(super) fn clear_all_drafts(self) {
        self.clear_identity_draft();
        self.clear_contact_draft();
        let _ = self.return_focus_selector.try_set_value(None);
        let _ = self.return_scroll_top.try_set_value(None);
    }
}

/// Internal state for a single reusable, leak-free animation-frame callback (`P2 #10`).
struct RafSlotInner {
    pending_id: Option<i32>,
    work: Option<Box<dyn FnOnce()>>,
    closure: Option<Closure<dyn FnMut(f64)>>,
    executing: bool,
}

/// Reusable, leak-free `requestAnimationFrame` handle (`P2 #10`).
///
/// Retains a single owned `Closure` per slot and coalesces repeated `schedule` calls while a frame
/// is already pending without leaking Rust closures on cancellation. Automatically cancels and
/// releases its JS closure when the owning Leptos scope cleans up.
#[derive(Clone, Copy)]
pub(super) struct RafSlot(StoredValue<Rc<RefCell<RafSlotInner>>, LocalStorage>);

impl RafSlot {
    pub(super) fn new() -> Self {
        let state = Rc::new(RefCell::new(RafSlotInner {
            pending_id: None,
            work: None,
            closure: None,
            executing: false,
        }));
        let weak: Weak<RefCell<RafSlotInner>> = Rc::downgrade(&state);
        let closure = Closure::<dyn FnMut(f64)>::new(move |_: f64| {
            let Some(state) = weak.upgrade() else {
                return;
            };
            let work = {
                let mut inner = state.borrow_mut();
                inner.pending_id = None;
                inner.executing = true;
                inner.work.take()
            };
            if let Some(f) = work {
                f();
            }
            if let Ok(mut inner) = state.try_borrow_mut() {
                inner.executing = false;
            }
        });
        state.borrow_mut().closure = Some(closure);
        let slot = Self(StoredValue::new_local(state));
        on_cleanup(move || slot.dispose());
        slot
    }

    /// Schedule `work` on the next animation frame, coalescing into any already-pending frame.
    pub(super) fn schedule(self, work: impl FnOnce() + 'static) {
        let _ = self.0.try_with_value(|state| {
            let mut inner = state.borrow_mut();
            if inner.closure.is_none() {
                return;
            }
            inner.work = Some(Box::new(work));
            if inner.pending_id.is_none()
                && let Some(cb) = inner.closure.as_ref()
                && let Ok(id) = window().request_animation_frame(cb.as_ref().unchecked_ref())
            {
                inner.pending_id = Some(id);
            }
        });
    }

    /// Cancel any pending animation frame without leaking closures.
    pub(super) fn cancel(self) {
        let _ = self.0.try_with_value(|state| {
            let mut inner = state.borrow_mut();
            inner.work = None;
            if let Some(id) = inner.pending_id.take() {
                let _ = window().cancel_animation_frame(id);
            }
        });
    }

    fn dispose(self) {
        let deferred_drop = self
            .0
            .try_with_value(|state| {
                let mut inner = state.borrow_mut();
                inner.work = None;
                if let Some(id) = inner.pending_id.take() {
                    let _ = window().cancel_animation_frame(id);
                }
                if inner.executing {
                    inner.closure.take()
                } else {
                    inner.closure = None;
                    None
                }
            })
            .flatten();
        if let Some(closure) = deferred_drop {
            spawn_local(async move {
                drop(closure);
            });
        }
    }
}

/// Lightweight searchable metadata for the Share-contact recipient picker (`P2 #10`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ShareRecipient {
    pub(super) peer: AccountId,
    pub(super) label_lower: String,
    pub(super) short_lower: String,
}

/// Accepted chats eligible to receive a shared contact (excluding `exclude`), pre-indexed for
/// allocation-free search filtering.
pub(super) fn writable_share_recipients(
    contacts: &[ContactView],
    exclude: AccountId,
) -> Vec<ShareRecipient> {
    contacts
        .iter()
        .filter(|contact| !contact.request && contact.peer != exclude)
        .map(|contact| ShareRecipient {
            peer: contact.peer,
            label_lower: contact.label().to_lowercase(),
            short_lower: short(&contact.peer).to_lowercase(),
        })
        .collect()
}

/// An avatar's letters: the initials of a name.
pub(super) fn initials(label: &str) -> String {
    label
        .split_whitespace()
        .take(2)
        .filter_map(|word| word.chars().next())
        .collect()
}

/// An avatar's letters for a contact or user: initials of `name`, or the first byte of `peer`
/// in hex when unnamed.
pub(super) fn avatar_letters(name: &str, peer: &AccountId) -> String {
    let letters = initials(name);
    if letters.is_empty() {
        hex(&peer.as_bytes()[..1])
    } else {
        letters
    }
}

/// A file's extension, lowercase, for its card; `file` if it has none.
pub(super) fn extension(name: &str) -> String {
    name.rsplit_once('.')
        .map(|(_, extension)| extension)
        .filter(|extension| !extension.is_empty())
        .map_or_else(|| "file".to_string(), str::to_lowercase)
}

/// Run `action`, telling what went wrong.
pub(super) fn act(action: impl Future<Output = Result<(), String>> + 'static) {
    let ui = ui();
    spawn_local(async move {
        if let Err(e) = action.await {
            ui.notify(e);
        }
    });
}

/// Run `action` as [`act`] does, unless `busy` says one runs already, which it says meanwhile:
/// the buttons it disables, pressed again, start nothing twice.
pub(super) fn act_while(
    busy: RwSignal<bool>,
    action: impl Future<Output = Result<(), String>> + 'static,
) {
    if busy.get_untracked() {
        return;
    }
    busy.set(true);
    act(async move {
        let done = action.await;
        busy.try_set(false);
        done
    });
}

pub(super) fn new_chat() {
    ui().dialog.set(Some(Dialog::NewChat {
        key: String::new(),
        name: String::new(),
        server: None,
    }));
}

/// Open `NewChat` pre-filled from a shared contact card so the recipient can review and start.
pub(super) fn open_new_chat_for_shared(card: &SharedContact) {
    ui().dialog.set(Some(Dialog::NewChat {
        key: root_pk_to_text(&card.root_pk),
        name: sanitize_shared_name(&card.name),
        server: None,
    }));
}

/// Default editable display name when sharing `subject`: local nickname, or their greeting name.
pub(super) fn default_shared_contact_name(subject: &ContactView) -> String {
    let raw = if subject.name.is_empty() {
        &subject.hello_name
    } else {
        &subject.name
    };
    sanitize_shared_name(raw)
}

/// Accepted chats eligible to receive a shared contact (excluding `exclude`).
#[cfg(test)]
pub(super) fn writable_recipients(
    contacts: &[ContactView],
    exclude: AccountId,
) -> Vec<ContactView> {
    contacts
        .iter()
        .filter(|contact| !contact.request && contact.peer != exclude)
        .cloned()
        .collect()
}

/// Lock the vault: synchronously revoke lock ownership, scrub all unlocked state, release the
/// exclusive Web Lock, and reload cleanly.
pub(super) fn lock() {
    crate::glue::teardown_and_release_lock();
    let _ = window().location().reload();
}

/// How long a copy button shows that it copied, in milliseconds.
const COPIED_SHOWN: i32 = 1_500;

/// Flash a copied-tick generation signal for [`COPIED_SHOWN`] without panicking if the owning
/// component unmounts while the clipboard promise or timer is pending.
pub(super) async fn flash_copied(copied_gen: RwSignal<u32>) {
    let Some(next) = copied_gen.try_update(|slot| {
        let next = slot.wrapping_add(1).max(1);
        *slot = next;
        next
    }) else {
        return;
    };
    sleep(COPIED_SHOWN).await;
    let _ = copied_gen.try_update(|slot| {
        if *slot == next {
            *slot = 0;
        }
    });
}

/// Like [`flash_copied`], but gates timeout clearing on a separate monotonic `timer_gen` counter
/// so resetting `copied_gen` to `0` on value changes can never reuse a generation ID and let an
/// older timer clear a newer copy's feedback (`Round 8a diff #11`).
pub(super) async fn flash_copied_with_timer_gen(
    copied_gen: RwSignal<u32>,
    timer_gen: StoredValue<u64>,
) {
    let Some(my_gen) = timer_gen.try_update_value(|g| {
        *g = g.wrapping_add(1).max(1);
        *g
    }) else {
        return;
    };
    let _ = copied_gen.try_set(1);
    sleep(COPIED_SHOWN).await;
    if timer_gen.try_get_value() == Some(my_gen) {
        let _ = copied_gen.try_set(0);
    }
}

/// Trigger a browser download of `data` via `anchor`, sanitizing `filename` and revoking the
/// temporary blob URL after a grace period. Returns `false` if the anchor is unmounted or blob
/// creation fails.
pub(super) fn download_blob(
    data: &[u8],
    mime: &str,
    filename: &str,
    anchor: NodeRef<html::A>,
) -> bool {
    let Some(anchor) = anchor.try_get_untracked().flatten() else {
        return false;
    };
    let Some(url) = super::media::blob_url(data, mime) else {
        return false;
    };
    let safe_name = sanitize_filename(filename);
    anchor.set_href(&url);
    anchor.set_download(&safe_name);
    anchor.click();
    let _ = anchor.remove_attribute("href");
    let _ = anchor.remove_attribute("download");
    set_timeout(
        move || {
            super::media::revoke_blob_url(&url);
        },
        Duration::from_secs(60),
    );
    true
}

/// A copy button showing a tick while `copied_gen != 0`, rendered either icon-only (`label == None`)
/// or as a small labeled button (`label == Some((idle, done))`).
#[component]
pub(super) fn CopyFeedbackButton(
    copied_gen: RwSignal<u32>,
    #[prop(optional_no_strip)] title: Option<Signal<String>>,
    #[prop(optional_no_strip)] label: Option<(&'static str, &'static str)>,
    #[prop(optional_no_strip)] disabled: Option<Signal<bool>>,
    on_click: impl Fn(ev::MouseEvent) + 'static,
) -> impl IntoView {
    let copied = move || copied_gen.get() != 0;
    let class = if label.is_some() {
        "btn small"
    } else {
        "btn icon"
    };
    let is_disabled = move || disabled.is_some_and(|d| d.get());
    let tip = move || title.map(|t| t.get());
    view! {
        <button
            type="button"
            class=class
            class:done=copied
            title=tip
            aria-label=tip
            disabled=is_disabled
            on:click=on_click
        >
            {move || icon(if copied() { Icon::Tick } else { Icon::Copy })}
            {label.map(|(idle, done)| move || if copied() { done } else { idle })}
        </button>
    }
}

/// A button that copies `text` to the clipboard, flashing a tick for [`COPIED_SHOWN`] on success
/// and notifying on refusal.
#[component]
pub(super) fn CopyButton(
    text: Signal<String>,
    what: &'static str,
    #[prop(optional)] failure_notice: Option<&'static str>,
    #[prop(optional)] label: Option<(&'static str, &'static str)>,
    #[prop(optional_no_strip)] disabled: Option<Signal<bool>>,
    #[prop(optional)] on_copy_failed: Option<Callback<()>>,
    #[prop(optional)] on_copy_ok: Option<Callback<()>>,
) -> impl IntoView {
    let copied_gen = RwSignal::new(0u32);
    let copy_req_gen = StoredValue::new(0u64);
    Effect::new(move || {
        let _ = text.get();
        let _ = copy_req_gen.try_update_value(|g| *g = g.wrapping_add(1));
    });
    let on_click = move |_| {
        let value = text.get_untracked();
        if value.is_empty() {
            return;
        }
        let mut req_gen = 0u64;
        let _ = copy_req_gen.try_update_value(|g| {
            *g = g.wrapping_add(1).max(1);
            req_gen = *g;
        });
        spawn_local(async move {
            let copied = copy(&value).await;
            let still_current = !copied_gen.is_disposed()
                && copy_req_gen.try_get_value() == Some(req_gen)
                && text.try_get_untracked().as_deref() == Some(value.as_str());
            if !still_current {
                return;
            }
            if !copied {
                if let Some(cb) = on_copy_failed {
                    let _ = cb.try_run(());
                }
                let notice = failure_notice.map_or_else(
                    || format!("The browser would not copy {what}; select it and copy it instead."),
                    str::to_string,
                );
                ui().notify(notice);
                return;
            }
            if let Some(cb) = on_copy_ok {
                let _ = cb.try_run(());
            }
            flash_copied(copied_gen).await;
        });
    };
    let title = label.is_none().then(|| {
        Signal::derive(move || {
            if copied_gen.get() != 0 {
                "Copied".to_string()
            } else {
                format!("Copy {what}")
            }
        })
    });
    view! {
        <CopyFeedbackButton copied_gen title label disabled on_click />
    }
}

/// Select all text inside `element` so keyboard and touch users can immediately press Copy after
/// a clipboard refusal (`P3 #19`).
fn select_element_contents(element: &web_sys::Element) {
    if let Ok(range) = document().create_range()
        && range.select_node_contents(element).is_ok()
        && let Ok(Some(selection)) = window().get_selection()
    {
        let _ = selection.remove_all_ranges();
        let _ = selection.add_range(&range);
    }
}

/// `text` in a `.key` box with a copy button (and optional extra action buttons) beside it.
///
/// On clipboard failure, reveals the complete wrapped value, focuses the box, and selects its
/// text range for keyboard/touch manual copying while preserving `.copyable .key` `textContent`.
#[component]
pub(super) fn CopyableField(
    text: Signal<String>,
    what: &'static str,
    #[prop(optional)] disabled: Option<Signal<bool>>,
    #[prop(optional)] extra: Option<Children>,
) -> impl IntoView {
    let copy_failed = RwSignal::new(false);
    let key_ref = NodeRef::<html::Div>::new();
    let focus_raf = RafSlot::new();
    Effect::new(move || {
        let _ = text.get();
        focus_raf.cancel();
        copy_failed.set(false);
    });
    let on_copy_failed = Callback::new(move |()| {
        if copy_failed.try_set(true).is_none() {
            return;
        }
        focus_raf.schedule(move || {
            if copy_failed.try_get_untracked() != Some(true) {
                return;
            }
            if let Some(el) = key_ref.try_get_untracked().flatten()
                && el.is_connected()
            {
                let _ = el.focus();
                select_element_contents(el.as_ref());
            }
        });
    });
    let on_copy_ok = Callback::new(move |()| {
        focus_raf.cancel();
        let _ = copy_failed.try_set(false);
    });
    view! {
        <div class="copyable" class:manual-copy=move || copy_failed.get()>
            <div
                class="key"
                class:manual-copy=move || copy_failed.get()
                node_ref=key_ref
                tabindex=move || copy_failed.get().then_some("0")
                role=move || copy_failed.get().then_some("textbox")
                aria-readonly=move || copy_failed.get().then_some("true")
                aria-label=move || copy_failed.get().then_some(what)
                title=move || text.get()
                on:focus=move |_| {
                    if copy_failed.get_untracked()
                        && let Some(el) = key_ref.try_get_untracked().flatten()
                    {
                        select_element_contents(el.as_ref());
                    }
                }
            >
                {move || text.get()}
            </div>
            {match extra {
                Some(extra) => view! {
                    <div class="copyable-actions">
                        <CopyButton text what disabled on_copy_failed on_copy_ok />
                        {extra()}
                    </div>
                }
                .into_any(),
                None => view! { <CopyButton text what disabled on_copy_failed on_copy_ok /> }
                    .into_any(),
            }}
        </div>
    }
}

/// `text` in a box, with a button beside it that copies it, `what` it is, e.g. "your key": a
/// tick shows for a moment once it did, and a notice says if the browser would not.
#[component]
pub(super) fn Copyable(text: Signal<String>, what: &'static str) -> impl IntoView {
    view! { <CopyableField text what /> }
}

/// This client's invitation link, with buttons to copy it or open its scannable QR code.
#[component]
pub(super) fn InvitationLink(#[prop(default = false)] from_identity: bool) -> impl IntoView {
    let ui = ui();
    let link = Memo::new(move |_| {
        ui.me
            .with(|me| me.as_ref().map(invitation_link).unwrap_or_default())
    });
    let empty = Signal::derive(move || link.with(String::is_empty));
    view! {
        <CopyableField
            text=link.into()
            what="your invitation link"
            disabled=empty
            extra=Box::new(move || {
                view! {
                    <button
                        type="button"
                        class="btn icon"
                        data-modal-return="invite-qr"
                        title="Share as QR code"
                        aria-label="Share your invitation link as a QR code"
                        disabled=move || empty.get()
                        on:click=move |_| {
                            if let Some(controls) = use_context::<ModalControls>() {
                                let _ = controls
                                    .return_focus_selector
                                    .try_set_value(Some("[data-modal-return=\"invite-qr\"]".into()));
                            }
                            ui.dialog.set(Some(Dialog::InviteQr { from_identity }));
                        }
                    >
                        {icon(Icon::QrCode)}
                    </button>
                }
                .into_any()
            })
        />
    }
}

/// A peer's 64-byte root identity key, with a button to copy it and (for accepted chats) share it
/// to another chat.
#[component]
pub(super) fn ContactKey(
    peer: AccountId,
    root_pk: RootPublicKey,
    can_share: Signal<bool>,
) -> impl IntoView {
    let ui = ui();
    let text = Signal::stored(root_pk_to_text(&root_pk));
    view! {
        <CopyableField
            text
            what="their root identity key"
            extra=Box::new(move || {
                view! {
                    <Show when=move || can_share.get()>
                        <button
                            type="button"
                            class="btn icon"
                            data-modal-return="share-contact"
                            title="Share this contact"
                            aria-label="Share this contact"
                            on:click=move |_| {
                                if let Some(controls) = use_context::<ModalControls>() {
                                    let _ = controls.return_focus_selector.try_set_value(Some(
                                        "[data-modal-return=\"share-contact\"]".into(),
                                    ));
                                }
                                ui.dialog.set(Some(Dialog::ShareContact(peer)));
                            }
                        >
                            {icon(Icon::ShareContact)}
                        </button>
                    </Show>
                }
                .into_any()
            })
        />
    }
}

/// A link that opens a chat with `me`, with the name filled in and the server if it is not the
/// page's own.
pub(super) fn invitation_link(me: &Me) -> String {
    build_invitation_link(&origin(), me)
}

/// Validate an optional server URL from an invitation link (must be `https://` or
/// `http://localhost` / loopback with no credentials, path, query, or fragment).
pub(super) fn validate_invited_server(server: Option<&str>) -> Option<String> {
    validate_relay_url(server?).ok()
}

/// Extract and validate the server URL from an invitation `#chat=...&server=...` fragment.
#[cfg(test)]
pub(super) fn invited_server_from_hash(hash: &str) -> Option<String> {
    match crate::engine::parse_invitation_hash(hash)? {
        Dialog::NewChat { server, .. } => validate_invited_server(server.as_deref()),
        _ => None,
    }
}

/// The validated server an invitation link in the page's address names, to create the vault on.
pub(super) fn invited_server() -> Option<String> {
    match invitation()? {
        Dialog::NewChat { server, .. } => validate_invited_server(server.as_deref()),
        _ => None,
    }
}

/// Send a draft-tracked text message bound to `(peer, conversation_gen)` so local persistence
/// failures preserve the text for Restore/Retry without overwriting newer typing (`P2 #3`,
/// `P2 #8`). Reserves a recovery slot up front so persistent storage failures can never silently
/// evict another unsaved message.
pub(super) fn send_tracked_text(
    peer: AccountId,
    conversation_gen: u64,
    draft_id: u64,
    text: String,
) -> bool {
    let ui = ui();
    if !ui.try_reserve_draft_recovery_slot() {
        ui.notify(
            "Too many unsent messages are waiting for recovery. Restore, retry, or dismiss an \
             unsent message before sending another.",
        );
        return false;
    }
    match engine().queue(Sending::ContentTracked(Box::new(TrackedContent {
        peer,
        conversation_gen,
        content: content::Kind::Text(text.clone()),
        draft: Some(OutboundDraftMeta {
            id: draft_id,
            conversation_gen,
            text,
        }),
        share: None,
    }))) {
        Ok(()) => true,
        Err((_, err)) => {
            ui.release_draft_recovery_slots(1);
            ui.notify(err);
            false
        }
    }
}

/// Queue a shared contact card bound to `(recipient_peer, conversation_gen)` with truthful
/// acceptance notifications (`P2 #3`).
pub(super) fn send_tracked_contact(
    recipient_peer: AccountId,
    conversation_gen: u64,
    contact: content::Contact,
    subject_label: String,
    recipient_label: String,
) -> bool {
    match engine().queue(Sending::ContentTracked(Box::new(TrackedContent {
        peer: recipient_peer,
        conversation_gen,
        content: content::Kind::Contact(contact),
        draft: None,
        share: Some(OutboundShareMeta {
            subject_label,
            recipient_label,
        }),
    }))) {
        Ok(()) => true,
        Err((_, err)) => {
            ui().notify(err);
            false
        }
    }
}

/// Capture the currently writable attachment destination `(peer, conversation_gen, vault_gen)` and
/// frozen peer label, or `None` if attachments cannot be accepted right now (`P1 #2`).
pub(super) fn capture_writable_attachment_target(
    ui: Ui,
    vault_gen: u64,
    require_peer: Option<AccountId>,
) -> Option<(AttachmentTarget, String)> {
    if ui.phase.get_untracked() != Phase::Unlocked
        || ui.dialog.with_untracked(Option::is_some)
        || ui.viewer.with_untracked(Option::is_some)
        || ui.opening.with_untracked(Option::is_some)
        || ui.streaming.with_untracked(Option::is_some)
        || ui
            .call
            .with_untracked(|c| c.as_ref().is_some_and(|c| !c.minimized))
    {
        return None;
    }
    let peer = ui.open.get_untracked()?;
    if require_peer.is_some_and(|expected| expected != peer) {
        return None;
    }
    let contact = ui.contact(&peer)?;
    if contact.request {
        return None;
    }
    Some((
        AttachmentTarget {
            peer,
            conversation_gen: contact.conversation_gen,
            vault_gen,
        },
        contact.label(),
    ))
}

/// Send `files` to a previously captured [`AttachmentTarget`], verifying generation & vault
/// identity before queueing each file and reporting partial admission cleanly (`P1 #2`, `DR-14`).
pub(super) fn send_file_vec_to_target(
    target: AttachmentTarget,
    files: Vec<web_sys::File>,
) -> usize {
    let engine = engine();
    let total = files.len();
    let mut queued = 0usize;
    let mut last_err: Option<&'static str> = None;
    for file in files {
        match engine.queue(Sending::FileForGen { target, file }) {
            Ok(()) => queued += 1,
            Err((_, err)) => {
                last_err = Some(err);
                break;
            }
        }
    }
    if let Some(err) = last_err {
        let rejected = total.saturating_sub(queued);
        if queued > 0 {
            ui().notify(format!(
                "Queued {queued} of {total} file(s); {rejected} could not be queued yet. {err}"
            ));
        } else {
            ui().notify(err);
        }
    }
    queued
}

/// Send a `FileList` to a previously captured [`AttachmentTarget`], verifying generation & vault
/// identity before queueing each file and reporting partial admission cleanly (`P1 #2`, `DR-14`).
pub(super) fn send_files_to_target(target: AttachmentTarget, files: FileList) -> usize {
    let list: Vec<web_sys::File> = (0..files.length()).filter_map(|i| files.get(i)).collect();
    send_file_vec_to_target(target, list)
}

/// Closes the page's dialog.
pub(super) fn close_dialog() {
    ui().dialog.set(None);
}

/// Keeps the password in the DOM until submission. Cache the element so cleanup can clear it
/// even after the node reference is detached.
#[derive(Clone, Copy)]
pub(super) struct SecretInput {
    pub(super) node: NodeRef<html::Input>,
    mounted: StoredValue<Option<HtmlInputElement>, LocalStorage>,
    focus_raf: RafSlot,
}

impl SecretInput {
    pub(super) fn new() -> Self {
        let node = NodeRef::<html::Input>::new();
        let mounted = StoredValue::new_local(None);
        let focus_raf = RafSlot::new();
        Effect::new(move || {
            if let Some(input) = node.get() {
                // Native autofocus only runs when the shared dialog first opens.
                if input.has_attribute("autofocus") && !input.disabled() {
                    let _ = input.focus();
                }
                mounted.set_value(Some(input));
            }
        });
        Self {
            node,
            mounted,
            focus_raf,
        }
    }

    fn element(&self) -> Option<HtmlInputElement> {
        self.mounted
            .try_get_value()
            .flatten()
            .or_else(|| self.node.try_get_untracked().flatten())
    }

    pub(super) fn take(&self) -> Zeroizing<String> {
        let Some(input) = self.element() else {
            return Zeroizing::default();
        };
        let secret = Zeroizing::new(input.value());
        input.set_value("");
        secret
    }

    pub(super) fn clear(&self) {
        if let Some(input) = self.element() {
            input.set_value("");
        }
    }

    /// Restore focus once the input has rendered in the enabled state (`P2 #5`).
    pub(super) fn focus(&self) {
        let this = *self;
        self.focus_raf.schedule(move || {
            if let Some(input) = this.element()
                && input.is_connected()
                && !input.disabled()
            {
                let _ = input.focus();
            }
        });
    }
}

/// A form's persistent status and error live regions (`P2 #9`).
#[derive(Clone, Copy)]
pub(super) struct Progress {
    message: RwSignal<String>,
    pub(super) working: RwSignal<bool>,
}

impl Progress {
    pub(super) fn new() -> Self {
        Self {
            message: RwSignal::new(String::new()),
            working: RwSignal::new(false),
        }
    }

    pub(super) fn start(&self, message: &str) {
        self.working.set(true);
        self.message.set(message.to_string());
    }

    pub(super) fn try_start(&self, message: &str) {
        let _ = self.working.try_set(true);
        let _ = self.message.try_set(message.to_string());
    }

    pub(super) fn fail(&self, error: impl Into<String>) {
        self.working.set(false);
        self.message.set(error.into());
    }

    pub(super) fn try_fail(&self, error: impl Into<String>) {
        let _ = self.working.try_set(false);
        let _ = self.message.try_set(error.into());
    }

    pub(super) fn clear(&self) {
        let _ = self.working.try_set(false);
        let _ = self.message.try_set(String::new());
    }

    pub(super) fn view(self) -> impl IntoView {
        view! {
            <div class="progress-regions">
                <p
                    class="progress-status"
                    class:error=move || self.working.get()
                    class:working=move || self.working.get()
                    role="status"
                    aria-live="polite"
                    aria-atomic="true"
                    hidden=move || !self.working.get()
                >
                    <Show when=move || self.working.get()>
                        <span class="kdf-spinner" aria-hidden="true"></span>
                    </Show>
                    <span>
                        {move || if self.working.get() { self.message.get() } else { String::new() }}
                    </span>
                </p>
                <p
                    class="progress-error"
                    class:error=move || !self.working.get() && !self.message.with(String::is_empty)
                    role="alert"
                    aria-live="assertive"
                    aria-atomic="true"
                    hidden=move || self.working.get() || self.message.with(String::is_empty)
                >
                    {move || if self.working.get() { String::new() } else { self.message.get() }}
                </p>
            </div>
        }
    }
}

/// How long a confirmation guard waits before auto-disarming.
pub(super) const ASKED_SHOWN: Duration = Duration::from_secs(6);

/// Pure state transition helper for fail-closed destructive confirmation arming/disarming (`P1 #1`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct ConfirmPolicy {
    armed: bool,
}

impl ConfirmPolicy {
    pub(super) const fn is_armed(self) -> bool {
        self.armed
    }

    /// Attempt to arm; fails closed (`false`) if the auto-disarm timeout could not be installed.
    pub(super) fn arm(&mut self, timer_installed: bool) -> bool {
        if timer_installed {
            self.armed = true;
            true
        } else {
            self.armed = false;
            false
        }
    }

    pub(super) fn disarm(&mut self) {
        self.armed = false;
    }

    /// Consume confirmation only if currently armed.
    pub(super) fn consume(&mut self) -> bool {
        if self.armed {
            self.armed = false;
            true
        } else {
            false
        }
    }
}

/// Two-step confirmation guard that fails closed if its auto-disarm timer cannot be installed,
/// disarms on Escape inside a `VaultDialog`, and cancels its timer on explicit disarm or cleanup.
#[derive(Clone, Copy)]
pub(super) struct ConfirmGuard {
    armed: RwSignal<ConfirmPolicy>,
    timer: StoredValue<Option<TimeoutHandle>, LocalStorage>,
    escape_reg: StoredValue<Option<u64>>,
    controls: StoredValue<Option<ModalControls>>,
}

impl ConfirmGuard {
    pub(super) fn new() -> Self {
        let guard = Self {
            armed: RwSignal::new(ConfirmPolicy::default()),
            timer: StoredValue::new_local(None),
            escape_reg: StoredValue::new(None),
            controls: StoredValue::new(use_context::<ModalControls>()),
        };
        on_cleanup(move || guard.disarm());
        guard
    }

    pub(super) fn is_armed(self) -> bool {
        self.armed.get().is_armed()
    }

    pub(super) fn is_armed_untracked(self) -> bool {
        self.armed
            .try_get_untracked()
            .is_some_and(ConfirmPolicy::is_armed)
    }

    fn clear_timer(self) {
        if let Some(handle) = self.timer.try_update_value(Option::take).flatten() {
            handle.clear();
        }
    }

    fn clear_escape_reg(self) {
        if let Some(reg_id) = self.escape_reg.try_update_value(Option::take).flatten()
            && let Some(controls) = self.controls.try_get_value().flatten()
        {
            controls.clear_confirm_disarm(reg_id);
        }
    }

    pub(super) fn disarm(self) {
        self.clear_timer();
        self.clear_escape_reg();
        let _ = self.armed.try_update(ConfirmPolicy::disarm);
    }

    /// Arm the guard with an auto-disarm timer, failing closed if the timer cannot be installed.
    pub(super) fn arm(self) -> bool {
        self.clear_timer();
        self.clear_escape_reg();
        let timer = set_timeout_with_handle(
            move || {
                let _ = self.timer.try_set_value(None);
                self.clear_escape_reg();
                let _ = self.armed.try_update(ConfirmPolicy::disarm);
            },
            ASKED_SHOWN,
        )
        .ok();
        let timer_installed = timer.is_some();
        if let Some(handle) = timer {
            let _ = self.timer.try_set_value(Some(handle));
        }
        let mut armed_ok = false;
        let _ = self.armed.try_update(|policy| {
            armed_ok = policy.arm(timer_installed);
        });
        if armed_ok && let Some(controls) = self.controls.try_get_value().flatten() {
            let reg_id = controls.register_confirm_disarm(move || self.disarm());
            let _ = self.escape_reg.try_set_value(Some(reg_id));
        }
        armed_ok
    }

    /// Consume confirmation when an explicit separate Confirm control is activated.
    pub(super) fn consume(self) -> bool {
        let mut confirmed = false;
        let _ = self.armed.try_update(|policy| {
            confirmed = policy.consume();
        });
        if confirmed {
            self.clear_timer();
            self.clear_escape_reg();
        }
        confirmed
    }

    /// Arm on the first click and return `false`; disarm and return `true` when clicked while armed.
    /// Used by compact icon buttons (`DeleteFromServer`) that keep in-place semantics.
    pub(super) fn confirm_or_arm(self) -> bool {
        if self.consume() {
            true
        } else {
            let _ = self.arm();
            false
        }
    }
}

/// Suppress key-repeat activation (`Enter` / `Space` held down) on destructive action triggers.
pub(super) fn ignore_repeated_activation(event: ev::KeyboardEvent) {
    if event.repeat() && matches!(event.key().as_str(), "Enter" | " ") {
        event.prevent_default();
    }
}

/// Inline destructive confirmation region (`P1 #1`): renders separate Cancel (focused on open)
/// and Confirm buttons alongside an associated consequence description so accidental double-clicks
/// or held Enter keys cannot trigger permanent deletion, and restores focus to `return_focus_to`
/// when cancelled, dismissed with Escape, or expired while focus was inside the confirmation.
#[component]
pub(super) fn DestructiveConfirm(
    guard: ConfirmGuard,
    desc_id: &'static str,
    description: Signal<String>,
    #[prop(default = "Cancel")] cancel_label: &'static str,
    confirm_label: Signal<&'static str>,
    disabled: Signal<bool>,
    on_confirm: Callback<()>,
    #[prop(optional)] return_focus_to: Option<NodeRef<html::Button>>,
) -> impl IntoView {
    let return_raf = RafSlot::new();
    let was_armed = StoredValue::new(false);
    let confirmed_last = StoredValue::new(false);
    Effect::new(move || {
        let armed = guard.is_armed();
        if armed {
            return_raf.cancel();
            was_armed.set_value(true);
            confirmed_last.set_value(false);
        } else if was_armed.get_value() {
            was_armed.set_value(false);
            let skip_restore = confirmed_last.get_value();
            confirmed_last.set_value(false);
            if !skip_restore && let Some(trigger_ref) = return_focus_to {
                return_raf.schedule(move || {
                    let focus_dropped = match document().active_element() {
                        None => true,
                        Some(active) => {
                            let tag = active.tag_name();
                            tag.eq_ignore_ascii_case("BODY") || tag.eq_ignore_ascii_case("DIALOG")
                        }
                    };
                    if focus_dropped
                        && let Some(btn) = trigger_ref.try_get_untracked().flatten()
                        && btn.is_connected()
                        && !btn.disabled()
                    {
                        let _ = btn.focus();
                    }
                });
            }
        }
    });
    view! {
        <Show when=move || guard.is_armed()>
            {move || {
                let cancel_ref = NodeRef::<html::Button>::new();
                let focus_raf = RafSlot::new();
                Effect::new(move || {
                    if let Some(btn) = cancel_ref.get() {
                        focus_raf.schedule(move || {
                            if btn.is_connected() && !btn.disabled() {
                                let _ = btn.focus();
                            }
                        });
                    }
                });
                view! {
                    <div
                        class="isolated-confirm"
                        role="region"
                        aria-describedby=desc_id
                    >
                        <p id=desc_id>{move || description.get()}</p>
                        <div class="isolated-actions">
                            <button
                                type="button"
                                class="btn small"
                                node_ref=cancel_ref
                                disabled=move || disabled.get()
                                on:click=move |_| guard.disarm()
                            >
                                {cancel_label}
                            </button>
                            <button
                                type="button"
                                class="btn danger small"
                                aria-describedby=desc_id
                                disabled=move || disabled.get()
                                on:keydown=ignore_repeated_activation
                                on:click=move |_| {
                                    if !disabled.get_untracked() && guard.consume() {
                                        let _ = confirmed_last.try_set_value(true);
                                        let _ = on_confirm.try_run(());
                                    }
                                }
                            >
                                {move || confirm_label.get()}
                            </button>
                        </div>
                    </div>
                }
            }}
        </Show>
    }
}

#[cfg(test)]
pub(super) fn make_contact(byte: u8, name: &str) -> ContactView {
    use crate::state::SecurityAlert;

    let root_pk = RootPublicKey::from_bytes([byte; 64]);
    ContactView {
        peer: root_pk.account_id(),
        root_pk,
        conversation_gen: 1,
        name: name.to_string(),
        request: false,
        greeting_unsent: false,
        greeting_uncertain: false,
        awaiting_acceptance: false,
        hello_name: String::new(),
        unread: 0,
        last_activity: 0,
        last_message: None,
        has_active_session: true,
        cert_seq: 1,
        alert: SecurityAlert::None,
    }
}

#[cfg(test)]
mod tests {
    use super::{default_shared_contact_name, make_contact, writable_recipients};

    #[test]
    fn shared_contact_helpers_enforce_eligibility() {
        let alice = make_contact(1, "Alice");

        let mut bob = make_contact(2, "");
        bob.hello_name = "  Bob\nSmith\x07  ".to_string();
        assert_eq!(default_shared_contact_name(&bob), "Bob Smith");

        let carol = make_contact(3, "Carol");

        let mut request = make_contact(4, "Dave");
        request.request = true;

        let all = vec![alice.clone(), bob.clone(), carol.clone(), request];
        let recipients: Vec<_> = writable_recipients(&all, alice.peer)
            .into_iter()
            .map(|c| c.peer)
            .collect();
        assert_eq!(recipients, vec![bob.peer, carol.peer]);
    }
}
