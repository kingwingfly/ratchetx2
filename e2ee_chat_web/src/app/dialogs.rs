use leptos::{ev, html, prelude::*, task::spawn_local};
use pq_identity::AccountId;
use session::safety_number;
use wasm_bindgen_futures::JsFuture;

use crate::{
    content,
    engine::{StartChatError, same_server},
    glue::start_copy_png,
    icon::{Icon, icon},
    qr::{QUIET_ZONE, QrCode},
    state::{ContactView, Dialog, PendingNewChat, Phase, SecurityAlert},
    util::{
        NAME_MAX, account_id_hex, hex, root_pk_from_text, root_pk_to_text, sanitize_shared_name,
        short,
    },
};

use super::{
    ActivityList, Toast,
    auth::{CreateVault, Elsewhere, IncompatibleVault, SignInDialog, Unavailable, UnlockVault},
    call::{IncomingCallLayer, IncomingCallPopover},
    chat::security_badge,
    common::{
        ConfirmGuard, ContactKey, CopyButton, CopyFeedbackButton, Copyable, InvitationLink,
        Progress, act_while, avatar_letters, close_dialog, default_shared_contact_name,
        download_blob, flash_copied, invitation_link, send, writable_recipients,
    },
    engine,
    files::FileBrowser,
    history,
    settings::Settings,
    ui,
};

/// The modal dialog: the vault's while it is locked, then the one the page asks for.
#[component]
pub(super) fn VaultDialog() -> impl IntoView {
    let ui = ui();
    let dialog = NodeRef::<html::Dialog>::new();
    let shown = move || match ui.phase.get() {
        Phase::Create
        | Phase::Locked
        | Phase::IncompatibleVault(_)
        | Phase::Elsewhere
        | Phase::Unavailable(_, _) => true,
        Phase::Unlocked => ui.dialog.get().is_some(),
        Phase::Loading => false,
    };
    let restored_new_chat_non_cancelable = StoredValue::new(false);
    Effect::new(move || {
        let shown = shown();
        if let Some(dialog) = dialog.get() {
            if shown && !dialog.open() {
                restored_new_chat_non_cancelable.set_value(false);
                let _ = dialog.show_modal();
            } else if !shown && dialog.open() {
                restored_new_chat_non_cancelable.set_value(false);
                dialog.close();
            }
        }
    });
    let on_cancel = move |event: ev::Event| {
        restored_new_chat_non_cancelable.set_value(false);
        // The vault's dialog stays until the vault opens; Escape still cancels any active KDF or signer.
        if ui.phase.get_untracked() != Phase::Unlocked {
            crate::kdf_worker::cancel_active();
            crate::signer::cancel_active();
            event.prevent_default();
        } else if ui
            .dialog
            .with_untracked(|dialog| matches!(dialog, Some(Dialog::SignIn)))
        {
            // Dismissed, e.g. with Escape, the sign-in is put off, as "Not now" puts it off:
            // cancel any in-flight auto-start submission; retain a pushed history slot if a
            // waiting NewChat draft is restored, otherwise unwind it back to the chat list.
            if engine().dismiss_sign_in() {
                history::retain_active_reservation();
                if !event.cancelable() {
                    restored_new_chat_non_cancelable.set_value(true);
                }
                event.prevent_default();
            } else {
                history::cancel_active_reservation();
            }
        } else if ui
            .dialog
            .with_untracked(|dialog| matches!(dialog, Some(Dialog::NewChat { .. })))
        {
            // Revoke any in-flight submission, draft, dialog state, and reservation synchronously
            // on `cancel` (before the queued `close` event runs) so a late 403 in that interval
            // cannot capture the dismissed draft or reopen SignIn.
            engine().cancel_active_startup_submission();
            history::cancel_active_reservation();
            ui.dialog.set(None);
        }
    };
    let on_close = move |_| {
        let reopen_restored_new_chat = restored_new_chat_non_cancelable.get_value();
        restored_new_chat_non_cancelable.set_value(false);
        // Ignore stale queued close events if a new modal dialog has already opened.
        if let Some(d) = dialog.get_untracked()
            && !d.open()
        {
            // Non-cancelable CloseWatcher dismissals ignore `prevent_default()` in `on_cancel`
            // and close `<dialog>` anyway. Re-open immediately for mandatory vault phases or a
            // restored `NewChat` draft so the modal cannot permanently vanish.
            if matches!(
                ui.phase.get_untracked(),
                Phase::Create
                    | Phase::Locked
                    | Phase::IncompatibleVault(_)
                    | Phase::Elsewhere
                    | Phase::Unavailable(_, _)
            ) {
                let _ = d.show_modal();
                return;
            }
            if reopen_restored_new_chat
                && ui
                    .dialog
                    .with_untracked(|current| matches!(current, Some(Dialog::NewChat { .. })))
            {
                let _ = d.show_modal();
                return;
            }
            // If a native Escape or system dialog-close request closed an active startup form
            // (`ui.dialog` is still set, unlike programmatic closes), cancel any in-flight
            // submission and unwind its reserved browser history entry synchronously.
            let (dismissed_startup, dismissed_sign_in) = ui.dialog.with_untracked(|current| {
                (
                    matches!(current, Some(Dialog::NewChat { .. } | Dialog::SignIn)),
                    matches!(current, Some(Dialog::SignIn)),
                )
            });
            if dismissed_startup {
                engine().cancel_active_startup_submission();
                if dismissed_sign_in {
                    engine().decline_sign_in_prompts();
                }
                history::cancel_active_reservation();
            }
            ui.dialog.set(None);
        }
    };
    view! {
        <dialog
            class="modal"
            class:wide=move || matches!(ui.dialog.get(), Some(Dialog::Files(_)))
            class:settings=move || matches!(ui.dialog.get(), Some(Dialog::Settings))
            node_ref=dialog
            on:cancel=on_cancel
            on:close=on_close
        >
            {move || match (ui.phase.get(), ui.dialog.get()) {
                (Phase::Create, _) => view! { <CreateVault /> }.into_any(),
                (Phase::Locked, _) => view! { <UnlockVault /> }.into_any(),
                (Phase::IncompatibleVault(version), _) => {
                    view! { <IncompatibleVault version /> }.into_any()
                }
                (Phase::Elsewhere, _) => view! { <Elsewhere /> }.into_any(),
                (Phase::Unavailable(reason, error), _) => {
                    view! { <Unavailable reason error /> }.into_any()
                }
                (
                    Phase::Unlocked,
                    Some(Dialog::NewChat { key, name, server }),
                ) => view! { <NewChat key name server /> }.into_any(),
                (Phase::Unlocked, Some(Dialog::Identity)) => view! { <Identity /> }.into_any(),
                (Phase::Unlocked, Some(Dialog::InviteQr { from_identity })) => {
                    view! { <InviteQr from_identity /> }.into_any()
                }
                (Phase::Unlocked, Some(Dialog::Settings)) => view! { <Settings /> }.into_any(),
                (Phase::Unlocked, Some(Dialog::Contact(peer))) => {
                    view! { <ContactInfo peer /> }.into_any()
                }
                (Phase::Unlocked, Some(Dialog::ShareContact(subject))) => {
                    view! { <ShareContact subject /> }.into_any()
                }
                (Phase::Unlocked, Some(Dialog::Files(peer))) => {
                    view! { <FileBrowser peer /> }.into_any()
                }
                (Phase::Unlocked, Some(Dialog::SignIn)) => view! { <SignInDialog /> }.into_any(),
                (Phase::Unlocked, Some(Dialog::Activity)) => {
                    view! { <ActivityDialog /> }.into_any()
                }
                _ => ().into_any(),
            }}
            <Toast />
            <IncomingCallPopover layer=IncomingCallLayer::Dialog />
        </dialog>
    }
}

fn apply_start_chat_error(err: StartChatError, progress: Progress) {
    match err {
        StartChatError::SignInRequired | StartChatError::Cancelled => progress.clear(),
        StartChatError::CertRevoked => {
            progress.try_fail(
                "This peer's operational signing certificate was revoked. Try again once they \
                 publish a fresh certificate.",
            );
        }
        StartChatError::CertEquivocation => {
            progress.try_fail(
                "Security alert: conflicting or rolled-back signing certificate detected for this peer.",
            );
        }
        StartChatError::DowngradeDetected => {
            progress.try_fail(
                "Protocol downgrade detected: pure post-quantum v3 verification failed for this peer.",
            );
        }
        StartChatError::PeerCertExpired => {
            progress.try_fail(
                "This peer's post-quantum signing certificate has expired. Try again after they \
                 come online and renew it.",
            );
        }
        StartChatError::PeerManifestExpired => {
            progress.try_fail(
                "This peer's signed post-quantum capability manifest has expired. Try again after \
                 they come online.",
            );
        }
        StartChatError::Other(e) => progress.try_fail(e),
    }
}

/// Compute the effective invited server metadata for `NewChat` based on whether `current_key`
/// still matches the originally invited 64-byte root public key. Replacing the invited key clears
/// `server` so unrelated peers are never blocked by another invite's relay mismatch.
pub(super) fn effective_invite_server(
    invited_key: &str,
    current_key: &str,
    invited_server: Option<&str>,
) -> Option<String> {
    let invited_trimmed = invited_key.trim();
    let current_trimmed = current_key.trim();
    let matches_invited = if invited_trimmed.is_empty() {
        false
    } else if current_trimmed == invited_trimmed {
        true
    } else {
        match (
            root_pk_from_text(invited_trimmed),
            root_pk_from_text(current_trimmed),
        ) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    };
    if matches_invited {
        invited_server.map(str::to_string)
    } else {
        None
    }
}

#[component]
fn NewChat(key: String, name: String, server: Option<String>) -> impl IntoView {
    let ui = ui();
    let initial_name = sanitize_shared_name(&name);
    let invited_key = StoredValue::new(key.clone());
    let invited_server = StoredValue::new(server);
    let init_server =
        invited_server.with_value(|srv| effective_invite_server(&key, &key, srv.as_deref()));
    engine().new_chat_mounted(key.clone(), initial_name.clone(), init_server);
    let last_key = StoredValue::new(key.clone());
    let key = RwSignal::new(key);
    let name = RwSignal::new(initial_name);
    let progress = Progress::new();
    if let Some(feedback) = engine().take_new_chat_feedback() {
        apply_start_chat_error(feedback, progress);
    }
    let effective = Memo::new(move |_| {
        let current_key = key.get();
        invited_key.with_value(|orig_key| {
            invited_server.with_value(|orig_server| {
                effective_invite_server(orig_key, &current_key, orig_server.as_deref())
            })
        })
    });
    // An invitation for another server than the vault's: the inviter's keys are not on it.
    let elsewhere = Memo::new(move |_| {
        let server = effective.get()?;
        let my_server = ui.me.with(|me| me.as_ref().map(|me| me.server.clone()))?;
        (!same_server(&server, &my_server)).then_some((server, my_server))
    });
    Effect::new(move || {
        let current_key = key.get();
        let current_name = name.get();
        let eff_server = effective.get();
        let key_changed = last_key.with_value(|prev| *prev != current_key);
        if key_changed {
            last_key.set_value(current_key.clone());
            if !progress.working.get_untracked() {
                progress.clear();
            }
        }
        engine().new_chat_edited(current_key, current_name, eff_server);
    });
    let active_submit = StoredValue::new(None::<(u64, history::Reservation)>);
    on_cleanup(move || {
        engine().new_chat_unmounted();
        if let Some((submit_id, reservation)) =
            active_submit.try_update_value(Option::take).flatten()
        {
            let handed_to_sign_in = ui
                .dialog
                .with_untracked(|dialog| matches!(dialog, Some(Dialog::SignIn)));
            if !handed_to_sign_in {
                let _ = history::cancel_reservation(Some(reservation));
                engine().cancel_startup_submission(submit_id);
            }
        }
    });
    let submit = move |event: ev::SubmitEvent| {
        event.prevent_default();
        if progress.working.get_untracked() {
            return;
        }
        if let Some((theirs, yours)) = elsewhere.get_untracked() {
            progress.fail(format!(
                "They are on {theirs}, and your vault is on {yours}: a chat cannot start here."
            ));
            return;
        }
        let raw_key = key.get_untracked();
        // Validate exact 64-byte root public key locally before reserving browser history.
        let Some(peer_root_pk) = root_pk_from_text(&raw_key) else {
            progress.fail("that is not an identity key");
            return;
        };
        if ui
            .me
            .with_untracked(|me| me.as_ref().is_some_and(|me| me.root_pk == peer_root_pk))
        {
            progress.fail("You cannot start a chat with your own identity key.");
            return;
        }
        let eff_server = effective.get_untracked();
        progress.start("Fetching their prekeys…");
        let engine = engine();
        let draft = PendingNewChat {
            key: raw_key,
            name: name.get_untracked(),
            server: eff_server,
            auto_start: true,
        };
        let submit_id = engine.begin_new_chat_submit(draft.clone());
        let reservation = history::reserve();
        active_submit.set_value(Some((submit_id, reservation)));
        spawn_local(async move {
            let outcome = engine
                .start_chat(
                    submit_id,
                    &draft.key,
                    draft.name.clone(),
                    draft.server.as_deref(),
                )
                .await;
            let _ = active_submit.try_update_value(|slot| {
                if slot.is_some_and(|(id, _)| id == submit_id) {
                    *slot = None;
                }
            });
            let cancelled = engine.is_submission_cancelled(submit_id);
            engine.finish_submission(submit_id);
            match outcome {
                Ok(peer) => {
                    if !cancelled && history::is_reservation_owned(Some(reservation)) {
                        let queued = engine.complete_new_chat_submit_succeeded(submit_id);
                        history::commit_reservation(Some(reservation), peer).await;
                        engine.open_queued_invitation_if_idle(queued);
                    }
                }
                Err(StartChatError::Cancelled) => {
                    let _ = history::cancel_reservation(Some(reservation));
                    progress.clear();
                }
                Err(StartChatError::SignInRequired) => {
                    let still_owned = !cancelled && history::retain_reservation(Some(reservation));
                    progress.clear();
                    if still_owned {
                        engine.require_sign_in_for_new_chat(submit_id, draft);
                    }
                }
                Err(err) => {
                    let still_owned = !cancelled && history::retain_reservation(Some(reservation));
                    let key_unchanged = key
                        .try_get_untracked()
                        .is_some_and(|current| current == draft.key);
                    if still_owned && key_unchanged {
                        apply_start_chat_error(err, progress);
                    } else {
                        progress.clear();
                    }
                }
            }
        });
    };
    view! {
        <form on:submit=submit>
            <h2>"New chat"</h2>
            <p>
                "Paste their root identity key. Their prekeys come from the server, and a chat \
                 request with your name starts a pure post-quantum session; messages you send \
                 deliver once they accept."
            </p>
            <label for="peer-key">"Their root identity key"</label>
            <input
                id="peer-key"
                required
                autocomplete="off"
                spellcheck="false"
                disabled=move || progress.working.get()
                bind:value=key
            />
            <label for="peer-name">"Their name, for you"</label>
            <input
                id="peer-name"
                autocomplete="off"
                maxlength=NAME_MAX
                disabled=move || progress.working.get()
                bind:value=name
            />
            {move || {
                elsewhere.get().map(|(theirs, yours)| {
                    view! {
                        <p class="warning" role="alert">
                            "They are on " {theirs} ", and your vault on " {yours}
                            ": a chat needs both of you on one server, so it cannot start here."
                        </p>
                    }
                })
            }}
            {progress.view()}
            <div class="actions">
                <button
                    type="button"
                    class="btn"
                    disabled=move || progress.working.get()
                    on:click=move |_| {
                        history::cancel_retained_reservation();
                        close_dialog();
                    }
                >
                    "Cancel"
                </button>
                <button
                    class="btn primary"
                    type="submit"
                    disabled=move || progress.working.get() || elsewhere.with(Option::is_some)
                >
                    "Start"
                </button>
            </div>
        </form>
    }
}

#[component]
fn Identity() -> impl IntoView {
    let ui = ui();
    let Some(me) = ui.me.get_untracked() else {
        return ().into_any();
    };
    let name = RwSignal::new(me.name.clone());
    // Saving or publishing prekeys, which its buttons wait for.
    let busy = RwSignal::new(false);
    let submit = move |event: ev::SubmitEvent| {
        event.prevent_default();
        let engine = engine();
        let next_name = name.get_untracked();
        act_while(busy, async move {
            engine.set_name(next_name).await?;
            if !busy.is_disposed()
                && engine
                    .ui()
                    .dialog
                    .with_untracked(|dialog| *dialog == Some(Dialog::Identity))
            {
                engine.ui().dialog.set(None);
            }
            Ok(())
        });
    };
    let publish = move |_| {
        let engine = engine();
        act_while(busy, async move {
            engine.publish(true).await?;
            engine.ui().notify("Published new prekeys.");
            Ok(())
        });
    };
    view! {
        <form on:submit=submit>
            <h2>"Your identity"</h2>
            <p>
                "Others start a chat with your identity key, or by opening or scanning your "
                "invitation link. Both are public: only this browser can answer."
            </p>
            <label>"Root identity key (SLH-DSA-SHA2-256f)"</label>
            <Copyable
                text=Signal::stored(root_pk_to_text(&me.root_pk))
                what="your root identity key"
            />
            <label>"Account ID (relay routing handle)"</label>
            <Copyable
                text=Signal::stored(account_id_hex(&me.account_id))
                what="your account ID"
            />
            <label>"Invitation link"</label>
            <InvitationLink from_identity=true />
            <label for="my-name">"Your name, which new chats see"</label>
            <input id="my-name" autocomplete="nickname" maxlength=NAME_MAX bind:value=name />
            <div class="actions">
                <button
                    type="button"
                    class="btn aside"
                    title="publish a new signed prekey and one-time prekeys"
                    disabled=move || busy.get()
                    on:click=publish
                >
                    "New prekeys"
                </button>
                <button
                    type="button"
                    class="btn"
                    disabled=move || busy.get()
                    on:click=move |_| close_dialog()
                >
                    "Cancel"
                </button>
                <button type="submit" class="btn primary" disabled=move || busy.get()>
                    "Save"
                </button>
            </div>
        </form>
    }
    .into_any()
}

#[component]
fn ContactInfo(peer: AccountId) -> impl IntoView {
    let ui = ui();
    let Some((contact, me)) = ui.contact(&peer).zip(ui.me.get_untracked()) else {
        return ().into_any();
    };
    let peer_root_pk = contact.root_pk;
    let live_contact = move || ui.contact(&peer);
    let is_request = move || live_contact().is_some_and(|c| c.request);
    let name = RwSignal::new(if contact.request {
        sanitize_shared_name(&contact.hello_name)
    } else {
        contact.name.clone()
    });
    let name_edited = RwSignal::new(false);
    let confirm_delete = ConfirmGuard::new();
    let initial_conv_gen = contact.conversation_gen;
    Effect::new(move || {
        if live_contact().map(|c| c.conversation_gen) != Some(initial_conv_gen) {
            confirm_delete.disarm();
        }
    });
    let busy = RwSignal::new(false);
    let submit = move |event: ev::SubmitEvent| {
        event.prevent_default();
        confirm_delete.disarm();
        let req = is_request();
        let engine = engine();
        let next_name = name.get_untracked();
        act_while(busy, async move {
            if req {
                engine
                    .accept_for_gen(peer, next_name, initial_conv_gen)
                    .await?;
            } else {
                engine
                    .rename_for_gen(peer, next_name, initial_conv_gen)
                    .await?;
            }
            if !busy.is_disposed()
                && engine
                    .ui()
                    .dialog
                    .with_untracked(|dialog| *dialog == Some(Dialog::Contact(peer)))
            {
                engine.ui().dialog.set(None);
            }
            Ok(())
        });
    };
    let delete = move |_| {
        if !confirm_delete.confirm_or_arm() {
            return;
        }
        let engine = engine();
        act_while(busy, async move {
            engine.delete_for_gen(peer, initial_conv_gen).await?;
            history::forget_peer(peer);
            if !busy.is_disposed()
                && engine
                    .ui()
                    .dialog
                    .with_untracked(|dialog| *dialog == Some(Dialog::Contact(peer)))
            {
                engine.ui().dialog.set(None);
            }
            Ok(())
        });
    };
    let intro = move || match live_contact() {
        Some(c) if c.request => {
            let hello = sanitize_shared_name(&c.hello_name);
            if hello.is_empty() {
                format!("{} wants to chat.", short(&peer))
            } else {
                format!("{} wants to chat, and goes by “{hello}”.", short(&peer))
            }
        }
        Some(c) if c.greeting_unsent => format!(
            "Sending your chat request to {}… It hasn't reached the server yet and will retry automatically once connected.",
            c.label()
        ),
        Some(c) if c.greeting_uncertain => format!(
            "Sending your chat request to {}… Delivery hasn't been confirmed yet. Retrying automatically.",
            c.label()
        ),
        Some(c) if c.awaiting_acceptance => format!(
            "Waiting for {} to accept your chat request. Messages will deliver once they accept.",
            c.label()
        ),
        Some(c) => format!("Your chat with {}.", c.label()),
        None => String::new(),
    };
    view! {
        <form on:submit=submit>
            <h2>{move || if is_request() { "Chat request" } else { "Chat" }}</h2>
            <p>
                {intro}
                " To be sure it is them, compare the safety number with them in person or over "
                "another channel: it is the same on both sides only if neither root key was swapped."
            </p>
            <label>"Encryption"</label>
            {move || {
                live_contact().map(|c| {
                    let conv_gen = c.conversation_gen;
                    let has_alert = c.alert != SecurityAlert::None;
                    view! {
                        <div class="contact-security">
                            <div class="contact-security-row">
                                {security_badge(&c, true)}
                                {(c.cert_seq > 0).then(|| {
                                    view! {
                                        <span class="sec-meta">{format!("Cert #{}", c.cert_seq)}</span>
                                    }
                                })}
                            </div>
                            {has_alert.then(|| {
                                view! {
                                    <div class="banner-actions">
                                        <button
                                            type="button"
                                            class="btn small"
                                            disabled=move || busy.get()
                                            on:click=move |_| {
                                                act_while(busy, async move {
                                                    engine()
                                                        .dismiss_security_alert_for_gen(
                                                            peer, conv_gen,
                                                        )
                                                        .await
                                                });
                                            }
                                        >
                                            "Dismiss alert"
                                        </button>
                                    </div>
                                }
                            })}
                        </div>
                    }
                })
            }}
            <label>"Safety number"</label>
            <div class="key safety">
                {safety_number(&me.root_pk, &peer_root_pk)
                    .as_bytes()
                    .chunks(5)
                    .map(|group| view! { <span>{String::from_utf8_lossy(group).into_owned()}</span> })
                    .collect_view()}
            </div>
            <label>"Their root identity key"</label>
            <ContactKey
                peer
                root_pk=peer_root_pk
                can_share=Signal::derive(move || !is_request())
            />
            <label>"Their account ID"</label>
            <Copyable
                text=Signal::stored(account_id_hex(&peer))
                what="their account ID"
            />
            <label for="contact-name">"Their name, for you"</label>
            <input
                id="contact-name"
                autocomplete="off"
                maxlength=NAME_MAX
                bind:value=name
                on:input=move |_| name_edited.set(true)
            />
            <div class="actions">
                <button
                    type="button"
                    class="btn danger"
                    disabled=move || busy.get()
                    on:click=delete
                >
                    {move || match (confirm_delete.is_armed(), is_request()) {
                        (false, true) => "Delete request",
                        (false, false) => "Delete chat",
                        (true, _) => "Delete it and its history?",
                    }}
                </button>
                <button
                    type="button"
                    class="btn"
                    disabled=move || busy.get()
                    on:click=move |_| close_dialog()
                >
                    "Cancel"
                </button>
                <button class="btn primary" type="submit" disabled=move || busy.get()>
                    {move || if is_request() { "Accept" } else { "Save" }}
                </button>
            </div>
        </form>
    }
    .into_any()
}

#[component]
fn ShareContact(subject: AccountId) -> impl IntoView {
    let ui = ui();
    let picked = RwSignal::new(None::<AccountId>);
    let query = RwSignal::new(String::new());
    let initial_name = ui
        .contact(&subject)
        .map(|contact| default_shared_contact_name(&contact))
        .unwrap_or_default();
    let shared_name = RwSignal::new(initial_name);

    let candidates = Memo::new(move |_| {
        ui.contacts
            .with(|contacts| writable_recipients(contacts, subject))
    });
    let filtered_peers = Memo::new(move |_| {
        let needle = query.get().trim().to_lowercase();
        let list = candidates.get();
        list.into_iter()
            .filter(|contact| {
                needle.is_empty()
                    || contact.label().to_lowercase().contains(&needle)
                    || short(&contact.peer).to_lowercase().contains(&needle)
            })
            .map(|contact| contact.peer)
            .collect::<Vec<_>>()
    });
    let selected_recipient = Memo::new(move |_| {
        picked
            .get()
            .filter(|peer| filtered_peers.with(|list| list.contains(peer)))
    });
    let can_submit = move || {
        let Some(recipient_peer) = selected_recipient.get() else {
            return false;
        };
        subject != recipient_peer
            && ui.contact(&subject).is_some_and(|contact| !contact.request)
            && ui
                .contact(&recipient_peer)
                .is_some_and(|contact| !contact.request)
    };

    let submit = move |event: ev::SubmitEvent| {
        event.prevent_default();
        let Some(recipient_peer) = selected_recipient.get_untracked() else {
            return;
        };
        if subject == recipient_peer {
            return;
        }
        let Some(subject_contact) = ui.contact(&subject) else {
            ui.notify("That contact is no longer in your chats.");
            return;
        };
        if subject_contact.request {
            ui.notify("Accept that chat request before sharing it.");
            return;
        }
        let Some(recipient_contact) = ui.contact(&recipient_peer) else {
            ui.notify("That recipient chat is no longer available.");
            return;
        };
        if recipient_contact.request {
            ui.notify("Accept that chat before sharing a contact to it.");
            return;
        }
        let name = sanitize_shared_name(&shared_name.get_untracked());
        if send(
            recipient_peer,
            content::Kind::Contact(content::Contact {
                key: subject_contact.root_pk.as_bytes().to_vec(),
                name,
                pq_pinned: true,
            }),
        ) {
            close_dialog();
            ui.notify(format!(
                "Shared {} with {}.",
                subject_contact.label(),
                recipient_contact.label(),
            ));
        }
    };

    let intro = move || {
        let who = ui
            .contact(&subject)
            .map(|c| c.label())
            .unwrap_or_else(|| short(&subject));
        format!("Send {who}'s contact card to another chat so they can start an encrypted chat.")
    };

    view! {
        <form on:submit=submit>
            <h2>"Share this contact"</h2>
            <p>{intro}</p>
            {move || {
                ui.contact(&subject).map(|contact| {
                    let letters = avatar_letters(&contact.name, &contact.peer);
                    view! {
                        <div class="share-preview">
                            <span class="avatar">{letters}</span>
                            <div class="share-option-text">
                                <strong>{contact.label()}</strong>
                                <span>{short(&contact.peer)}</span>
                            </div>
                        </div>
                    }
                })
            }}
            <label>"Send to"</label>
            <Show when=move || candidates.with(|list| list.len() > 5)>
                <input
                    type="search"
                    placeholder="Filter chats…"
                    autocomplete="off"
                    bind:value=query
                    on:keydown=move |ev: ev::KeyboardEvent| {
                        if ev.key() == "Enter" {
                            ev.prevent_default();
                        }
                    }
                />
            </Show>
            <div class="share-list" role="listbox" aria-label="Choose a chat">
                <For
                    each=move || filtered_peers.get()
                    key=|peer| *peer
                    children=move |peer| {
                        let live = Memo::new(move |_| ui.contact(&peer));
                        view! {
                            <button
                                type="button"
                                class="share-option"
                                class:selected=move || selected_recipient.get() == Some(peer)
                                role="option"
                                aria-selected=move || if selected_recipient.get() == Some(peer) { "true" } else { "false" }
                                on:click=move |_| picked.set(Some(peer))
                            >
                                <span class="avatar">
                                    {move || {
                                        live.with(|c| {
                                            c.as_ref()
                                                .map(|c| avatar_letters(&c.name, &c.peer))
                                                .unwrap_or_else(|| hex(&peer.as_bytes()[..1]))
                                        })
                                    }}
                                </span>
                                <span class="share-option-text">
                                    <strong>
                                        {move || {
                                            live.with(|c| {
                                                c.as_ref()
                                                    .map(ContactView::label)
                                                    .unwrap_or_else(|| short(&peer))
                                            })
                                        }}
                                    </strong>
                                    <span>{short(&peer)}</span>
                                </span>
                                {move || live.get().map(|c| security_badge(&c, false))}
                            </button>
                        }
                    }
                />
                <Show when=move || filtered_peers.with(Vec::is_empty)>
                    <p class="share-empty">
                        {move || {
                            if !candidates.with(Vec::is_empty) {
                                "No matching chats."
                            } else {
                                "No eligible chats to share with yet."
                            }
                        }}
                    </p>
                </Show>
            </div>
            <label for="share-name">"Name to share (optional)"</label>
            <input
                id="share-name"
                autocomplete="off"
                maxlength=NAME_MAX
                placeholder="Leave blank to share key only"
                bind:value=shared_name
            />
            <div class="actions">
                <button
                    type="button"
                    class="btn aside"
                    on:click=move |_| ui.dialog.set(Some(Dialog::Contact(subject)))
                >
                    "Back"
                </button>
                <button type="button" class="btn" on:click=move |_| close_dialog()>
                    "Cancel"
                </button>
                <button type="submit" class="btn primary" disabled=move || !can_submit()>
                    "Share"
                </button>
            </div>
        </form>
    }
}

#[component]
fn InviteQr(from_identity: bool) -> impl IntoView {
    let ui = ui();
    let link = Memo::new(move |_| {
        ui.me
            .with(|me| me.as_ref().map(invitation_link).unwrap_or_default())
    });
    let qr = Memo::new(move |_| {
        let current = link.get();
        (!current.is_empty()).then(|| QrCode::encode_text(&current))
    });
    let has_qr = Signal::derive(move || qr.with(|code| matches!(code, Some(Ok(_)))));
    let link_empty = Signal::derive(move || link.with(String::is_empty));
    let copied_image_gen = RwSignal::new(0u32);
    let download_anchor = NodeRef::<html::A>::new();

    let on_copy_image = move |_| {
        let Some(png) = qr.with_untracked(|code| match code {
            Some(Ok(code)) => Some(code.to_export_png()),
            _ => None,
        }) else {
            return;
        };
        let promise = start_copy_png(&png);
        spawn_local(async move {
            let ok = match promise {
                Some(promise) => JsFuture::from(promise).await.is_ok(),
                None => false,
            };
            if !ok {
                ui.notify(
                    "The browser would not copy the QR code image; download the PNG instead.",
                );
                return;
            }
            flash_copied(copied_image_gen).await;
        });
    };

    let on_download = move |_| {
        let Some(png) = qr.with_untracked(|code| match code {
            Some(Ok(code)) => Some(code.to_export_png()),
            _ => None,
        }) else {
            return;
        };
        if !download_blob(&png, "image/png", "ratchetx2-invite.png", download_anchor) {
            ui.notify("Could not prepare the QR code image for download.");
        }
    };

    view! {
        <div class="qr-dialog">
            <h2>"Invitation QR code"</h2>
            <p>"Scan this code to open your invitation link and start an encrypted chat."</p>
            <div class="qr-stage">
                {move || match qr.get() {
                    Some(Ok(code)) => {
                        let total = code.total_size(QUIET_ZONE);
                        let view_box = format!("0 0 {total} {total}");
                        let path = code.svg_path(QUIET_ZONE);
                        view! {
                            <div class="qr-card">
                                <svg
                                    class="qr-svg"
                                    viewBox=view_box
                                    shape-rendering="crispEdges"
                                    role="img"
                                    aria-label="QR code for your invitation link"
                                >
                                    <rect class="qr-bg" width=total height=total />
                                    <path class="qr-fg" d=path />
                                </svg>
                            </div>
                        }
                        .into_any()
                    }
                    Some(Err(_)) => view! {
                        <p class="error" role="alert">
                            "Your invitation link is too long to encode as a QR code."
                        </p>
                    }
                    .into_any(),
                    None => ().into_any(),
                }}
                {move || {
                    ui.me.get().map(|me| {
                        let who = if me.name.is_empty() {
                            short(&me.account_id)
                        } else {
                            format!("{} · {}", me.name, short(&me.account_id))
                        };
                        view! {
                            <div class="qr-caption">
                                <span class="qr-who">{who}</span>
                                <span class="sec-badge pq">"Pure PQC · Cat-5"</span>
                            </div>
                        }
                    })
                }}
            </div>
            <div class="qr-actions">
                <CopyButton
                    text=link.into()
                    what="your invitation link"
                    failure_notice="The browser would not copy your invitation link; copy it from Your identity instead."
                    label=("Copy link", "Copied link")
                    disabled=Some(link_empty)
                />
                <CopyFeedbackButton
                    copied_gen=copied_image_gen
                    label=Some(("Copy image", "Copied image"))
                    disabled=Some(Signal::derive(move || !has_qr.get()))
                    on_click=on_copy_image
                />
                <button
                    type="button"
                    class="btn small"
                    disabled=move || !has_qr.get()
                    on:click=on_download
                >
                    {icon(Icon::Download)}
                    "Download PNG"
                </button>
            </div>
            <a hidden node_ref=download_anchor></a>
            <div class="actions">
                {from_identity.then(|| {
                    view! {
                        <button
                            type="button"
                            class="btn aside"
                            on:click=move |_| ui.dialog.set(Some(Dialog::Identity))
                        >
                            "Back"
                        </button>
                    }
                })}
                <button type="button" class="btn primary" on:click=move |_| close_dialog()>
                    "Close"
                </button>
            </div>
        </div>
    }
}

#[component]
fn ActivityDialog() -> impl IntoView {
    view! {
        <div>
            <h2>"Activity"</h2>
            <p>"Recent vault, sync, and encryption events in this browser session."</p>
            <ActivityList />
            <div class="actions">
                <button type="button" class="btn primary" on:click=move |_| close_dialog()>
                    "Close"
                </button>
            </div>
        </div>
    }
}
