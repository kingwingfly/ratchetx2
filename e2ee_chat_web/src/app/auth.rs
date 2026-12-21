use std::{cell::Cell, rc::Rc};

use leptos::{ev, html, prelude::*, task::spawn_local};

use crate::{
    engine::{StartChatError, VaultOpenError, origin, same_server},
    icon::{Icon, icon},
    kdf_worker::KdfCancelToken,
    state::{Dialog, SignInSuccessAction, UnavailableReason},
    util::{NAME_MAX, day, validate_relay_url},
};

use super::{
    common::{
        ConfirmGuard, DestructiveConfirm, MODAL_HEADING_ID, ModalControls, Progress, SecretInput,
        ignore_repeated_activation, invited_server, lock,
    },
    engine, history,
};

/// Sign in to the server with its password, which storing files there takes, as they cost it
/// storage: what waited for it goes then, and any pending invitation / new-chat draft resumes.
#[component]
pub(super) fn SignInDialog() -> impl IntoView {
    let password_input = SecretInput::new();
    let active_submit = StoredValue::new(None::<(u64, history::Reservation)>);
    let busy_token = StoredValue::new(0u64);
    // Bind async sign-in completions strictly to this mounted form instance so dismissing a
    // password-only SignInDialog never allows its late completion to adopt a newer auto-start draft.
    let alive = StoredValue::new_local(Rc::new(Cell::new(true)));
    on_cleanup(move || {
        let _ = alive.try_with_value(|flag| flag.set(false));
        if let Some(tok) = busy_token.try_update_value(|slot| std::mem::replace(slot, 0))
            && tok != 0
        {
            engine().ui().end_sign_in_busy(tok);
        }
        password_input.clear();
        if let Some((auto_start_id, reservation)) =
            active_submit.try_update_value(Option::take).flatten()
        {
            let _ = history::cancel_reservation(Some(reservation));
            engine().cancel_startup_submission(auto_start_id);
        }
    });
    let progress = Progress::new();
    let pending_hint = engine()
        .pending_new_chat_hint()
        .map(|(auto_start, has_key)| match (auto_start, has_key) {
            (true, _) => {
                "Sign in to continue starting your chat — your invitation details are saved."
            }
            (false, true) => "After you sign in, your invitation will open automatically.",
            (false, false) => "After you sign in, you will return to starting your chat.",
        });
    let submit = move |event: ev::SubmitEvent| {
        event.prevent_default();
        if progress.working.get_untracked() {
            return;
        }
        let secret = password_input.take();
        let engine = engine();
        // Reserve a chat-level history entry during the submit gesture when sign-in will
        // auto-start a pending chat so WebKit preserves swipe-back after slow relay requests.
        let auto_start_id = engine.pending_auto_start_id();
        if let Some(id) = auto_start_id {
            engine.begin_sign_in_auto_start(id);
        }
        let reservation = auto_start_id.map(|_| history::reserve());
        if let (Some(id), Some(res)) = (auto_start_id, reservation) {
            active_submit.set_value(Some((id, res)));
        }
        let alive = alive.get_value();
        let my_busy_token = engine.ui().begin_sign_in_busy();
        busy_token.set_value(my_busy_token);
        progress.start("Signing in…");
        spawn_local(async move {
            let result = engine.sign_in(&secret).await;
            drop(secret);
            if alive.get() {
                let _ = busy_token.try_update_value(|slot| {
                    if *slot == my_busy_token {
                        *slot = 0;
                    }
                });
            }
            engine.ui().end_sign_in_busy(my_busy_token);
            let clear_active = |target_id: Option<u64>| {
                if let Some(target_id) = target_id {
                    let _ = active_submit.try_update_value(|slot| {
                        if slot.is_some_and(|(id, _)| id == target_id) {
                            *slot = None;
                        }
                    });
                }
            };
            match result {
                Ok(signed_in) => {
                    let until = day(signed_in.expires);
                    // If this SignInDialog instance was dismissed/unmounted or its auto-start
                    // draft was cancelled/superseded while signing in, do not start a cancelled
                    // chat or adopt a newer dialog's draft.
                    if !alive.get()
                        || auto_start_id.is_some_and(|id| {
                            engine.is_submission_cancelled(id)
                                || !history::is_reservation_owned(reservation)
                        })
                    {
                        clear_active(auto_start_id);
                        let _ = history::cancel_reservation(reservation);
                        if let Some(id) = auto_start_id {
                            engine.clear_pending_new_chat(id);
                            engine.finish_submission(id);
                        }
                        progress.clear();
                        engine.ui().notify(format!(
                            "Signed in until {until}: waiting messages and files go now."
                        ));
                        return;
                    }
                    match engine.complete_sign_in_flow() {
                        SignInSuccessAction::Close => {
                            clear_active(auto_start_id);
                            let _ = history::cancel_reservation(reservation);
                            if let Some(id) = auto_start_id {
                                engine.finish_submission(id);
                            }
                            engine.close_dialog_if_sign_in();
                            engine.ui().notify(format!(
                                "Signed in until {until}: waiting messages and files go now."
                            ));
                        }
                        SignInSuccessAction::ReopenNewChat(dialog) => {
                            clear_active(auto_start_id);
                            let _ = history::retain_reservation(reservation);
                            if let Some(id) = auto_start_id {
                                engine.finish_submission(id);
                            }
                            engine.ui().dialog.set(Some(dialog));
                            engine.ui().notify(format!("Signed in until {until}."));
                        }
                        SignInSuccessAction::AutoStartChat { id, pending } => {
                            if auto_start_id != Some(id) {
                                clear_active(auto_start_id);
                                let _ = history::cancel_reservation(reservation);
                                if let Some(prev_id) = auto_start_id {
                                    engine.finish_submission(prev_id);
                                }
                                progress.clear();
                                engine.close_dialog_if_sign_in();
                                engine.ui().notify(format!(
                                    "Signed in until {until}: waiting messages and files go now."
                                ));
                                return;
                            }
                            if let Some(res) = reservation {
                                active_submit.set_value(Some((id, res)));
                            }
                            progress.try_start("Starting chat…");
                            let outcome = engine
                                .start_chat(
                                    id,
                                    &pending.key,
                                    pending.name.clone(),
                                    pending.server.as_deref(),
                                )
                                .await;
                            clear_active(Some(id));
                            let cancelled = engine.is_submission_cancelled(id);
                            engine.finish_submission(id);
                            match outcome {
                                Ok(peer) => {
                                    if cancelled || !history::is_reservation_owned(reservation) {
                                        engine.clear_pending_new_chat(id);
                                        progress.clear();
                                        return;
                                    }
                                    let queued = engine.complete_auto_start_chat_succeeded(id);
                                    history::commit_reservation(reservation, peer).await;
                                    engine.open_queued_invitation_if_idle(queued);
                                    // If sending the initial greeting hit a secondary
                                    // `SignInRequired` after persisting the chat, `SignInDialog`
                                    // intentionally stayed open — reset `progress` so buttons are
                                    // usable again.
                                    if engine
                                        .ui()
                                        .dialog
                                        .with_untracked(|d| matches!(d, Some(Dialog::SignIn)))
                                    {
                                        progress.try_fail(
                                            "Sign-in is still required by the server to send the \
                                             greeting.",
                                        );
                                    } else {
                                        progress.clear();
                                        engine.ui().notify(format!("Signed in until {until}."));
                                    }
                                }
                                Err(StartChatError::Cancelled) => {
                                    let _ = history::cancel_reservation(reservation);
                                    progress.clear();
                                }
                                Err(StartChatError::SignInRequired) => {
                                    // Retain the gesture-pushed reserved slot while `SignInDialog`
                                    // stays open for a retry.
                                    let still_owned =
                                        !cancelled && history::retain_reservation(reservation);
                                    if still_owned {
                                        engine.finish_auto_start_chat(
                                            id,
                                            Some(StartChatError::SignInRequired),
                                        );
                                        progress
                                            .try_fail("Sign-in is still required by the server.");
                                    } else {
                                        progress.clear();
                                    }
                                }
                                Err(err) => {
                                    // Retain the gesture-pushed reserved slot as `SignInDialog`
                                    // reopens `NewChat` for retry (e.g. "Allow classical").
                                    let still_owned =
                                        !cancelled && history::retain_reservation(reservation);
                                    progress.clear();
                                    if still_owned {
                                        engine.finish_auto_start_chat(id, Some(err));
                                    }
                                    engine.ui().notify(format!("Signed in until {until}."));
                                }
                            }
                        }
                    }
                }
                Err(e) => {
                    clear_active(auto_start_id);
                    if alive.get() {
                        let _ = history::retain_reservation(reservation);
                        if let Some(id) = auto_start_id {
                            engine.finish_submission(id);
                        }
                        progress.try_fail(e);
                        password_input.focus();
                    } else {
                        let _ = history::cancel_reservation(reservation);
                        if let Some(id) = auto_start_id {
                            engine.finish_submission(id);
                        }
                        progress.clear();
                    }
                }
            }
        });
    };
    let dismiss = move |_| {
        if progress.working.get_untracked() {
            return;
        }
        password_input.clear();
        if engine().dismiss_sign_in() {
            history::retain_active_reservation();
        } else {
            history::cancel_active_reservation();
        }
    };
    view! {
        <form class="modal-shell" on:submit=submit>
            <div class="modal-header">
                <h2 id=MODAL_HEADING_ID tabindex="-1">"Sign in to this server"</h2>
                <button
                    type="button"
                    class="btn icon quiet modal-close"
                    aria-label="Close"
                    title="Close"
                    disabled=move || progress.working.get()
                    on:click=dismiss
                >
                    {icon(Icon::Close)}
                </button>
            </div>
            <div class="modal-body">
                <p>
                    "This server is only for those signed in to it, as all that goes through it "
                    "costs it storage. Enter the password its owner gave you; this browser stays "
                    "signed in for a while. What you sent waits until then, unless you cancel it in "
                    "its chat."
                </p>
                {pending_hint.map(|hint| view! { <p class="hint">{hint}</p> })}
                <label for="server-password">"The server's password"</label>
                <input
                    id="server-password"
                    node_ref=password_input.node
                    type="password"
                    autocomplete="current-password"
                    required
                    autofocus
                    disabled=move || progress.working.get()
                />
                {progress.view()}
            </div>
            <div class="modal-footer">
                <div class="actions">
                    <button
                        type="button"
                        class="btn"
                        disabled=move || progress.working.get()
                        on:click=dismiss
                    >
                        "Not now"
                    </button>
                    <button
                        type="submit"
                        class="btn primary"
                        disabled=move || progress.working.get()
                    >
                        "Sign in"
                    </button>
                </div>
            </div>
        </form>
    }
}

#[component]
pub(super) fn CreateVault() -> impl IntoView {
    let name = RwSignal::new(String::new());
    let passphrase_input = SecretInput::new();
    let repeat_input = SecretInput::new();
    let cancel_token = StoredValue::new_local(None::<KdfCancelToken>);
    on_cleanup(move || {
        if let Some(token) = cancel_token.try_update_value(Option::take).flatten() {
            token.cancel();
        }
        passphrase_input.clear();
        repeat_input.clear();
    });
    let page_origin = origin();
    let invited = invited_server();
    let invited_third_party = StoredValue::new(
        invited
            .as_ref()
            .filter(|inv| !same_server(inv, &page_origin))
            .cloned(),
    );
    let server = RwSignal::new(invited.unwrap_or_else(|| page_origin.clone()));
    let progress = Progress::new();
    let cancel_kdf = move || {
        if let Some(token) = cancel_token.try_update_value(Option::take).flatten() {
            token.cancel();
        }
        crate::signer::cancel_active();
    };
    if let Some(controls) = use_context::<ModalControls>() {
        let reg_id = controls.register_auth_cancel(cancel_kdf);
        on_cleanup(move || controls.clear_auth_cancel(reg_id));
    }
    let submit = move |event: ev::SubmitEvent| {
        event.prevent_default();
        if progress.working.get_untracked() {
            return;
        }
        let target_server = match validate_relay_url(&server.get_untracked()) {
            Ok(valid) => valid,
            Err(err) => {
                progress.fail(err);
                return;
            }
        };
        let secret = passphrase_input.take();
        let repeated = repeat_input.take();
        if secret.chars().count() < 8 {
            progress.fail("Use a passphrase of 8 characters or more.");
            passphrase_input.focus();
            return;
        }
        if *secret != *repeated {
            progress.fail("The passphrases differ.");
            passphrase_input.focus();
            return;
        }
        drop(repeated);
        let display_name = name.get_untracked();
        let cancel = KdfCancelToken::new();
        cancel_token.set_value(Some(cancel.clone()));
        progress.start("Generating post-quantum identity & deriving vault key…");
        let engine = engine();
        spawn_local(async move {
            let result = engine
                .create(display_name, secret, target_server, cancel.clone())
                .await;
            let _ = cancel_token.try_update_value(|slot| {
                if slot.as_ref().is_some_and(|active| active.ptr_eq(&cancel)) {
                    *slot = None;
                }
            });
            match result {
                Ok(()) => {}
                Err(VaultOpenError::Cancelled) => {
                    progress.clear();
                    passphrase_input.focus();
                }
                Err(VaultOpenError::Failed(e)) => {
                    progress.try_fail(e);
                    passphrase_input.focus();
                }
            }
        });
    };
    let page_origin_for_check = page_origin.clone();
    let is_third_party = move || {
        let current = server.get();
        !current.trim().is_empty() && !same_server(&current, &page_origin_for_check)
    };
    view! {
        <form class="modal-shell" on:submit=submit>
            <div class="modal-header">
                <h2 id=MODAL_HEADING_ID tabindex="-1">"Create your vault"</h2>
            </div>
            <div class="modal-body">
                <p>
                    "A new identity key is made here and kept in this browser with your chats, "
                    "sealed by a passphrase. There is no recovery: forget the passphrase, and the "
                    "vault is lost."
                </p>
                <label for="name">"Your name, which new chats see"</label>
                <input
                    id="name"
                    autocomplete="nickname"
                    maxlength=NAME_MAX
                    disabled=move || progress.working.get()
                    bind:value=name
                />
                <label for="password">"Passphrase"</label>
                <input
                    id="password"
                    type="password"
                    autocomplete="new-password"
                    minlength="8"
                    aria-describedby="create-passphrase-hint"
                    required
                    disabled=move || progress.working.get()
                    node_ref=passphrase_input.node
                />
                <p id="create-passphrase-hint" class="hint">"At least 8 characters."</p>
                <label for="repeat">"Passphrase, again"</label>
                <input
                    id="repeat"
                    type="password"
                    autocomplete="new-password"
                    required
                    disabled=move || progress.working.get()
                    node_ref=repeat_input.node
                />
                <label for="server">"Server"</label>
                <input
                    id="server"
                    type="url"
                    required
                    disabled=move || progress.working.get()
                    bind:value=server
                />
                <Show when=is_third_party>
                    <p class="warning">
                        <span role="alert">
                            {move || {
                                let cur = server.get();
                                if invited_third_party.with_value(|inv| {
                                    inv.as_ref().is_some_and(|inv| same_server(&cur, inv))
                                }) {
                                    "Warning: this invitation link pre-filled a third-party relay server."
                                } else {
                                    "Warning: this is a third-party relay server."
                                }
                            }}
                        </span>
                        " ("
                        <span aria-live="off">{move || server.get()}</span>
                        ") Creating your vault permanently binds your identity to that relay and cannot be changed later. "
                        <button
                            type="button"
                            class="link"
                            disabled=move || progress.working.get()
                            on:click={
                                let page_origin = page_origin.clone();
                                move |_| server.set(page_origin.clone())
                            }
                        >
                            "Use this page's server instead"
                        </button>
                    </p>
                </Show>
                {progress.view()}
            </div>
            <div class="modal-footer">
                <div class="actions">
                    <Show when=move || progress.working.get()>
                        <button type="button" class="btn" on:click=move |_| cancel_kdf()>
                            "Cancel"
                        </button>
                    </Show>
                    <button
                        class="btn primary"
                        type="submit"
                        disabled=move || progress.working.get()
                    >
                        "Create"
                    </button>
                </div>
            </div>
        </form>
    }
}

#[component]
pub(super) fn UnlockVault() -> impl IntoView {
    let passphrase_input = SecretInput::new();
    let cancel_token = StoredValue::new_local(None::<KdfCancelToken>);
    let deriving = RwSignal::new(false);
    on_cleanup(move || {
        if let Some(token) = cancel_token.try_update_value(Option::take).flatten() {
            token.cancel();
        }
        passphrase_input.clear();
    });
    let progress = Progress::new();
    let confirm_reset = ConfirmGuard::new();
    let reset_trigger_ref = NodeRef::<html::Button>::new();
    let cancel_kdf = move || {
        if let Some(token) = cancel_token.try_update_value(Option::take).flatten() {
            token.cancel();
        }
    };
    if let Some(controls) = use_context::<ModalControls>() {
        let reg_id = controls.register_auth_cancel(cancel_kdf);
        on_cleanup(move || controls.clear_auth_cancel(reg_id));
    }
    let submit = move |event: ev::SubmitEvent| {
        event.prevent_default();
        if progress.working.get_untracked() {
            return;
        }
        confirm_reset.disarm();
        let secret = passphrase_input.take();
        let cancel = KdfCancelToken::new();
        cancel_token.set_value(Some(cancel.clone()));
        deriving.set(true);
        progress.start("Deriving encryption key…");
        let engine = engine();
        spawn_local(async move {
            let result = engine.unlock(secret, cancel.clone()).await;
            let _ = cancel_token.try_update_value(|slot| {
                if slot.as_ref().is_some_and(|active| active.ptr_eq(&cancel)) {
                    *slot = None;
                }
            });
            let _ = deriving.try_set(false);
            match result {
                Ok(()) => {}
                Err(VaultOpenError::Cancelled) => {
                    progress.clear();
                    passphrase_input.focus();
                }
                Err(VaultOpenError::Failed(e)) => {
                    progress.try_fail(e);
                    passphrase_input.focus();
                }
            }
        });
    };
    let arm_reset = move |_| {
        if progress.working.get_untracked() {
            return;
        }
        let _ = confirm_reset.arm();
    };
    let execute_reset = Callback::new(move |()| {
        if progress.working.get_untracked() {
            return;
        }
        passphrase_input.clear();
        progress.start("Deleting the vault…");
        spawn_local(async move {
            match crate::vault::Vault::destroy().await {
                Ok(()) => lock(),
                Err(e) => progress.try_fail(e.to_string()),
            }
        });
    });
    view! {
        <form class="modal-shell" on:submit=submit>
            <div class="modal-header">
                <h2 id=MODAL_HEADING_ID tabindex="-1">"Unlock your vault"</h2>
            </div>
            <div class="modal-body">
                <p>"Your identity key and chats are sealed in this browser by your passphrase."</p>
                <label for="password">"Passphrase"</label>
                <input
                    id="password"
                    type="password"
                    autocomplete="current-password"
                    required
                    autofocus
                    disabled=move || progress.working.get()
                    node_ref=passphrase_input.node
                />
                {progress.view()}
            </div>
            <div class="modal-footer">
                <DestructiveConfirm
                    guard=confirm_reset
                    desc_id="unlock-reset-confirm-desc"
                    description=Signal::stored(
                        "Starting over permanently deletes your local vault, identity keys, and chat \
                         history from this browser. This cannot be undone."
                            .to_string(),
                    )
                    confirm_label=Signal::stored("Delete it all, for good?")
                    disabled=progress.working.into()
                    on_confirm=execute_reset
                    return_focus_to=reset_trigger_ref
                />
                <div class="actions">
                    <Show
                        when=move || deriving.get()
                        fallback=move || {
                            view! {
                                <Show when=move || !confirm_reset.is_armed()>
                                    <button
                                        type="button"
                                        class="btn danger"
                                        node_ref=reset_trigger_ref
                                        disabled=move || progress.working.get()
                                        on:keydown=ignore_repeated_activation
                                        on:click=arm_reset
                                    >
                                        "Forgot it: start over"
                                    </button>
                                </Show>
                            }
                        }
                    >
                        <button type="button" class="btn" on:click=move |_| cancel_kdf()>
                            "Cancel"
                        </button>
                    </Show>
                    <button
                        class="btn primary"
                        type="submit"
                        disabled=move || progress.working.get()
                    >
                        "Unlock"
                    </button>
                </div>
            </div>
        </form>
    }
}

#[component]
pub(super) fn IncompatibleVault(version: u32) -> impl IntoView {
    let progress = Progress::new();
    let confirm_reset = ConfirmGuard::new();
    let reset_trigger_ref = NodeRef::<html::Button>::new();
    let arm_reset = move |_| {
        if progress.working.get_untracked() {
            return;
        }
        let _ = confirm_reset.arm();
    };
    let execute_reset = Callback::new(move |()| {
        if progress.working.get_untracked() {
            return;
        }
        progress.start("Deleting incompatible vault…");
        spawn_local(async move {
            match crate::vault::Vault::destroy().await {
                Ok(()) => lock(),
                Err(e) => progress.try_fail(e.to_string()),
            }
        });
    });
    view! {
        <div class="modal-shell">
            <div class="modal-header">
                <h2 id=MODAL_HEADING_ID tabindex="-1">"Incompatible vault format"</h2>
            </div>
            <div class="modal-body">
                <p>
                    {format!(
                        "This browser holds a vault from format version {version}, which is \
                         incompatible with the current vault format (v{}). Automatic migration is \
                         not supported; reset the vault to create a new identity and start fresh.",
                        crate::vault::VAULT_VERSION_V4
                    )}
                </p>
                <p class="warning" role="alert">
                    "Resetting permanently deletes the incompatible local vault, keys, and chat \
                     history from this browser."
                </p>
                {progress.view()}
            </div>
            <div class="modal-footer">
                <DestructiveConfirm
                    guard=confirm_reset
                    desc_id="incompatible-reset-confirm-desc"
                    description=Signal::stored(
                        "Confirm permanent deletion of the incompatible local vault, keys, and chat \
                         history from this browser."
                            .to_string(),
                    )
                    confirm_label=Signal::stored("Delete old vault, for good?")
                    disabled=progress.working.into()
                    on_confirm=execute_reset
                    return_focus_to=reset_trigger_ref
                />
                <Show when=move || !confirm_reset.is_armed()>
                    <div class="actions">
                        <button
                            type="button"
                            class="btn danger"
                            node_ref=reset_trigger_ref
                            disabled=move || progress.working.get()
                            on:keydown=ignore_repeated_activation
                            on:click=arm_reset
                        >
                            "Reset vault and start over"
                        </button>
                    </div>
                </Show>
            </div>
        </div>
    }
}

#[component]
pub(super) fn Elsewhere() -> impl IntoView {
    view! {
        <div class="modal-shell">
            <div class="modal-header">
                <h2 id=MODAL_HEADING_ID tabindex="-1">"Open in another tab"</h2>
            </div>
            <div class="modal-body">
                <p>
                    "The vault is open in another tab or window of this browser. Two pages on one "
                    "vault would tangle its sessions, so close the other one — this page will "
                    "continue automatically, or you can reload it."
                </p>
            </div>
            <div class="modal-footer">
                <div class="actions">
                    <button class="btn primary" on:click=move |_| lock()>
                        "Reload"
                    </button>
                </div>
            </div>
        </div>
    }
}

#[component]
pub(super) fn Unavailable(reason: UnavailableReason, error: String) -> impl IntoView {
    let progress = Progress::new();
    let confirm_reset = ConfirmGuard::new();
    let reset_trigger_ref = NodeRef::<html::Button>::new();
    let allow_reset = reason == UnavailableReason::CorruptVault;
    let arm_reset = move |_| {
        if progress.working.get_untracked() {
            return;
        }
        let _ = confirm_reset.arm();
    };
    let execute_reset = Callback::new(move |()| {
        if progress.working.get_untracked() {
            return;
        }
        progress.start("Deleting incomplete vault…");
        spawn_local(async move {
            match crate::vault::Vault::destroy().await {
                Ok(()) => lock(),
                Err(e) => progress.try_fail(e.to_string()),
            }
        });
    });
    let (heading, copy) = match reason {
        UnavailableReason::InsecureContext => (
            "Secure context required",
            "Open this page over HTTPS (or localhost) so the browser provides the Web Locks API \
             needed to keep concurrent tabs from corrupting your vault.",
        ),
        UnavailableReason::LocksUnavailable => (
            "Web Locks unavailable",
            "This browser does not provide the Web Locks API needed to prevent concurrent tabs \
             from corrupting your vault. Try a modern browser or check site restrictions.",
        ),
        UnavailableReason::StorageUnavailable => (
            "Storage unavailable",
            "The browser would not open its storage, so whether a vault is here is unknown, and \
             nothing was changed. Private windows and blocked site data can cause this.",
        ),
        UnavailableReason::CorruptVault => (
            "Vault data incomplete or corrupt",
            "The vault header is missing, but encrypted records or rollback metadata still exist \
             in this browser. Nothing was overwritten automatically. Reset the vault explicitly \
             if you want to discard the remaining data and start fresh.",
        ),
    };
    view! {
        <div class="modal-shell">
            <div class="modal-header">
                <h2 id=MODAL_HEADING_ID tabindex="-1">{heading}</h2>
            </div>
            <div class="modal-body">
                <p>{copy}</p>
                <p class="error">{error}</p>
                {progress.view()}
            </div>
            <div class="modal-footer">
                <Show when=move || allow_reset>
                    <DestructiveConfirm
                        guard=confirm_reset
                        desc_id="corrupt-reset-confirm-desc"
                        description=Signal::stored(
                            "Resetting permanently discards the remaining local vault records and \
                             rollback metadata from this browser so you can create a fresh vault."
                                .to_string(),
                        )
                        confirm_label=Signal::stored("Delete incomplete vault, for good?")
                        disabled=progress.working.into()
                        on_confirm=execute_reset
                        return_focus_to=reset_trigger_ref
                    />
                </Show>
                <div class="actions">
                    <Show when=move || allow_reset && !confirm_reset.is_armed()>
                        <button
                            type="button"
                            class="btn danger"
                            node_ref=reset_trigger_ref
                            disabled=move || progress.working.get()
                            on:keydown=ignore_repeated_activation
                            on:click=arm_reset
                        >
                            "Reset vault and start over"
                        </button>
                    </Show>
                    <button
                        class="btn primary"
                        disabled=move || progress.working.get()
                        on:click=move |_| lock()
                    >
                        "Reload"
                    </button>
                </div>
            </div>
        </div>
    }
}
