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

use wasm_bindgen::JsCast;

use super::{
    ActivityList, Toast,
    auth::{CreateVault, Elsewhere, IncompatibleVault, SignInDialog, Unavailable, UnlockVault},
    call::{
        IncomingCallLayer, IncomingCallPopover, is_incoming_escape_held,
        release_incoming_escape_hold,
    },
    chat::security_badge,
    common::{
        ConfirmGuard, ContactKey, CopyButton, CopyFeedbackButton, Copyable, DestructiveConfirm,
        InvitationLink, MODAL_HEADING_ID, ModalControls, Progress, RafSlot, act_while,
        avatar_letters, close_dialog, default_shared_contact_name, download_blob,
        flash_copied_with_timer_gen, ignore_repeated_activation, invitation_link,
        send_tracked_contact, writable_share_recipients,
    },
    engine,
    files::FileBrowser,
    history,
    settings::Settings,
    ui,
};

/// Whether a name-saving dialog (`Identity` or `ContactInfo`) may auto-close after persistence
/// succeeds (`Round 8a #5`): requires the component to stay live, the same dialog to remain open,
/// and neither the draft revision nor the live input value to have diverged during the save.
pub(in crate::app) fn should_auto_close_after_name_save(
    disposed: bool,
    dialog_matches: bool,
    submitted_rev: Option<u64>,
    current_rev: Option<u64>,
    submitted_name: &str,
    current_name: &str,
) -> bool {
    !disposed && dialog_matches && submitted_rev == current_rev && submitted_name == current_name
}

/// Whether a non-cancelable native `<dialog>` close should immediately reopen after disarming a
/// destructive confirmation (`Round 8a #16`).
pub(in crate::app) fn should_reopen_disarmed_confirm_close(
    reopen_screen: Option<ModalScreen>,
    current_screen: ModalScreen,
) -> bool {
    reopen_screen.is_some_and(|saved| saved != ModalScreen::None && saved == current_screen)
}

/// Whether an async QR image clipboard copy completion is still owned by the live dialog & link
/// (`Round 8a #19`).
pub(in crate::app) fn should_apply_qr_copy_completion(
    disposed: bool,
    request_gen: u64,
    current_gen: u64,
    captured_link: &str,
    current_link: &str,
) -> bool {
    !disposed && request_gen != 0 && request_gen == current_gen && captured_link == current_link
}

/// Coarse screen identity inside the shared `<dialog>` so internal transitions (e.g.
/// `Identity -> InviteQr -> Back`, `Contact -> Share -> Back`) manage focus, scroll position,
/// and parent-screen draft lifetimes predictably (`P2 #8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::app) enum ModalScreen {
    None,
    Create,
    Locked,
    Incompatible,
    Elsewhere,
    Unavailable,
    NewChat,
    Identity,
    InviteQr,
    Settings,
    Contact(AccountId),
    ShareContact(AccountId),
    Files(AccountId),
    SignIn,
    Activity,
}

/// Pure keyboard-navigation index calculation for the single-select Share-contact listbox (`P2 #10`).
pub(super) fn next_listbox_index(len: usize, current: Option<usize>, key: &str) -> Option<usize> {
    if len == 0 {
        return None;
    }
    match key {
        "ArrowDown" => Some(current.map_or(0, |i| (i + 1).min(len - 1))),
        "ArrowUp" => Some(current.map_or(len - 1, |i| i.saturating_sub(1))),
        "Home" => Some(0),
        "End" => Some(len - 1),
        _ => None,
    }
}

/// Pure check for whether a pointer position lies outside a dialog's content box (`P2 #8`).
pub(super) fn is_point_outside_rect(
    x: f64,
    y: f64,
    left: f64,
    right: f64,
    top: f64,
    bottom: f64,
) -> bool {
    x < left || x > right || y < top || y > bottom
}

/// The modal dialog: the vault's while it is locked, then the one the page asks for.
#[component]
pub(super) fn VaultDialog() -> impl IntoView {
    let ui = ui();
    let controls = ModalControls::new();
    provide_context(controls);
    let dialog = NodeRef::<html::Dialog>::new();
    let screen = Memo::new(move |_| match (ui.phase.get(), ui.dialog.get()) {
        (Phase::Create, _) => ModalScreen::Create,
        (Phase::Locked, _) => ModalScreen::Locked,
        (Phase::IncompatibleVault(_), _) => ModalScreen::Incompatible,
        (Phase::Elsewhere, _) => ModalScreen::Elsewhere,
        (Phase::Unavailable(_, _), _) => ModalScreen::Unavailable,
        (Phase::Unlocked, Some(Dialog::NewChat { .. })) => ModalScreen::NewChat,
        (Phase::Unlocked, Some(Dialog::Identity)) => ModalScreen::Identity,
        (Phase::Unlocked, Some(Dialog::InviteQr { .. })) => ModalScreen::InviteQr,
        (Phase::Unlocked, Some(Dialog::Settings)) => ModalScreen::Settings,
        (Phase::Unlocked, Some(Dialog::Contact(peer))) => ModalScreen::Contact(peer),
        (Phase::Unlocked, Some(Dialog::ShareContact(peer))) => ModalScreen::ShareContact(peer),
        (Phase::Unlocked, Some(Dialog::Files(peer))) => ModalScreen::Files(peer),
        (Phase::Unlocked, Some(Dialog::SignIn)) => ModalScreen::SignIn,
        (Phase::Unlocked, Some(Dialog::Activity)) => ModalScreen::Activity,
        _ => ModalScreen::None,
    });
    let shown = move || screen.get() != ModalScreen::None;
    let restored_new_chat_non_cancelable = StoredValue::new(false);
    let disarmed_confirm_non_cancelable = StoredValue::new(None::<ModalScreen>);
    let backdrop_pointer_down = StoredValue::new(false);
    let focus_raf = RafSlot::new();
    Effect::new(move |prev_screen: Option<ModalScreen>| {
        let next = screen.get();
        let prev = prev_screen.unwrap_or(ModalScreen::None);
        backdrop_pointer_down.set_value(false);
        if prev != next {
            disarmed_confirm_non_cancelable.set_value(None);
        }

        // Preserve parent-screen drafts across nested transitions (`Identity <-> InviteQr` and
        // `Contact(peer) <-> ShareContact(peer)`), and clear them once leaving that family.
        if !matches!(next, ModalScreen::Identity | ModalScreen::InviteQr) {
            controls.clear_identity_draft();
        }
        match next {
            ModalScreen::Contact(peer) | ModalScreen::ShareContact(peer) => {
                let matches_peer = controls
                    .contact_name_draft
                    .with_untracked(|d| d.as_ref().is_some_and(|draft| draft.peer == peer));
                if !matches_peer {
                    controls.clear_contact_draft();
                }
            }
            _ => controls.clear_contact_draft(),
        }

        if let Some(dialog_el) = dialog.get() {
            let is_shown = next != ModalScreen::None;
            if is_shown && !dialog_el.open() {
                restored_new_chat_non_cancelable.set_value(false);
                disarmed_confirm_non_cancelable.set_value(None);
                let _ = dialog_el.show_modal();
            } else if !is_shown && dialog_el.open() {
                restored_new_chat_non_cancelable.set_value(false);
                disarmed_confirm_non_cancelable.set_value(None);
                controls.clear_all_drafts();
                dialog_el.close();
            }

            if is_shown && prev != next {
                // Save scroll position when diving into a nested screen.
                if matches!(
                    (prev, next),
                    (ModalScreen::Identity, ModalScreen::InviteQr)
                        | (ModalScreen::Contact(_), ModalScreen::ShareContact(_))
                ) {
                    let top = dialog_el
                        .query_selector(".modal-body")
                        .ok()
                        .flatten()
                        .map_or_else(|| dialog_el.scroll_top(), |el| el.scroll_top());
                    let _ = controls.return_scroll_top.try_set_value(Some(top));
                }
                let returning_to_parent = matches!(
                    (prev, next),
                    (ModalScreen::InviteQr, ModalScreen::Identity)
                        | (ModalScreen::ShareContact(_), ModalScreen::Contact(_))
                );
                let return_selector = if returning_to_parent {
                    controls
                        .return_focus_selector
                        .try_update_value(Option::take)
                        .flatten()
                } else {
                    None
                };
                let return_scroll = if returning_to_parent {
                    controls
                        .return_scroll_top
                        .try_update_value(Option::take)
                        .flatten()
                } else {
                    None
                };
                focus_raf.schedule(move || {
                    if !dialog_el.is_connected() || !dialog_el.open() {
                        return;
                    }
                    if let Some(top) = return_scroll {
                        if let Ok(Some(body)) = dialog_el.query_selector(".modal-body") {
                            body.set_scroll_top(top);
                        } else {
                            dialog_el.set_scroll_top(top);
                        }
                    } else if let Ok(Some(body)) = dialog_el.query_selector(".modal-body") {
                        body.set_scroll_top(0);
                    }
                    if let Some(ref selector) = return_selector
                        && let Ok(Some(el)) = dialog_el.query_selector(selector)
                        && let Ok(html_el) = el.dyn_into::<web_sys::HtmlElement>()
                    {
                        let _ = html_el.focus();
                        return;
                    }
                    if let Ok(Some(el)) = dialog_el.query_selector("[autofocus]:not(:disabled)")
                        && let Ok(html_el) = el.dyn_into::<web_sys::HtmlElement>()
                    {
                        let _ = html_el.focus();
                        return;
                    }
                    if let Ok(Some(el)) = dialog_el.query_selector(&format!("#{MODAL_HEADING_ID}"))
                        && let Ok(html_el) = el.dyn_into::<web_sys::HtmlElement>()
                    {
                        let _ = html_el.focus();
                    }
                });
            }
        }
        next
    });

    // Keep held Escape repeats from dismissing an underlying `<dialog>` right after an
    // incoming-call popover declines and unmounts mid-hold (`Round 8a diff #5`).
    let esc_keydown_guard = window_event_listener(ev::keydown, move |event: ev::KeyboardEvent| {
        if event.key() == "Escape" && event.repeat() && is_incoming_escape_held() {
            event.prevent_default();
            event.stop_propagation();
        }
    });
    let esc_keyup_guard = window_event_listener(ev::keyup, move |event: ev::KeyboardEvent| {
        if event.key() == "Escape" {
            release_incoming_escape_hold();
        }
    });
    let esc_blur_guard = window_event_listener(ev::blur, move |_| {
        release_incoming_escape_hold();
    });
    on_cleanup(move || {
        esc_keydown_guard.remove();
        esc_keyup_guard.remove();
        esc_blur_guard.remove();
        release_incoming_escape_hold();
    });

    // Shared dismissal policy invoked by native Escape (`on_cancel`) and outside-backdrop clicks
    // on optional dialogs (`P1 #1`, `P2 #5`, `P2 #6`, `P2 #8`). Returns `true` if dismissal should
    // be prevented (either mandatory dialog, held incoming-call Escape, disarmed confirmation,
    // busy Settings, or SignIn restored a preserved NewChat draft).
    let handle_dismiss_request = move |cancelable: bool, from_backdrop: bool| -> bool {
        restored_new_chat_non_cancelable.set_value(false);
        disarmed_confirm_non_cancelable.set_value(None);
        if !from_backdrop && is_incoming_escape_held() {
            if !cancelable {
                disarmed_confirm_non_cancelable.set_value(Some(screen.get_untracked()));
            }
            return true;
        }
        if ui.phase.get_untracked() != Phase::Unlocked {
            if !from_backdrop {
                if controls.try_disarm_confirm() {
                    return true;
                }
                if !controls.invoke_auth_cancel() {
                    crate::kdf_worker::cancel_active();
                    crate::signer::cancel_active();
                }
            }
            return true;
        }
        if controls.try_disarm_confirm() {
            if !cancelable {
                disarmed_confirm_non_cancelable.set_value(Some(screen.get_untracked()));
            }
            return true;
        }
        if ui
            .dialog
            .with_untracked(|dialog| matches!(dialog, Some(Dialog::Settings)))
            && ui.is_settings_busy()
        {
            return true;
        }
        if ui
            .dialog
            .with_untracked(|dialog| matches!(dialog, Some(Dialog::SignIn)))
        {
            if ui.sign_in_busy.get_untracked() {
                return true;
            }
            if engine().dismiss_sign_in() {
                history::retain_active_reservation();
                if !cancelable {
                    restored_new_chat_non_cancelable.set_value(true);
                }
                return true;
            }
            history::cancel_active_reservation();
            if from_backdrop {
                ui.dialog.set(None);
                return true;
            }
            return false;
        }
        if ui
            .dialog
            .with_untracked(|dialog| matches!(dialog, Some(Dialog::NewChat { .. })))
        {
            engine().cancel_active_startup_submission();
            history::cancel_active_reservation();
            ui.dialog.set(None);
            return from_backdrop;
        }
        if from_backdrop {
            ui.dialog.set(None);
            return true;
        }
        false
    };

    let on_cancel = move |event: ev::Event| {
        if handle_dismiss_request(event.cancelable(), false) {
            event.prevent_default();
        }
    };
    let on_close = move |_| {
        backdrop_pointer_down.set_value(false);
        let reopen_restored_new_chat = restored_new_chat_non_cancelable.get_value();
        restored_new_chat_non_cancelable.set_value(false);
        let reopen_disarmed_confirm = disarmed_confirm_non_cancelable
            .try_update_value(Option::take)
            .flatten();
        // Ignore stale queued close events if a new modal dialog has already opened.
        if let Some(d) = dialog.get_untracked()
            && !d.open()
        {
            // Non-cancelable CloseWatcher dismissals ignore `prevent_default()` in `on_cancel`
            // and close `<dialog>` anyway. Re-open immediately for mandatory vault phases, busy
            // Settings, a restored `NewChat` draft, or a just-disarmed destructive confirmation
            // (`Round 8a #16`) so the modal and its drafts cannot silently vanish.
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
            if ui
                .dialog
                .with_untracked(|current| matches!(current, Some(Dialog::Settings)))
                && ui.is_settings_busy()
            {
                let _ = d.show_modal();
                return;
            }
            if ui
                .dialog
                .with_untracked(|current| matches!(current, Some(Dialog::SignIn)))
                && ui.sign_in_busy.get_untracked()
            {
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
            if should_reopen_disarmed_confirm_close(reopen_disarmed_confirm, screen.get_untracked())
            {
                let _ = d.show_modal();
                return;
            }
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
            controls.clear_all_drafts();
            ui.dialog.set(None);
        }
    };
    let pointer_on_backdrop = move |event: &ev::PointerEvent| -> bool {
        let Some(d) = dialog.try_get_untracked().flatten() else {
            return false;
        };
        let target_is_dialog = event
            .target()
            .and_then(|t| t.dyn_into::<web_sys::Node>().ok())
            .is_some_and(|node| node.is_same_node(Some(d.as_ref())));
        if !target_is_dialog {
            return false;
        }
        let rect = d.get_bounding_client_rect();
        is_point_outside_rect(
            f64::from(event.client_x()),
            f64::from(event.client_y()),
            rect.left(),
            rect.right(),
            rect.top(),
            rect.bottom(),
        )
    };
    let on_pointerdown = move |event: ev::PointerEvent| {
        let outside = ui.phase.get_untracked() == Phase::Unlocked
            && event.button() == 0
            && pointer_on_backdrop(&event);
        backdrop_pointer_down.set_value(outside);
    };
    let on_pointerup = move |event: ev::PointerEvent| {
        let started_outside = backdrop_pointer_down.get_value();
        backdrop_pointer_down.set_value(false);
        if started_outside && pointer_on_backdrop(&event) {
            let _ = handle_dismiss_request(true, true);
        }
    };
    let on_pointercancel = move |_| {
        backdrop_pointer_down.set_value(false);
    };
    view! {
        <dialog
            class="modal"
            class:wide=move || matches!(ui.dialog.get(), Some(Dialog::Files(_)))
            class:settings=move || matches!(ui.dialog.get(), Some(Dialog::Settings))
            aria-labelledby=move || shown().then_some(MODAL_HEADING_ID)
            node_ref=dialog
            on:cancel=on_cancel
            on:close=on_close
            on:pointerdown=on_pointerdown
            on:pointerup=on_pointerup
            on:pointercancel=on_pointercancel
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
    let dismiss = move |_| {
        if progress.working.get_untracked() {
            return;
        }
        history::cancel_retained_reservation();
        close_dialog();
    };
    view! {
        <form class="modal-shell" on:submit=submit>
            <div class="modal-header">
                <h2 id=MODAL_HEADING_ID tabindex="-1">"New chat"</h2>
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
            </div>
            <div class="modal-footer">
                <div class="actions">
                    <button
                        type="button"
                        class="btn"
                        disabled=move || progress.working.get()
                        on:click=dismiss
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
            </div>
        </form>
    }
}

#[component]
fn Identity() -> impl IntoView {
    let ui = ui();
    let controls = use_context::<ModalControls>();
    let Some(me) = ui.me.get_untracked() else {
        return ().into_any();
    };
    let owner_id = controls.map(ModalControls::alloc_owner_id).unwrap_or(0);
    let adopted = controls.and_then(|c| c.adopt_identity_draft(owner_id));
    let draft_rev = StoredValue::new(adopted.as_ref().map(|d| d.rev));
    let initial_name = adopted.map(|d| d.value).unwrap_or_else(|| me.name.clone());
    let name = RwSignal::new(initial_name);
    // Saving or publishing prekeys, which its buttons wait for.
    let busy = RwSignal::new(false);
    let submit = move |event: ev::SubmitEvent| {
        event.prevent_default();
        let engine = engine();
        let next_name = name.get_untracked();
        let submitted_name = next_name.clone();
        let submitted_rev = draft_rev.get_value();
        act_while(busy, async move {
            engine.set_name(next_name).await?;
            if let Some(c) = controls
                && let Some(rev) = submitted_rev
            {
                c.clear_identity_draft_if(owner_id, Some(rev));
            }
            let dialog_matches = engine
                .ui()
                .dialog
                .with_untracked(|dialog| *dialog == Some(Dialog::Identity));
            let current_rev = draft_rev.try_get_value().flatten();
            let current_name = name.try_get_untracked().unwrap_or_default();
            if should_auto_close_after_name_save(
                busy.is_disposed(),
                dialog_matches,
                submitted_rev,
                current_rev,
                &submitted_name,
                &current_name,
            ) {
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
    let dismiss = move |_| {
        if busy.get_untracked() {
            return;
        }
        if let Some(c) = controls {
            c.clear_identity_draft_if(owner_id, None);
        }
        close_dialog();
    };
    view! {
        <form class="modal-shell" on:submit=submit>
            <div class="modal-header">
                <h2 id=MODAL_HEADING_ID tabindex="-1">"Your identity"</h2>
                <button
                    type="button"
                    class="btn icon quiet modal-close"
                    aria-label="Close"
                    title="Close"
                    disabled=move || busy.get()
                    on:click=dismiss
                >
                    {icon(Icon::Close)}
                </button>
            </div>
            <div class="modal-body">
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
                <input
                    id="my-name"
                    autocomplete="nickname"
                    maxlength=NAME_MAX
                    bind:value=name
                    on:input=move |ev| {
                        if let Some(c) = controls {
                            let rev = c.set_identity_draft(owner_id, event_target_value(&ev));
                            draft_rev.set_value(Some(rev));
                        }
                    }
                />
            </div>
            <div class="modal-footer">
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
                        on:click=dismiss
                    >
                        "Cancel"
                    </button>
                    <button type="submit" class="btn primary" disabled=move || busy.get()>
                        "Save"
                    </button>
                </div>
            </div>
        </form>
    }
    .into_any()
}

#[component]
fn ContactInfo(peer: AccountId) -> impl IntoView {
    let ui = ui();
    let controls = use_context::<ModalControls>();
    let Some((contact, me)) = ui.contact(&peer).zip(ui.me.get_untracked()) else {
        return ().into_any();
    };
    let peer_root_pk = contact.root_pk;
    let initial_conv_gen = contact.conversation_gen;
    let live_contact = move || ui.contact(&peer);
    let is_request = move || live_contact().is_some_and(|c| c.request);
    let owner_id = controls.map(ModalControls::alloc_owner_id).unwrap_or(0);
    let adopted = controls.and_then(|c| c.adopt_contact_draft(owner_id, peer, initial_conv_gen));
    let draft_rev = StoredValue::new(adopted.as_ref().map(|d| d.rev));
    let name = RwSignal::new(adopted.map(|d| d.value).unwrap_or_else(|| {
        if contact.request {
            sanitize_shared_name(&contact.hello_name)
        } else {
            contact.name.clone()
        }
    }));
    let confirm_delete = ConfirmGuard::new();
    let delete_trigger_ref = NodeRef::<html::Button>::new();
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
        let submitted_name = next_name.clone();
        let submitted_rev = draft_rev.get_value();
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
            if let Some(c) = controls
                && let Some(rev) = submitted_rev
            {
                c.clear_contact_draft_if(Some(owner_id), peer, initial_conv_gen, Some(rev));
            }
            let dialog_matches = engine
                .ui()
                .dialog
                .with_untracked(|dialog| *dialog == Some(Dialog::Contact(peer)));
            let current_rev = draft_rev.try_get_value().flatten();
            let current_name = name.try_get_untracked().unwrap_or_default();
            if should_auto_close_after_name_save(
                busy.is_disposed(),
                dialog_matches,
                submitted_rev,
                current_rev,
                &submitted_name,
                &current_name,
            ) {
                engine.ui().dialog.set(None);
            }
            Ok(())
        });
    };
    let arm_delete = move |_| {
        if busy.get_untracked() {
            return;
        }
        let _ = confirm_delete.arm();
    };
    let execute_delete = Callback::new(move |()| {
        let engine = engine();
        act_while(busy, async move {
            engine.delete_for_gen(peer, initial_conv_gen).await?;
            history::forget_peer(peer);
            if let Some(c) = controls {
                c.clear_contact_draft_if(None, peer, initial_conv_gen, None);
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
    });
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
    let dismiss = move |_| {
        if busy.get_untracked() {
            return;
        }
        if let Some(c) = controls {
            c.clear_contact_draft_if(Some(owner_id), peer, initial_conv_gen, None);
        }
        close_dialog();
    };
    view! {
        <form class="modal-shell" on:submit=submit>
            <div class="modal-header">
                <h2 id=MODAL_HEADING_ID tabindex="-1">
                    {move || if is_request() { "Chat request" } else { "Chat" }}
                </h2>
                <button
                    type="button"
                    class="btn icon quiet modal-close"
                    aria-label="Close"
                    title="Close"
                    disabled=move || busy.get()
                    on:click=dismiss
                >
                    {icon(Icon::Close)}
                </button>
            </div>
            <div class="modal-body">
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
                <label for="contact-name">"Their name, for you"</label>
                <input
                    id="contact-name"
                    autocomplete="off"
                    maxlength=NAME_MAX
                    bind:value=name
                    on:input=move |ev| {
                        if let Some(c) = controls {
                            let rev = c.set_contact_draft(
                                owner_id,
                                peer,
                                initial_conv_gen,
                                event_target_value(&ev),
                            );
                            draft_rev.set_value(Some(rev));
                        }
                    }
                />
            </div>
            <div class="modal-footer">
                <DestructiveConfirm
                    guard=confirm_delete
                    desc_id="contact-delete-confirm-desc"
                    description=Signal::derive(move || {
                        if is_request() {
                            "Deleting permanently removes this chat request and its received messages \
                             from this browser."
                                .to_string()
                        } else {
                            "Deleting permanently removes this chat, its session keys, and its local \
                             message history from this browser."
                                .to_string()
                        }
                    })
                    cancel_label="Keep chat"
                    confirm_label=Signal::stored("Delete it and its history?")
                    disabled=busy.into()
                    on_confirm=execute_delete
                    return_focus_to=delete_trigger_ref
                />
                <div class="actions">
                    <Show when=move || !confirm_delete.is_armed()>
                        <button
                            type="button"
                            class="btn danger"
                            node_ref=delete_trigger_ref
                            disabled=move || busy.get()
                            on:keydown=ignore_repeated_activation
                            on:click=arm_delete
                        >
                            {move || if is_request() { "Delete request" } else { "Delete chat" }}
                        </button>
                    </Show>
                    <button
                        type="button"
                        class="btn"
                        disabled=move || busy.get()
                        on:click=dismiss
                    >
                        "Cancel"
                    </button>
                    <button class="btn primary" type="submit" disabled=move || busy.get()>
                        {move || if is_request() { "Accept" } else { "Save" }}
                    </button>
                </div>
            </div>
        </form>
    }
    .into_any()
}

#[component]
fn ShareContact(subject: AccountId) -> impl IntoView {
    let ui = ui();
    let picked = RwSignal::new(None::<AccountId>);
    let focused_peer = RwSignal::new(None::<AccountId>);
    let query = RwSignal::new(String::new());
    let listbox_ref = NodeRef::<html::Div>::new();
    let initial_name = ui
        .contact(&subject)
        .map(|contact| default_shared_contact_name(&contact))
        .unwrap_or_default();
    let shared_name = RwSignal::new(initial_name);

    let candidates = Memo::new(move |_| {
        ui.contacts
            .with(|contacts| writable_share_recipients(contacts, subject))
    });
    let filtered_peers = Memo::new(move |_| {
        let needle = query.get().trim().to_lowercase();
        candidates.with(|list| {
            list.iter()
                .filter(|recipient| {
                    needle.is_empty()
                        || recipient.label_lower.contains(&needle)
                        || recipient.short_lower.contains(&needle)
                })
                .map(|recipient| recipient.peer)
                .collect::<Vec<_>>()
        })
    });
    let selected_recipient = Memo::new(move |_| {
        picked
            .get()
            .filter(|peer| filtered_peers.with(|list| list.contains(peer)))
    });
    // Single roving-tabindex focus target inside the listbox (`P2 #10`).
    let active_option = Memo::new(move |_| {
        let current_focus = focused_peer.get();
        let current_selected = selected_recipient.get();
        filtered_peers.with(|list| {
            current_focus
                .filter(|p| list.contains(p))
                .or_else(|| current_selected.filter(|p| list.contains(p)))
                .or_else(|| list.first().copied())
        })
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
        let subject_label = subject_contact.label();
        let recipient_label = recipient_contact.label();
        if send_tracked_contact(
            recipient_peer,
            recipient_contact.conversation_gen,
            content::Contact {
                key: subject_contact.root_pk.as_bytes().to_vec(),
                name,
                pq_pinned: true,
            },
            subject_label.clone(),
            recipient_label.clone(),
        ) {
            close_dialog();
            ui.notify(format!(
                "Queued {subject_label} for sharing with {recipient_label}.",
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

    let on_listbox_keydown = move |event: ev::KeyboardEvent| {
        if event.is_composing() {
            return;
        }
        let key = event.key();
        if !matches!(
            key.as_str(),
            "ArrowDown" | "ArrowUp" | "Home" | "End" | " " | "Enter"
        ) {
            return;
        }
        let next_peer = filtered_peers.with_untracked(|list| {
            if list.is_empty() {
                return None;
            }
            let current_idx = active_option
                .get_untracked()
                .and_then(|peer| list.iter().position(|p| *p == peer));
            next_listbox_index(list.len(), current_idx, &key).map(|idx| list[idx])
        });
        if let Some(next_peer) = next_peer {
            event.prevent_default();
            focused_peer.set(Some(next_peer));
            if let Some(container) = listbox_ref.try_get_untracked().flatten() {
                let selector = format!("[data-peer-hex=\"{}\"]", hex(next_peer.as_bytes()));
                if let Ok(Some(el)) = container.query_selector(&selector)
                    && let Ok(html_el) = el.dyn_into::<web_sys::HtmlElement>()
                {
                    let _ = html_el.focus();
                }
            }
            return;
        }
        if matches!(key.as_str(), " " | "Enter")
            && let Some(peer) = active_option.get_untracked()
        {
            event.prevent_default();
            picked.set(Some(peer));
        }
    };

    view! {
        <form class="modal-shell" on:submit=submit>
            <div class="modal-header">
                <h2 id=MODAL_HEADING_ID tabindex="-1">"Share this contact"</h2>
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
            <div class="modal-body">
                <p>{intro}</p>
                {move || {
                    ui.contact(&subject).map(|contact| {
                        let letters = avatar_letters(&contact.name, &contact.peer);
                        view! {
                            <div class="share-preview">
                                <span class="avatar" aria-hidden="true">{letters}</span>
                                <div class="share-option-text">
                                    <strong dir="auto">{contact.label()}</strong>
                                    <span>{short(&contact.peer)}</span>
                                </div>
                            </div>
                        }
                    })
                }}
                <label id="share-list-label">"Send to"</label>
                <Show when=move || {
                    candidates.with(|list| list.len() > 5) || !query.with(String::is_empty)
                }>
                    <label for="share-filter" class="sr-only">"Filter chats"</label>
                    <input
                        id="share-filter"
                        type="search"
                        placeholder="Filter chats…"
                        autocomplete="off"
                        bind:value=query
                        on:keydown=move |ev: ev::KeyboardEvent| {
                            if ev.key() == "Enter" && !ev.is_composing() {
                                ev.prevent_default();
                            }
                        }
                    />
                </Show>
                <Show
                    when=move || !filtered_peers.with(Vec::is_empty)
                    fallback=move || {
                        view! {
                            <p class="share-empty" role="status">
                                {move || {
                                    if !candidates.with(Vec::is_empty) {
                                        "No matching chats."
                                    } else {
                                        "No eligible chats to share with yet."
                                    }
                                }}
                            </p>
                        }
                    }
                >
                    <div
                        class="share-list"
                        role="listbox"
                        aria-labelledby="share-list-label"
                        node_ref=listbox_ref
                        on:keydown=on_listbox_keydown
                    >
                        <For
                            each=move || filtered_peers.get()
                            key=|peer| *peer
                            children=move |peer| {
                                let live = Memo::new(move |_| ui.contact(&peer));
                                let peer_hex = hex(peer.as_bytes());
                                let is_selected = move || selected_recipient.get() == Some(peer);
                                let is_tabbable = move || active_option.get() == Some(peer);
                                view! {
                                    <button
                                        type="button"
                                        class="share-option"
                                        class:selected=is_selected
                                        role="option"
                                        data-peer-hex=peer_hex
                                        tabindex=move || if is_tabbable() { "0" } else { "-1" }
                                        aria-selected=move || if is_selected() { "true" } else { "false" }
                                        on:focus=move |_| focused_peer.set(Some(peer))
                                        on:click=move |_| {
                                            focused_peer.set(Some(peer));
                                            picked.set(Some(peer));
                                        }
                                    >
                                        <span class="avatar" aria-hidden="true">
                                            {move || {
                                                live.with(|c| {
                                                    c.as_ref()
                                                        .map(|c| avatar_letters(&c.name, &c.peer))
                                                        .unwrap_or_else(|| hex(&peer.as_bytes()[..1]))
                                                })
                                            }}
                                        </span>
                                        <span class="share-option-text">
                                            <strong dir="auto">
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
                                        <span class="share-option-check" aria-hidden="true">
                                            {icon(Icon::Tick)}
                                        </span>
                                    </button>
                                }
                            }
                        />
                    </div>
                </Show>
                <label for="share-name">"Name to share (optional)"</label>
                <input
                    id="share-name"
                    autocomplete="off"
                    maxlength=NAME_MAX
                    placeholder="Leave blank to share key only"
                    bind:value=shared_name
                />
            </div>
            <div class="modal-footer">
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
    let copied_image_timer_gen = StoredValue::new(0u64);
    let copy_image_req_gen = StoredValue::new(0u64);
    let download_anchor = NodeRef::<html::A>::new();

    Effect::new(move || {
        let _ = link.get();
        let _ = copy_image_req_gen.try_update_value(|g| *g = g.wrapping_add(1));
        let _ = copied_image_timer_gen.try_update_value(|g| *g = g.wrapping_add(1).max(1));
        let _ = copied_image_gen.try_set(0);
    });

    let on_copy_image = move |_| {
        let captured_link = link.get_untracked();
        if captured_link.is_empty() {
            return;
        }
        let Some(png) = qr.with_untracked(|code| match code {
            Some(Ok(code)) => Some(code.to_export_png()),
            _ => None,
        }) else {
            return;
        };
        let mut req_gen = 0u64;
        let _ = copy_image_req_gen.try_update_value(|g| {
            *g = g.wrapping_add(1).max(1);
            req_gen = *g;
        });
        let promise = start_copy_png(&png);
        spawn_local(async move {
            let ok = match promise {
                Some(promise) => JsFuture::from(promise).await.is_ok(),
                None => false,
            };
            let current_gen = copy_image_req_gen.try_get_value().unwrap_or(0);
            let current_link = link.try_get_untracked().unwrap_or_default();
            if !should_apply_qr_copy_completion(
                copied_image_gen.is_disposed(),
                req_gen,
                current_gen,
                &captured_link,
                &current_link,
            ) {
                return;
            }
            if !ok {
                ui.notify(
                    "The browser would not copy the QR code image; download the PNG instead.",
                );
                return;
            }
            flash_copied_with_timer_gen(copied_image_gen, copied_image_timer_gen).await;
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
        <div class="qr-dialog modal-shell">
            <div class="modal-header">
                <h2 id=MODAL_HEADING_ID tabindex="-1">"Invitation QR code"</h2>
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
            <div class="modal-body">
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
            </div>
            <div class="modal-footer">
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
                        "Done"
                    </button>
                </div>
            </div>
        </div>
    }
}

#[component]
fn ActivityDialog() -> impl IntoView {
    view! {
        <div class="modal-shell">
            <div class="modal-header">
                <h2 id=MODAL_HEADING_ID tabindex="-1">"Activity"</h2>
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
            <div class="modal-body">
                <p>"Recent vault, sync, and encryption events in this browser session."</p>
                <ActivityList />
            </div>
            <div class="modal-footer">
                <div class="actions">
                    <button type="button" class="btn primary" on:click=move |_| close_dialog()>
                        "Done"
                    </button>
                </div>
            </div>
        </div>
    }
}
