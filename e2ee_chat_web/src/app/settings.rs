use leptos::{ev, prelude::*, task::spawn_local};

use crate::{
    engine::{origin, same_server},
    state::{Dialog, SignIn},
    util::{day, full_date},
};

use super::{
    common::{ConfirmGuard, act_while, close_dialog},
    engine, ui,
};

#[component]
pub(super) fn Settings() -> impl IntoView {
    let ui = ui();
    let Some(me) = ui.me.get_untracked() else {
        return ().into_any();
    };
    let server_url = me.server.clone();
    let can_sign_in_here = same_server(&server_url, &origin());

    let busy = RwSignal::new(false);
    let relay_busy = RwSignal::new(false);
    let installing = RwSignal::new(false);
    let rotating = RwSignal::new(false);
    let rotation_status = RwSignal::new(String::new());
    let rotation_error = RwSignal::new(String::new());
    let confirm_revoke = ConfirmGuard::new();

    let is_rotating = Memo::new(move |_| {
        rotating.get() || ui.me.with(|m| m.as_ref().is_some_and(|m| m.cert_rotating))
    });
    let actions_disabled = Signal::derive(move || {
        busy.get() || relay_busy.get() || installing.get() || is_rotating.get()
    });

    let toggle_relay_only = move |event: ev::Event| {
        let input: web_sys::HtmlInputElement = event_target(&event);
        if actions_disabled.get_untracked() {
            input.set_checked(ui.relay_only.get_untracked());
            return;
        }
        let next = input.checked();
        let engine = engine();
        act_while(relay_busy, async move {
            match engine.set_relay_only(next).await {
                Ok(()) => {
                    engine.ui().notify(if next {
                        "Relay-only calls enabled: media will route strictly through TURN."
                    } else {
                        "Relay-only calls disabled: direct peer-to-peer connections are allowed."
                    });
                    Ok(())
                }
                Err(err) => {
                    input.set_checked(engine.ui().relay_only.get_untracked());
                    Err(err)
                }
            }
        });
    };

    let install_app = move |_| {
        if actions_disabled.get_untracked() || !ui.install_available.get_untracked() {
            return;
        }
        installing.set(true);
        let engine = engine();
        spawn_local(async move {
            let outcome = crate::glue::prompt_install().await;
            let _ = installing.try_set(false);
            if outcome == Some(true) {
                engine.ui().notify("Installed ratchetx2 chat.");
            }
        });
    };

    // Whether this browser is signed in to the server (only possible on the server's own origin).
    let signed_in = RwSignal::new(None::<Result<Option<SignIn>, String>>);
    if can_sign_in_here {
        spawn_local(async move {
            signed_in.try_set(Some(engine().signed_in().await));
        });
    }
    let sign_out = move |_| {
        let engine = engine();
        act_while(busy, async move {
            engine.sign_out().await?;
            signed_in.try_set(Some(Ok(None)));
            engine
                .ui()
                .notify("Signed out: messages and files wait for the next sign-in.");
            Ok(())
        });
    };

    let rotate_graceful = move |_| {
        if actions_disabled.get_untracked() {
            return;
        }
        confirm_revoke.disarm();
        rotation_error.set(String::new());
        rotation_status.set("Signing new operational key off-thread (SLH-DSA-SHA2-256f)…".into());
        rotating.set(true);
        let engine = engine();
        spawn_local(async move {
            let res = engine.rotate_operational_key(false, true).await;
            let _ = rotating.try_set(false);
            let _ = rotation_status.try_set(String::new());
            match res {
                Ok(()) => {
                    engine
                        .ui()
                        .notify("Rotated operational signing key and published updated manifest.");
                }
                Err(e) => {
                    let _ = rotation_error.try_set(e);
                }
            }
        });
    };

    let revoke_compromised = move |_| {
        if actions_disabled.get_untracked() {
            return;
        }
        if !confirm_revoke.confirm_or_arm() {
            return;
        }
        rotation_error.set(String::new());
        rotation_status.set(
            "Revoking previous operational key and signing replacement (SLH-DSA-SHA2-256f)…".into(),
        );
        rotating.set(true);
        let engine = engine();
        spawn_local(async move {
            let res = engine.rotate_operational_key(true, true).await;
            let _ = rotating.try_set(false);
            let _ = rotation_status.try_set(String::new());
            match res {
                Ok(()) => {
                    engine.ui().notify(
                        "Revoked compromised operational key and published new signing certificate.",
                    );
                }
                Err(e) => {
                    let _ = rotation_error.try_set(e);
                }
            }
        });
    };

    let submit = move |event: ev::SubmitEvent| {
        event.prevent_default();
        close_dialog();
    };

    let server_row = move || {
        if !can_sign_in_here {
            return view! {
                <div class="settings-server-row">
                    <div class="settings-copy">
                        <strong>"Different server origin"</strong>
                        <small>
                            {format!(
                                "Your vault uses {server_url}. Open that server's own page to sign in or out."
                            )}
                        </small>
                    </div>
                </div>
            }
            .into_any();
        }
        match signed_in.get() {
            None => view! {
                <div class="settings-server-row">
                    <div class="settings-copy">
                        <span class="settings-muted">"Checking sign-in status…"</span>
                    </div>
                </div>
            }
            .into_any(),
            Some(Ok(Some(signed_in))) => view! {
                <div class="settings-server-row">
                    <div class="settings-copy">
                        <strong>{format!("Signed in until {}", day(signed_in.expires))}</strong>
                        <small>{server_url.clone()}</small>
                    </div>
                    <button
                        type="button"
                        class="btn small"
                        disabled=move || actions_disabled.get()
                        on:click=sign_out
                    >
                        "Sign out"
                    </button>
                </div>
            }
            .into_any(),
            Some(Ok(None)) => view! {
                <div class="settings-server-row">
                    <div class="settings-copy">
                        <strong>"Not signed in"</strong>
                        <small>"Sign in to send messages and files through this server."</small>
                    </div>
                    <button
                        type="button"
                        class="btn primary small"
                        disabled=move || actions_disabled.get()
                        on:click=move |_| ui.dialog.set(Some(Dialog::SignIn))
                    >
                        "Sign in"
                    </button>
                </div>
            }
            .into_any(),
            Some(Err(e)) => view! {
                <div class="settings-server-row">
                    <div class="settings-copy">
                        <span class="settings-error">{format!("Cannot reach server: {e}")}</span>
                    </div>
                </div>
            }
            .into_any(),
        }
    };

    view! {
        <form class="settings-form" on:submit=submit>
            <h2>"Settings"</h2>
            <section class="settings-section">
                <div class="settings-section-head">
                    <h3>"Encryption"</h3>
                    <span
                        class="sec-badge pq"
                        title="NIST Category-5 pure post-quantum cryptography (SLH-DSA-SHA2-256f, ML-DSA-87, ML-KEM-1024)"
                    >
                        "Pure PQC · Cat-5"
                    </span>
                </div>
                <div class="settings-card">
                    <div class="settings-status-row">
                        <div class="settings-copy">
                            <strong>"NIST Category-5 pure post-quantum encryption"</strong>
                            <small>
                                "Root identity: SLH-DSA-SHA2-256f · Operational signing: ML-DSA-87 · \
                                 Key agreement & continuous ratchet: ML-KEM-1024 (zero elliptic-curve fallback)."
                            </small>
                        </div>
                    </div>
                </div>
            </section>
            <section class="settings-section">
                <div class="settings-section-head">
                    <h3>"Operational Signing Key"</h3>
                    <span class="sec-badge neutral">
                        {move || {
                            ui.me.with(|m| {
                                m.as_ref()
                                    .map(|m| format!("Cert #{}", m.cert_seq))
                                    .unwrap_or_default()
                            })
                        }}
                    </span>
                </div>
                <div class="settings-card">
                    <div class="settings-status-row">
                        <div class="settings-copy">
                            <strong>
                                {move || {
                                    ui.me.with(|m| match m.as_ref() {
                                        Some(m) => format!(
                                            "Active certificate #{} (ML-DSA-87)",
                                            m.cert_seq
                                        ),
                                        None => String::new(),
                                    })
                                }}
                            </strong>
                            <small>
                                {move || {
                                    ui.me.with(|m| match m.as_ref() {
                                        Some(m) if m.cert_expires_at > 0 => format!(
                                            "Expires {}. Renews automatically in the background after 50 days.",
                                            full_date(m.cert_expires_at)
                                        ),
                                        _ => "Certificate expiry unavailable.".to_string(),
                                    })
                                }}
                            </small>
                        </div>
                    </div>
                    <div class="settings-block">
                        <Show when=move || is_rotating.get()>
                            <p class="error working" role="status" aria-live="polite" aria-busy="true">
                                <span class="kdf-spinner" aria-hidden="true"></span>
                                <span>
                                    {move || {
                                        let msg = rotation_status.get();
                                        if msg.is_empty() {
                                            "Rotating operational signing key off-thread…".to_string()
                                        } else {
                                            msg
                                        }
                                    }}
                                </span>
                            </p>
                        </Show>
                        <Show when=move || !rotation_error.with(String::is_empty)>
                            <p class="error" role="alert">
                                {move || rotation_error.get()}
                            </p>
                        </Show>
                        <Show when=move || confirm_revoke.is_armed()>
                            <div class="isolated-confirm" role="alert">
                                <p>
                                    "Compromise revocation immediately invalidates every earlier \
                                     operational certificate, rejecting even in-flight chat requests \
                                     signed by the previous key, and installs a fresh signed prekey \
                                     generation. Click again to confirm."
                                </p>
                            </div>
                        </Show>
                        <div class="banner-actions">
                            <button
                                type="button"
                                class="btn small"
                                disabled=move || actions_disabled.get()
                                on:click=rotate_graceful
                            >
                                "Rotate key"
                            </button>
                            <button
                                type="button"
                                class="btn danger small"
                                disabled=move || actions_disabled.get()
                                on:click=revoke_compromised
                            >
                                {move || {
                                    if confirm_revoke.is_armed() {
                                        "Confirm revoke compromised key"
                                    } else {
                                        "Revoke compromised key"
                                    }
                                }}
                            </button>
                        </div>
                    </div>
                </div>
            </section>
            <section class="settings-section">
                <div class="settings-section-head">
                    <h3>"Call privacy"</h3>
                </div>
                <div class="settings-card">
                    <label
                        class="switch-row"
                        class:disabled=move || actions_disabled.get()
                    >
                        <span class="switch-copy">
                            <strong>"Relay calls through TURN only (hide IP address)"</strong>
                            <small>
                                "Prevents peers from seeing your IP address during voice and video \
                                 calls. Requires a configured TURN server; calls fail closed if no \
                                 TURN relay is available."
                            </small>
                        </span>
                        <span class="switch">
                            <input
                                type="checkbox"
                                data-testid="relay-only-toggle"
                                aria-label="Relay calls through TURN only (hide IP address)"
                                prop:checked=move || ui.relay_only.get()
                                disabled=move || actions_disabled.get()
                                on:change=toggle_relay_only
                            />
                            <span class="switch-track" aria-hidden="true">
                                <span class="switch-thumb"></span>
                            </span>
                        </span>
                    </label>
                </div>
            </section>
            <section class="settings-section">
                <div class="settings-section-head">
                    <h3>"Server"</h3>
                </div>
                <div class="settings-card">{server_row}</div>
            </section>
            <Show when=move || ui.install_available.get()>
                <section class="settings-section">
                    <div class="settings-section-head">
                        <h3>"App"</h3>
                    </div>
                    <div class="settings-card">
                        <div class="settings-server-row">
                            <div class="settings-copy">
                                <strong>"Install ratchetx2 chat"</strong>
                                <small>
                                    "Open in its own window from your dock, taskbar, or home screen."
                                </small>
                            </div>
                            <button
                                type="button"
                                class="btn small"
                                disabled=move || actions_disabled.get()
                                on:click=install_app
                            >
                                "Install app"
                            </button>
                        </div>
                    </div>
                </section>
            </Show>
            <div class="actions">
                <button
                    type="button"
                    class="btn primary"
                    disabled=move || actions_disabled.get()
                    on:click=move |_| close_dialog()
                >
                    "Close"
                </button>
            </div>
        </form>
    }
    .into_any()
}
