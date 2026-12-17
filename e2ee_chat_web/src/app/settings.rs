use leptos::{ev, prelude::*, task::spawn_local};

use crate::{
    engine::{origin, same_server},
    icon::{Icon, icon},
    state::{Dialog, SignIn, Ui},
    theme::{DarkTheme, LightTheme, ResolvedTheme, ThemeMode, ThemePreference},
    util::{day, full_date},
};

use super::{
    common::{ConfirmGuard, act_while, close_dialog},
    engine, ui,
};

#[derive(Clone, Copy)]
enum SingleCardTheme {
    Light(LightTheme),
    Dark(DarkTheme),
}

impl SingleCardTheme {
    const fn resolved(self) -> ResolvedTheme {
        match self {
            Self::Light(light) => light.into_resolved(),
            Self::Dark(dark) => dark.into_resolved(),
        }
    }

    const fn card_id(self) -> &'static str {
        self.resolved().as_slug()
    }
}

fn theme_mini_preview() -> impl IntoView {
    view! {
        <span class="tp-topbar">
            <span class="tp-brand"></span>
            <span class="tp-dot"></span>
        </span>
        <span class="tp-body">
            <span class="tp-sidebar">
                <span class="tp-row tp-row-active"></span>
                <span class="tp-row"></span>
                <span class="tp-row"></span>
            </span>
            <span class="tp-chat">
                <span class="tp-bubble tp-in"></span>
                <span class="tp-bubble tp-out"></span>
                <span class="tp-bubble tp-in tp-short"></span>
            </span>
        </span>
    }
}

/// Suppress post-lock / post-teardown `"locked"` errors when an in-flight theme save aborts
/// cleanly during vault lock or `pagehide` teardown.
pub(super) fn should_notify_theme_save_error(
    err: &str,
    shutting_down: bool,
    lock_released: bool,
) -> bool {
    err != "locked" && !shutting_down && !lock_released
}

fn apply_theme_change(ui: Ui, next: ThemePreference) {
    if ui.theme.get_untracked() == next {
        return;
    }
    let engine = engine();
    let persist = engine.set_theme_preference(next);
    spawn_local(async move {
        if let Err(err) = persist.await
            && should_notify_theme_save_error(
                &err,
                engine.is_shutting_down(),
                crate::glue::lock_released(),
            )
        {
            engine.ui().notify(format!("Could not save theme: {err}"));
        }
    });
}

#[component]
fn SingleThemeCard(
    theme: SingleCardTheme,
    name: &'static str,
    desc: &'static str,
) -> impl IntoView {
    let ui = ui();
    let card_id = theme.card_id();
    let resolved = theme.resolved();
    let card_testid = format!("theme-card-{card_id}");
    let select_testid = format!("theme-select-{card_id}");

    let selected_light = move || {
        let pref = ui.theme.get();
        matches!(theme, SingleCardTheme::Light(light) if pref.mode == ThemeMode::Auto && pref.auto_light == light)
    };
    let selected_dark = move || {
        let pref = ui.theme.get();
        matches!(theme, SingleCardTheme::Dark(dark) if pref.mode == ThemeMode::Auto && pref.auto_dark == dark)
    };
    let selected_fixed = move || {
        let pref = ui.theme.get();
        pref.mode == ThemeMode::Fixed && pref.fixed == resolved
    };
    let selected = move || selected_light() || selected_dark() || selected_fixed();

    let on_select = move |_| {
        let current = ui.theme.get_untracked();
        let next = match theme {
            SingleCardTheme::Light(light) => current.select_light_card(light),
            SingleCardTheme::Dark(dark) => current.select_dark_card(dark),
        };
        apply_theme_change(ui, next);
    };

    view! {
        <div
            class="theme-card"
            class:selected=selected
            class:selected-light=selected_light
            class:selected-dark=selected_dark
            data-theme-card=card_id
            data-testid=card_testid
        >
            <button
                type="button"
                class="theme-card-trigger"
                data-testid=select_testid
                aria-pressed=move || if selected() { "true" } else { "false" }
                on:click=on_select
            >
                <span class="theme-preview" data-preview=card_id aria-hidden="true">
                    {theme_mini_preview()}
                </span>
                <span class="theme-card-meta">
                    <span class="theme-card-title-row">
                        <strong class="theme-card-name">{name}</strong>
                        <span class="theme-card-badges">
                            <Show when=selected_light>
                                <span class="theme-slot-badge light">"Light"</span>
                            </Show>
                            <Show when=selected_dark>
                                <span class="theme-slot-badge dark">"Dark"</span>
                            </Show>
                            <Show when=selected_fixed>
                                <span class="theme-slot-badge active">"Active"</span>
                            </Show>
                        </span>
                    </span>
                    <small class="theme-card-desc">{desc}</small>
                </span>
            </button>
        </div>
    }
}

#[component]
fn AppearanceSection() -> impl IntoView {
    let ui = ui();
    let picker_open = RwSignal::new(false);

    let is_auto = move || ui.theme.get().mode == ThemeMode::Auto;
    let is_fixed = move || ui.theme.get().mode == ThemeMode::Fixed;

    let lg_selected_light = move || {
        let pref = ui.theme.get();
        pref.mode == ThemeMode::Auto && pref.auto_light == LightTheme::LiquidGlassLight
    };
    let lg_selected_dark = move || {
        let pref = ui.theme.get();
        pref.mode == ThemeMode::Auto && pref.auto_dark == DarkTheme::LiquidGlassDark
    };
    let lg_selected_fixed = move || {
        let pref = ui.theme.get();
        pref.mode == ThemeMode::Fixed && pref.fixed.is_liquid_glass()
    };
    let lg_selected = move || lg_selected_light() || lg_selected_dark() || lg_selected_fixed();

    let lg_chip_light_active = move || {
        let pref = ui.theme.get();
        match pref.mode {
            ThemeMode::Auto => pref.auto_light == LightTheme::LiquidGlassLight,
            ThemeMode::Fixed => pref.fixed == ResolvedTheme::LiquidGlassLight,
        }
    };
    let lg_chip_dark_active = move || {
        let pref = ui.theme.get();
        match pref.mode {
            ThemeMode::Auto => pref.auto_dark == DarkTheme::LiquidGlassDark,
            ThemeMode::Fixed => pref.fixed == ResolvedTheme::LiquidGlassDark,
        }
    };

    view! {
        <section class="settings-section" data-testid="appearance-section">
            <div class="settings-section-head">
                <h3>"Appearance"</h3>
                <span class="sec-badge neutral" data-testid="theme-active-badge">
                    {move || ui.theme.get().active_badge_text(ui.os_dark.get())}
                </span>
            </div>
            <div class="settings-card">
                <button
                    type="button"
                    class="theme-disclosure-toggle"
                    class:open=move || picker_open.get()
                    data-testid="theme-picker-toggle"
                    aria-expanded=move || if picker_open.get() { "true" } else { "false" }
                    aria-controls="theme-picker-panel"
                    on:click=move |_| picker_open.update(|open| *open = !*open)
                >
                    <span
                        class="theme-swatch"
                        data-swatch=move || ui.theme.get().resolve(ui.os_dark.get()).as_slug()
                        aria-hidden="true"
                    ></span>
                    <span class="theme-disclosure-copy">
                        <strong>
                            {move || ui.theme.get().resolve(ui.os_dark.get()).label()}
                        </strong>
                        <small>
                            {move || ui.theme.get().mode_hint_text(ui.os_dark.get())}
                        </small>
                    </span>
                    <span class="theme-disclosure-action">
                        {move || if picker_open.get() { "Hide themes" } else { "Choose theme" }}
                    </span>
                </button>
                <div
                    id="theme-picker-panel"
                    class="theme-picker-panel"
                    data-testid="theme-picker-panel"
                    hidden=move || !picker_open.get()
                >
                    <Show when=move || picker_open.get()>
                        <div class="theme-mode-bar">
                            <div class="theme-mode-toggle" role="group" aria-label="Theme mode">
                                <button
                                    type="button"
                                    class="theme-mode-btn"
                                    class:active=is_auto
                                    data-testid="theme-mode-auto"
                                    aria-pressed=move || if is_auto() { "true" } else { "false" }
                                    on:click=move |_| {
                                        let next = ui.theme.get_untracked().with_auto_mode();
                                        apply_theme_change(ui, next);
                                    }
                                >
                                    "System Auto"
                                </button>
                                <button
                                    type="button"
                                    class="theme-mode-btn"
                                    class:active=is_fixed
                                    data-testid="theme-mode-fixed"
                                    aria-pressed=move || if is_fixed() { "true" } else { "false" }
                                    on:click=move |_| {
                                        let next = ui
                                            .theme
                                            .get_untracked()
                                            .with_fixed_mode(ui.os_dark.get_untracked());
                                        apply_theme_change(ui, next);
                                    }
                                >
                                    "Fixed"
                                </button>
                            </div>
                            <p class="theme-mode-hint" data-testid="theme-mode-hint">
                                {move || ui.theme.get().mode_hint_text(ui.os_dark.get())}
                            </p>
                        </div>
                        <div class="theme-grid" data-testid="theme-grid">
                            <div
                                class="theme-card"
                                class:selected=lg_selected
                                class:selected-light=lg_selected_light
                                class:selected-dark=lg_selected_dark
                                data-theme-card="liquid-glass"
                                data-testid="theme-card-liquid-glass"
                            >
                                <button
                                    type="button"
                                    class="theme-card-trigger"
                                    data-testid="theme-select-liquid-glass"
                                    aria-pressed=move || {
                                        if lg_selected() { "true" } else { "false" }
                                    }
                                    on:click=move |_| {
                                        let next = ui
                                            .theme
                                            .get_untracked()
                                            .select_liquid_glass_card(ui.os_dark.get_untracked());
                                        apply_theme_change(ui, next);
                                    }
                                >
                                    <span
                                        class="theme-preview"
                                        data-preview="liquid-glass"
                                        aria-hidden="true"
                                    >
                                        <span class="tp-split">
                                            <span class="tp-half tp-half-light">
                                                {theme_mini_preview()}
                                            </span>
                                            <span class="tp-half tp-half-dark">
                                                {theme_mini_preview()}
                                            </span>
                                        </span>
                                    </span>
                                    <span class="theme-card-meta">
                                        <span class="theme-card-title-row">
                                            <strong class="theme-card-name">"Liquid Glass"</strong>
                                            <span class="theme-card-badges">
                                                <Show when=lg_selected_light>
                                                    <span class="theme-slot-badge light">"Light"</span>
                                                </Show>
                                                <Show when=lg_selected_dark>
                                                    <span class="theme-slot-badge dark">"Dark"</span>
                                                </Show>
                                                <Show when=lg_selected_fixed>
                                                    <span class="theme-slot-badge active">"Active"</span>
                                                </Show>
                                            </span>
                                        </span>
                                        <small class="theme-card-desc">
                                            "Frosted glass · Light & Dark"
                                        </small>
                                    </span>
                                </button>
                                <div
                                    class="theme-variant-chips"
                                    role="group"
                                    aria-label="Liquid Glass appearance"
                                >
                                    <button
                                        type="button"
                                        class="theme-chip"
                                        class:active=lg_chip_light_active
                                        data-testid="theme-lg-light"
                                        aria-pressed=move || {
                                            if lg_chip_light_active() { "true" } else { "false" }
                                        }
                                        on:click=move |_| {
                                            let next = ui
                                                .theme
                                                .get_untracked()
                                                .select_liquid_glass_light();
                                            apply_theme_change(ui, next);
                                        }
                                    >
                                        "Light"
                                    </button>
                                    <button
                                        type="button"
                                        class="theme-chip"
                                        class:active=lg_chip_dark_active
                                        data-testid="theme-lg-dark"
                                        aria-pressed=move || {
                                            if lg_chip_dark_active() { "true" } else { "false" }
                                        }
                                        on:click=move |_| {
                                            let next = ui
                                                .theme
                                                .get_untracked()
                                                .select_liquid_glass_dark();
                                            apply_theme_change(ui, next);
                                        }
                                    >
                                        "Dark"
                                    </button>
                                </div>
                            </div>
                            <SingleThemeCard
                                theme=SingleCardTheme::Light(LightTheme::AtomOneLight)
                                name="Atom One Light"
                                desc="Crisp daytime studio"
                            />
                            <SingleThemeCard
                                theme=SingleCardTheme::Dark(DarkTheme::AtomOneDark)
                                name="Atom One Dark"
                                desc="Classic slate dark"
                            />
                            <SingleThemeCard
                                theme=SingleCardTheme::Light(LightTheme::SakuraAquaNeko)
                                name="Sakura Aqua Neko"
                                desc="Pastel blossom & paw prints"
                            />
                            <SingleThemeCard
                                theme=SingleCardTheme::Dark(DarkTheme::TerminalForest)
                                name="Terminal Forest"
                                desc="Classic dark-green terminal"
                            />
                            <SingleThemeCard
                                theme=SingleCardTheme::Dark(DarkTheme::PureOledBlack)
                                name="Pure OLED Black"
                                desc="True black · high contrast"
                            />
                        </div>
                    </Show>
                </div>
            </div>
        </section>
    }
}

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
        if !actions_disabled.get_untracked() {
            close_dialog();
        }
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
            <div class="settings-header">
                <h2>"Settings"</h2>
                <button
                    type="button"
                    class="btn icon quiet settings-close"
                    data-testid="settings-close"
                    aria-label="Close"
                    title="Close"
                    disabled=move || actions_disabled.get()
                    on:click=move |_| close_dialog()
                >
                    {icon(Icon::Close)}
                </button>
            </div>
            <div class="settings-body">
                <AppearanceSection />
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
            </div>
        </form>
    }
    .into_any()
}
