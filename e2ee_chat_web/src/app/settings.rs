use leptos::{ev, html, prelude::*, task::spawn_local};

use crate::{
    engine::{origin, same_server},
    icon::{Icon, icon},
    state::{Dialog, Ui},
    theme::{DarkTheme, LightTheme, ResolvedTheme, ThemeMode, ThemePreference},
    util::{day, full_date},
};

use super::{
    common::{
        ConfirmGuard, DestructiveConfirm, MODAL_HEADING_ID, close_dialog,
        ignore_repeated_activation,
    },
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
    let lg_aria_pressed = move || {
        let pref = ui.theme.get();
        match pref.mode {
            ThemeMode::Auto => {
                let light = pref.auto_light == LightTheme::LiquidGlassLight;
                let dark = pref.auto_dark == DarkTheme::LiquidGlassDark;
                match (light, dark) {
                    (true, true) => "true",
                    (false, false) => "false",
                    _ => "mixed",
                }
            }
            ThemeMode::Fixed => {
                if pref.fixed.is_liquid_glass() {
                    "true"
                } else {
                    "false"
                }
            }
        }
    };
    let lg_trigger_title = move || {
        if is_auto() {
            "Assign Liquid Glass to both Light and Dark appearances"
        } else {
            "Use Liquid Glass theme"
        }
    };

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
                        <small aria-hidden=move || picker_open.get().then_some("true")>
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
                                    title=lg_trigger_title
                                    aria-pressed=lg_aria_pressed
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

    let confirm_revoke = ConfirmGuard::new();
    let revoke_trigger_ref = NodeRef::<html::Button>::new();

    let is_rotating = Memo::new(move |_| {
        ui.cert_rotating.get() || ui.settings_ops.with(|ops| ops.rotation_status.is_some())
    });
    let rotation_status = Signal::derive(move || {
        ui.settings_ops
            .with(|ops| ops.rotation_status.clone().unwrap_or_default())
    });
    let rotation_error = Signal::derive(move || {
        ui.settings_ops
            .with(|ops| ops.rotation_error.clone().unwrap_or_default())
    });
    let actions_disabled = Signal::derive(move || ui.settings_busy_tracked());
    let call_transport_disabled =
        Signal::derive(move || actions_disabled.get() || ui.relay_only.get());

    let toggle_relay_only = move |event: ev::Event| {
        let input: web_sys::HtmlInputElement = event_target(&event);
        if actions_disabled.get_untracked() {
            input.set_checked(ui.relay_only.get_untracked());
            return;
        }
        let next = input.checked();
        let engine = engine();
        let vgen = engine.current_vault_gen();
        ui.settings_ops.update(|ops| ops.relay_only_busy = true);
        spawn_local(async move {
            let result = engine.set_relay_only(next).await;
            if engine.current_vault_gen() != vgen {
                return;
            }
            let _ = engine
                .ui()
                .settings_ops
                .try_update(|ops| ops.relay_only_busy = false);
            match result {
                Ok(()) => {
                    engine.ui().notify(if next {
                        "Strict relay-only calls enabled: calls fail closed if TURN is unavailable."
                    } else if engine.ui().allow_direct_p2p.get_untracked() {
                        "Strict relay-only disabled: direct peer-to-peer connections are allowed."
                    } else {
                        "Strict relay-only disabled: calls still relay automatically when TURN is available."
                    });
                }
                Err(err) => {
                    input.set_checked(engine.ui().relay_only.get_untracked());
                    engine.ui().notify(err);
                }
            }
        });
    };

    let set_allow_direct_p2p = move |next: bool| {
        if actions_disabled.get_untracked()
            || ui.relay_only.get_untracked()
            || ui.allow_direct_p2p.get_untracked() == next
        {
            return;
        }
        let engine = engine();
        let vgen = engine.current_vault_gen();
        ui.settings_ops
            .update(|ops| ops.allow_direct_p2p_busy = true);
        spawn_local(async move {
            let result = engine.set_allow_direct_p2p(next).await;
            if engine.current_vault_gen() != vgen {
                return;
            }
            let _ = engine
                .ui()
                .settings_ops
                .try_update(|ops| ops.allow_direct_p2p_busy = false);
            match result {
                Ok(()) => {
                    engine.ui().notify(if next {
                        "Direct peer-to-peer enabled: calls may connect directly (reveals IP to peer)."
                    } else {
                        "Relay-by-default enabled: calls route through TURN whenever available."
                    });
                }
                Err(err) => {
                    engine.ui().notify(err);
                }
            }
        });
    };

    let install_app = move |_| {
        if actions_disabled.get_untracked() || !ui.install_available.get_untracked() {
            return;
        }
        let engine = engine();
        let vgen = engine.current_vault_gen();
        ui.settings_ops.update(|ops| ops.install_busy = true);
        spawn_local(async move {
            // Round 8f M12: RAII guard ensures `install_busy` is cleared on every completion,
            // cancellation, or future-drop path.
            let _busy_guard = scopeguard::guard((), |()| {
                if engine.current_vault_gen() == vgen {
                    let _ = engine
                        .ui()
                        .settings_ops
                        .try_update(|ops| ops.install_busy = false);
                }
            });
            let outcome = crate::glue::prompt_install().await;
            if engine.current_vault_gen() != vgen {
                return;
            }
            if outcome == Some(true) {
                engine.ui().notify("Installed ratchetx2 chat.");
            }
        });
    };

    // Whether this browser is signed in to the server (only possible on the server's own origin).
    // Cached in vault-scoped `ui.settings_ops` with a unique per-probe generation and explicit
    // `server_sign_in_checking` state so stale status never looks actionable while refreshing and
    // failed probes offer an inline Retry (`P2 #12`, `Round 8d M8`).
    let refresh_server_sign_in = move || {
        if !can_sign_in_here {
            return;
        }
        let Some(probe_gen) = ui.begin_server_sign_in_probe() else {
            return;
        };
        let engine = engine();
        let vgen = engine.current_vault_gen();
        spawn_local(async move {
            let checked = engine.signed_in().await;
            if engine.current_vault_gen() != vgen {
                return;
            }
            engine.ui().finish_server_sign_in_probe(probe_gen, checked);
        });
    };
    refresh_server_sign_in();
    let sign_out = move |_| {
        if actions_disabled.get_untracked() {
            return;
        }
        let engine = engine();
        let vgen = engine.current_vault_gen();
        ui.settings_ops.update(|ops| {
            ops.sign_out_busy = true;
            ops.server_sign_in_checking = false;
            ops.server_sign_in_gen = ops.server_sign_in_gen.wrapping_add(1).max(1);
        });
        spawn_local(async move {
            let result = engine.sign_out().await;
            if engine.current_vault_gen() != vgen {
                return;
            }
            let _ = engine
                .ui()
                .settings_ops
                .try_update(|ops| ops.sign_out_busy = false);
            match result {
                Ok(()) => {
                    engine
                        .ui()
                        .notify("Signed out: messages and files wait for the next sign-in.");
                }
                Err(err) => {
                    engine.ui().notify(err);
                }
            }
        });
    };

    let run_rotation =
        move |compromise_revoke: bool, status_msg: &'static str, ok_msg: &'static str| {
            if actions_disabled.get_untracked() {
                return;
            }
            let engine = engine();
            let vgen = engine.current_vault_gen();
            let mut op_id = 0u64;
            ui.settings_ops.update(|ops| {
                ops.rotation_op_id = ops.rotation_op_id.wrapping_add(1).max(1);
                op_id = ops.rotation_op_id;
                ops.rotation_error = None;
                ops.rotation_status = Some(status_msg.to_string());
            });
            spawn_local(async move {
                let res = engine.rotate_operational_key(compromise_revoke, true).await;
                if engine.current_vault_gen() != vgen {
                    return;
                }
                let _ = engine.ui().settings_ops.try_update(|ops| {
                    if ops.rotation_op_id == op_id {
                        ops.rotation_status = None;
                        if let Err(ref e) = res {
                            ops.rotation_error = Some(e.clone());
                        }
                    }
                });
                match res {
                    Ok(()) => {
                        engine.ui().notify(ok_msg);
                    }
                    Err(e) => {
                        // Surface the error outside the dialog too if Settings is no longer open
                        // (e.g. preempted by SignInDialog).
                        let settings_still_open = engine
                            .ui()
                            .dialog
                            .try_with_untracked(|d| matches!(d, Some(Dialog::Settings)))
                            == Some(true);
                        if !settings_still_open {
                            engine.ui().notify(e);
                        }
                    }
                }
            });
        };

    let rotate_graceful = move |_| {
        if actions_disabled.get_untracked() {
            return;
        }
        confirm_revoke.disarm();
        run_rotation(
            false,
            "Signing new operational key off-thread (SLH-DSA-SHA2-256f)…",
            "Rotated operational signing key and published updated manifest.",
        );
    };

    let arm_revoke = move |_| {
        if actions_disabled.get_untracked() {
            return;
        }
        let _ = confirm_revoke.arm();
    };

    let execute_revoke = Callback::new(move |()| {
        run_rotation(
            true,
            "Revoking previous operational key and signing replacement (SLH-DSA-SHA2-256f)…",
            "Revoked compromised operational key and published new signing certificate.",
        );
    });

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
        let (signing_out, checking, current_sign_in) = ui.settings_ops.with(|ops| {
            (
                ops.sign_out_busy,
                ops.server_sign_in_checking,
                ops.server_sign_in.clone(),
            )
        });
        if signing_out {
            return view! {
                <div class="settings-server-row" role="status" aria-live="polite">
                    <div class="settings-copy">
                        <span class="settings-muted">"Signing out…"</span>
                    </div>
                </div>
            }
            .into_any();
        }
        if checking {
            let label = if current_sign_in.is_some() {
                "Refreshing sign-in status…"
            } else {
                "Checking sign-in status…"
            };
            return view! {
                <div class="settings-server-row" role="status" aria-live="polite">
                    <div class="settings-copy">
                        <span class="settings-muted">{label}</span>
                    </div>
                </div>
            }
            .into_any();
        }
        match current_sign_in {
            None => view! {
                <div class="settings-server-row" role="status" aria-live="polite">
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
                    <div class="settings-copy" role="status" aria-live="polite">
                        <span class="settings-error">{format!("Cannot reach server: {e}")}</span>
                    </div>
                    <button
                        type="button"
                        class="btn small"
                        data-testid="settings-server-retry"
                        disabled=move || actions_disabled.get()
                        on:click=move |_| refresh_server_sign_in()
                    >
                        "Retry"
                    </button>
                </div>
            }
            .into_any(),
        }
    };

    view! {
        <form class="settings-form" on:submit=submit>
            <div class="settings-header">
                <h2 id=MODAL_HEADING_ID tabindex="-1">"Settings"</h2>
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
                                     Deniable KEM identity, key agreement & continuous ratchet: ML-KEM-1024 \
                                     (zero elliptic-curve fallback)."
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
                                                "Active certificate #{} (ML-DSA-87 + ML-KEM-1024)",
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
                            <p
                                class="progress-status"
                                class:error=move || is_rotating.get()
                                class:working=move || is_rotating.get()
                                role="status"
                                aria-live="polite"
                                aria-atomic="true"
                                hidden=move || !is_rotating.get()
                            >
                                <Show when=move || is_rotating.get()>
                                    <span class="kdf-spinner" aria-hidden="true"></span>
                                </Show>
                                <span>
                                    {move || {
                                        if !is_rotating.get() {
                                            return String::new();
                                        }
                                        let msg = rotation_status.get();
                                        if msg.is_empty() {
                                            "Rotating operational signing key off-thread…".to_string()
                                        } else {
                                            msg
                                        }
                                    }}
                                </span>
                            </p>
                            <p
                                class="progress-error"
                                class:error=move || {
                                    !is_rotating.get() && !rotation_error.with(String::is_empty)
                                }
                                role="alert"
                                aria-live="assertive"
                                aria-atomic="true"
                                hidden=move || {
                                    is_rotating.get() || rotation_error.with(String::is_empty)
                                }
                            >
                                {move || {
                                    if is_rotating.get() {
                                        String::new()
                                    } else {
                                        rotation_error.get()
                                    }
                                }}
                            </p>
                            <DestructiveConfirm
                                guard=confirm_revoke
                                desc_id="settings-revoke-confirm-desc"
                                description=Signal::stored(
                                    "Compromise revocation immediately invalidates every earlier \
                                     operational certificate, rejecting even in-flight chat requests \
                                     signed by the previous key, and installs a fresh signed prekey \
                                     generation."
                                        .to_string(),
                                )
                                confirm_label=Signal::stored("Confirm revoke compromised key")
                                disabled=actions_disabled
                                on_confirm=execute_revoke
                                return_focus_to=revoke_trigger_ref
                            />
                            <div class="banner-actions">
                                <button
                                    type="button"
                                    class="btn small"
                                    disabled=move || actions_disabled.get()
                                    on:click=rotate_graceful
                                >
                                    "Rotate key"
                                </button>
                                <Show when=move || !confirm_revoke.is_armed()>
                                    <button
                                        type="button"
                                        class="btn danger small"
                                        node_ref=revoke_trigger_ref
                                        disabled=move || actions_disabled.get()
                                        on:keydown=ignore_repeated_activation
                                        on:click=arm_revoke
                                    >
                                        "Revoke compromised key"
                                    </button>
                                </Show>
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
                                <strong>"Always relay calls (fail closed)"</strong>
                                <small>
                                    "Strictly requires a TURN relay and cancels calls if none is \
                                     available, guaranteeing your IP address is never exposed."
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
                        <div class="settings-block">
                            <div
                                class="theme-mode-toggle"
                                class:disabled=move || call_transport_disabled.get()
                                role="group"
                                aria-label="Default call transport"
                                aria-disabled=move || call_transport_disabled.get().to_string()
                            >
                                <button
                                    type="button"
                                    class="theme-mode-btn"
                                    class:active=move || {
                                        ui.relay_only.get() || !ui.allow_direct_p2p.get()
                                    }
                                    aria-pressed=move || {
                                        (ui.relay_only.get() || !ui.allow_direct_p2p.get())
                                            .to_string()
                                    }
                                    data-testid="call-transport-prefer-relay"
                                    disabled=move || call_transport_disabled.get()
                                    on:click=move |_| set_allow_direct_p2p(false)
                                >
                                    "Prefer TURN relay"
                                </button>
                                <button
                                    type="button"
                                    class="theme-mode-btn"
                                    class:active=move || {
                                        !ui.relay_only.get() && ui.allow_direct_p2p.get()
                                    }
                                    aria-pressed=move || {
                                        (!ui.relay_only.get() && ui.allow_direct_p2p.get())
                                            .to_string()
                                    }
                                    data-testid="call-transport-allow-direct"
                                    disabled=move || call_transport_disabled.get()
                                    on:click=move |_| set_allow_direct_p2p(true)
                                >
                                    "Allow direct P2P"
                                </button>
                            </div>
                            <p class="settings-hint">
                                {move || {
                                    if ui.relay_only.get() {
                                        "Disabled while \"Always relay calls\" is on — direct P2P \
                                         is blocked and every call requires a TURN relay."
                                    } else {
                                        "By default, calls automatically route through TURN \
                                         whenever the server provides one, hiding your IP address. \
                                         Direct P2P is only used if no TURN server is configured \
                                         or you opt in above."
                                    }
                                }}
                            </p>
                        </div>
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
