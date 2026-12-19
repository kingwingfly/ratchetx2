//! Multi-theme appearance model, `localStorage` mirror encoding, and CSP-safe DOM application.
//!
//! Themes are applied strictly via `document.documentElement.setAttribute("data-theme", slug)` and
//! `<meta name="theme-color" content="...">` — never inline styles — preserving the page's strict
//! `style-src 'self'` Content-Security-Policy.

use std::{cell::RefCell, rc::Rc};

/// `localStorage` mirror key shared with `init.js` so the initial paint and lock screen match
/// the user's selected theme before WASM boots.
pub const THEME_STORAGE_KEY: &str = "e2ee-chat.theme.v1";

thread_local! {
    /// Callback invoked on vault reset so the live UI resets `ui.theme` to default immediately.
    static ON_RESET: RefCell<Option<Rc<dyn Fn()>>> = RefCell::new(None);
}

/// Register a callback invoked when the vault is destroyed/reset so the live UI resets its theme.
pub fn on_reset(callback: impl Fn() + 'static) {
    ON_RESET.with(|slot| {
        *slot.borrow_mut() = Some(Rc::new(callback));
    });
}

/// How the active theme responds to the operating system's `prefers-color-scheme`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ThemeMode {
    /// Follow OS light/dark appearance using `auto_light` and `auto_dark` slots.
    #[default]
    Auto,
    /// Always use the explicitly chosen `fixed` theme regardless of OS appearance.
    Fixed,
}

impl ThemeMode {
    pub const fn as_slug(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Fixed => "fixed",
        }
    }

    pub fn from_slug(slug: &str) -> Option<Self> {
        match slug {
            "auto" => Some(Self::Auto),
            "fixed" => Some(Self::Fixed),
            _ => None,
        }
    }
}

/// The 7 resolved `html[data-theme="..."]` palettes supported by `style.css`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ResolvedTheme {
    #[default]
    LiquidGlassLight,
    LiquidGlassDark,
    AtomOneLight,
    AtomOneDark,
    SakuraAquaNeko,
    TerminalForest,
    PureOledBlack,
}

impl ResolvedTheme {
    /// All 7 resolved theme variants in canonical order.
    #[cfg_attr(not(test), allow(dead_code))]
    pub const ALL: [Self; 7] = [
        Self::LiquidGlassLight,
        Self::LiquidGlassDark,
        Self::AtomOneLight,
        Self::AtomOneDark,
        Self::SakuraAquaNeko,
        Self::TerminalForest,
        Self::PureOledBlack,
    ];

    /// Exact `html[data-theme="..."]` attribute value and serialized storage token.
    pub const fn as_slug(self) -> &'static str {
        match self {
            Self::LiquidGlassLight => "liquid-glass-light",
            Self::LiquidGlassDark => "liquid-glass-dark",
            Self::AtomOneLight => "atom-one-light",
            Self::AtomOneDark => "atom-one-dark",
            Self::SakuraAquaNeko => "sakura-aqua-neko",
            Self::TerminalForest => "terminal-forest",
            Self::PureOledBlack => "pure-oled-black",
        }
    }

    /// Parse a strict allowlisted resolved theme slug.
    pub fn from_slug(slug: &str) -> Option<Self> {
        match slug {
            "liquid-glass-light" => Some(Self::LiquidGlassLight),
            "liquid-glass-dark" => Some(Self::LiquidGlassDark),
            "atom-one-light" => Some(Self::AtomOneLight),
            "atom-one-dark" => Some(Self::AtomOneDark),
            "sakura-aqua-neko" => Some(Self::SakuraAquaNeko),
            "terminal-forest" => Some(Self::TerminalForest),
            "pure-oled-black" => Some(Self::PureOledBlack),
            _ => None,
        }
    }

    /// Matching `<meta name="theme-color">` hex color for browser chrome / PWA titlebar.
    #[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
    pub const fn theme_color(self) -> &'static str {
        match self {
            Self::LiquidGlassLight => "#eef3f9",
            Self::LiquidGlassDark => "#0f1520",
            Self::AtomOneLight => "#fafafa",
            Self::AtomOneDark => "#282c34",
            Self::SakuraAquaNeko => "#fff4f7",
            Self::TerminalForest => "#0b0f0e",
            Self::PureOledBlack => "#000000",
        }
    }

    /// Human-readable display name shown in Settings badges and mode hints.
    pub const fn label(self) -> &'static str {
        match self {
            Self::LiquidGlassLight => "Liquid Glass (Light)",
            Self::LiquidGlassDark => "Liquid Glass (Dark)",
            Self::AtomOneLight => "Atom One Light",
            Self::AtomOneDark => "Atom One Dark",
            Self::SakuraAquaNeko => "Sakura Aqua Neko",
            Self::TerminalForest => "Terminal Forest",
            Self::PureOledBlack => "Pure OLED Black",
        }
    }

    /// Whether this theme uses a dark palette (`color-scheme: dark`).
    #[cfg_attr(not(test), allow(dead_code))]
    pub const fn is_dark(self) -> bool {
        matches!(
            self,
            Self::LiquidGlassDark | Self::AtomOneDark | Self::TerminalForest | Self::PureOledBlack
        )
    }

    /// Whether this resolved theme is either variant of Liquid Glass.
    pub const fn is_liquid_glass(self) -> bool {
        matches!(self, Self::LiquidGlassLight | Self::LiquidGlassDark)
    }
}

/// Light-polarity themes eligible for the `System Auto` light slot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum LightTheme {
    #[default]
    LiquidGlassLight,
    AtomOneLight,
    SakuraAquaNeko,
}

impl LightTheme {
    #[cfg_attr(not(test), allow(dead_code))]
    pub const ALL: [Self; 3] = [
        Self::LiquidGlassLight,
        Self::AtomOneLight,
        Self::SakuraAquaNeko,
    ];

    pub const fn as_slug(self) -> &'static str {
        self.into_resolved().as_slug()
    }

    pub fn from_slug(slug: &str) -> Option<Self> {
        match slug {
            "liquid-glass-light" => Some(Self::LiquidGlassLight),
            "atom-one-light" => Some(Self::AtomOneLight),
            "sakura-aqua-neko" => Some(Self::SakuraAquaNeko),
            _ => None,
        }
    }

    pub const fn into_resolved(self) -> ResolvedTheme {
        match self {
            Self::LiquidGlassLight => ResolvedTheme::LiquidGlassLight,
            Self::AtomOneLight => ResolvedTheme::AtomOneLight,
            Self::SakuraAquaNeko => ResolvedTheme::SakuraAquaNeko,
        }
    }

    pub const fn label(self) -> &'static str {
        self.into_resolved().label()
    }
}

impl From<LightTheme> for ResolvedTheme {
    fn from(value: LightTheme) -> Self {
        value.into_resolved()
    }
}

/// Dark-polarity themes eligible for the `System Auto` dark slot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum DarkTheme {
    #[default]
    LiquidGlassDark,
    AtomOneDark,
    TerminalForest,
    PureOledBlack,
}

impl DarkTheme {
    #[cfg_attr(not(test), allow(dead_code))]
    pub const ALL: [Self; 4] = [
        Self::LiquidGlassDark,
        Self::AtomOneDark,
        Self::TerminalForest,
        Self::PureOledBlack,
    ];

    pub const fn as_slug(self) -> &'static str {
        self.into_resolved().as_slug()
    }

    pub fn from_slug(slug: &str) -> Option<Self> {
        match slug {
            "liquid-glass-dark" => Some(Self::LiquidGlassDark),
            "atom-one-dark" => Some(Self::AtomOneDark),
            "terminal-forest" => Some(Self::TerminalForest),
            "pure-oled-black" => Some(Self::PureOledBlack),
            _ => None,
        }
    }

    pub const fn into_resolved(self) -> ResolvedTheme {
        match self {
            Self::LiquidGlassDark => ResolvedTheme::LiquidGlassDark,
            Self::AtomOneDark => ResolvedTheme::AtomOneDark,
            Self::TerminalForest => ResolvedTheme::TerminalForest,
            Self::PureOledBlack => ResolvedTheme::PureOledBlack,
        }
    }

    pub const fn label(self) -> &'static str {
        self.into_resolved().label()
    }
}

impl From<DarkTheme> for ResolvedTheme {
    fn from(value: DarkTheme) -> Self {
        value.into_resolved()
    }
}

/// Complete user appearance preference stored in Vault v4 `AppState` and mirrored in `localStorage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ThemePreference {
    pub mode: ThemeMode,
    pub fixed: ResolvedTheme,
    pub auto_light: LightTheme,
    pub auto_dark: DarkTheme,
}

impl Default for ThemePreference {
    fn default() -> Self {
        Self {
            mode: ThemeMode::Auto,
            fixed: ResolvedTheme::LiquidGlassLight,
            auto_light: LightTheme::LiquidGlassLight,
            auto_dark: DarkTheme::LiquidGlassDark,
        }
    }
}

impl ThemePreference {
    /// Resolve the active theme given the operating system's current dark-mode preference.
    pub const fn resolve(self, os_dark: bool) -> ResolvedTheme {
        match self.mode {
            ThemeMode::Auto => {
                if os_dark {
                    self.auto_dark.into_resolved()
                } else {
                    self.auto_light.into_resolved()
                }
            }
            ThemeMode::Fixed => self.fixed,
        }
    }

    /// Switch to `ThemeMode::Fixed`, locking onto the currently resolved theme without jumping.
    pub const fn with_fixed_mode(self, os_dark: bool) -> Self {
        Self {
            mode: ThemeMode::Fixed,
            fixed: self.resolve(os_dark),
            ..self
        }
    }

    /// Switch to `ThemeMode::Auto`, preserving the user's `auto_light` and `auto_dark` slots.
    pub const fn with_auto_mode(self) -> Self {
        Self {
            mode: ThemeMode::Auto,
            ..self
        }
    }

    /// Select a single-polarity light theme card (`Atom One Light` or `Sakura Aqua Neko`).
    pub const fn select_light_card(self, theme: LightTheme) -> Self {
        match self.mode {
            ThemeMode::Auto => Self {
                auto_light: theme,
                ..self
            },
            ThemeMode::Fixed => Self {
                fixed: theme.into_resolved(),
                ..self
            },
        }
    }

    /// Select a single-polarity dark theme card (`Atom One Dark`, `Terminal Forest`, or `Pure OLED Black`).
    pub const fn select_dark_card(self, theme: DarkTheme) -> Self {
        match self.mode {
            ThemeMode::Auto => Self {
                auto_dark: theme,
                ..self
            },
            ThemeMode::Fixed => Self {
                fixed: theme.into_resolved(),
                ..self
            },
        }
    }

    /// Select the `Liquid Glass` card trigger:
    /// - In `Auto`: pairs both `LiquidGlassLight` and `LiquidGlassDark`.
    /// - In `Fixed`: selects `LiquidGlassDark` if `os_dark` else `LiquidGlassLight`, unless already
    ///   using a Liquid Glass variant (in which case the current variant is kept).
    pub const fn select_liquid_glass_card(self, os_dark: bool) -> Self {
        match self.mode {
            ThemeMode::Auto => Self {
                auto_light: LightTheme::LiquidGlassLight,
                auto_dark: DarkTheme::LiquidGlassDark,
                ..self
            },
            ThemeMode::Fixed => {
                if self.fixed.is_liquid_glass() {
                    self
                } else {
                    Self {
                        fixed: if os_dark {
                            ResolvedTheme::LiquidGlassDark
                        } else {
                            ResolvedTheme::LiquidGlassLight
                        },
                        ..self
                    }
                }
            }
        }
    }

    /// Select the `Liquid Glass` Light chip.
    pub const fn select_liquid_glass_light(self) -> Self {
        match self.mode {
            ThemeMode::Auto => Self {
                auto_light: LightTheme::LiquidGlassLight,
                ..self
            },
            ThemeMode::Fixed => Self {
                fixed: ResolvedTheme::LiquidGlassLight,
                ..self
            },
        }
    }

    /// Select the `Liquid Glass` Dark chip.
    pub const fn select_liquid_glass_dark(self) -> Self {
        match self.mode {
            ThemeMode::Auto => Self {
                auto_dark: DarkTheme::LiquidGlassDark,
                ..self
            },
            ThemeMode::Fixed => Self {
                fixed: ResolvedTheme::LiquidGlassDark,
                ..self
            },
        }
    }

    /// Active status badge text shown in the Settings Appearance header.
    pub fn active_badge_text(self, os_dark: bool) -> String {
        let resolved = self.resolve(os_dark);
        match self.mode {
            ThemeMode::Auto => format!("System · {}", resolved.label()),
            ThemeMode::Fixed => format!("Fixed · {}", resolved.label()),
        }
    }

    /// Mode explanation hint shown below the System Auto / Fixed toggle.
    pub fn mode_hint_text(self, os_dark: bool) -> String {
        match self.mode {
            ThemeMode::Auto => format!(
                "Light: {} · Dark: {} (OS: {})",
                self.auto_light.label(),
                self.auto_dark.label(),
                if os_dark { "Dark" } else { "Light" },
            ),
            ThemeMode::Fixed => format!(
                "Always uses {} regardless of OS appearance.",
                self.fixed.label()
            ),
        }
    }

    /// Encode into the `localStorage` mirror format shared with `init.js`:
    /// `"v1|<mode>|<fixed>|<auto_light>|<auto_dark>"`.
    #[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
    pub fn encode_storage(self) -> String {
        format!(
            "v1|{}|{}|{}|{}",
            self.mode.as_slug(),
            self.fixed.as_slug(),
            self.auto_light.as_slug(),
            self.auto_dark.as_slug(),
        )
    }

    /// Strictly decode and allowlist-validate a `localStorage` mirror string.
    #[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
    pub fn decode_storage(raw: &str) -> Option<Self> {
        let mut parts = raw.trim().split('|');
        if parts.next()? != "v1" {
            return None;
        }
        let mode = ThemeMode::from_slug(parts.next()?)?;
        let fixed = ResolvedTheme::from_slug(parts.next()?)?;
        let auto_light = LightTheme::from_slug(parts.next()?)?;
        let auto_dark = DarkTheme::from_slug(parts.next()?)?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            mode,
            fixed,
            auto_light,
            auto_dark,
        })
    }

    /// Decode a `localStorage` mirror string, falling back to [`Self::default`] on missing or
    /// corrupt data.
    #[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
    pub fn decode_storage_or_default(raw: Option<&str>) -> Self {
        raw.and_then(Self::decode_storage).unwrap_or_default()
    }
}

/// Read the mirrored [`ThemePreference`] from `localStorage` (`"e2ee-chat.theme.v1"`), falling
/// back to [`ThemePreference::default`] when missing, unreadable, or corrupt.
pub fn read_stored_preference() -> ThemePreference {
    #[cfg(target_arch = "wasm32")]
    {
        let raw = web_sys::window()
            .and_then(|w| w.local_storage().ok().flatten())
            .and_then(|s| s.get_item(THEME_STORAGE_KEY).ok().flatten());
        ThemePreference::decode_storage_or_default(raw.as_deref())
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = THEME_STORAGE_KEY;
        ThemePreference::default()
    }
}

/// Persist the mirrored [`ThemePreference`] to `localStorage` (`"e2ee-chat.theme.v1"`).
pub fn write_stored_preference(pref: ThemePreference) {
    #[cfg(target_arch = "wasm32")]
    if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
        let _ = storage.set_item(THEME_STORAGE_KEY, &pref.encode_storage());
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = pref;
    }
}

/// Remove the mirrored theme preference from `localStorage` (`"e2ee-chat.theme.v1"`).
pub fn clear_stored_preference() {
    #[cfg(target_arch = "wasm32")]
    if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
        let _ = storage.remove_item(THEME_STORAGE_KEY);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = THEME_STORAGE_KEY;
    }
}

/// Clear the `localStorage` theme mirror, notify the live UI to reset `ui.theme` to default,
/// and immediately re-apply the default theme to the DOM (used on vault reset).
pub fn clear_and_reset() {
    clear_stored_preference();
    let callback = ON_RESET.with(|slot| slot.borrow().clone());
    if let Some(cb) = callback {
        cb();
    }
    apply_preference(ThemePreference::default(), os_prefers_dark());
}

/// Query the browser's current `prefers-color-scheme: dark` media query state.
pub fn os_prefers_dark() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        web_sys::window()
            .and_then(|w| w.match_media("(prefers-color-scheme: dark)").ok().flatten())
            .is_some_and(|mql| mql.matches())
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        false
    }
}

/// Apply `resolved` to `document.documentElement[data-theme]` and `<meta name="theme-color">`
/// without touching inline styles, skipping redundant DOM writes when the attribute already
/// matches (`Round 8d L6`).
pub fn apply_to_document(resolved: ResolvedTheme) {
    #[cfg(target_arch = "wasm32")]
    if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
        let slug = resolved.as_slug();
        if let Some(root) = doc.document_element()
            && root.get_attribute("data-theme").as_deref() != Some(slug)
        {
            let _ = root.set_attribute("data-theme", slug);
        }
        let color = resolved.theme_color();
        if let Ok(Some(meta)) = doc.query_selector("meta[name='theme-color']")
            && meta.get_attribute("content").as_deref() != Some(color)
        {
            let _ = meta.set_attribute("content", color);
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = resolved;
    }
}

/// Resolve `pref` against `os_dark`, apply it to the DOM, and return the resolved theme.
pub fn apply_preference(pref: ThemePreference, os_dark: bool) -> ResolvedTheme {
    let resolved = pref.resolve(os_dark);
    apply_to_document(resolved);
    resolved
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_seven_resolved_themes_slugs_colors_and_polarity() {
        let expected = [
            (
                ResolvedTheme::LiquidGlassLight,
                "liquid-glass-light",
                "#eef3f9",
                false,
                "Liquid Glass (Light)",
            ),
            (
                ResolvedTheme::LiquidGlassDark,
                "liquid-glass-dark",
                "#0f1520",
                true,
                "Liquid Glass (Dark)",
            ),
            (
                ResolvedTheme::AtomOneLight,
                "atom-one-light",
                "#fafafa",
                false,
                "Atom One Light",
            ),
            (
                ResolvedTheme::AtomOneDark,
                "atom-one-dark",
                "#282c34",
                true,
                "Atom One Dark",
            ),
            (
                ResolvedTheme::SakuraAquaNeko,
                "sakura-aqua-neko",
                "#fff4f7",
                false,
                "Sakura Aqua Neko",
            ),
            (
                ResolvedTheme::TerminalForest,
                "terminal-forest",
                "#0b0f0e",
                true,
                "Terminal Forest",
            ),
            (
                ResolvedTheme::PureOledBlack,
                "pure-oled-black",
                "#000000",
                true,
                "Pure OLED Black",
            ),
        ];

        assert_eq!(ResolvedTheme::ALL.len(), expected.len());
        for (variant, slug, color, is_dark, label) in expected {
            assert_eq!(variant.as_slug(), slug);
            assert_eq!(ResolvedTheme::from_slug(slug), Some(variant));
            assert_eq!(variant.theme_color(), color);
            assert_eq!(variant.is_dark(), is_dark);
            assert_eq!(variant.label(), label);
        }
        assert_eq!(ResolvedTheme::from_slug("unknown"), None);
        assert_eq!(ResolvedTheme::from_slug("liquid-glass"), None);
        assert_eq!(ResolvedTheme::from_slug(""), None);
    }

    #[test]
    fn resolve_covers_auto_and_fixed_modes_for_every_theme() {
        let default = ThemePreference::default();
        assert_eq!(default.mode, ThemeMode::Auto);
        assert_eq!(default.fixed, ResolvedTheme::LiquidGlassLight);
        assert_eq!(default.auto_light, LightTheme::LiquidGlassLight);
        assert_eq!(default.auto_dark, DarkTheme::LiquidGlassDark);
        assert_eq!(default.resolve(false), ResolvedTheme::LiquidGlassLight);
        assert_eq!(default.resolve(true), ResolvedTheme::LiquidGlassDark);

        for light in LightTheme::ALL {
            for dark in DarkTheme::ALL {
                let pref = ThemePreference {
                    mode: ThemeMode::Auto,
                    fixed: ResolvedTheme::PureOledBlack,
                    auto_light: light,
                    auto_dark: dark,
                };
                assert_eq!(pref.resolve(false), light.into_resolved());
                assert_eq!(pref.resolve(true), dark.into_resolved());
            }
        }

        for fixed in ResolvedTheme::ALL {
            let pref = ThemePreference {
                mode: ThemeMode::Fixed,
                fixed,
                auto_light: LightTheme::SakuraAquaNeko,
                auto_dark: DarkTheme::TerminalForest,
            };
            assert_eq!(pref.resolve(false), fixed);
            assert_eq!(pref.resolve(true), fixed);
        }
    }

    #[test]
    fn storage_v1_round_trip_and_strict_corrupt_fallback() {
        let default = ThemePreference::default();
        assert_eq!(
            default.encode_storage(),
            "v1|auto|liquid-glass-light|liquid-glass-light|liquid-glass-dark"
        );
        assert_eq!(
            ThemePreference::decode_storage(&default.encode_storage()),
            Some(default)
        );

        for mode in [ThemeMode::Auto, ThemeMode::Fixed] {
            for fixed in ResolvedTheme::ALL {
                for auto_light in LightTheme::ALL {
                    for auto_dark in DarkTheme::ALL {
                        let pref = ThemePreference {
                            mode,
                            fixed,
                            auto_light,
                            auto_dark,
                        };
                        let encoded = pref.encode_storage();
                        assert_eq!(ThemePreference::decode_storage(&encoded), Some(pref));
                    }
                }
            }
        }

        // Surrounding whitespace is trimmed cleanly.
        assert_eq!(
            ThemePreference::decode_storage(
                "  v1|fixed|sakura-aqua-neko|atom-one-light|pure-oled-black\n"
            ),
            Some(ThemePreference {
                mode: ThemeMode::Fixed,
                fixed: ResolvedTheme::SakuraAquaNeko,
                auto_light: LightTheme::AtomOneLight,
                auto_dark: DarkTheme::PureOledBlack,
            })
        );

        // Corrupt, wrong version, wrong polarity in slots, extra/missing fields all fail closed.
        let invalid_cases = [
            "",
            "   ",
            "v2|auto|liquid-glass-light|liquid-glass-light|liquid-glass-dark",
            "v1|auto|liquid-glass-light|liquid-glass-light",
            "v1|auto|liquid-glass-light|liquid-glass-light|liquid-glass-dark|extra",
            "v1|system|liquid-glass-light|liquid-glass-light|liquid-glass-dark",
            "v1|auto|nonexistent|liquid-glass-light|liquid-glass-dark",
            // Dark theme in auto_light slot rejected:
            "v1|auto|liquid-glass-light|atom-one-dark|liquid-glass-dark",
            // Light theme in auto_dark slot rejected:
            "v1|auto|liquid-glass-light|liquid-glass-light|sakura-aqua-neko",
            // Case-sensitive strict allowlist:
            "v1|AUTO|liquid-glass-light|liquid-glass-light|liquid-glass-dark",
            // Prototype keys rejected:
            "v1|auto|__proto__|liquid-glass-light|liquid-glass-dark",
            "v1|auto|toString|liquid-glass-light|liquid-glass-dark",
        ];
        for bad in invalid_cases {
            assert_eq!(
                ThemePreference::decode_storage(bad),
                None,
                "expected invalid storage token to fail: {bad:?}"
            );
            assert_eq!(
                ThemePreference::decode_storage_or_default(Some(bad)),
                ThemePreference::default()
            );
        }
        assert_eq!(
            ThemePreference::decode_storage_or_default(None),
            ThemePreference::default()
        );
    }

    #[test]
    fn interaction_transitions_match_settings_rules() {
        let start = ThemePreference::default();

        // Clicking Fixed locks onto current resolved theme (no jump).
        let fixed_from_dark = start.with_fixed_mode(true);
        assert_eq!(fixed_from_dark.mode, ThemeMode::Fixed);
        assert_eq!(fixed_from_dark.fixed, ResolvedTheme::LiquidGlassDark);
        let fixed_from_light = start.with_fixed_mode(false);
        assert_eq!(fixed_from_light.mode, ThemeMode::Fixed);
        assert_eq!(fixed_from_light.fixed, ResolvedTheme::LiquidGlassLight);

        // In Auto mode: light card sets auto_light, dark card sets auto_dark.
        let custom_auto = start
            .select_light_card(LightTheme::SakuraAquaNeko)
            .select_dark_card(DarkTheme::PureOledBlack);
        assert_eq!(custom_auto.mode, ThemeMode::Auto);
        assert_eq!(custom_auto.auto_light, LightTheme::SakuraAquaNeko);
        assert_eq!(custom_auto.auto_dark, DarkTheme::PureOledBlack);

        // Clicking Liquid Glass card in Auto pairs BOTH Liquid Glass Light & Dark.
        let paired_lg = custom_auto.select_liquid_glass_card(true);
        assert_eq!(paired_lg.auto_light, LightTheme::LiquidGlassLight);
        assert_eq!(paired_lg.auto_dark, DarkTheme::LiquidGlassDark);

        // Clicking Liquid Glass chips in Auto sets only that slot.
        let lg_light_only = custom_auto.select_liquid_glass_light();
        assert_eq!(lg_light_only.auto_light, LightTheme::LiquidGlassLight);
        assert_eq!(lg_light_only.auto_dark, DarkTheme::PureOledBlack);
        let lg_dark_only = custom_auto.select_liquid_glass_dark();
        assert_eq!(lg_dark_only.auto_light, LightTheme::SakuraAquaNeko);
        assert_eq!(lg_dark_only.auto_dark, DarkTheme::LiquidGlassDark);

        // Switching Fixed -> Auto preserves custom auto_light & auto_dark slots.
        let fixed_terminal = custom_auto
            .with_fixed_mode(false)
            .select_dark_card(DarkTheme::TerminalForest);
        assert_eq!(fixed_terminal.mode, ThemeMode::Fixed);
        assert_eq!(fixed_terminal.fixed, ResolvedTheme::TerminalForest);
        let back_to_auto = fixed_terminal.with_auto_mode();
        assert_eq!(back_to_auto.mode, ThemeMode::Auto);
        assert_eq!(back_to_auto.auto_light, LightTheme::SakuraAquaNeko);
        assert_eq!(back_to_auto.auto_dark, DarkTheme::PureOledBlack);

        // Clicking Liquid Glass card in Fixed picks OS-matched LG unless already on an LG variant.
        let lg_fixed_dark = fixed_terminal.select_liquid_glass_card(true);
        assert_eq!(lg_fixed_dark.fixed, ResolvedTheme::LiquidGlassDark);
        // Already on LiquidGlassDark -> clicking LG card with os_dark=false keeps LiquidGlassDark!
        assert_eq!(
            lg_fixed_dark.select_liquid_glass_card(false).fixed,
            ResolvedTheme::LiquidGlassDark
        );
        // Explicit chips override to Light or Dark.
        assert_eq!(
            lg_fixed_dark.select_liquid_glass_light().fixed,
            ResolvedTheme::LiquidGlassLight
        );
        assert_eq!(
            lg_fixed_dark
                .select_liquid_glass_light()
                .select_liquid_glass_dark()
                .fixed,
            ResolvedTheme::LiquidGlassDark
        );

        // Badge and hint copy formatting.
        assert_eq!(
            start.active_badge_text(false),
            "System · Liquid Glass (Light)"
        );
        assert_eq!(
            start.active_badge_text(true),
            "System · Liquid Glass (Dark)"
        );
        assert_eq!(
            fixed_terminal
                .select_dark_card(DarkTheme::AtomOneDark)
                .active_badge_text(false),
            "Fixed · Atom One Dark"
        );
        assert_eq!(
            custom_auto.mode_hint_text(true),
            "Light: Sakura Aqua Neko · Dark: Pure OLED Black (OS: Dark)"
        );
        assert_eq!(
            fixed_terminal.mode_hint_text(false),
            "Always uses Terminal Forest regardless of OS appearance."
        );
    }

    #[test]
    fn init_js_boot_themes_match_rust_definitions() {
        let init_js = include_str!("../init.js");
        assert!(
            init_js.contains(&format!(
                "const THEME_STORAGE_KEY = \"{THEME_STORAGE_KEY}\";"
            )),
            "init.js THEME_STORAGE_KEY drifted from theme::THEME_STORAGE_KEY"
        );
        for theme in ResolvedTheme::ALL {
            let entry = format!("\"{}\": \"{}\"", theme.as_slug(), theme.theme_color());
            assert!(
                init_js.contains(&entry),
                "init.js THEME_COLORS missing or mismatched for {}: expected `{entry}`",
                theme.as_slug()
            );
            let set_marker = if theme.is_dark() {
                "const DARK_THEMES = new Set(["
            } else {
                "const LIGHT_THEMES = new Set(["
            };
            let start = init_js
                .find(set_marker)
                .expect("init.js theme polarity set");
            let end = init_js[start..]
                .find("]);")
                .expect("init.js theme polarity set closing");
            let block = &init_js[start..start + end];
            assert!(
                block.contains(&format!("\"{}\"", theme.as_slug())),
                "init.js polarity set missing `{}`",
                theme.as_slug()
            );
        }
    }
}
