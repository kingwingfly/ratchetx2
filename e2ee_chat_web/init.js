// Starts the app; trunk injects no inline script, which the Content-Security-Policy forbids.
// `scripts/post_build.sh` rewrites these paths to the hashed `/assets/` bundle URLs before
// hashing `init.js` itself.

const THEME_STORAGE_KEY = "e2ee-chat.theme.v1";
const THEME_COLORS = Object.freeze({
  "liquid-glass-light": "#eef3f9",
  "liquid-glass-dark": "#0f1520",
  "atom-one-light": "#fafafa",
  "atom-one-dark": "#282c34",
  "sakura-aqua-neko": "#fff4f7",
  "terminal-forest": "#0b0f0e",
  "pure-oled-black": "#000000",
});
const LIGHT_THEMES = new Set([
  "liquid-glass-light",
  "atom-one-light",
  "sakura-aqua-neko",
]);
const DARK_THEMES = new Set([
  "liquid-glass-dark",
  "atom-one-dark",
  "terminal-forest",
  "pure-oled-black",
]);

function applyBootTheme() {
  let mode = "auto";
  let fixed = "liquid-glass-light";
  let autoLight = "liquid-glass-light";
  let autoDark = "liquid-glass-dark";

  try {
    const raw = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (typeof raw === "string") {
      const parts = raw.trim().split("|");
      if (
        parts.length === 5 &&
        parts[0] === "v1" &&
        (parts[1] === "auto" || parts[1] === "fixed") &&
        Object.prototype.hasOwnProperty.call(THEME_COLORS, parts[2]) &&
        LIGHT_THEMES.has(parts[3]) &&
        DARK_THEMES.has(parts[4])
      ) {
        mode = parts[1];
        fixed = parts[2];
        autoLight = parts[3];
        autoDark = parts[4];
      }
    }
  } catch (_) {
    // Storage may be unavailable in restricted contexts; fall back to defaults.
  }

  let osDark = false;
  try {
    osDark =
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-color-scheme: dark)").matches;
  } catch (_) {
    osDark = false;
  }

  const resolved = mode === "fixed" ? fixed : osDark ? autoDark : autoLight;
  document.documentElement.setAttribute("data-theme", resolved);
  const meta = document.querySelector("meta[name='theme-color']");
  if (meta) {
    meta.setAttribute("content", THEME_COLORS[resolved]);
  }
}

applyBootTheme();
import("./e2ee_chat_web.js").then(({ default: init }) =>
  init({ module_or_path: "./e2ee_chat_web_bg.wasm" }),
);
