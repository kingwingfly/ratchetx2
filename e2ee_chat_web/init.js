// Starts the app; trunk injects no inline script, which the Content-Security-Policy forbids.
// Loaded as a parser-blocking classic script in `<head>` so `applyBootTheme()` stamps
// `html[data-theme]` and `<meta name="theme-color">` strictly before first paint (`Round 8g M1`),
// while JS/WASM bundle loading runs asynchronously and waits for `DOMContentLoaded` before mount.
// `scripts/post_build.sh` rewrites these paths to the hashed `/assets/` bundle URLs before
// hashing `init.js` itself.
(() => {
  "use strict";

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

  function domReady() {
    if (document.readyState !== "loading" && document.body) {
      return Promise.resolve();
    }
    return new Promise((resolve) => {
      document.addEventListener("DOMContentLoaded", () => resolve(), { once: true });
    });
  }

  const MAIN_JS_URL = "./e2ee_chat_web.js";
  const MAIN_WASM_URL = "./e2ee_chat_web_bg.wasm";
  const MAIN_WASM_SRI = "__MAIN_WASM_SRI__";

  function clearBootFallback() {
    const fallback = document.getElementById("boot-fallback");
    if (fallback) {
      fallback.remove();
    }
  }

  async function showBootFailure() {
    await domReady();
    clearBootFallback();
    if (!document.body || document.getElementById("boot-error")) {
      return;
    }
    const main = document.createElement("main");
    main.id = "boot-error";
    main.className = "boot-error";
    main.setAttribute("role", "alert");

    const card = document.createElement("section");
    card.className = "boot-error-card";

    const title = document.createElement("h1");
    title.textContent = "Unable to start ratchetx2";

    const detail = document.createElement("p");
    detail.textContent =
      "The application bundle could not be loaded or verified. Check your connection or reload to fetch the latest version.";

    const reload = document.createElement("button");
    reload.type = "button";
    reload.className = "boot-error-reload";
    reload.textContent = "Reload";
    reload.addEventListener("click", () => {
      window.location.reload();
    });

    card.append(title, detail, reload);
    main.append(card);
    document.body.append(main);
  }

  async function boot() {
    const hasWasmSri = /^sha(256|384|512)-[A-Za-z0-9+/]+=*$/.test(MAIN_WASM_SRI);
    // Start the integrity-verified WASM fetch in parallel with the JS module import and HTML
    // parsing to reduce cold-start latency while enforcing SRI on the compiled WASM bytes.
    const wasmPromise = hasWasmSri
      ? fetch(MAIN_WASM_URL, {
          integrity: MAIN_WASM_SRI,
          credentials: "same-origin",
        }).then((response) => {
          if (!response.ok) {
            throw new Error(`WASM fetch failed: HTTP ${response.status}`);
          }
          return response;
        })
      : Promise.resolve(MAIN_WASM_URL);

    const [mod, wasmInput] = await Promise.all([
      import(MAIN_JS_URL),
      wasmPromise,
      domReady(),
    ]);
    await mod.default({ module_or_path: wasmInput });
    clearBootFallback();
  }

  let earlyInstallPrompt = null;
  function onEarlyBeforeInstallPrompt(event) {
    event.preventDefault();
    earlyInstallPrompt = event;
  }
  function onEarlyAppInstalled() {
    earlyInstallPrompt = null;
  }
  window.addEventListener("beforeinstallprompt", onEarlyBeforeInstallPrompt);
  window.addEventListener("appinstalled", onEarlyAppInstalled);
  window.__e2eeTakeDeferredInstallPrompt = () => {
    window.removeEventListener("beforeinstallprompt", onEarlyBeforeInstallPrompt);
    window.removeEventListener("appinstalled", onEarlyAppInstalled);
    const captured = earlyInstallPrompt;
    earlyInstallPrompt = null;
    delete window.__e2eeTakeDeferredInstallPrompt;
    return captured;
  };

  applyBootTheme();
  boot().catch(() => {
    void showBootFailure();
  });
})();
