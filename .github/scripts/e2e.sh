#!/usr/bin/env bash
set -euo pipefail

export TERM="${TERM:-xterm-256color}"

YELLOW=""
RESET=""
if command -v tput >/dev/null 2>&1; then
    YELLOW="$(tput setaf 3 || true)"
    RESET="$(tput sgr0 || true)"
fi

run() {
    printf '%s%s%s\n' "$YELLOW" "$*" "$RESET"
    "$@"
    echo
}

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$REPO_ROOT"

if [ "${E2E_SKIP_WASM_TESTS:-0}" != "1" ]; then
    # Assert wasm-bindgen-test-runner matches Cargo.lock's wasm-bindgen version before running wasm tests.
    LOCK_WBG_VERSION="$(awk '/^name = "wasm-bindgen"$/{f=1; next} f && /^version = /{gsub(/"/, "", $3); print $3; exit}' Cargo.lock)"
    RUNNER_WBG_VERSION="$(wasm-bindgen-test-runner --version | awk '{print $2}')"
    if [ -n "$LOCK_WBG_VERSION" ] && [ "$LOCK_WBG_VERSION" != "$RUNNER_WBG_VERSION" ]; then
        printf 'wasm-bindgen-test-runner (%s) does not match Cargo.lock wasm-bindgen (%s)\n' \
            "$RUNNER_WBG_VERSION" "$LOCK_WBG_VERSION" >&2
        exit 1
    fi

    # 1. `e2ee_chat_preview` wasm32 RPC wire & worker dispatch tests.
    run env CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner \
        cargo test --locked --target wasm32-unknown-unknown -p e2ee_chat_preview --features worker --test rpc_wire

    # 2. `e2ee_chat_signer` wasm32 SLH-DSA-SHA2-256f / ML-DSA-87 KAT, stack-safety, and buffer-zeroing tests.
    run env CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner \
        cargo test --locked --target wasm32-unknown-unknown -p e2ee_chat_signer --test wasm_bench

    # 3. `e2ee_chat_web` in-module browser wasm32 tests (`vault.rs`, `workers.rs`, `kdf_worker.rs`, `signer.rs`).
    run env CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner \
        cargo test --locked --target wasm32-unknown-unknown -p e2ee_chat_web --bin e2ee_chat_web
fi

# 3. Build local Worker (`worker-build --dev`) and web client (`trunk build`).
cd "$REPO_ROOT/e2ee_chat_worker"
run worker-build --dev
if [ ! -x node_modules/.bin/wrangler ]; then
    run npm ci
fi

cd "$REPO_ROOT/e2ee_chat_web"
if [ "${E2E_RELEASE_BUILD:-0}" = "1" ]; then
    run trunk build --release
else
    # Size-optimized, symbol-stripped dev build keeps all WASM workers (including
    # `preview_diagram_bg.wasm`, which is 29 MiB with `debuginfo` vs 17 MiB with `symbols`)
    # comfortably under Cloudflare Workers' 25 MiB static-asset cap for `wrangler dev --assets`
    # without paying full `lto = "fat"` release link times.
    run env \
        CARGO_PROFILE_DEV_OPT_LEVEL="${CARGO_PROFILE_DEV_OPT_LEVEL:-z}" \
        CARGO_PROFILE_DEV_DEBUG="${CARGO_PROFILE_DEV_DEBUG:-0}" \
        CARGO_PROFILE_DEV_STRIP="${CARGO_PROFILE_DEV_STRIP:-symbols}" \
        trunk build
fi

# 3b. Verify 12-WASM & 12-worker-manifest bundle integrity on `e2ee_chat_web/dist`.
verify_web_bundle() {
    dist_dir="$1"
    assets_dir="$dist_dir/assets"
    index_html="$dist_dir/index.html"

    [ -f "$index_html" ] || { printf 'e2e.sh: missing %s\n' "$index_html" >&2; exit 1; }
    [ -f "$dist_dir/manifest.webmanifest" ] || { printf 'e2e.sh: missing root %s/manifest.webmanifest\n' "$dist_dir" >&2; exit 1; }
    [ -f "$dist_dir/media-worker.js" ] || { printf 'e2e.sh: missing root %s/media-worker.js\n' "$dist_dir" >&2; exit 1; }
    [ -f "$dist_dir/_headers" ] || { printf 'e2e.sh: missing root %s/_headers\n' "$dist_dir" >&2; exit 1; }
    [ -d "$assets_dir" ] || { printf 'e2e.sh: missing %s\n' "$assets_dir" >&2; exit 1; }

    # Assert exactly 12 hashed `*_bg.wasm` binaries exist in `dist/assets/`.
    wasm_total=0
    for wasm_file in "$assets_dir"/*_bg.wasm; do
        [ -f "$wasm_file" ] || continue
        wasm_total=$((wasm_total + 1))
    done
    if [ "$wasm_total" -ne 12 ]; then
        printf 'e2e.sh: expected exactly 12 *_bg.wasm files in %s, found %d\n' "$assets_dir" "$wasm_total" >&2
        ls -la "$assets_dir"/*_bg.wasm >&2 || true
        exit 1
    fi

    for expected_bin in \
        e2ee_chat_web \
        vault_kdf \
        slh_signer \
        preview_pdf \
        preview_audio \
        preview_search \
        preview_diagram \
        preview_markdown \
        preview_code_web \
        preview_code_systems \
        preview_code_apps \
        preview_code_scripts
    do
        match_count=0
        for candidate in "$assets_dir/${expected_bin}-"*_bg.wasm; do
            [ -f "$candidate" ] || continue
            base="$(basename "$candidate")"
            hash_part="${base#"${expected_bin}-"}"
            hash_part="${hash_part%_bg.wasm}"
            case "$hash_part" in
                [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]*)
                    case "$hash_part" in
                        *[!0-9a-f]*)
                            printf 'e2e.sh: non-hex hash in WASM filename: %s\n' "$base" >&2
                            exit 1
                            ;;
                    esac
                    match_count=$((match_count + 1))
                    ;;
                *)
                    printf 'e2e.sh: unhashed or short-hash WASM filename: %s\n' "$base" >&2
                    exit 1
                    ;;
            esac
        done
        if [ "$match_count" -ne 1 ]; then
            printf 'e2e.sh: expected 1 hashed %s-*_bg.wasm in %s, found %d\n' \
                "$expected_bin" "$assets_dir" "$match_count" >&2
            exit 1
        fi
    done

    # Assert zero inline `<script>` tags exist in `dist/index.html`.
    awk '
    { html = (NR == 1 ? $0 : html "\n" $0) }
    END {
        lower = tolower(html)
        pos = 1
        script_count = 0
        while (match(substr(lower, pos), /<script([ \t\r\n>\/]|$)/)) {
            start = pos + RSTART - 1
            rest_lower = substr(lower, start)
            rest_orig = substr(html, start)
            gt = index(rest_orig, ">")
            if (gt == 0) {
                print "e2e.sh: unclosed <script> tag in index.html" > "/dev/stderr"
                exit 1
            }
            open_tag = substr(rest_orig, 1, gt)
            if (tolower(open_tag) !~ /[ \t\r\n]src[ \t\r\n]*=[ \t\r\n]*"[^"]+"/) {
                print "e2e.sh: inline <script> tag without src found in index.html" > "/dev/stderr"
                exit 1
            }
            after_gt = substr(rest_lower, gt + 1)
            close_pos = index(after_gt, "</script>")
            if (close_pos == 0) {
                print "e2e.sh: missing </script> closing tag in index.html" > "/dev/stderr"
                exit 1
            }
            body = substr(rest_orig, gt + 1, close_pos - 1)
            gsub(/[ \t\r\n]/, "", body)
            if (length(body) != 0) {
                print "e2e.sh: non-empty inline <script> body found in index.html" > "/dev/stderr"
                exit 1
            }
            script_count++
            pos = start + gt + close_pos + 8
        }
        if (script_count != 1) {
            printf("e2e.sh: expected 1 external <script> tag in index.html, found %d\n", script_count) > "/dev/stderr"
            exit 1
        }
    }
    ' "$index_html"

    # Assert `<meta name="e2ee-worker-manifest">` contains all 12 expected worker keys
    # pointing to existing hashed `/assets/*_loader.js` or `/assets/call-crypto-worker-*.js` files.
    node - "$dist_dir" <<'EOF'
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const distDir = process.argv[2];
const html = fs.readFileSync(path.join(distDir, 'index.html'), 'utf8');
const match = html.match(/<meta\s+name="e2ee-worker-manifest"\s+content='([^']+)'\s*\/?>/);
if (!match) {
  console.error('e2e.sh: missing <meta name="e2ee-worker-manifest"> in dist/index.html');
  process.exit(1);
}
const manifest = JSON.parse(match[1]);
const expectedKeys = [
  'vault_kdf',
  'slh_signer',
  'call-crypto',
  'pdf',
  'audio',
  'search',
  'diagram',
  'markdown',
  'code_web',
  'code_systems',
  'code_apps',
  'code_scripts',
].sort();
const actualKeys = Object.keys(manifest).sort();
if (JSON.stringify(actualKeys) !== JSON.stringify(expectedKeys)) {
  console.error(
    `e2e.sh: worker manifest keys mismatch.\n  expected: ${expectedKeys.join(', ')}\n  actual:   ${actualKeys.join(', ')}`,
  );
  process.exit(1);
}
for (const key of expectedKeys) {
  const url = manifest[key];
  let pattern;
  if (key === 'call-crypto') {
    pattern = /^\/assets\/call-crypto-worker-[0-9a-f]{8,}\.js$/;
  } else {
    const expectedPrefix = key === 'vault_kdf' || key === 'slh_signer' ? key : `preview_${key}`;
    pattern = new RegExp(`^/assets/${expectedPrefix}-[0-9a-f]{8,}_loader\\.js$`);
  }
  if (typeof url !== 'string' || !pattern.test(url)) {
    console.error(`e2e.sh: invalid worker manifest URL for "${key}": ${String(url)}`);
    process.exit(1);
  }
  const diskPath = path.join(distDir, url.slice(1));
  if (!fs.existsSync(diskPath)) {
    console.error(`e2e.sh: worker script missing on disk for "${key}": ${diskPath}`);
    process.exit(1);
  }
}

// Assert PWA web app manifest is valid JSON with hashed `/assets/*.png` icons on disk.
const webManifest = JSON.parse(fs.readFileSync(path.join(distDir, 'manifest.webmanifest'), 'utf8'));
if (webManifest.start_url !== '/' || webManifest.display !== 'standalone') {
  console.error('e2e.sh: invalid PWA manifest start_url/display');
  process.exit(1);
}
if (!Array.isArray(webManifest.icons) || webManifest.icons.length < 4) {
  console.error('e2e.sh: expected at least 4 PWA manifest icons');
  process.exit(1);
}
for (const icon of webManifest.icons) {
  if (typeof icon.src !== 'string' || !/^\/assets\/[a-z0-9_-]+-[0-9a-f]{8,}\.png$/.test(icon.src)) {
    console.error(`e2e.sh: invalid hashed manifest icon URL: ${String(icon.src)}`);
    process.exit(1);
  }
  const iconDiskPath = path.join(distDir, icon.src.slice(1));
  if (!fs.existsSync(iconDiskPath)) {
    console.error(`e2e.sh: manifest icon missing on disk: ${iconDiskPath}`);
    process.exit(1);
  }
}
const appleIconMatch = html.match(/<link\s+rel="apple-touch-icon"[^>]*href="([^"]+)"/);
if (!appleIconMatch || !/^\/assets\/apple-touch-icon-[0-9a-f]{8,}\.png$/.test(appleIconMatch[1])) {
  console.error('e2e.sh: missing or unhashed apple-touch-icon in dist/index.html');
  process.exit(1);
}
if (!fs.existsSync(path.join(distDir, appleIconMatch[1].slice(1)))) {
  console.error(`e2e.sh: apple-touch-icon missing on disk: ${appleIconMatch[1]}`);
  process.exit(1);
}

// Assert `media-worker.js` has stamped core app-shell cache manifest excluding `preview_*`.
const swSrc = fs.readFileSync(path.join(distDir, 'media-worker.js'), 'utf8');
const swVerMatch = swSrc.match(/^const APP_SHELL_VERSION = '([0-9a-f]{8,})';$/m);
const swAssetsMatch = swSrc.match(/^const APP_SHELL_ASSETS = (\[.*\]);$/m);
if (!swVerMatch || !swAssetsMatch) {
  console.error('e2e.sh: missing stamped APP_SHELL_VERSION or APP_SHELL_ASSETS in dist/media-worker.js');
  process.exit(1);
}
const shellAssets = JSON.parse(swAssetsMatch[1]);

function hashSnippetDir(dirPath) {
  const relFiles = [];
  (function walk(cur, prefix) {
    for (const entry of fs.readdirSync(cur, { withFileTypes: true })) {
      const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
      const full = path.join(cur, entry.name);
      if (entry.isDirectory()) {
        walk(full, rel);
      } else if (entry.isFile()) {
        relFiles.push(rel);
      } else {
        console.error(`e2e.sh: unexpected non-regular entry in snippet dir: ${full}`);
        process.exit(1);
      }
    }
  })(dirPath, '');
  relFiles.sort((a, b) => Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8')));
  if (relFiles.length === 0) {
    console.error(`e2e.sh: empty snippet directory: ${dirPath}`);
    process.exit(1);
  }
  const manifest = relFiles
    .map((rel) => {
      const fileSha = crypto
        .createHash('sha256')
        .update(fs.readFileSync(path.join(dirPath, rel)))
        .digest('hex');
      return `${fileSha}  ${rel}\n`;
    })
    .join('');
  return crypto.createHash('sha256').update(manifest, 'utf8').digest('hex').slice(0, 16);
}

const snippetsRoot = path.join(distDir, 'assets', 'snippets');
const expectedSnippets = [];
let snippetDirCount = 0;
if (fs.existsSync(snippetsRoot)) {
  const snippetEntries = fs
    .readdirSync(snippetsRoot, { withFileTypes: true })
    .sort((a, b) => Buffer.compare(Buffer.from(a.name, 'utf8'), Buffer.from(b.name, 'utf8')));
  for (const entry of snippetEntries) {
    const dirPath = path.join(snippetsRoot, entry.name);
    if (!entry.isDirectory()) {
      console.error(`e2e.sh: unexpected non-directory entry under /assets/snippets/: ${entry.name}`);
      process.exit(1);
    }
    const dirMatch = entry.name.match(/^(.+)-([0-9a-f]{16})$/);
    if (!dirMatch) {
      console.error(`e2e.sh: snippet directory missing 16-hex content hash: ${entry.name}`);
      process.exit(1);
    }
    const expectedHash = hashSnippetDir(dirPath);
    if (dirMatch[2] !== expectedHash) {
      console.error(
        `e2e.sh: snippet directory content hash mismatch for ${entry.name} (expected ${expectedHash})`,
      );
      process.exit(1);
    }
    snippetDirCount += 1;
    (function collectJs(cur, prefix) {
      const subs = fs
        .readdirSync(cur, { withFileTypes: true })
        .sort((a, b) => Buffer.compare(Buffer.from(a.name, 'utf8'), Buffer.from(b.name, 'utf8')));
      for (const sub of subs) {
        const rel = prefix ? `${prefix}/${sub.name}` : sub.name;
        const full = path.join(cur, sub.name);
        if (sub.isDirectory()) {
          collectJs(full, rel);
        } else if (sub.isFile() && sub.name.endsWith('.js')) {
          expectedSnippets.push(`/assets/snippets/${entry.name}/${rel}`);
        }
      }
    })(dirPath, '');
  }
}
expectedSnippets.sort((a, b) => Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8')));

const mainJsFiles = fs
  .readdirSync(path.join(distDir, 'assets'))
  .filter((name) => /^e2ee_chat_web-[0-9a-f]{8,}\.js$/.test(name));
if (mainJsFiles.length !== 1) {
  console.error(`e2e.sh: expected 1 hashed e2ee_chat_web-*.js, found ${mainJsFiles.length}`);
  process.exit(1);
}
const mainJsUrl = `/assets/${mainJsFiles[0]}`;
const mainJsRaw = fs.readFileSync(path.join(distDir, 'assets', mainJsFiles[0]));
const mainJsSrc = mainJsRaw.toString('utf8');
if (snippetDirCount > 0) {
  const expectedMainJsHash = crypto.createHash('sha256').update(mainJsRaw).digest('hex').slice(0, 16);
  if (mainJsFiles[0] !== `e2ee_chat_web-${expectedMainJsHash}.js`) {
    console.error(
      `e2e.sh: main JS bundle hash mismatch: ${mainJsFiles[0]} (expected e2ee_chat_web-${expectedMainJsHash}.js)`,
    );
    process.exit(1);
  }
}
for (const m of mainJsSrc.matchAll(/\.\/snippets\/([^"'\s;)]+)/g)) {
  const snippetPath = path.join(distDir, 'assets', 'snippets', m[1]);
  if (!fs.existsSync(snippetPath)) {
    console.error(`e2e.sh: main JS references missing snippet file: ${m[0]}`);
    process.exit(1);
  }
  if (m[1].endsWith('.js') && !shellAssets.includes(`/assets/snippets/${m[1]}`)) {
    console.error(`e2e.sh: main JS snippet import missing from APP_SHELL_ASSETS: /assets/snippets/${m[1]}`);
    process.exit(1);
  }
}
const preloadMatch = html.match(/<link\s+rel="modulepreload"\s+href="([^"]+)"/);
if (!preloadMatch || preloadMatch[1] !== mainJsUrl) {
  console.error(
    `e2e.sh: index.html modulepreload (${String(preloadMatch?.[1])}) does not match ${mainJsUrl}`,
  );
  process.exit(1);
}
const initScriptMatch = html.match(/<script\s+type="module"\s+src="(\/assets\/init-[0-9a-f]{8,}\.js)"/);
if (!initScriptMatch) {
  console.error('e2e.sh: missing hashed init-*.js <script> tag in dist/index.html');
  process.exit(1);
}
const initJsSrc = fs.readFileSync(path.join(distDir, initScriptMatch[1].slice(1)), 'utf8');
if (!initJsSrc.includes(`"${mainJsUrl}"`) && !initJsSrc.includes(`'${mainJsUrl}'`)) {
  console.error(`e2e.sh: ${initScriptMatch[1]} does not import ${mainJsUrl}`);
  process.exit(1);
}
if (!shellAssets.includes(mainJsUrl)) {
  console.error(`e2e.sh: APP_SHELL_ASSETS missing main JS bundle ${mainJsUrl}`);
  process.exit(1);
}
const expectedShellCount = 16 + expectedSnippets.length;
if (!Array.isArray(shellAssets) || shellAssets.length !== expectedShellCount) {
  console.error(
    `e2e.sh: expected ${expectedShellCount} core APP_SHELL_ASSETS in media-worker.js, found ${shellAssets.length}`,
  );
  process.exit(1);
}
if (!shellAssets.some((u) => /^\/assets\/call-crypto-worker-[0-9a-f]{8,}\.js$/.test(u))) {
  console.error('e2e.sh: missing hashed call-crypto-worker entry in APP_SHELL_ASSETS');
  process.exit(1);
}
for (const snippetUrl of expectedSnippets) {
  if (!shellAssets.includes(snippetUrl)) {
    console.error(`e2e.sh: missing wasm-bindgen inline snippet in APP_SHELL_ASSETS: ${snippetUrl}`);
    process.exit(1);
  }
}
for (const assetUrl of shellAssets) {
  if (typeof assetUrl !== 'string' || assetUrl.includes('preview_')) {
    console.error(`e2e.sh: unexpected preview or non-string entry in APP_SHELL_ASSETS: ${String(assetUrl)}`);
    process.exit(1);
  }
  if (!/^\/assets\/.+-[0-9a-f]{8,}/.test(assetUrl) || !fs.existsSync(path.join(distDir, assetUrl.slice(1)))) {
    console.error(`e2e.sh: missing or unhashed APP_SHELL_ASSETS entry: ${assetUrl}`);
    process.exit(1);
  }
}
EOF

    printf 'Verified web bundle integrity: 12 hashed *_bg.wasm files, 12 worker manifest entries, 0 inline <script> tags, PWA manifest + 5 hashed icons, core app-shell SW cache, root media-worker.js & _headers present.\n'
}

run verify_web_bundle "$REPO_ROOT/e2ee_chat_web/dist"

# 4. Run Playwright suite against local `wrangler dev`.
cd "$REPO_ROOT/e2ee_chat_web/e2e"
if [ ! -x node_modules/.bin/playwright ]; then
    run npm ci
fi
run npx playwright test "$@"
