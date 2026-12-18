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
if [ ! -x node_modules/.bin/cf ]; then
    run npm ci
fi

cd "$REPO_ROOT/e2ee_chat_web"
if [ "${E2E_RELEASE_BUILD:-0}" = "1" ]; then
    run trunk build --release
else
    # Size-optimized, symbol-stripped dev build keeps all WASM workers (including
    # `preview_diagram_bg.wasm`, which is 29 MiB with `debuginfo` vs 17 MiB with `symbols`)
    # comfortably under Cloudflare Workers' 25 MiB static-asset cap for `cf dev -- --assets`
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

function tokenizeJs(src, label) {
  const tokens = [];
  const len = src.length;
  let i = 0;
  let braceDepth = 0;
  const templateBraceStack = [];
  const parenControlStack = [];
  const controlParenKeywords = new Set(['if', 'while', 'for', 'with']);
  const regexAllowedKeywords = new Set([
    'return', 'throw', 'case', 'default', 'delete', 'void', 'typeof',
    'yield', 'await', 'in', 'instanceof', 'new', 'of', 'else', 'do',
  ]);
  const exprBraceKeywords = new Set([
    'return', 'throw', 'case', 'delete', 'void', 'typeof',
    'yield', 'await', 'in', 'instanceof', 'of',
  ]);
  const exprBracePunct = new Set([
    '=', '(', '[', ',', ':', '?', '!', '~', '+', '-', '*', '/', '%', '&', '|', '^', '<', '>',
    '=>', '==', '!=', '===', '!==', '<=', '>=', '&&', '||', '??', '**',
    '<<', '>>', '>>>', '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=', '<<=', '>>=', '>>>=',
    '**=', '&&=', '||=', '??=', '...',
  ]);
  const braceKindStack = [];
  const regexDisallowPunct = new Set([')', ']', '++', '--']);
  const memberPunct = new Set(['.', '?.', '#']);
  const punct3 = new Set(['===', '!==', '>>>', '...', '<<=', '>>=', '**=', '&&=', '||=', '??=']);
  const punct2 = new Set([
    '++', '--', '=>', '==', '!=', '<=', '>=', '&&', '||', '??', '**',
    '<<', '>>', '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=',
  ]);

  function failParse(msg) {
    console.error(`e2e.sh: ${msg}`);
    process.exit(1);
  }

  const lastToken = () => (tokens.length > 0 ? tokens[tokens.length - 1] : null);
  const isIdentStart = (ch, code) =>
    (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch === '_' || ch === '$' || code >= 0x80;
  const isIdentPart = (ch, code) => isIdentStart(ch, code) || (ch >= '0' && ch <= '9');

  function opensExprBrace() {
    const prev = lastToken();
    if (!prev) return false;
    if (prev.type === 'template_head') return true;
    if (prev.type === 'punct') return exprBracePunct.has(prev.value);
    if (prev.type === 'ident') {
      const beforePrev = tokens.length >= 2 ? tokens[tokens.length - 2] : null;
      if (beforePrev && beforePrev.type === 'punct' && memberPunct.has(beforePrev.value)) {
        return false;
      }
      return exprBraceKeywords.has(prev.value);
    }
    return false;
  }

  function regexAllowed() {
    const prev = lastToken();
    if (!prev) return true;
    if (prev.type === 'punct') {
      if (prev.value === ')') return Boolean(prev.afterControl);
      if (prev.value === '}') return !prev.isExpr;
      return !regexDisallowPunct.has(prev.value);
    }
    if (prev.type === 'ident') {
      const beforePrev = tokens.length >= 2 ? tokens[tokens.length - 2] : null;
      if (beforePrev && beforePrev.type === 'punct' && memberPunct.has(beforePrev.value)) {
        return false;
      }
      return regexAllowedKeywords.has(prev.value);
    }
    return prev.type === 'template_head';
  }

  function decodeStringLiteral(raw) {
    const inner = raw.slice(1, -1);
    const simpleEsc = { n: '\n', r: '\r', t: '\t', b: '\b', f: '\f', v: '\v' };
    let out = '';
    for (let k = 0; k < inner.length; k++) {
      const ch = inner[k];
      if (ch !== '\\') {
        out += ch;
        continue;
      }
      if (++k >= inner.length) break;
      const esc = inner[k];
      if (esc === '\r') {
        if (inner[k + 1] === '\n') k++;
      } else if (esc === '\n' || esc === '\u2028' || esc === '\u2029') {
        // Line continuation
      } else if (simpleEsc[esc]) {
        out += simpleEsc[esc];
      } else if (esc === '0' && !/[0-9]/.test(inner[k + 1] || '')) {
        out += '\0';
      } else if (esc === 'x' && /^[0-9a-fA-F]{2}$/.test(inner.slice(k + 1, k + 3))) {
        out += String.fromCharCode(parseInt(inner.slice(k + 1, k + 3), 16));
        k += 2;
      } else if (esc === 'u' && inner[k + 1] === '{') {
        const endBrace = inner.indexOf('}', k + 2);
        if (endBrace !== -1) {
          out += String.fromCodePoint(parseInt(inner.slice(k + 2, endBrace), 16));
          k = endBrace;
        }
      } else if (esc === 'u' && /^[0-9a-fA-F]{4}$/.test(inner.slice(k + 1, k + 5))) {
        out += String.fromCharCode(parseInt(inner.slice(k + 1, k + 5), 16));
        k += 4;
      } else {
        out += esc;
      }
    }
    return out;
  }

  function scanTemplateChunk(start, isOpening) {
    while (i < len) {
      const ch = src[i];
      if (ch === '\\') {
        i += src[i + 1] === '\r' && src[i + 2] === '\n' ? 3 : 2;
        continue;
      }
      if (ch === '`') {
        i++;
        if (isOpening) {
          tokens.push({
            type: 'template_nosub',
            quote: '`',
            value: decodeStringLiteral(src.slice(start, i)),
            start,
            end: i,
            braceDepth,
          });
        } else {
          tokens.push({ type: 'template_tail', start, end: i, braceDepth });
        }
        return;
      }
      if (ch === '$' && src[i + 1] === '{') {
        i += 2;
        tokens.push({ type: 'template_head', start, end: i, braceDepth });
        braceDepth++;
        templateBraceStack.push(braceDepth);
        return;
      }
      i++;
    }
    failParse(`unterminated template literal in ${label} at offset ${start}`);
  }

  if (src.startsWith('#!')) {
    while (i < len && src[i] !== '\n' && src[i] !== '\r') i++;
  }

  while (i < len) {
    const ch = src[i];
    if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r' || ch === '\f' || ch === '\v' || ch === '\ufeff') {
      i++;
      continue;
    }
    if (ch === '/') {
      if (src[i + 1] === '/') {
        i += 2;
        while (i < len && src[i] !== '\n' && src[i] !== '\r') i++;
        continue;
      }
      if (src[i + 1] === '*') {
        i += 2;
        while (i < len && !(src[i] === '*' && src[i + 1] === '/')) i++;
        if (i >= len) failParse(`unterminated block comment in ${label}`);
        i += 2;
        continue;
      }
      if (regexAllowed()) {
        const start = i++;
        let inClass = false;
        let closed = false;
        while (i < len) {
          const rc = src[i];
          if (rc === '\\') {
            i += 2;
            continue;
          }
          if (rc === '[') inClass = true;
          else if (rc === ']') inClass = false;
          else if (rc === '/' && !inClass) {
            i++;
            while (i < len && /[a-zA-Z]/.test(src[i])) i++;
            closed = true;
            break;
          } else if (rc === '\n' || rc === '\r') {
            failParse(`unterminated regex literal in ${label} at offset ${start}`);
          }
          i++;
        }
        if (!closed) failParse(`unterminated regex literal in ${label} at offset ${start}`);
        tokens.push({ type: 'regex', start, end: i, braceDepth });
        continue;
      }
    }
    if (ch === "'" || ch === '"') {
      const start = i++;
      let closed = false;
      while (i < len) {
        const sc = src[i];
        if (sc === '\\') {
          i += src[i + 1] === '\r' && src[i + 2] === '\n' ? 3 : 2;
          continue;
        }
        if (sc === ch) {
          i++;
          closed = true;
          break;
        }
        if (sc === '\n' || sc === '\r') failParse(`unterminated string literal in ${label} at offset ${start}`);
        i++;
      }
      if (!closed) failParse(`unterminated string literal in ${label} at offset ${start}`);
      tokens.push({
        type: 'string',
        quote: ch,
        value: decodeStringLiteral(src.slice(start, i)),
        start,
        end: i,
        braceDepth,
      });
      continue;
    }
    if (ch === '`') {
      scanTemplateChunk(i++, true);
      continue;
    }
    if (ch === '{') {
      braceKindStack.push(opensExprBrace() ? 'expr' : 'block');
      tokens.push({ type: 'punct', value: '{', start: i, end: i + 1, braceDepth });
      braceDepth++;
      i++;
      continue;
    }
    if (ch === '}') {
      const start = i++;
      if (templateBraceStack.length > 0 && templateBraceStack[templateBraceStack.length - 1] === braceDepth) {
        templateBraceStack.pop();
        braceDepth--;
        scanTemplateChunk(start, false);
        continue;
      }
      braceDepth--;
      const kind = braceKindStack.length > 0 ? braceKindStack.pop() : 'block';
      tokens.push({ type: 'punct', value: '}', start, end: i, braceDepth, isExpr: kind === 'expr' });
      continue;
    }
    if (ch === '(') {
      const prev = lastToken();
      const beforePrev = tokens.length >= 2 ? tokens[tokens.length - 2] : null;
      const prevIsMember = beforePrev && beforePrev.type === 'punct' && memberPunct.has(beforePrev.value);
      const isControl = !prevIsMember && Boolean(
        prev && prev.type === 'ident' && (
          controlParenKeywords.has(prev.value) ||
          (prev.value === 'await' && beforePrev && beforePrev.type === 'ident' && beforePrev.value === 'for')
        ),
      );
      parenControlStack.push(isControl);
      tokens.push({ type: 'punct', value: '(', start: i, end: i + 1, braceDepth });
      i++;
      continue;
    }
    if (ch === ')') {
      const afterControl = parenControlStack.length > 0 ? parenControlStack.pop() : false;
      tokens.push({ type: 'punct', value: ')', start: i, end: i + 1, braceDepth, afterControl });
      i++;
      continue;
    }
    if ((ch >= '0' && ch <= '9') || (ch === '.' && src[i + 1] >= '0' && src[i + 1] <= '9')) {
      const start = i++;
      while (i < len) {
        const nc = src[i];
        if ((nc === 'e' || nc === 'E') && (src[i + 1] === '+' || src[i + 1] === '-')) i += 2;
        else if (/[0-9a-zA-Z_.]/.test(nc)) i++;
        else break;
      }
      tokens.push({ type: 'number', start, end: i, braceDepth });
      continue;
    }
    if (isIdentStart(ch, src.charCodeAt(i))) {
      const start = i++;
      while (i < len && isIdentPart(src[i], src.charCodeAt(i))) i++;
      tokens.push({ type: 'ident', value: src.slice(start, i), start, end: i, braceDepth });
      continue;
    }
    const two = src.slice(i, i + 2);
    let p = ch;
    if (src.slice(i, i + 4) === '>>>=') p = '>>>=';
    else if (punct3.has(src.slice(i, i + 3))) p = src.slice(i, i + 3);
    else if (two === '?.' && !(src[i + 2] >= '0' && src[i + 2] <= '9')) p = '?.';
    else if (punct2.has(two)) p = two;
    tokens.push({ type: 'punct', value: p, start: i, end: i + p.length, braceDepth });
    i += p.length;
  }

  if (braceDepth !== 0) {
    failParse(`unbalanced braces while parsing ${label} (braceDepth=${braceDepth})`);
  }
  return tokens;
}

function extractEsmSpecifiers(tokens) {
  const specs = [];
  const importBindings = new Map();
  const n = tokens.length;
  const isPunct = (idx, val) => idx < n && tokens[idx].type === 'punct' && tokens[idx].value === val;
  const isIdent = (idx, val) =>
    idx < n && tokens[idx].type === 'ident' && (val === undefined || tokens[idx].value === val);

  for (let i = 0; i < n; i++) {
    const tok = tokens[i];
    if (tok.type !== 'ident') continue;
    const prev = i > 0 ? tokens[i - 1] : null;
    if (prev && prev.type === 'punct' && (prev.value === '.' || prev.value === '?.' || prev.value === '#')) {
      continue;
    }

    if (
      tok.value === 'import' &&
      isPunct(i + 1, '(') &&
      i + 2 < n &&
      (tokens[i + 2].type === 'string' || tokens[i + 2].type === 'template_nosub') &&
      (isPunct(i + 3, ')') || isPunct(i + 3, ','))
    ) {
      specs.push({ kind: 'dynamic-import', token: tokens[i + 2] });
      continue;
    }

    if (tok.value === 'import' && tok.braceDepth === 0) {
      if (i + 1 >= n || isPunct(i + 1, '.')) continue;
      if (tokens[i + 1].type === 'string') {
        specs.push({ kind: 'import', token: tokens[i + 1] });
        continue;
      }
      let j = i + 1;
      let innerBrace = 0;
      const boundIdents = [];
      while (j < n) {
        const t = tokens[j];
        if (innerBrace === 0) {
          if (isIdent(j, 'from') && j + 1 < n && tokens[j + 1].type === 'string') {
            const specTok = tokens[j + 1];
            specs.push({ kind: 'import', token: specTok });
            for (const ident of boundIdents) importBindings.set(ident, specTok);
            i = j + 1;
            break;
          }
          if (isPunct(j, '{')) {
            innerBrace++;
          } else if (isPunct(j, '*')) {
            if (isIdent(j + 1, 'as') && isIdent(j + 2)) {
              boundIdents.push(tokens[j + 2].value);
              j += 2;
            }
          } else if (isPunct(j, ',')) {
            // continue import clause
          } else if (t.type === 'ident') {
            if (j === i + 1 && (isIdent(j + 1, 'from') || isPunct(j + 1, ','))) {
              boundIdents.push(t.value);
            }
          } else {
            break;
          }
        } else {
          if (isPunct(j, '{')) innerBrace++;
          else if (isPunct(j, '}')) innerBrace--;
        }
        j++;
      }
      continue;
    }

    if (tok.value === 'export' && tok.braceDepth === 0) {
      if (isPunct(i + 1, '*')) {
        let j = i + 2;
        if (isIdent(j, 'as') && j + 1 < n && (tokens[j + 1].type === 'ident' || tokens[j + 1].type === 'string')) {
          j += 2;
        }
        if (isIdent(j, 'from') && j + 1 < n && tokens[j + 1].type === 'string') {
          specs.push({ kind: 'export', token: tokens[j + 1] });
          i = j + 1;
        }
      } else if (isPunct(i + 1, '{')) {
        let j = i + 2;
        let innerBrace = 1;
        while (j < n && innerBrace > 0) {
          if (isPunct(j, '{')) innerBrace++;
          else if (isPunct(j, '}')) innerBrace--;
          j++;
        }
        if (isIdent(j, 'from') && j + 1 < n && tokens[j + 1].type === 'string') {
          specs.push({ kind: 'export', token: tokens[j + 1] });
          i = j + 1;
        }
      }
    }
  }

  return { specs, importBindings };
}

function extractWbgGetImportsKeys(tokens) {
  const n = tokens.length;
  const isPunct = (idx, val) => idx < n && tokens[idx].type === 'punct' && tokens[idx].value === val;
  const isIdent = (idx, val) =>
    idx < n && tokens[idx].type === 'ident' && (val === undefined || tokens[idx].value === val);

  let fnBodyStart = -1;
  let fnBodyEnd = -1;
  let fnBodyDepth = -1;
  for (let i = 0; i + 4 < n; i++) {
    if (isIdent(i, 'function') && isIdent(i + 1, '__wbg_get_imports') && isPunct(i + 2, '(')) {
      let j = i + 3;
      for (let pDepth = 1; j < n && pDepth > 0; j++) {
        if (isPunct(j, '(')) pDepth++;
        else if (isPunct(j, ')')) pDepth--;
      }
      if (isPunct(j, '{')) {
        fnBodyStart = j;
        fnBodyDepth = tokens[j].braceDepth + 1;
        for (let k = j + 1; k < n; k++) {
          if (isPunct(k, '}') && tokens[k].braceDepth === fnBodyDepth - 1) {
            fnBodyEnd = k;
            break;
          }
        }
        break;
      }
    }
  }
  if (fnBodyStart === -1 || fnBodyEnd === -1) return null;

  const entries = [];
  const readSimpleIdentValue = (valIdx, terminators) => {
    if (valIdx >= fnBodyEnd || tokens[valIdx].type !== 'ident') return null;
    const after = valIdx + 1 < fnBodyEnd ? tokens[valIdx + 1] : null;
    if (!after || (after.type === 'punct' && terminators.includes(after.value))) {
      return tokens[valIdx].value;
    }
    return null;
  };

  function collectObjectLiteralProps(openBraceIdx) {
    const propDepth = tokens[openBraceIdx].braceDepth + 1;
    let expectKey = true;
    let parenDepth = 0;
    let bracketDepth = 0;
    for (let k = openBraceIdx + 1; k < fnBodyEnd; k++) {
      const t = tokens[k];
      if (t.type === 'punct' && t.value === '}' && t.braceDepth === propDepth - 1) return k;
      if (t.braceDepth !== propDepth) continue;
      if (parenDepth === 0 && bracketDepth === 0) {
        if (expectKey) {
          if ((t.type === 'string' || t.type === 'ident') && isPunct(k + 1, ':')) {
            entries.push({
              key: t.value,
              isString: t.type === 'string',
              token: t,
              valueIdent: readSimpleIdentValue(k + 2, [',', '}']),
            });
            expectKey = false;
            k += 1;
            continue;
          }
          if (isPunct(k, '[') && k + 3 < fnBodyEnd && tokens[k + 1].type === 'string' && isPunct(k + 2, ']') && isPunct(k + 3, ':')) {
            entries.push({
              key: tokens[k + 1].value,
              isString: true,
              token: tokens[k + 1],
              valueIdent: readSimpleIdentValue(k + 4, [',', '}']),
            });
            expectKey = false;
            k += 3;
            continue;
          }
          expectKey = false;
        } else if (t.type === 'punct' && t.value === ',') {
          expectKey = true;
          continue;
        }
      }
      if (t.type === 'punct') {
        if (t.value === '(') parenDepth++;
        else if (t.value === ')' && parenDepth > 0) parenDepth--;
        else if (t.value === '[') bracketDepth++;
        else if (t.value === ']' && bracketDepth > 0) bracketDepth--;
      }
    }
    return fnBodyEnd;
  }

  const returnedIdents = new Set();
  for (let k = fnBodyStart + 1; k < fnBodyEnd; k++) {
    const t = tokens[k];
    if (t.braceDepth !== fnBodyDepth || t.type !== 'ident' || t.value !== 'return') continue;
    let nextIdx = k + 1;
    while (nextIdx < fnBodyEnd && isPunct(nextIdx, '(')) nextIdx++;
    if (isPunct(nextIdx, '{')) k = collectObjectLiteralProps(nextIdx);
    else if (isIdent(nextIdx)) returnedIdents.add(tokens[nextIdx].value);
  }

  if (returnedIdents.size > 0) {
    for (let k = fnBodyStart + 1; k < fnBodyEnd; k++) {
      const t = tokens[k];
      if (t.braceDepth !== fnBodyDepth || t.type !== 'ident' || !returnedIdents.has(t.value)) continue;
      if (isPunct(k + 1, '=') && isPunct(k + 2, '{')) {
        k = collectObjectLiteralProps(k + 2);
      } else if (isPunct(k + 1, '[') && k + 4 < fnBodyEnd && tokens[k + 2].type === 'string' && isPunct(k + 3, ']') && isPunct(k + 4, '=')) {
        entries.push({
          key: tokens[k + 2].value,
          isString: true,
          token: tokens[k + 2],
          valueIdent: readSimpleIdentValue(k + 5, [';', ',']),
        });
      } else if (isPunct(k + 1, '.') && isIdent(k + 2) && isPunct(k + 3, '=')) {
        entries.push({
          key: tokens[k + 2].value,
          isString: false,
          token: tokens[k + 2],
          valueIdent: readSimpleIdentValue(k + 4, [';', ',']),
        });
      }
    }
  }

  return entries;
}

const assetsDir = path.join(distDir, 'assets');
const mainJsFiles = fs
  .readdirSync(assetsDir)
  .filter((name) => /^e2ee_chat_web-[0-9a-f]{8,}\.js$/.test(name));
if (mainJsFiles.length !== 1) {
  console.error(`e2e.sh: expected 1 hashed e2ee_chat_web-*.js, found ${mainJsFiles.length}`);
  process.exit(1);
}
const mainWasmFiles = fs
  .readdirSync(assetsDir)
  .filter((name) => /^e2ee_chat_web-[0-9a-f]{8,}_bg\.wasm$/.test(name));
if (mainWasmFiles.length !== 1) {
  console.error(`e2e.sh: expected 1 hashed e2ee_chat_web-*_bg.wasm, found ${mainWasmFiles.length}`);
  process.exit(1);
}
const mainJsUrl = `/assets/${mainJsFiles[0]}`;
const mainJsRaw = fs.readFileSync(path.join(assetsDir, mainJsFiles[0]));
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

// Inspect ONLY ESM import/export specifiers (not `__wbg_get_imports()` WASM importObject keys)
// when verifying content-hashed snippet paths and `APP_SHELL_ASSETS` coverage.
const mainJsTokens = tokenizeJs(mainJsSrc, mainJsFiles[0]);
const { specs: mainJsSpecs, importBindings: mainJsBindings } = extractEsmSpecifiers(mainJsTokens);
let snippetEsmRefCount = 0;
for (const { token } of mainJsSpecs) {
  const spec = token.value;
  if (!spec.startsWith('./') && !spec.startsWith('../')) continue;
  const resolved = path.resolve(assetsDir, spec);
  const relFromSnippets = path.relative(snippetsRoot, resolved).split(path.sep).join('/');
  const targetsSnippets =
    spec.startsWith('./snippets/') ||
    (relFromSnippets && !relFromSnippets.startsWith('..') && !path.isAbsolute(relFromSnippets));
  if (!targetsSnippets) continue;

  if (!relFromSnippets || relFromSnippets.startsWith('..') || path.isAbsolute(relFromSnippets)) {
    console.error(`e2e.sh: main JS snippet ESM specifier escapes /assets/snippets/: ${spec}`);
    process.exit(1);
  }
  const dirName = relFromSnippets.split('/')[0];
  if (!/^.+-[0-9a-f]{16}$/.test(dirName)) {
    console.error(`e2e.sh: main JS snippet ESM specifier missing 16-hex content hash: ${spec}`);
    process.exit(1);
  }
  if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
    console.error(`e2e.sh: main JS ESM specifier references missing snippet file: ${spec}`);
    process.exit(1);
  }
  if (relFromSnippets.endsWith('.js') && !shellAssets.includes(`/assets/snippets/${relFromSnippets}`)) {
    console.error(
      `e2e.sh: main JS snippet import missing from APP_SHELL_ASSETS: /assets/snippets/${relFromSnippets}`,
    );
    process.exit(1);
  }
  snippetEsmRefCount += 1;
}

for (const snippetUrl of expectedSnippets) {
  const snippetPath = path.join(distDir, snippetUrl.slice(1));
  const snippetSrc = fs.readFileSync(snippetPath, 'utf8');
  const snippetTokens = tokenizeJs(snippetSrc, snippetUrl);
  const { specs: snippetSpecs } = extractEsmSpecifiers(snippetTokens);
  const snippetDir = path.dirname(snippetPath);
  for (const { token } of snippetSpecs) {
    const spec = token.value;
    if (!spec.startsWith('./') && !spec.startsWith('../')) continue;
    const resolved = path.resolve(snippetDir, spec);
    const relFromSnippets = path.relative(snippetsRoot, resolved).split(path.sep).join('/');
    if (!relFromSnippets || relFromSnippets.startsWith('..') || path.isAbsolute(relFromSnippets)) {
      continue;
    }
    const dirName = relFromSnippets.split('/')[0];
    if (!/^.+-[0-9a-f]{16}$/.test(dirName)) {
      console.error(`e2e.sh: snippet ${snippetUrl} references unhashed snippet dir: ${spec}`);
      process.exit(1);
    }
    if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
      console.error(`e2e.sh: snippet ${snippetUrl} references missing snippet file: ${spec}`);
      process.exit(1);
    }
    if (relFromSnippets.endsWith('.js') && !shellAssets.includes(`/assets/snippets/${relFromSnippets}`)) {
      console.error(
        `e2e.sh: snippet cross-import missing from APP_SHELL_ASSETS: /assets/snippets/${relFromSnippets}`,
      );
      process.exit(1);
    }
    snippetEsmRefCount += 1;
  }
}

if (snippetDirCount > 0 && snippetEsmRefCount < 1) {
  console.error('e2e.sh: snippet directories exist under /assets/snippets/ but no ESM import references them');
  process.exit(1);
}

// Confirm every WASM import module name (especially `./snippets/...`) in `e2ee_chat_web-*_bg.wasm`
// is present as a literal `importObject` property key inside `__wbg_get_imports()` of the paired
// `e2ee_chat_web-*.js` so global string rewriting can never break `WebAssembly.instantiate()`.
const mainWasmModule = new WebAssembly.Module(fs.readFileSync(path.join(assetsDir, mainWasmFiles[0])));
const mainWasmImports = WebAssembly.Module.imports(mainWasmModule);
const mainWasmModules = new Set(mainWasmImports.map((imp) => imp.module));
const wbgEntries = extractWbgGetImportsKeys(mainJsTokens);
if (mainWasmModules.size > 0 && !wbgEntries) {
  console.error(
    `e2e.sh: missing function __wbg_get_imports() in ${mainJsFiles[0]} (WASM imports ${mainWasmModules.size} module(s))`,
  );
  process.exit(1);
}
const wbgStringKeyEntries = new Map();
const wbgAllKeys = new Set();
for (const entry of wbgEntries || []) {
  wbgAllKeys.add(entry.key);
  if (entry.isString) {
    if (!wbgStringKeyEntries.has(entry.key)) {
      wbgStringKeyEntries.set(entry.key, []);
    }
    wbgStringKeyEntries.get(entry.key).push(entry);
  }
}
for (const modName of mainWasmModules) {
  if (modName.startsWith('./snippets/')) {
    const matchingEntries = wbgStringKeyEntries.get(modName);
    if (!matchingEntries || matchingEntries.length === 0) {
      console.error(
        `e2e.sh: WASM snippet import module "${modName}" in ${mainWasmFiles[0]} is missing as a literal importObject key in __wbg_get_imports() of ${mainJsFiles[0]}`,
      );
      process.exit(1);
    }
    for (const entry of matchingEntries) {
      if (entry.valueIdent && mainJsBindings.has(entry.valueIdent)) {
        const boundSpec = mainJsBindings.get(entry.valueIdent).value;
        const boundPath = path.resolve(assetsDir, boundSpec);
        const relFromSnippets = path.relative(snippetsRoot, boundPath).split(path.sep).join('/');
        if (
          !boundSpec.startsWith('./snippets/') ||
          !relFromSnippets ||
          relFromSnippets.startsWith('..') ||
          !fs.existsSync(boundPath) ||
          !fs.statSync(boundPath).isFile()
        ) {
          console.error(
            `e2e.sh: __wbg_get_imports() key "${modName}" binds ${entry.valueIdent} to missing or invalid snippet target "${boundSpec}"`,
          );
          process.exit(1);
        }
      }
    }
  } else if (!wbgAllKeys.has(modName)) {
    console.error(
      `e2e.sh: WASM import module "${modName}" in ${mainWasmFiles[0]} is missing from __wbg_get_imports() of ${mainJsFiles[0]}`,
    );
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

    printf 'Verified web bundle integrity: 12 hashed *_bg.wasm files, 12 worker manifest entries, 0 inline <script> tags, PWA manifest + 5 hashed icons, core app-shell SW cache, WebAssembly snippet import namespaces, root media-worker.js & _headers present.\n'
}

run verify_web_bundle "$REPO_ROOT/e2ee_chat_web/dist"

# 4. Run Playwright suite against local `cf dev`.
cd "$REPO_ROOT/e2ee_chat_web/e2e"
if [ ! -x node_modules/.bin/playwright ]; then
    run npm ci
fi
run npx playwright test "$@"
