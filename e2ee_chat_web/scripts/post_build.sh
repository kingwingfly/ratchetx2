#!/bin/sh
# Trunk post_build hook for content-hashed assets under strict CSP (zero inline scripts):
# 1. Locates the hashed main JS/WASM/CSS bundle under `$TRUNK_STAGING_DIR/assets/`, content-hashes
#    every `wasm-bindgen` snippet directory under `assets/snippets/*/`, rewrites only ESM
#    `./snippets/...` module specifiers (preserving WASM `importObject` keys in
#    `__wbg_get_imports()`), and re-hashes/renames the main JS bundle.
# 2. Rewrites `init.js` with the hashed main JS/WASM URLs BEFORE hashing `init.js` ->
#    `assets/init-<sha256>.js` and removes unhashed `init.js`.
# 3. Auto-discovers every `*_loader.js` worker (preview workers, `vault_kdf`, `slh_signer`),
#    content-hashes its JS/WASM/loader triplet into `assets/` with rooted URLs, hashes standalone
#    `call-crypto-worker.js` into `assets/call-crypto-worker-<sha256>.js`, and injects
#    `<meta name="e2ee-worker-manifest" content='...'>`.
# 3b. Content-hashes PWA PNG icons from `icons/` into `assets/`, rewrites `manifest.webmanifest`,
#     and removes unhashed `icons/`.
# 4. Rewrites `index.html`'s `apple-touch-icon`, `modulepreload`, and external `init-<hash>.js`
#    `<script>` tag, and stamps the core app-shell cache manifest into `media-worker.js`
#    (excluding all `preview_*` workers).
# 5. Asserts zero inline `<script>` tags, every referenced asset exists on disk under
#    `$TRUNK_STAGING_DIR`, zero unhashed files remain in `assets/`, and `media-worker.js` and
#    `manifest.webmanifest` stay unhashed at root.
set -eu

LC_ALL=C
export LC_ALL

SCRIPT_DIR="$(
    CDPATH= cd -- "$(dirname -- "$0")" &&
    pwd -P
)"
JS_TOKENIZE_HELPER="$SCRIPT_DIR/js_tokenize.cjs"
export JS_TOKENIZE_HELPER

fail() {
    printf 'post_build.sh: %s\n' "$1" >&2
    exit 1
}

# Compute a 16-hex SHA-256 content hash via Node (avoids shell pipeline exit-code masking).
hash_file_full() {
    node -e 'const c=require("node:crypto"),f=require("node:fs");process.stdout.write(c.createHash("sha256").update(f.readFileSync(process.argv[1])).digest("hex"));' "$1"
}

hash_file() {
    node -e 'const c=require("node:crypto"),f=require("node:fs");process.stdout.write(c.createHash("sha256").update(f.readFileSync(process.argv[1])).digest("hex").slice(0,16));' "$1"
}

is_hex_hash() {
    case "$1" in
        [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]*)
            case "$1" in
                *[!0-9a-f]*) return 1 ;;
                *) return 0 ;;
            esac
            ;;
        *) return 1 ;;
    esac
}

is_hex16() {
    [ "${#1}" -eq 16 ] && is_hex_hash "$1"
}

STAGE="${TRUNK_STAGING_DIR:-}"
[ -n "$STAGE" ] || fail "TRUNK_STAGING_DIR is not set"
[ -d "$STAGE" ] || fail "TRUNK_STAGING_DIR does not exist: $STAGE"

ASSETS="$STAGE/assets"
INDEX="$STAGE/index.html"
RAW_INIT="$STAGE/init.js"
RAW_CALL_WORKER="$STAGE/call-crypto-worker.js"
MANIFEST="$STAGE/manifest.webmanifest"
ICONS_DIR="$STAGE/icons"
SW="$STAGE/media-worker.js"

[ -f "$INDEX" ] || fail "missing $INDEX"
[ -f "$RAW_INIT" ] || fail "missing $RAW_INIT"
[ -f "$RAW_CALL_WORKER" ] || fail "missing $RAW_CALL_WORKER"
[ -f "$MANIFEST" ] || fail "missing unhashed root manifest.webmanifest"
[ -d "$ICONS_DIR" ] || fail "missing icons directory"
[ -f "$SW" ] || fail "missing unhashed root media-worker.js"
[ -f "$STAGE/_headers" ] || fail "missing root _headers"
[ -d "$ASSETS" ] || fail "missing $ASSETS directory (expected data-target-path=\"assets\")"
[ -f "$JS_TOKENIZE_HELPER" ] || fail "missing JS tokenizer helper: $JS_TOKENIZE_HELPER"
command -v node >/dev/null 2>&1 || fail "node is required for snippet ESM import rewriting and WebAssembly import verification"

PUBLIC_URL="${TRUNK_PUBLIC_URL:-/}"
case "$PUBLIC_URL" in
    /) ;;
    *) fail "unsupported TRUNK_PUBLIC_URL '$PUBLIC_URL': runtime service worker (/media-worker.js), /media/, and manifest.webmanifest require origin-root '/'" ;;
esac

# Relocate any worker bundles that Trunk may have emitted at staging root (defensive across
# Trunk versions if `data-target-path` is ignored on worker links).
for root_loader in "$STAGE"/*_loader.js; do
    [ -e "$root_loader" ] || continue
    loader_name="$(basename "$root_loader")"
    stem="${loader_name%_loader.js}"
    mv "$root_loader" "$ASSETS/$loader_name"
    [ -f "$STAGE/${stem}.js" ] && mv "$STAGE/${stem}.js" "$ASSETS/${stem}.js"
    [ -f "$STAGE/${stem}_bg.wasm" ] && mv "$STAGE/${stem}_bg.wasm" "$ASSETS/${stem}_bg.wasm"
done

# 1. Discover the single hashed main JS & WASM pair in `$ASSETS`.
MAIN_JS=""
MAIN_JS_COUNT=0
for f in "$ASSETS"/e2ee_chat_web-*.js; do
    [ -e "$f" ] || continue
    base="$(basename "$f")"
    case "$base" in
        *_loader.js) continue ;;
    esac
    MAIN_JS="$base"
    MAIN_JS_COUNT=$((MAIN_JS_COUNT + 1))
done
[ "$MAIN_JS_COUNT" -eq 1 ] || fail "expected 1 hashed e2ee_chat_web-*.js in $ASSETS, found $MAIN_JS_COUNT"

MAIN_WASM=""
MAIN_WASM_COUNT=0
for f in "$ASSETS"/e2ee_chat_web-*_bg.wasm; do
    [ -e "$f" ] || continue
    MAIN_WASM="$(basename "$f")"
    MAIN_WASM_COUNT=$((MAIN_WASM_COUNT + 1))
done
[ "$MAIN_WASM_COUNT" -eq 1 ] || fail "expected 1 hashed e2ee_chat_web-*_bg.wasm in $ASSETS, found $MAIN_WASM_COUNT"

MAIN_CSS=""
MAIN_CSS_COUNT=0
for f in "$ASSETS"/style-*.css; do
    [ -e "$f" ] || continue
    MAIN_CSS="$(basename "$f")"
    MAIN_CSS_COUNT=$((MAIN_CSS_COUNT + 1))
done
[ "$MAIN_CSS_COUNT" -eq 1 ] || fail "expected 1 hashed style-*.css in $ASSETS, found $MAIN_CSS_COUNT"

[ ! -e "$STAGE/e2ee_chat_web.js" ] || fail "unexpected unhashed root e2ee_chat_web.js"
[ ! -e "$STAGE/e2ee_chat_web_bg.wasm" ] || fail "unexpected unhashed root e2ee_chat_web_bg.wasm"
[ ! -e "$ASSETS/e2ee_chat_web.js" ] || fail "unexpected unhashed assets/e2ee_chat_web.js"
[ ! -e "$ASSETS/e2ee_chat_web_bg.wasm" ] || fail "unexpected unhashed assets/e2ee_chat_web_bg.wasm"

# Rehash final post-`wasm-opt` main WASM bytes (Trunk derives its filename before running wasm-opt).
OLD_MAIN_WASM="$MAIN_WASM"
FINAL_MAIN_WASM_HASH="$(hash_file "$ASSETS/$MAIN_WASM")"
is_hex16 "$FINAL_MAIN_WASM_HASH" || fail "failed to compute final SHA-256 hash of $MAIN_WASM"
FINAL_MAIN_WASM="e2ee_chat_web-${FINAL_MAIN_WASM_HASH}_bg.wasm"
if [ "$FINAL_MAIN_WASM" != "$MAIN_WASM" ]; then
    [ ! -e "$ASSETS/$FINAL_MAIN_WASM" ] || fail "rehashed main WASM collides with existing file: $FINAL_MAIN_WASM"
    mv "$ASSETS/$MAIN_WASM" "$ASSETS/$FINAL_MAIN_WASM"
    MAIN_WASM="$FINAL_MAIN_WASM"
fi

MAIN_JS_URL="${PUBLIC_URL}assets/${MAIN_JS}"
MAIN_WASM_URL="${PUBLIC_URL}assets/${MAIN_WASM}"
MAIN_CSS_URL="${PUBLIC_URL}assets/${MAIN_CSS}"

TMP_INIT="$STAGE/.init.rewritten.tmp"
TMP_INDEX="$STAGE/.index.rewritten.tmp"
TMP_LOADER="$STAGE/.loader.rewritten.tmp"
TMP_SNIPPET_FILES="$STAGE/.snippet-files.tmp"
TMP_SNIPPET_TOOLS="$STAGE/.snippet-tools.tmp.cjs"
TMP_RENAMED_SNIPPETS="$STAGE/.snippet-renamed.tmp"
TMP_SHELL_URLS="$STAGE/.shell-urls.tmp"
trap 'rm -f "$TMP_INIT" "$TMP_INDEX" "$TMP_LOADER" "$TMP_SNIPPET_FILES" "$TMP_SNIPPET_TOOLS" "$TMP_RENAMED_SNIPPETS" "$TMP_SHELL_URLS"' EXIT

cat <<'EOF' > "$TMP_SNIPPET_TOOLS"
'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { tokenizeJs: sharedTokenizeJs } = require(process.env.JS_TOKENIZE_HELPER);

function fail(msg) {
  console.error(`post_build.sh: ${msg}`);
  process.exit(1);
}

function isHexHash(s) {
  return /^[0-9a-f]{8,}$/.test(s);
}

function isHex16(s) {
  return /^[0-9a-f]{16}$/.test(s);
}

function compareUtf8(a, b) {
  return Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}

function hashSnippetDir(dirPath) {
  const relFiles = [];
  (function walk(cur, prefix) {
    const entries = fs
      .readdirSync(cur, { withFileTypes: true })
      .sort((a, b) => compareUtf8(a.name, b.name));
    for (const entry of entries) {
      const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
      const full = path.join(cur, entry.name);
      if (entry.isDirectory()) {
        walk(full, rel);
      } else if (entry.isFile()) {
        relFiles.push(rel);
      } else {
        fail(`unexpected non-regular entry in snippet directory ${dirPath}: ${full}`);
      }
    }
  })(dirPath, '');
  relFiles.sort(compareUtf8);
  if (relFiles.length === 0) {
    fail(`empty snippet directory under immutable /assets/snippets/: ${dirPath}`);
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

function collectSnippetJsFiles(snippetsRoot) {
  const out = [];
  if (!fs.existsSync(snippetsRoot)) return out;
  const dirs = fs
    .readdirSync(snippetsRoot, { withFileTypes: true })
    .sort((a, b) => compareUtf8(a.name, b.name));
  for (const dir of dirs) {
    if (!dir.isDirectory()) continue;
    const dirPath = path.join(snippetsRoot, dir.name);
    (function walk(cur, prefix) {
      const subs = fs
        .readdirSync(cur, { withFileTypes: true })
        .sort((a, b) => compareUtf8(a.name, b.name));
      for (const sub of subs) {
        const rel = prefix ? `${prefix}/${sub.name}` : sub.name;
        const full = path.join(cur, sub.name);
        if (sub.isDirectory()) {
          walk(full, rel);
        } else if (sub.isFile() && sub.name.endsWith('.js')) {
          out.push({ dirName: dir.name, relInDir: rel, fullPath: full });
        }
      }
    })(dirPath, '');
  }
  return out;
}

function tokenizeJs(src, label) {
  return sharedTokenizeJs(src, label, fail);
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

    // Dynamic `import('spec')` / `import(\`spec\`)` / `import('spec', options)` at any brace depth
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

    // Top-level static `import` declarations (`braceDepth === 0`)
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

    // Top-level static re-export declarations (`export ... from '...'`)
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

function escapeForQuote(value, quote) {
  let out = '';
  for (let i = 0; i < value.length; i++) {
    const ch = value[i];
    if (ch === '\\') out += '\\\\';
    else if (ch === quote) out += `\\${quote}`;
    else if (quote === '`' && ch === '$' && value[i + 1] === '{') out += '\\$';
    else if (ch === '\n') out += '\\n';
    else if (ch === '\r') out += '\\r';
    else if (ch === '\u2028') out += '\\u2028';
    else if (ch === '\u2029') out += '\\u2029';
    else out += ch;
  }
  return out;
}

function sha256HexFile(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

function sha384SriFile(filePath) {
  return `sha384-${crypto.createHash('sha384').update(fs.readFileSync(filePath)).digest('base64')}`;
}

function replaceExactOnce(src, needle, replacement, label) {
  const first = src.indexOf(needle);
  if (first === -1) {
    fail(`${label}: missing expected literal '${needle}'`);
  }
  if (src.indexOf(needle, first + needle.length) !== -1) {
    fail(`${label}: expected exactly 1 occurrence of '${needle}', found multiple`);
  }
  return src.slice(0, first) + replacement + src.slice(first + needle.length);
}

function cmdRewriteInit(rawInitPath, outInitPath, mainJsUrl, mainWasmUrl, mainWasmSri) {
  let src = fs.readFileSync(rawInitPath, 'utf8');
  src = replaceExactOnce(src, '"./e2ee_chat_web.js"', JSON.stringify(mainJsUrl), 'init.js JS URL');
  src = replaceExactOnce(
    src,
    '"./e2ee_chat_web_bg.wasm"',
    JSON.stringify(mainWasmUrl),
    'init.js WASM URL',
  );
  src = replaceExactOnce(src, '"__MAIN_WASM_SRI__"', JSON.stringify(mainWasmSri), 'init.js WASM SRI');
  fs.writeFileSync(outInitPath, src, 'utf8');
}

function cmdRewriteManifest(manifestPath, icon192, icon512, mask192, mask512) {
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  if (!Array.isArray(manifest.icons)) {
    fail('manifest.webmanifest missing icons array');
  }
  const replacements = new Map([
    ['/icons/icon-192.png', icon192],
    ['/icons/icon-512.png', icon512],
    ['/icons/icon-maskable-192.png', mask192],
    ['/icons/icon-maskable-512.png', mask512],
  ]);
  const counts = new Map([...replacements.keys()].map((k) => [k, 0]));
  for (const icon of manifest.icons) {
    if (!icon || typeof icon.src !== 'string') {
      fail('manifest.webmanifest icon missing string src');
    }
    if (replacements.has(icon.src)) {
      counts.set(icon.src, counts.get(icon.src) + 1);
      icon.src = replacements.get(icon.src);
    } else if (icon.src.startsWith('/icons/')) {
      fail(`unexpected unhashed icon path in manifest.webmanifest: ${icon.src}`);
    }
  }
  for (const [orig, count] of counts.entries()) {
    if (count !== 1) {
      fail(`expected 1 occurrence of ${orig} in manifest.webmanifest, found ${count}`);
    }
  }
  fs.writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
}

function cmdBuildAppShellJson(urlListPath, expectedCountStr) {
  const expectedCount = Number(expectedCountStr);
  if (!Number.isInteger(expectedCount) || expectedCount < 1) {
    fail(`invalid expected app-shell count: ${String(expectedCountStr)}`);
  }
  const raw = fs.readFileSync(urlListPath, 'utf8');
  const urls = raw
    .split(/\r?\n/)
    .filter((line) => line.length > 0)
    .sort(compareUtf8);
  const seen = new Set();
  for (const url of urls) {
    if (url.includes('preview_')) {
      fail(`preview worker must not be included in core app-shell cache: ${url}`);
    }
    if (seen.has(url)) {
      fail(`duplicate URL in core app-shell cache list: ${url}`);
    }
    seen.add(url);
  }
  if (urls.length !== expectedCount) {
    fail(`expected ${expectedCount} core app-shell assets, found ${urls.length}`);
  }
  process.stdout.write(JSON.stringify(urls));
}

function cmdListSnippetJs(assetsDir) {
  const snippetFiles = collectSnippetJsFiles(path.join(assetsDir, 'snippets'));
  for (const item of snippetFiles) {
    process.stdout.write(`${item.dirName}\t${item.relInDir}\n`);
  }
}

function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function stripAttrs(attrs, names) {
  let out = attrs;
  for (const name of names) {
    out = out.replace(new RegExp(`\\s+${name}\\s*=\\s*(?:"[^"]*"|'[^']*'|[^\\s"'>]+)`, 'gi'), '');
  }
  return out;
}

function extractTagAttrValues(tag, attrName) {
  const values = [];
  const re = new RegExp(`(?:^|[\\s/])${attrName}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, 'gi');
  let m;
  while ((m = re.exec(tag)) !== null) {
    values.push(m[1] !== undefined ? m[1] : m[2]);
  }
  return values;
}

function cmdRewriteWasmRefInJs(jsPath, oldMainWasm, newMainWasm) {
  if (!oldMainWasm || !newMainWasm || oldMainWasm === newMainWasm) {
    process.stdout.write('0\n');
    return;
  }
  const src = fs.readFileSync(jsPath, 'utf8');
  if (!src.includes(oldMainWasm)) {
    process.stdout.write('0\n');
    return;
  }
  const tokens = tokenizeJs(src, path.basename(jsPath));
  const replacements = [];
  for (const tok of tokens) {
    if ((tok.type === 'string' || tok.type === 'template_nosub') && tok.value.includes(oldMainWasm)) {
      const nextVal = tok.value.split(oldMainWasm).join(newMainWasm);
      replacements.push({
        start: tok.start,
        end: tok.end,
        text: `${tok.quote}${escapeForQuote(nextVal, tok.quote)}${tok.quote}`,
      });
    }
  }
  if (replacements.length > 0) {
    fs.writeFileSync(jsPath, applyTokenRewrites(src, replacements), 'utf8');
  }
  process.stdout.write(`${replacements.length}\n`);
}

function cmdRewriteIndex(
  indexPath,
  mainCssUrl,
  mainCssSri,
  mainJsUrl,
  mainJsSri,
  initUrl,
  initSri,
  appleIconUrl,
  manifestJson,
  oldMainWasm,
  newMainWasm,
) {
  let html = fs.readFileSync(indexPath, 'utf8');
  if (oldMainWasm && newMainWasm && oldMainWasm !== newMainWasm) {
    html = html.split(oldMainWasm).join(newMainWasm);
  }
  // Reject any pre-existing `<meta name="e2ee-worker-manifest">` before injecting ours so a
  // preceding tag can never shadow the generated worker manifest in `document.querySelector()`.
  const existingWorkerMetas = (html.match(/<meta\b[^>]*>/gi) || []).filter((tag) =>
    extractTagAttrValues(tag, 'name').includes('e2ee-worker-manifest'),
  );
  if (existingWorkerMetas.length > 0) {
    fail(`index.html already contains ${existingWorkerMetas.length} e2ee-worker-manifest meta tag(s)`);
  }

  // Update apple-touch-icon independently of attribute order/whitespace/quote style.
  const appleMatches = [];
  html = html.replace(/<link\b[^>]*>/gi, (tag) => {
    const rels = extractTagAttrValues(tag, 'rel');
    const hrefs = extractTagAttrValues(tag, 'href');
    if (rels.includes('apple-touch-icon') && hrefs.includes('/icons/apple-touch-icon.png')) {
      appleMatches.push(tag);
      const rewritten = tag.replace(
        /(^|[\s/])href\s*=\s*(?:"\/icons\/apple-touch-icon\.png"|'\/icons\/apple-touch-icon\.png')/i,
        `$1href="${appleIconUrl}"`,
      );
      if (rewritten === tag) {
        fail(`index.html apple-touch-icon href rewrite did not modify matched tag: ${tag}`);
      }
      return rewritten;
    }
    return tag;
  });
  if (appleMatches.length !== 1) {
    fail(`index.html apple-touch-icon rewrite mismatch (found ${appleMatches.length})`);
  }

  // Replace any existing `integrity`/`crossorigin` on the Trunk stylesheet link so we never emit
  // duplicate `integrity` attributes (Trunk 0.22.2 may already emit stylesheet integrity).
  const cssMatches = [];
  html = html.replace(/<link\b[^>]*>/gi, (tag) => {
    const rels = extractTagAttrValues(tag, 'rel');
    const hrefs = extractTagAttrValues(tag, 'href');
    if (rels.includes('stylesheet') && hrefs.includes(mainCssUrl)) {
      cssMatches.push(tag);
      const selfClose = /\/\s*>$/.test(tag) ? ' /' : '';
      let inner = tag.slice('<link'.length, tag.length - (selfClose ? 2 : 1)).replace(/\/$/, '').trimEnd();
      inner = stripAttrs(inner, ['integrity', 'crossorigin']).trimEnd();
      return `<link${inner} integrity="${mainCssSri}" crossorigin="anonymous"${selfClose}>`;
    }
    return tag;
  });
  if (cssMatches.length !== 1) {
    fail(`index.html stylesheet rewrite mismatch for ${mainCssUrl} (found ${cssMatches.length})`);
  }

  // Rewrite modulepreload independently of leading whitespace, attribute order, or self-closing.
  const preloadMatches = [];
  const metaTag = `<meta name="e2ee-worker-manifest" content='${manifestJson}' />`;
  html = html.replace(/([ \t]*)<link\b[^>]*>/gi, (full, indent) => {
    const tag = full.slice(indent.length);
    const rels = extractTagAttrValues(tag, 'rel');
    const hrefs = extractTagAttrValues(tag, 'href');
    if (rels.includes('modulepreload') && hrefs.includes('/e2ee_chat_web.js')) {
      preloadMatches.push(tag);
      return `${indent}${metaTag}\n${indent}<link rel="modulepreload" href="${mainJsUrl}" integrity="${mainJsSri}" crossorigin="anonymous" />`;
    }
    return full;
  });
  if (preloadMatches.length !== 1) {
    fail(`index.html modulepreload rewrite mismatch (found ${preloadMatches.length})`);
  }

  // Rewrite external init.js <script> independently of attribute order or whitespace.
  const scriptMatches = [];
  html = html.replace(/<script\b[^>]*>\s*<\/script>/gi, (tag) => {
    const openEnd = tag.indexOf('>');
    const openTag = tag.slice(0, openEnd + 1);
    const srcs = extractTagAttrValues(openTag, 'src');
    if (srcs.includes('/init.js')) {
      scriptMatches.push(tag);
      return `<script src="${initUrl}" integrity="${initSri}" crossorigin="anonymous"></script>`;
    }
    return tag;
  });
  if (scriptMatches.length !== 1) {
    fail(`index.html init script rewrite mismatch (found ${scriptMatches.length})`);
  }

  fs.writeFileSync(indexPath, html, 'utf8');
}

function inferAssetKind(assetUrl) {
  if (assetUrl.endsWith('.wasm')) return 'wasm';
  if (assetUrl.endsWith('.js') || assetUrl.endsWith('.mjs')) return 'js';
  if (assetUrl.endsWith('.css')) return 'css';
  if (assetUrl.endsWith('.png')) return 'png';
  if (assetUrl.endsWith('.svg')) return 'svg';
  if (assetUrl.endsWith('.json') || assetUrl.endsWith('.webmanifest')) return 'json';
  return 'other';
}

function cmdStampSw(swPath, indexPath, manifestPath, shellAssetsJson, distDir) {
  const swOrig = fs.readFileSync(swPath, 'utf8');
  const indexBytes = fs.readFileSync(indexPath);
  const manifestBytes = fs.readFileSync(manifestPath);
  const indexSha = crypto.createHash('sha256').update(indexBytes).digest('hex');
  const manifestSha = crypto.createHash('sha256').update(manifestBytes).digest('hex');
  const entrypointHashesJson = JSON.stringify({
    '/': indexSha,
    '/manifest.webmanifest': manifestSha,
  });

  // Round 8f M10: Stamp expected SHA-256 digests and resource kinds for every precached shell
  // asset so `media-worker.js` verifies newly fetched AND reused cache entries and repairs any
  // corrupt/SPA-fallback cached responses.
  const shellAssets = JSON.parse(shellAssetsJson);
  const assetMeta = {};
  if (distDir) {
    const resolvedDist = path.resolve(distDir);
    for (const assetUrl of shellAssets) {
      if (typeof assetUrl !== 'string' || !assetUrl.startsWith('/')) {
        fail(`unexpected non-root shell asset URL: ${assetUrl}`);
      }
      const rel = assetUrl.slice(1);
      const fullPath = path.resolve(resolvedDist, rel);
      if (!fullPath.startsWith(resolvedDist + path.sep) || !fs.existsSync(fullPath)) {
        fail(`shell asset missing from staging directory: ${assetUrl}`);
      }
      const assetBytes = fs.readFileSync(fullPath);
      assetMeta[assetUrl] = {
        sha256: crypto.createHash('sha256').update(assetBytes).digest('hex'),
        kind: inferAssetKind(assetUrl),
      };
    }
  }
  const assetMetaJson = JSON.stringify(assetMeta);

  // Include the unstamped `media-worker.js` source bytes so Service-Worker-only updates ALWAYS
  // receive a fresh `APP_SHELL_VERSION` cache name and never reuse/delete an active cache.
  const versionHash = crypto
    .createHash('sha256')
    .update(indexBytes)
    .update('\n')
    .update(manifestBytes)
    .update('\n')
    .update(shellAssetsJson, 'utf8')
    .update('\n')
    .update(assetMetaJson, 'utf8')
    .update('\n')
    .update(swOrig, 'utf8')
    .digest('hex')
    .slice(0, 16);

  let swOut = replaceExactOnce(
    swOrig,
    "const APP_SHELL_VERSION = '__APP_SHELL_VERSION__';",
    `const APP_SHELL_VERSION = '${versionHash}';`,
    'media-worker.js APP_SHELL_VERSION',
  );
  swOut = replaceExactOnce(
    swOut,
    'const APP_SHELL_ASSETS = [];',
    `const APP_SHELL_ASSETS = ${shellAssetsJson};`,
    'media-worker.js APP_SHELL_ASSETS',
  );
  swOut = replaceExactOnce(
    swOut,
    'const APP_SHELL_ENTRYPOINT_HASHES = {};',
    `const APP_SHELL_ENTRYPOINT_HASHES = ${entrypointHashesJson};`,
    'media-worker.js APP_SHELL_ENTRYPOINT_HASHES',
  );
  swOut = replaceExactOnce(
    swOut,
    'const APP_SHELL_ASSET_META = {};',
    `const APP_SHELL_ASSET_META = ${assetMetaJson};`,
    'media-worker.js APP_SHELL_ASSET_META',
  );
  fs.writeFileSync(swPath, swOut, 'utf8');
  process.stdout.write(`${versionHash}\n`);
}

function applyTokenRewrites(src, replacements) {
  if (replacements.length === 0) return src;
  const sorted = replacements.slice().sort((a, b) => b.start - a.start);
  let out = src;
  for (let i = 0; i < sorted.length; i++) {
    const rep = sorted[i];
    if (i > 0 && rep.end > sorted[i - 1].start) {
      fail('internal error: overlapping ESM specifier rewrite spans');
    }
    out = out.slice(0, rep.start) + rep.text + out.slice(rep.end);
  }
  return out;
}

function cmdRewrite(assetsDir, mainJsFile, renamedOutFile) {
  const snippetsRoot = path.join(assetsDir, 'snippets');
  if (!fs.existsSync(snippetsRoot)) {
    fs.writeFileSync(renamedOutFile, '', 'utf8');
    process.stdout.write('0\n');
    return;
  }

  const entries = fs
    .readdirSync(snippetsRoot, { withFileTypes: true })
    .sort((a, b) => compareUtf8(a.name, b.name));
  if (entries.length === 0) {
    fs.writeFileSync(renamedOutFile, '', 'utf8');
    process.stdout.write('0\n');
    return;
  }

  const origToCurrent = new Map();
  for (const entry of entries) {
    if (!entry.isDirectory()) {
      fail(`unexpected non-directory entry under immutable /assets/snippets/: ${entry.name}`);
    }
    const dashIdx = entry.name.lastIndexOf('-');
    if (dashIdx <= 0) {
      fail(`unhashed snippet directory under immutable /assets/snippets/: ${entry.name}`);
    }
    const cratePrefix = entry.name.slice(0, dashIdx);
    const oldHash = entry.name.slice(dashIdx + 1);
    if (!cratePrefix) {
      fail(`missing crate prefix in snippet directory: ${entry.name}`);
    }
    if (!isHexHash(oldHash)) {
      fail(`unhashed snippet directory under immutable /assets/snippets/: ${entry.name}`);
    }
    origToCurrent.set(entry.name, entry.name);
  }

  const mainJsPath = path.join(assetsDir, mainJsFile);
  let mainSrc = fs.readFileSync(mainJsPath, 'utf8');
  const wbgBefore = extractWbgGetImportsKeys(tokenizeJs(mainSrc, mainJsFile));
  const wbgSnapshotBefore = wbgBefore
    ? wbgBefore.map((e) => ({ key: e.key, isString: e.isString, valueIdent: e.valueIdent }))
    : null;

  const totalHitsByOrig = new Map();
  const maxIter = entries.length + 2;
  let converged = false;

  for (let iter = 0; iter < maxIter; iter++) {
    const roundRenames = new Map();
    for (const [origDir, curDir] of origToCurrent.entries()) {
      const cratePrefix = origDir.slice(0, origDir.lastIndexOf('-'));
      const contentHash = hashSnippetDir(path.join(snippetsRoot, curDir));
      if (!isHex16(contentHash)) {
        fail(`failed to compute 16-hex content hash for snippet directory: ${curDir}`);
      }
      const nextDir = `${cratePrefix}-${contentHash}`;
      if (curDir !== nextDir) {
        const nextPath = path.join(snippetsRoot, nextDir);
        if (fs.existsSync(nextPath)) {
          fail(`snippet directory hash collision: ${nextPath} already exists`);
        }
        fs.renameSync(path.join(snippetsRoot, curDir), nextPath);
        roundRenames.set(curDir, nextDir);
        origToCurrent.set(origDir, nextDir);
      }
    }

    if (roundRenames.size === 0) {
      converged = true;
      break;
    }

    const currentToOrig = new Map();
    for (const [origDir, curDir] of origToCurrent.entries()) {
      currentToOrig.set(curDir, origDir);
    }

    // Rewrite ONLY ESM module specifiers in main JS (never `__wbg_get_imports()` keys).
    const mainTokens = tokenizeJs(mainSrc, mainJsFile);
    const { specs: mainSpecs } = extractEsmSpecifiers(mainTokens);
    const mainReplacements = [];
    for (const { token } of mainSpecs) {
      const spec = token.value;
      if (!spec.startsWith('./snippets/')) continue;
      const rest = spec.slice('./snippets/'.length);
      const slash = rest.indexOf('/');
      if (slash <= 0) continue;
      const seg = rest.slice(0, slash);
      const tail = rest.slice(slash + 1);
      if (roundRenames.has(seg)) {
        const nextDir = roundRenames.get(seg);
        const newSpec = `./snippets/${nextDir}/${tail}`;
        mainReplacements.push({
          start: token.start,
          end: token.end,
          text: `${token.quote}${escapeForQuote(newSpec, token.quote)}${token.quote}`,
        });
        const origDir = currentToOrig.get(nextDir);
        totalHitsByOrig.set(origDir, (totalHitsByOrig.get(origDir) || 0) + 1);
      }
    }
    if (mainReplacements.length > 0) {
      mainSrc = applyTokenRewrites(mainSrc, mainReplacements);
      fs.writeFileSync(mainJsPath, mainSrc, 'utf8');
    }

    // Also rewrite ESM module specifiers inside snippet JS files if they cross-import snippets.
    let anySnippetChanged = false;
    for (const snippetFile of collectSnippetJsFiles(snippetsRoot)) {
      const src = fs.readFileSync(snippetFile.fullPath, 'utf8');
      const toks = tokenizeJs(src, `${snippetFile.dirName}/${snippetFile.relInDir}`);
      const { specs } = extractEsmSpecifiers(toks);
      const replacements = [];
      const fileDir = path.dirname(snippetFile.fullPath);

      for (const { token } of specs) {
        const spec = token.value;
        if (spec.startsWith('./') || spec.startsWith('../')) {
          const resolved = path.resolve(fileDir, spec);
          const relFromSnippets = path.relative(snippetsRoot, resolved).split(path.sep).join('/');
          if (
            relFromSnippets &&
            !relFromSnippets.startsWith('..') &&
            !path.isAbsolute(relFromSnippets)
          ) {
            const slash = relFromSnippets.indexOf('/');
            if (slash > 0) {
              const seg = relFromSnippets.slice(0, slash);
              const tail = relFromSnippets.slice(slash + 1);
              if (roundRenames.has(seg)) {
                const nextDir = roundRenames.get(seg);
                const newTarget = path.join(snippetsRoot, nextDir, tail);
                let newRel = path.relative(fileDir, newTarget).split(path.sep).join('/');
                if (!newRel.startsWith('.')) newRel = `./${newRel}`;
                replacements.push({
                  start: token.start,
                  end: token.end,
                  text: `${token.quote}${escapeForQuote(newRel, token.quote)}${token.quote}`,
                });
                const origDir = currentToOrig.get(nextDir);
                totalHitsByOrig.set(origDir, (totalHitsByOrig.get(origDir) || 0) + 1);
              }
            }
          }
        }
      }

      if (replacements.length > 0) {
        fs.writeFileSync(snippetFile.fullPath, applyTokenRewrites(src, replacements), 'utf8');
        anySnippetChanged = true;
      }
    }

    if (!anySnippetChanged) {
      converged = true;
      break;
    }
  }

  if (!converged) {
    fail('snippet cross-import content hashing did not converge (possible cyclic cross-import)');
  }

  // Assert every renamed snippet directory had at least 1 ESM specifier rewritten.
  const renamedLines = [];
  for (const [origDir, finalDir] of origToCurrent.entries()) {
    if (origDir !== finalDir) {
      const hits = totalHitsByOrig.get(origDir) || 0;
      if (hits < 1) {
        fail(
          `expected at least 1 ESM import/export reference to ./snippets/${origDir}/ in main JS or snippet JS (got ${hits})`,
        );
      }
      renamedLines.push(`${origDir}\t${finalDir}`);
    }
  }

  // Assert `__wbg_get_imports()` keys in main JS were completely untouched.
  const wbgAfter = extractWbgGetImportsKeys(tokenizeJs(mainSrc, mainJsFile));
  const wbgSnapshotAfter = wbgAfter
    ? wbgAfter.map((e) => ({ key: e.key, isString: e.isString, valueIdent: e.valueIdent }))
    : null;
  if (JSON.stringify(wbgSnapshotBefore) !== JSON.stringify(wbgSnapshotAfter)) {
    fail('__wbg_get_imports() importObject keys were unexpectedly modified during snippet ESM rewrite');
  }

  fs.writeFileSync(
    renamedOutFile,
    renamedLines.length > 0 ? `${renamedLines.join('\n')}\n` : '',
    'utf8',
  );
  process.stdout.write(`${origToCurrent.size}\n`);
}

function cmdVerify(
  stageDir,
  publicUrl,
  mainJsFile,
  mainWasmFile,
  mainCssFile,
  initFile,
  swPath,
  renamedFile,
  oldMainWasm,
  expectedLoaderCountStr,
  expectedAppShellCountStr,
  oldMainJs,
) {
  const assetsDir = path.join(stageDir, 'assets');
  const snippetsRoot = path.join(assetsDir, 'snippets');
  const mainJsPath = path.join(assetsDir, mainJsFile);
  const mainWasmPath = path.join(assetsDir, mainWasmFile);
  const mainCssPath = path.join(assetsDir, mainCssFile);
  const initPath = path.join(assetsDir, initFile);
  const indexPath = path.join(stageDir, 'index.html');
  const manifestPath = path.join(stageDir, 'manifest.webmanifest');

  // Strict asset filename & directory scan (includes hidden files and subdirectories).
  const strictAssetNameRe =
    /^[A-Za-z0-9_.-]+-[0-9a-f]{8,}(?:_bg\.wasm|_loader\.js|\.(?:js|css|png))$/;
  for (const entry of fs.readdirSync(assetsDir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (entry.name !== 'snippets') {
        fail(`unexpected subdirectory under immutable /assets/: ${entry.name}`);
      }
      continue;
    }
    if (!entry.isFile()) {
      fail(`unexpected non-regular entry under immutable /assets/: ${entry.name}`);
    }
    if (!strictAssetNameRe.test(entry.name)) {
      fail(`unhashed or malformed asset filename under immutable /assets/: ${entry.name}`);
    }
  }

  // Verify every snippet directory suffix matches its actual SHA-256 content hash.
  if (fs.existsSync(snippetsRoot)) {
    for (const entry of fs.readdirSync(snippetsRoot, { withFileTypes: true })) {
      if (!entry.isDirectory()) {
        fail(`unexpected non-directory entry in ${snippetsRoot}: ${entry.name}`);
      }
      const dash = entry.name.lastIndexOf('-');
      if (dash <= 0) {
        fail(`snippet directory missing content hash suffix: ${entry.name}`);
      }
      const actualHash = entry.name.slice(dash + 1);
      if (!isHex16(actualHash)) {
        fail(`snippet directory hash is not 16 lowercase hex chars: ${entry.name}`);
      }
      const expectedHash = hashSnippetDir(path.join(snippetsRoot, entry.name));
      if (actualHash !== expectedHash) {
        fail(`snippet directory content hash mismatch for ${entry.name} (expected ${expectedHash})`);
      }
    }
  }

  // Verify final post-wasm-opt main WASM hash matches its filename.
  const mainWasmHashMatch = mainWasmFile.match(/^e2ee_chat_web-([0-9a-f]{16})_bg\.wasm$/);
  if (!mainWasmHashMatch) {
    fail(`unexpected main WASM filename: ${mainWasmFile}`);
  }
  const expectedMainWasmHash = sha256HexFile(mainWasmPath).slice(0, 16);
  if (mainWasmHashMatch[1] !== expectedMainWasmHash) {
    fail(`main WASM hash mismatch: ${mainWasmFile} (expected ${expectedMainWasmHash})`);
  }

  // Verify boot SRI integrity attributes in index.html (strictly 1 integrity attribute per tag,
  // preventing duplicate-attribute bypasses) and init-*.js match on-disk bytes.
  const html = fs.readFileSync(indexPath, 'utf8');
  const expectedCssSri = sha384SriFile(mainCssPath);
  const expectedJsSri = sha384SriFile(mainJsPath);
  const expectedWasmSri = sha384SriFile(mainWasmPath);
  const expectedInitSri = sha384SriFile(initPath);

  const linkTags = html.match(/<link\b[^>]*>/gi) || [];
  const cssLinks = linkTags.filter(
    (tag) =>
      extractTagAttrValues(tag, 'rel').includes('stylesheet') &&
      extractTagAttrValues(tag, 'href').includes(`${publicUrl}assets/${mainCssFile}`),
  );
  if (cssLinks.length !== 1) {
    fail(`expected exactly 1 stylesheet link for ${mainCssFile}, found ${cssLinks.length}`);
  }
  const cssIntegrities = extractTagAttrValues(cssLinks[0], 'integrity');
  if (cssIntegrities.length !== 1 || cssIntegrities[0] !== expectedCssSri) {
    fail(`index.html stylesheet SRI mismatch for ${mainCssFile} (found ${JSON.stringify(cssIntegrities)})`);
  }

  const preloadLinks = linkTags.filter(
    (tag) =>
      extractTagAttrValues(tag, 'rel').includes('modulepreload') &&
      extractTagAttrValues(tag, 'href').includes(`${publicUrl}assets/${mainJsFile}`),
  );
  if (preloadLinks.length !== 1) {
    fail(`expected exactly 1 modulepreload link for ${mainJsFile}, found ${preloadLinks.length}`);
  }
  const preloadIntegrities = extractTagAttrValues(preloadLinks[0], 'integrity');
  if (preloadIntegrities.length !== 1 || preloadIntegrities[0] !== expectedJsSri) {
    fail(`index.html modulepreload SRI mismatch for ${mainJsFile} (found ${JSON.stringify(preloadIntegrities)})`);
  }

  const scriptOpenTags = (html.match(/<script\b[^>]*>/gi) || []).filter((tag) =>
    extractTagAttrValues(tag, 'src').includes(`${publicUrl}assets/${initFile}`),
  );
  if (scriptOpenTags.length !== 1) {
    fail(`expected exactly 1 init script tag for ${initFile}, found ${scriptOpenTags.length}`);
  }
  const initIntegrities = extractTagAttrValues(scriptOpenTags[0], 'integrity');
  if (initIntegrities.length !== 1 || initIntegrities[0] !== expectedInitSri) {
    fail(`index.html init script SRI mismatch for ${initFile} (found ${JSON.stringify(initIntegrities)})`);
  }
  if (
    extractTagAttrValues(scriptOpenTags[0], 'type').includes('module') ||
    /\b(?:defer|async)\b/i.test(scriptOpenTags[0])
  ) {
    fail(`index.html init script must remain parser-blocking for zero-flash theme boot: ${scriptOpenTags[0]}`);
  }

  const initSrc = fs.readFileSync(initPath, 'utf8');
  if (initSrc.includes('__MAIN_WASM_SRI__') || !initSrc.includes(JSON.stringify(expectedWasmSri))) {
    fail(`init script WASM SRI mismatch in ${initFile}`);
  }

  const swSrc = fs.readFileSync(swPath, 'utf8');
  const swAssetsMatch = swSrc.match(/^const APP_SHELL_ASSETS = (\[.*\]);$/m);
  if (!swAssetsMatch) {
    fail('missing stamped APP_SHELL_ASSETS array in media-worker.js');
  }
  const shellAssetsList = JSON.parse(swAssetsMatch[1]);
  const expectedAppShellCount = Number(expectedAppShellCountStr);
  if (!Array.isArray(shellAssetsList) || shellAssetsList.length !== expectedAppShellCount) {
    fail(
      `expected ${expectedAppShellCount} URLs in media-worker APP_SHELL_ASSETS, found ${
        Array.isArray(shellAssetsList) ? shellAssetsList.length : 'non-array'
      }`,
    );
  }
  const assetPrefix = `${publicUrl}assets/`;
  const shellAssets = new Set();
  for (const shellUrl of shellAssetsList) {
    if (typeof shellUrl !== 'string' || !shellUrl.startsWith(assetPrefix)) {
      fail(`invalid URL in media-worker APP_SHELL_ASSETS: ${String(shellUrl)}`);
    }
    if (shellAssets.has(shellUrl)) {
      fail(`duplicate URL in media-worker APP_SHELL_ASSETS: ${shellUrl}`);
    }
    if (shellUrl.includes('preview_')) {
      fail(`preview worker leaked into media-worker APP_SHELL_ASSETS: ${shellUrl}`);
    }
    const rel = shellUrl.slice(publicUrl.length);
    if (!fs.existsSync(path.join(stageDir, rel))) {
      fail(`media-worker APP_SHELL_ASSETS target does not exist on disk: ${shellUrl}`);
    }
    const seg = shellUrl.slice(assetPrefix.length).split('/')[0];
    if (seg === 'snippets') {
      const snipDir = shellUrl.slice(assetPrefix.length).split('/')[1] || '';
      if (!/-[0-9a-f]{16}$/.test(snipDir)) {
        fail(`unhashed snippet directory in media-worker APP_SHELL_ASSETS: ${shellUrl}`);
      }
    } else if (!/-[0-9a-f]{8,}/.test(seg)) {
      fail(`unhashed URL in media-worker APP_SHELL_ASSETS: ${shellUrl}`);
    }
    shellAssets.add(shellUrl);
  }

  // Independently construct the exact expected core app-shell URL set and require exact equality
  // so duplicates or swapped entries can never mask a missing required core asset.
  const expectedCoreShellUrls = new Set([
    `${assetPrefix}${mainCssFile}`,
    `${assetPrefix}${initFile}`,
    `${assetPrefix}${mainJsFile}`,
    `${assetPrefix}${mainWasmFile}`,
  ]);
  for (const snip of collectSnippetJsFiles(snippetsRoot)) {
    expectedCoreShellUrls.add(`${assetPrefix}snippets/${snip.dirName}/${snip.relInDir}`);
  }

  // Verify apple-touch-icon link directly in rewritten index.html and match its SHA-256 digest.
  const appleLinks = linkTags.filter((tag) =>
    extractTagAttrValues(tag, 'rel').includes('apple-touch-icon'),
  );
  if (appleLinks.length !== 1) {
    fail(`expected exactly 1 apple-touch-icon link in index.html, found ${appleLinks.length}`);
  }
  const appleHrefs = extractTagAttrValues(appleLinks[0], 'href');
  const appleHrefMatch =
    appleHrefs.length === 1 && appleHrefs[0].startsWith(assetPrefix)
      ? appleHrefs[0].slice(assetPrefix.length).match(/^apple-touch-icon-([0-9a-f]{16})\.png$/)
      : null;
  if (!appleHrefMatch) {
    fail(`invalid or unhashed apple-touch-icon href in index.html: ${JSON.stringify(appleHrefs)}`);
  }
  const appleDiskPath = path.join(stageDir, appleHrefs[0].slice(publicUrl.length));
  if (!fs.existsSync(appleDiskPath)) {
    fail(`apple-touch-icon target missing on disk: ${appleHrefs[0]}`);
  }
  const expectedAppleHash = sha256HexFile(appleDiskPath).slice(0, 16);
  if (appleHrefMatch[1] !== expectedAppleHash) {
    fail(`apple-touch-icon hash mismatch: ${appleHrefs[0]} (expected ${expectedAppleHash})`);
  }
  expectedCoreShellUrls.add(appleHrefs[0]);

  // Verify manifest.webmanifest via JSON.parse and verify each hashed icon's SHA-256 digest.
  const webManifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  if (!Array.isArray(webManifest.icons) || webManifest.icons.length !== 4) {
    fail(
      `expected 4 icon entries in manifest.webmanifest, found ${
        Array.isArray(webManifest.icons) ? webManifest.icons.length : 'non-array'
      }`,
    );
  }
  for (const icon of webManifest.icons) {
    const src = icon && icon.src;
    const iconMatch =
      typeof src === 'string' && src.startsWith(assetPrefix)
        ? src.slice(assetPrefix.length).match(/^[a-z0-9_-]+-([0-9a-f]{16})\.png$/)
        : null;
    if (!iconMatch) {
      fail(`manifest icon URL is not a hashed /assets/*.png path: ${String(src)}`);
    }
    const iconDiskPath = path.join(stageDir, src.slice(publicUrl.length));
    if (!fs.existsSync(iconDiskPath)) {
      fail(`manifest icon missing on disk: ${src}`);
    }
    const expectedIconHash = sha256HexFile(iconDiskPath).slice(0, 16);
    if (iconMatch[1] !== expectedIconHash) {
      fail(`manifest icon hash mismatch: ${src} (expected ${expectedIconHash})`);
    }
    expectedCoreShellUrls.add(src);
  }

  // Verify strictly 1 `<meta name="e2ee-worker-manifest">` regardless of attribute order/quoting,
  // and verify every worker loader (exact generated structure), JS, WASM, and call-crypto-worker
  // filename matches its actual SHA-256 digest.
  const workerMetaTags = (html.match(/<meta\b[^>]*>/gi) || []).filter((tag) =>
    extractTagAttrValues(tag, 'name').includes('e2ee-worker-manifest'),
  );
  if (workerMetaTags.length !== 1) {
    fail(`expected strictly 1 <meta name="e2ee-worker-manifest"> in index.html, found ${workerMetaTags.length}`);
  }
  const workerMetaContents = extractTagAttrValues(workerMetaTags[0], 'content');
  if (workerMetaContents.length !== 1) {
    fail(`expected strictly 1 content attribute on e2ee-worker-manifest meta tag, found ${workerMetaContents.length}`);
  }
  const workerManifest = JSON.parse(workerMetaContents[0]);
  const expectedLoaderCount = Number(expectedLoaderCountStr);
  const exactLoaderRe =
    /^importScripts\("([^"]+)"\);wasm_bindgen\(\{module_or_path:"([^"]+)"\}\)\.catch\(function\(e\)\{setTimeout\(function\(\)\{throw e;\},0\);\}\);\r?\n?$/;
  let verifiedWasmLoaders = 0;
  let verifiedJsWorkers = 0;
  for (const [key, entryUrl] of Object.entries(workerManifest)) {
    if (typeof entryUrl !== 'string' || !entryUrl.startsWith(assetPrefix)) {
      fail(`manifest worker URL for "${key}" is invalid: ${String(entryUrl)}`);
    }
    const fileName = entryUrl.slice(assetPrefix.length);
    const entryDiskPath = path.join(stageDir, entryUrl.slice(publicUrl.length));
    if (!fs.existsSync(entryDiskPath)) {
      fail(`manifest worker target missing on disk for "${key}": ${entryUrl}`);
    }
    if (key === 'call-crypto') {
      const m = fileName.match(/^call-crypto-worker-([0-9a-f]{16})\.js$/);
      if (!m) {
        fail(`invalid call-crypto-worker filename: ${entryUrl}`);
      }
      const actualHash = sha256HexFile(entryDiskPath).slice(0, 16);
      if (m[1] !== actualHash) {
        fail(`call-crypto-worker hash mismatch: ${entryUrl} (expected ${actualHash})`);
      }
      expectedCoreShellUrls.add(entryUrl);
      verifiedJsWorkers += 1;
    } else {
      const expectedPrefix = key === 'vault_kdf' || key === 'slh_signer' ? key : `preview_${key}`;
      const loaderMatch = fileName.match(new RegExp(`^${escapeRegExp(expectedPrefix)}-([0-9a-f]{16})_loader\\.js$`));
      if (!loaderMatch) {
        fail(`invalid worker loader filename for "${key}": ${entryUrl}`);
      }
      const actualLoaderHash = sha256HexFile(entryDiskPath).slice(0, 16);
      if (loaderMatch[1] !== actualLoaderHash) {
        fail(`worker loader hash mismatch for "${key}": ${entryUrl} (expected ${actualLoaderHash})`);
      }
      const loaderSrc = fs.readFileSync(entryDiskPath, 'utf8');
      const loaderStruct = loaderSrc.match(exactLoaderRe);
      if (!loaderStruct) {
        fail(`worker loader does not match expected single-importScripts/wasm_bindgen structure: ${entryUrl}`);
      }
      const jsUrl = loaderStruct[1];
      const wasmUrl = loaderStruct[2];
      if (!jsUrl.startsWith(assetPrefix) || !wasmUrl.startsWith(assetPrefix)) {
        fail(`worker loader references non-/assets/ URLs in ${entryUrl}`);
      }
      const jsMatch = jsUrl
        .slice(assetPrefix.length)
        .match(new RegExp(`^${escapeRegExp(expectedPrefix)}-([0-9a-f]{16})\\.js$`));
      const wasmMatch = wasmUrl
        .slice(assetPrefix.length)
        .match(new RegExp(`^${escapeRegExp(expectedPrefix)}-([0-9a-f]{16})_bg\\.wasm$`));
      if (!jsMatch || !wasmMatch) {
        fail(`invalid worker JS/WASM asset filenames in ${entryUrl}: ${jsUrl}, ${wasmUrl}`);
      }
      const jsDiskPath = path.join(stageDir, jsUrl.slice(publicUrl.length));
      const wasmDiskPath = path.join(stageDir, wasmUrl.slice(publicUrl.length));
      if (!fs.existsSync(jsDiskPath) || !fs.existsSync(wasmDiskPath)) {
        fail(`worker JS/WASM missing on disk for ${entryUrl}`);
      }
      const actualJsHash = sha256HexFile(jsDiskPath).slice(0, 16);
      if (jsMatch[1] !== actualJsHash) {
        fail(`worker JS hash mismatch for "${key}": ${jsUrl} (expected ${actualJsHash})`);
      }
      const actualWasmHash = sha256HexFile(wasmDiskPath).slice(0, 16);
      if (wasmMatch[1] !== actualWasmHash) {
        fail(`worker WASM hash mismatch for "${key}": ${wasmUrl} (expected ${actualWasmHash})`);
      }
      if (key === 'vault_kdf' || key === 'slh_signer') {
        expectedCoreShellUrls.add(entryUrl);
        expectedCoreShellUrls.add(jsUrl);
        expectedCoreShellUrls.add(wasmUrl);
      }
      verifiedWasmLoaders += 1;
    }
  }
  if (verifiedWasmLoaders !== expectedLoaderCount) {
    fail(`manifest WASM loader count mismatch: expected ${expectedLoaderCount}, verified ${verifiedWasmLoaders}`);
  }
  if (verifiedJsWorkers !== 1) {
    fail(`expected 1 standalone JS worker (call-crypto) in manifest, verified ${verifiedJsWorkers}`);
  }
  for (const expectedUrl of expectedCoreShellUrls) {
    if (!shellAssets.has(expectedUrl)) {
      fail(`required core asset missing from media-worker APP_SHELL_ASSETS: ${expectedUrl}`);
    }
  }
  for (const actualUrl of shellAssets) {
    if (!expectedCoreShellUrls.has(actualUrl)) {
      fail(`unexpected extra asset in media-worker APP_SHELL_ASSETS: ${actualUrl}`);
    }
  }

  const swEntryHashMatch = swSrc.match(/^const APP_SHELL_ENTRYPOINT_HASHES = (\{.*\});$/m);
  if (!swEntryHashMatch) {
    fail('missing stamped APP_SHELL_ENTRYPOINT_HASHES object in media-worker.js');
  }
  const swEntryHashes = JSON.parse(swEntryHashMatch[1]);
  if (
    swEntryHashes['/'] !== sha256HexFile(indexPath) ||
    swEntryHashes['/manifest.webmanifest'] !== sha256HexFile(manifestPath)
  ) {
    fail('media-worker.js APP_SHELL_ENTRYPOINT_HASHES does not match staged index.html/manifest.webmanifest');
  }

  // Round 8f P3-5: Independently verify stamped `APP_SHELL_ASSET_META` key coverage, resource
  // kinds, and staged-file SHA-256 digests against every entry in `APP_SHELL_ASSETS`.
  const swAssetMetaMatch = swSrc.match(/^const APP_SHELL_ASSET_META = (\{.*\});$/m);
  if (!swAssetMetaMatch) {
    fail('missing stamped APP_SHELL_ASSET_META object in media-worker.js');
  }
  const swAssetMeta = JSON.parse(swAssetMetaMatch[1]);
  const metaKeys = Object.keys(swAssetMeta);
  if (metaKeys.length !== shellAssets.size) {
    fail(`media-worker.js APP_SHELL_ASSET_META key count mismatch (${metaKeys.length} vs ${shellAssets.size})`);
  }
  const resolvedStage = path.resolve(stageDir);
  for (const url of shellAssets) {
    const entry = swAssetMeta[url];
    if (!entry || typeof entry !== 'object') {
      fail(`missing APP_SHELL_ASSET_META entry for ${url}`);
    }
    const expectedKind = inferAssetKind(url);
    if (entry.kind !== expectedKind) {
      fail(`APP_SHELL_ASSET_META kind mismatch for ${url}: expected ${expectedKind}, got ${entry.kind}`);
    }
    const stagedPath = path.resolve(resolvedStage, url.slice(1));
    if (!stagedPath.startsWith(resolvedStage + path.sep) || !fs.existsSync(stagedPath)) {
      fail(`staged file missing for APP_SHELL_ASSET_META entry ${url}`);
    }
    const actualSha = sha256HexFile(stagedPath);
    if (entry.sha256 !== actualSha) {
      fail(`APP_SHELL_ASSET_META sha256 mismatch for ${url}`);
    }
  }

  if (oldMainJs && oldMainJs !== mainJsFile) {
    if (fs.existsSync(path.join(assetsDir, oldMainJs))) {
      fail(`old main JS file still exists: ${oldMainJs}`);
    }
    const textExts = new Set(['.html', '.js', '.css', '.webmanifest']);
    (function scanOldJs(cur) {
      for (const entry of fs.readdirSync(cur, { withFileTypes: true })) {
        const full = path.join(cur, entry.name);
        if (entry.isDirectory()) {
          scanOldJs(full);
        } else if (entry.isFile() && (entry.name === '_headers' || textExts.has(path.extname(entry.name)))) {
          if (fs.readFileSync(full, 'utf8').includes(oldMainJs)) {
            fail(`stale reference to old main JS '${oldMainJs}' left in ${full}`);
          }
        }
      }
    })(stageDir);
  }

  if (oldMainWasm && oldMainWasm !== mainWasmFile) {
    if (fs.existsSync(path.join(assetsDir, oldMainWasm))) {
      fail(`old main WASM file still exists: ${oldMainWasm}`);
    }
    const textExts = new Set(['.html', '.js', '.css', '.webmanifest']);
    (function scanOldWasm(cur) {
      for (const entry of fs.readdirSync(cur, { withFileTypes: true })) {
        const full = path.join(cur, entry.name);
        if (entry.isDirectory()) {
          scanOldWasm(full);
        } else if (entry.isFile() && (entry.name === '_headers' || textExts.has(path.extname(entry.name)))) {
          if (fs.readFileSync(full, 'utf8').includes(oldMainWasm)) {
            fail(`stale reference to old main WASM '${oldMainWasm}' left in ${full}`);
          }
        }
      }
    })(stageDir);
  }

  const renamedOrigDirs = new Set();
  const renamedFinalDirs = new Set();
  if (fs.existsSync(renamedFile)) {
    const raw = fs.readFileSync(renamedFile, 'utf8').trim();
    if (raw) {
      for (const line of raw.split('\n')) {
        const [origDir, finalDir] = line.split('\t');
        if (origDir && finalDir) {
          renamedOrigDirs.add(origDir);
          renamedFinalDirs.add(finalDir);
        }
      }
    }
  }

  const mainJsSrc = fs.readFileSync(mainJsPath, 'utf8');
  const mainTokens = tokenizeJs(mainJsSrc, mainJsFile);
  const { specs: mainSpecs, importBindings: mainBindings } = extractEsmSpecifiers(mainTokens);
  const wbgEntries = extractWbgGetImportsKeys(mainTokens);

  let snippetDirCount = 0;
  if (fs.existsSync(snippetsRoot)) {
    for (const entry of fs.readdirSync(snippetsRoot, { withFileTypes: true })) {
      if (entry.isDirectory()) snippetDirCount++;
    }
  }

  // (a) Verify every ESM import/export specifier referencing `./snippets/...` in main JS
  //     and relative snippet imports inside snippet JS files resolve to existing content-hashed
  //     files on disk AND (for `.js`) are precached in `APP_SHELL_ASSETS`.
  let snippetEsmRefCount = 0;
  for (const { token } of mainSpecs) {
    const spec = token.value;
    if (!spec.startsWith('./') && !spec.startsWith('../')) continue;
    const resolved = path.resolve(assetsDir, spec);
    const relFromSnippets = path.relative(snippetsRoot, resolved).split(path.sep).join('/');
    const targetsSnippets =
      spec.startsWith('./snippets/') ||
      (relFromSnippets && !relFromSnippets.startsWith('..') && !path.isAbsolute(relFromSnippets));
    if (!targetsSnippets) continue;

    if (!relFromSnippets || relFromSnippets.startsWith('..') || path.isAbsolute(relFromSnippets)) {
      fail(`main JS snippet ESM specifier escapes assets/snippets/: ${spec}`);
    }
    const dirName = relFromSnippets.split('/')[0];
    if (!/^.+-[0-9a-f]{16}$/.test(dirName)) {
      fail(`main JS snippet ESM specifier does not use a 16-hex content-hashed directory: ${spec}`);
    }
    if (renamedOrigDirs.has(dirName)) {
      fail(`main JS ESM specifier still references renamed old snippet directory: ${spec}`);
    }
    if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
      fail(`main JS ESM specifier references missing snippet file: ${resolved} (from ${spec})`);
    }
    if (relFromSnippets.endsWith('.js')) {
      const expectedUrl = `${publicUrl}assets/snippets/${relFromSnippets}`;
      if (!shellAssets.has(expectedUrl)) {
        fail(`main JS snippet import missing from media-worker APP_SHELL_ASSETS: ${expectedUrl}`);
      }
    }
    snippetEsmRefCount++;
  }

  for (const snippetFile of collectSnippetJsFiles(snippetsRoot)) {
    const src = fs.readFileSync(snippetFile.fullPath, 'utf8');
    const toks = tokenizeJs(src, `${snippetFile.dirName}/${snippetFile.relInDir}`);
    const { specs } = extractEsmSpecifiers(toks);
    const fileDir = path.dirname(snippetFile.fullPath);

    for (const { token } of specs) {
      const spec = token.value;
      if (!spec.startsWith('./') && !spec.startsWith('../')) continue;
      const resolved = path.resolve(fileDir, spec);
      const relFromSnippets = path.relative(snippetsRoot, resolved).split(path.sep).join('/');
      if (!relFromSnippets || relFromSnippets.startsWith('..') || path.isAbsolute(relFromSnippets)) {
        continue;
      }
      const dirName = relFromSnippets.split('/')[0];
      if (!/^.+-[0-9a-f]{16}$/.test(dirName)) {
        fail(
          `snippet file ${snippetFile.dirName}/${snippetFile.relInDir} references unhashed snippet dir: ${spec}`,
        );
      }
      if (renamedOrigDirs.has(dirName)) {
        fail(
          `snippet file ${snippetFile.dirName}/${snippetFile.relInDir} references renamed old snippet dir: ${spec}`,
        );
      }
      if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
        fail(
          `snippet file ${snippetFile.dirName}/${snippetFile.relInDir} references missing snippet file: ${resolved}`,
        );
      }
      if (relFromSnippets.endsWith('.js')) {
        const expectedUrl = `${publicUrl}assets/snippets/${relFromSnippets}`;
        if (!shellAssets.has(expectedUrl)) {
          fail(
            `snippet cross-import missing from media-worker APP_SHELL_ASSETS: ${expectedUrl}`,
          );
        }
      }
      snippetEsmRefCount++;
    }
  }

  if (snippetDirCount > 0 && snippetEsmRefCount < 1) {
    fail('snippet directories exist under assets/snippets/ but no ESM import/export specifier references them');
  }

  // (b) Verify `WebAssembly.Module.imports` against literal `importObject` property keys in
  //     `__wbg_get_imports()` of the paired main JS file.
  const wasmModule = new WebAssembly.Module(fs.readFileSync(mainWasmPath));
  const wasmImports = WebAssembly.Module.imports(wasmModule);
  const wasmModules = new Set(wasmImports.map((imp) => imp.module));

  if (wasmModules.size > 0 && !wbgEntries) {
    fail(
      `missing function __wbg_get_imports() in ${mainJsFile} (WASM imports ${wasmModules.size} module(s))`,
    );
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

  for (const modName of wasmModules) {
    if (modName.startsWith('./snippets/')) {
      const matchingEntries = wbgStringKeyEntries.get(modName);
      if (!matchingEntries || matchingEntries.length === 0) {
        fail(
          `WASM snippet import module "${modName}" in ${mainWasmFile} is missing as a literal importObject key in __wbg_get_imports() of ${mainJsFile}`,
        );
      }
      for (const entry of matchingEntries) {
        if (entry.valueIdent && mainBindings.has(entry.valueIdent)) {
          const boundSpec = mainBindings.get(entry.valueIdent).value;
          const boundPath = path.resolve(assetsDir, boundSpec);
          const relFromSnippets = path
            .relative(snippetsRoot, boundPath)
            .split(path.sep)
            .join('/');
          if (
            !boundSpec.startsWith('./snippets/') ||
            !relFromSnippets ||
            relFromSnippets.startsWith('..') ||
            !fs.existsSync(boundPath) ||
            !fs.statSync(boundPath).isFile()
          ) {
            fail(
              `__wbg_get_imports() key "${modName}" binds ${entry.valueIdent} to missing or invalid snippet target "${boundSpec}"`,
            );
          }
        }
      }
    } else if (!wbgAllKeys.has(modName)) {
      fail(
        `WASM import module "${modName}" in ${mainWasmFile} is missing from __wbg_get_imports() of ${mainJsFile}`,
      );
    }
  }

  for (const entry of wbgEntries || []) {
    if (entry.isString && entry.key.startsWith('./snippets/')) {
      const seg = entry.key.slice('./snippets/'.length).split('/')[0];
      if (renamedFinalDirs.has(seg) && !wasmModules.has(entry.key)) {
        fail(
          `__wbg_get_imports() contains rewritten snippet key "${entry.key}" which does not match WebAssembly.Module.imports of ${mainWasmFile}`,
        );
      }
    }
  }

  // (c) Verify zero stale references to any renamed old snippet directory/hash remain anywhere
  //     in `$STAGE` outside legitimate `__wbg_get_imports()` WASM importObject keys in main JS.
  if (renamedOrigDirs.size > 0) {
    const allowedSpans = [];
    for (const entry of wbgEntries || []) {
      if (entry.isString && entry.key.startsWith('./snippets/')) {
        const seg = entry.key.slice('./snippets/'.length).split('/')[0];
        if (renamedOrigDirs.has(seg)) {
          allowedSpans.push({ start: entry.token.start, end: entry.token.end });
        }
      }
    }
    allowedSpans.sort((a, b) => a.start - b.start);
    let blankedMainJs = '';
    let cursor = 0;
    for (const span of allowedSpans) {
      if (span.start < cursor) continue;
      blankedMainJs += mainJsSrc.slice(cursor, span.start);
      blankedMainJs += ' '.repeat(span.end - span.start);
      cursor = span.end;
    }
    blankedMainJs += mainJsSrc.slice(cursor);

    const textFiles = [];
    const textExts = new Set(['.html', '.js', '.css', '.webmanifest']);
    (function walkStage(cur) {
      const entries = fs
        .readdirSync(cur, { withFileTypes: true })
        .sort((a, b) => compareUtf8(a.name, b.name));
      for (const entry of entries) {
        const full = path.join(cur, entry.name);
        if (entry.isDirectory()) {
          walkStage(full);
        } else if (entry.isFile()) {
          if (entry.name === '_headers' || textExts.has(path.extname(entry.name))) {
            textFiles.push(full);
          }
        }
      }
    })(stageDir);

    const canonicalMainJs = path.resolve(mainJsPath);
    for (const origDir of renamedOrigDirs) {
      const oldDirPath = path.join(snippetsRoot, origDir);
      if (fs.existsSync(oldDirPath)) {
        fail(`old snippet directory still exists: ${oldDirPath}`);
      }
      const origHash = origDir.slice(origDir.lastIndexOf('-') + 1);
      if (blankedMainJs.includes(origDir)) {
        fail(
          `stale reference to old snippet directory '${origDir}' left outside __wbg_get_imports() keys in ${mainJsPath}`,
        );
      }
      if (blankedMainJs.includes(origHash)) {
        fail(
          `stale reference to old snippet hash '${origHash}' left outside __wbg_get_imports() keys in ${mainJsPath}`,
        );
      }
      for (const textFile of textFiles) {
        if (path.resolve(textFile) === canonicalMainJs) continue;
        const content = fs.readFileSync(textFile, 'utf8');
        if (content.includes(origDir)) {
          fail(`stale reference to old snippet directory '${origDir}' left in ${textFile}`);
        }
        if (content.includes(origHash)) {
          fail(`stale reference to old snippet hash '${origHash}' left in ${textFile}`);
        }
      }
    }
  }
}

const cmd = process.argv[2];
if (cmd === 'rewrite') {
  cmdRewrite(process.argv[3], process.argv[4], process.argv[5]);
} else if (cmd === 'rewrite-wasm-ref') {
  cmdRewriteWasmRefInJs(process.argv[3], process.argv[4], process.argv[5]);
} else if (cmd === 'sri') {
  process.stdout.write(`${sha384SriFile(process.argv[3])}\n`);
} else if (cmd === 'rewrite-init') {
  cmdRewriteInit(process.argv[3], process.argv[4], process.argv[5], process.argv[6], process.argv[7]);
} else if (cmd === 'rewrite-manifest') {
  cmdRewriteManifest(process.argv[3], process.argv[4], process.argv[5], process.argv[6], process.argv[7]);
} else if (cmd === 'rewrite-index') {
  cmdRewriteIndex(
    process.argv[3],
    process.argv[4],
    process.argv[5],
    process.argv[6],
    process.argv[7],
    process.argv[8],
    process.argv[9],
    process.argv[10],
    process.argv[11],
    process.argv[12],
    process.argv[13],
  );
} else if (cmd === 'build-app-shell-json') {
  cmdBuildAppShellJson(process.argv[3], process.argv[4]);
} else if (cmd === 'list-snippet-js') {
  cmdListSnippetJs(process.argv[3]);
} else if (cmd === 'stamp-sw') {
  cmdStampSw(process.argv[3], process.argv[4], process.argv[5], process.argv[6], process.argv[7]);
} else if (cmd === 'verify') {
  cmdVerify(
    process.argv[3],
    process.argv[4],
    process.argv[5],
    process.argv[6],
    process.argv[7],
    process.argv[8],
    process.argv[9],
    process.argv[10],
    process.argv[11],
    process.argv[12],
    process.argv[13],
    process.argv[14],
  );
} else {
  fail(`unknown snippet-tools subcommand: ${String(cmd)}`);
}
EOF

# 1b. Content-hash every `wasm-bindgen` snippet directory under `$ASSETS/snippets/*/` so
#     edits to `inline_js` always produce a new immutable URL, rewrite ONLY ESM module
#     specifiers referencing `./snippets/<old-dir>/` (preserving WASM `importObject` keys
#     in `__wbg_get_imports()`), and re-hash/rename the main JS bundle BEFORE `init.js`,
#     `index.html`, and `media-worker.js` are stamped.
OLD_MAIN_JS="$MAIN_JS"
SNIPPET_DIR_COUNT="$(node "$TMP_SNIPPET_TOOLS" rewrite "$ASSETS" "$MAIN_JS" "$TMP_RENAMED_SNIPPETS")"
case "$SNIPPET_DIR_COUNT" in
    ""|*[!0-9]*) fail "invalid snippet directory count from rewrite helper: '$SNIPPET_DIR_COUNT'" ;;
esac
WASM_REF_REWRITES="$(node "$TMP_SNIPPET_TOOLS" rewrite-wasm-ref "$ASSETS/$MAIN_JS" "$OLD_MAIN_WASM" "$MAIN_WASM")"
case "$WASM_REF_REWRITES" in
    ""|*[!0-9]*) fail "invalid WASM ref rewrite count: '$WASM_REF_REWRITES'" ;;
esac

if [ "$SNIPPET_DIR_COUNT" -ge 1 ] || [ "$WASM_REF_REWRITES" -ge 1 ]; then
    NEW_MAIN_JS_HASH="$(hash_file "$ASSETS/$MAIN_JS")"
    is_hex16 "$NEW_MAIN_JS_HASH" || fail "failed to compute SHA-256 hash of rewritten main JS"
    NEW_MAIN_JS="e2ee_chat_web-${NEW_MAIN_JS_HASH}.js"
    if [ "$NEW_MAIN_JS" != "$MAIN_JS" ]; then
        [ ! -e "$ASSETS/$NEW_MAIN_JS" ] || fail "rewritten main JS collides with existing file: $NEW_MAIN_JS"
        mv "$ASSETS/$MAIN_JS" "$ASSETS/$NEW_MAIN_JS"
        MAIN_JS="$NEW_MAIN_JS"
        MAIN_JS_URL="${PUBLIC_URL}assets/${MAIN_JS}"
    fi
    if [ "$OLD_MAIN_JS" != "$MAIN_JS" ] && grep -Fq "$OLD_MAIN_JS" "$INDEX"; then
        awk -v needle="$OLD_MAIN_JS" -v repl="$MAIN_JS" '
        BEGIN { nlen = length(needle) }
        {
            line = $0
            out = ""
            while ((pos = index(line, needle)) > 0) {
                out = out substr(line, 1, pos - 1) repl
                line = substr(line, pos + nlen)
            }
            print out line
        }
        ' "$INDEX" > "$TMP_INDEX"
        mv "$TMP_INDEX" "$INDEX"
    fi
fi

# 2. Compute SRI digests for final main CSS/JS/WASM, then rewrite `init.js` with hashed URLs
#    and WASM SRI BEFORE hashing `init.js` itself.
MAIN_CSS_SRI="$(node "$TMP_SNIPPET_TOOLS" sri "$ASSETS/$MAIN_CSS")"
MAIN_JS_SRI="$(node "$TMP_SNIPPET_TOOLS" sri "$ASSETS/$MAIN_JS")"
MAIN_WASM_SRI="$(node "$TMP_SNIPPET_TOOLS" sri "$ASSETS/$MAIN_WASM")"

node "$TMP_SNIPPET_TOOLS" rewrite-init "$RAW_INIT" "$TMP_INIT" "$MAIN_JS_URL" "$MAIN_WASM_URL" "$MAIN_WASM_SRI"

INIT_HASH="$(hash_file "$TMP_INIT")"
[ -n "$INIT_HASH" ] || fail "failed to compute SHA-256 hash of rewritten init.js"

INIT_FILE="init-${INIT_HASH}.js"
INIT_URL="${PUBLIC_URL}assets/${INIT_FILE}"
mv "$TMP_INIT" "$ASSETS/$INIT_FILE"
rm -f "$RAW_INIT"
INIT_SRI="$(node "$TMP_SNIPPET_TOOLS" sri "$ASSETS/$INIT_FILE")"

# 3. Auto-discover every `*_loader.js` worker in `$ASSETS`, content-hash its JS, WASM, and
# rewritten loader shim (Trunk's `data-type="worker"` omits filehash and emits `./assets/...`
# relative imports when `data-target-path="assets"` is set), and build the manifest JSON.
# With `LC_ALL=C`, POSIX glob expansion is deterministically ASCII-sorted and space-safe.
MANIFEST_JSON="{"
MANIFEST_FIRST=1
MANIFEST_KEYS=""
LOADER_COUNT=0
CORE_WORKER_URLS=""
CORE_WORKER_COUNT=0

for loader_path in "$ASSETS"/*_loader.js; do
    [ -f "$loader_path" ] || continue
    loader_file="$(basename "$loader_path")"
    loader_stem="${loader_file%_loader.js}"

    # Derive logical binary name whether or not Trunk already appended `-<hexhash>`.
    bin_name="$loader_stem"
    case "$loader_stem" in
        *-*)
            maybe_hash="${loader_stem##*-}"
            if is_hex_hash "$maybe_hash"; then
                bin_name="${loader_stem%-*}"
            fi
            ;;
    esac
    [ -n "$bin_name" ] || fail "missing binary prefix in worker loader filename: $loader_file"

    # Extract referenced `.js` and `_bg.wasm` basenames from Trunk's loader shim.
    raw_js_ref="$(awk -F'"' '{ for (i = 2; i <= NF; i += 2) if ($i ~ /\.js$/) { print $i; exit } }' "$loader_path")"
    raw_wasm_ref="$(awk -F'"' '{ for (i = 2; i <= NF; i += 2) if ($i ~ /_bg\.wasm$/) { print $i; exit } }' "$loader_path")"
    [ -n "$raw_js_ref" ] || fail "could not find worker JS import inside $loader_file"
    [ -n "$raw_wasm_ref" ] || fail "could not find worker WASM path inside $loader_file"

    js_base="$(basename "$raw_js_ref")"
    wasm_base="$(basename "$raw_wasm_ref")"
    [ -f "$ASSETS/$js_base" ] || fail "missing worker JS for $loader_file: $ASSETS/$js_base"
    [ -f "$ASSETS/$wasm_base" ] || fail "missing worker WASM for $loader_file: $ASSETS/$wasm_base"

    # Always content-hash final worker JS bytes (even if Trunk already emitted a hex suffix)
    # so post-processing or staging changes can never publish modified bytes under a stale URL.
    js_hash="$(hash_file "$ASSETS/$js_base")"
    is_hex16 "$js_hash" || fail "failed to compute SHA-256 hash of $js_base"
    js_final="${bin_name}-${js_hash}.js"
    if [ "$js_base" != "$js_final" ]; then
        [ ! -e "$ASSETS/$js_final" ] || fail "rehashed worker JS collides with existing file: $js_final"
        mv "$ASSETS/$js_base" "$ASSETS/$js_final"
    fi

    # Always content-hash final worker WASM bytes (same post-wasm-opt guarantee as main WASM).
    wasm_hash="$(hash_file "$ASSETS/$wasm_base")"
    is_hex16 "$wasm_hash" || fail "failed to compute SHA-256 hash of $wasm_base"
    wasm_final="${bin_name}-${wasm_hash}_bg.wasm"
    if [ "$wasm_base" != "$wasm_final" ]; then
        [ ! -e "$ASSETS/$wasm_final" ] || fail "rehashed worker WASM collides with existing file: $wasm_final"
        mv "$ASSETS/$wasm_base" "$ASSETS/$wasm_final"
    fi

    # Rewrite loader with rooted `/assets/` URLs BEFORE hashing the loader itself, and convert
    # async wasm_bindgen init rejection (e.g. 404 WASM on deploy skew) into a worker error event.
    worker_js_url="${PUBLIC_URL}assets/${js_final}"
    worker_wasm_url="${PUBLIC_URL}assets/${wasm_final}"
    printf 'importScripts("%s");wasm_bindgen({module_or_path:"%s"}).catch(function(e){setTimeout(function(){throw e;},0);});\n' \
        "$worker_js_url" "$worker_wasm_url" > "$TMP_LOADER"

    loader_hash="$(hash_file "$TMP_LOADER")"
    loader_final="${bin_name}-${loader_hash}_loader.js"
    mv "$TMP_LOADER" "$ASSETS/$loader_final"
    if [ "$loader_file" != "$loader_final" ]; then
        rm -f "$loader_path"
    fi

    case "$bin_name" in
        preview_*) key="${bin_name#preview_}" ;;
        *) key="$bin_name" ;;
    esac
    case "$key" in
        ""|*[!a-zA-Z0-9_-]*) fail "unsafe worker manifest key '$key' from $loader_file" ;;
    esac
    case " $MANIFEST_KEYS " in
        *" $key "*) fail "duplicate worker manifest key '$key'" ;;
    esac
    MANIFEST_KEYS="$MANIFEST_KEYS $key"

    loader_url="${PUBLIC_URL}assets/${loader_final}"
    case "$bin_name" in
        vault_kdf|slh_signer)
            CORE_WORKER_URLS="${CORE_WORKER_URLS}
${loader_url}
${worker_js_url}
${worker_wasm_url}"
            CORE_WORKER_COUNT=$((CORE_WORKER_COUNT + 1))
            ;;
    esac
    if [ "$MANIFEST_FIRST" -eq 1 ]; then
        MANIFEST_FIRST=0
    else
        MANIFEST_JSON="${MANIFEST_JSON},"
    fi
    MANIFEST_JSON="${MANIFEST_JSON}\"${key}\":\"${loader_url}\""
    LOADER_COUNT=$((LOADER_COUNT + 1))
done

# Content-hash standalone pure-JS WebRTC E2EE transform worker (`call-crypto-worker.js`) into
# `$ASSETS` and register it under `"call-crypto"` in `<meta name="e2ee-worker-manifest">`.
CALL_WORKER_HASH="$(hash_file "$RAW_CALL_WORKER")"
[ -n "$CALL_WORKER_HASH" ] || fail "failed to compute SHA-256 hash of call-crypto-worker.js"
CALL_WORKER_FILE="call-crypto-worker-${CALL_WORKER_HASH}.js"
CALL_WORKER_URL="${PUBLIC_URL}assets/${CALL_WORKER_FILE}"
mv "$RAW_CALL_WORKER" "$ASSETS/$CALL_WORKER_FILE"
case " $MANIFEST_KEYS " in
    *" call-crypto "*) fail "duplicate worker manifest key 'call-crypto'" ;;
esac
MANIFEST_KEYS="$MANIFEST_KEYS call-crypto"
if [ "$MANIFEST_FIRST" -eq 1 ]; then
    MANIFEST_FIRST=0
else
    MANIFEST_JSON="${MANIFEST_JSON},"
fi
MANIFEST_JSON="${MANIFEST_JSON}\"call-crypto\":\"${CALL_WORKER_URL}\""
CORE_WORKER_URLS="${CORE_WORKER_URLS}
${CALL_WORKER_URL}"

MANIFEST_JSON="${MANIFEST_JSON}}"

[ "$LOADER_COUNT" -ge 1 ] || fail "no *_loader.js workers found in $ASSETS"
[ "$CORE_WORKER_COUNT" -eq 2 ] || fail "expected 2 core workers (vault_kdf, slh_signer), found $CORE_WORKER_COUNT"

# Independently verify all required core and preview worker manifest keys are present so omitting
# any preview worker from staging fails the build instead of matching an incomplete loader count.
REQUIRED_WORKER_KEYS="vault_kdf slh_signer call-crypto pdf audio search diagram markdown code_web code_systems code_apps code_scripts"
for req_key in $REQUIRED_WORKER_KEYS; do
    case " $MANIFEST_KEYS " in
        *" $req_key "*) ;;
        *) fail "required worker '$req_key' missing from generated worker manifest (found:$MANIFEST_KEYS)" ;;
    esac
done

# 3b. Content-hash PWA icons into `$ASSETS`, rewrite `manifest.webmanifest`, and remove `icons/`.
ICON_192_URL=""
ICON_512_URL=""
ICON_MASKABLE_192_URL=""
ICON_MASKABLE_512_URL=""
APPLE_TOUCH_ICON_URL=""
CORE_ICON_URLS=""
ICON_COUNT=0

for icon_name in icon-192.png icon-512.png icon-maskable-192.png icon-maskable-512.png apple-touch-icon.png; do
    icon_src="$ICONS_DIR/$icon_name"
    [ -f "$icon_src" ] || fail "missing PWA icon: $icon_src"
    icon_stem="${icon_name%.png}"
    icon_hash="$(hash_file "$icon_src")"
    [ -n "$icon_hash" ] || fail "failed to compute SHA-256 hash of $icon_src"
    icon_final="${icon_stem}-${icon_hash}.png"
    mv "$icon_src" "$ASSETS/$icon_final"
    icon_url="${PUBLIC_URL}assets/${icon_final}"
    CORE_ICON_URLS="${CORE_ICON_URLS}
${icon_url}"
    case "$icon_name" in
        icon-192.png) ICON_192_URL="$icon_url" ;;
        icon-512.png) ICON_512_URL="$icon_url" ;;
        icon-maskable-192.png) ICON_MASKABLE_192_URL="$icon_url" ;;
        icon-maskable-512.png) ICON_MASKABLE_512_URL="$icon_url" ;;
        apple-touch-icon.png) APPLE_TOUCH_ICON_URL="$icon_url" ;;
    esac
    ICON_COUNT=$((ICON_COUNT + 1))
done
[ "$ICON_COUNT" -eq 5 ] || fail "expected 5 PWA icons, found $ICON_COUNT"
rmdir "$ICONS_DIR" || fail "unexpected unhashed files left in $ICONS_DIR"

node "$TMP_SNIPPET_TOOLS" rewrite-manifest \
    "$MANIFEST" \
    "$ICON_192_URL" \
    "$ICON_512_URL" \
    "$ICON_MASKABLE_192_URL" \
    "$ICON_MASKABLE_512_URL"

# 4. Rewrite `index.html`: update `apple-touch-icon`, inject CSS/JS/init SRI attributes, update
#    `modulepreload` & `init-<hash>.js`, and inject `<meta name="e2ee-worker-manifest">`.
node "$TMP_SNIPPET_TOOLS" rewrite-index \
    "$INDEX" \
    "$MAIN_CSS_URL" \
    "$MAIN_CSS_SRI" \
    "$MAIN_JS_URL" \
    "$MAIN_JS_SRI" \
    "$INIT_URL" \
    "$INIT_SRI" \
    "$APPLE_TOUCH_ICON_URL" \
    "$MANIFEST_JSON" \
    "$OLD_MAIN_WASM" \
    "$MAIN_WASM"

# 4b. Stamp core app-shell cache manifest & version into `media-worker.js` (excluding `preview_*`).
# Include every `wasm-bindgen` inline JS snippet under `/assets/snippets/*-<hash>/**/*.js` so
# static ESM imports from the main bundle (whether from `e2ee_chat_web` or any dependency crate)
# work offline when launched from the PWA app-shell cache.
CORE_SNIPPET_URLS=""
CORE_SNIPPET_COUNT=0
E2EE_CHAT_WEB_SNIPPET_COUNT=0
if [ -d "$ASSETS/snippets" ]; then
    for snippet_dir in "$ASSETS/snippets"/*; do
        [ -e "$snippet_dir" ] || continue
        [ -d "$snippet_dir" ] || fail "unexpected non-directory entry under immutable /assets/snippets/: $(basename "$snippet_dir")"
        snippet_dir_name="$(basename "$snippet_dir")"
        case "$snippet_dir_name" in
            *-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
            *) fail "unhashed or non-16-hex snippet directory under immutable /assets/snippets/: $snippet_dir_name" ;;
        esac
    done
    node "$TMP_SNIPPET_TOOLS" list-snippet-js "$ASSETS" > "$TMP_SNIPPET_FILES"
    while IFS="$(printf '\t')" read -r snippet_dir_name snippet_rel; do
        [ -n "$snippet_dir_name" ] || continue
        [ -n "$snippet_rel" ] || continue
        case "$snippet_dir_name" in
            e2ee_chat_web-*)
                E2EE_CHAT_WEB_SNIPPET_COUNT=$((E2EE_CHAT_WEB_SNIPPET_COUNT + 1))
                [ "$snippet_rel" = "inline0.js" ] || fail "expected strictly inline0.js inside $snippet_dir_name (keep a single #[wasm_bindgen(inline_js = ...)] in call/bridge.rs), found $snippet_rel"
                ;;
        esac
        snippet_url="${PUBLIC_URL}assets/snippets/${snippet_dir_name}/${snippet_rel}"
        CORE_SNIPPET_URLS="${CORE_SNIPPET_URLS}
${snippet_url}"
        CORE_SNIPPET_COUNT=$((CORE_SNIPPET_COUNT + 1))
    done < "$TMP_SNIPPET_FILES"
fi
[ "$E2EE_CHAT_WEB_SNIPPET_COUNT" -eq 1 ] || fail "expected strictly 1 e2ee_chat_web-*/inline0.js snippet under $ASSETS/snippets, found $E2EE_CHAT_WEB_SNIPPET_COUNT"

# Derive expected core app-shell asset count from declared groups:
# 4 core entry assets (CSS + init + main JS + main WASM) + 3 files per core WASM worker +
# 1 standalone JS call worker + PWA icons + wasm-bindgen inline snippets.
EXPECTED_APP_SHELL_COUNT=$((4 + CORE_WORKER_COUNT * 3 + 1 + ICON_COUNT + CORE_SNIPPET_COUNT))
printf '%s\n%s\n%s\n%s\n%s\n%s\n%s\n' \
    "$MAIN_CSS_URL" \
    "$INIT_URL" \
    "$MAIN_JS_URL" \
    "$MAIN_WASM_URL" \
    "$CORE_WORKER_URLS" \
    "$CORE_ICON_URLS" \
    "$CORE_SNIPPET_URLS" > "$TMP_SHELL_URLS"
APP_SHELL_JSON="$(node "$TMP_SNIPPET_TOOLS" build-app-shell-json "$TMP_SHELL_URLS" "$EXPECTED_APP_SHELL_COUNT")"

APP_SHELL_VERSION="$(node "$TMP_SNIPPET_TOOLS" stamp-sw "$SW" "$INDEX" "$MANIFEST" "$APP_SHELL_JSON" "$STAGE")"
is_hex16 "$APP_SHELL_VERSION" || fail "failed to compute APP_SHELL_VERSION"

# 5. Loud post-build verification assertions against the written staging output.

# (a) Zero inline `<script>` tags in `index.html`: every `<script>` must carry `src="..."` and
# have an empty body between `>` and `</script>` (portable across gawk, mawk, and BSD awk).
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
            print "post_build.sh: unclosed <script> tag in index.html" > "/dev/stderr"
            exit 1
        }
        open_tag = substr(rest_orig, 1, gt)
        if (tolower(open_tag) !~ /[ \t\r\n]src[ \t\r\n]*=[ \t\r\n]*"[^"]+"/) {
            print "post_build.sh: inline <script> tag without src found in index.html: " open_tag > "/dev/stderr"
            exit 1
        }
        after_gt = substr(rest_lower, gt + 1)
        close_pos = index(after_gt, "</script>")
        if (close_pos == 0) {
            print "post_build.sh: missing </script> closing tag in index.html" > "/dev/stderr"
            exit 1
        }
        body = substr(rest_orig, gt + 1, close_pos - 1)
        gsub(/[ \t\r\n]/, "", body)
        if (length(body) != 0) {
            print "post_build.sh: non-empty inline <script> body found in index.html" > "/dev/stderr"
            exit 1
        }
        script_count++
        pos = start + gt + close_pos + 8
    }
    if (script_count != 1) {
        printf("post_build.sh: expected 1 external <script> tag in index.html, found %d\n", script_count) > "/dev/stderr"
        exit 1
    }
}
' "$INDEX"

# Helper to assert a rooted `${PUBLIC_URL}...` URL maps to an existing file inside `$STAGE`.
assert_stage_url() {
    url="$1"
    label="$2"
    case "$url" in
        "${PUBLIC_URL}"*)
            rel="${url#"$PUBLIC_URL"}"
            ;;
        *)
            fail "$label URL '$url' does not start with '$PUBLIC_URL'"
            ;;
    esac
    [ -n "$rel" ] || fail "$label URL '$url' resolves to empty path"
    [ -f "$STAGE/$rel" ] || fail "$label target does not exist on disk: $STAGE/$rel (from $url)"
}

# (b) Verify core entry assets and unhashed source cleanup; worker manifest, worker SHA-256
#     digests, PWA manifest icons, apple-touch-icon, and APP_SHELL_ASSETS are verified via Node
#     `JSON.parse` inside `verify` below (handling arbitrary JSON formatting and spaces safely).
[ ! -e "$STAGE/call-crypto-worker.js" ] || fail "unhashed root call-crypto-worker.js was not removed"

assert_stage_url "$MAIN_JS_URL" "main JS"
assert_stage_url "$MAIN_WASM_URL" "main WASM"
assert_stage_url "$INIT_URL" "hashed init.js"

# Re-extract URLs directly from the written `init-<hash>.js` and verify them on disk.
INIT_REFS="$(awk -F'"' '{ for (i = 2; i <= NF; i += 2) if ($i ~ /\.(js|wasm)$/) print $i }' "$ASSETS/$INIT_FILE")"
INIT_REF_COUNT=0
for ref in $INIT_REFS; do
    assert_stage_url "$ref" "init.js import/module"
    INIT_REF_COUNT=$((INIT_REF_COUNT + 1))
done
[ "$INIT_REF_COUNT" -eq 2 ] || fail "expected 2 asset URLs (JS + WASM) in $INIT_FILE, found $INIT_REF_COUNT"
[ ! -e "$STAGE/init.js" ] || fail "unhashed root init.js was not removed"

# Verify every JS/WASM/CSS file inside `$ASSETS` is content-hashed (immutable cache safe).
for asset_path in "$ASSETS"/*; do
    [ -f "$asset_path" ] || continue
    asset_name="$(basename "$asset_path")"
    case "$asset_name" in
        *-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]*) ;;
        *) fail "unhashed asset found under immutable /assets/: $asset_name" ;;
    esac
done

# (c) Verify `media-worker.js` and `manifest.webmanifest` remain unhashed at root.
[ -f "$SW" ] || fail "media-worker.js missing at staging root"
for bad_sw in "$STAGE"/media-worker-*.js "$ASSETS"/media-worker*.js; do
    [ ! -e "$bad_sw" ] || fail "media-worker.js must remain unhashed at root; found $bad_sw"
done

[ -f "$MANIFEST" ] || fail "manifest.webmanifest missing at staging root"
[ ! -e "$ICONS_DIR" ] || fail "unhashed icons directory still exists at $ICONS_DIR"
for bad_manifest in "$STAGE"/manifest-*.webmanifest "$ASSETS"/manifest*.webmanifest; do
    [ ! -e "$bad_manifest" ] || fail "manifest.webmanifest must remain unhashed at root; found $bad_manifest"
done

assert_stage_url "$APPLE_TOUCH_ICON_URL" "apple-touch-icon"

if grep -q '__APP_SHELL_VERSION__' "$SW"; then
    fail "unstamped __APP_SHELL_VERSION__ placeholder left in media-worker.js"
fi
SW_SHELL_VER="$(awk -F"'" '/^const APP_SHELL_VERSION = /{ print $2; exit }' "$SW")"
is_hex_hash "$SW_SHELL_VER" || fail "invalid APP_SHELL_VERSION in media-worker.js: '$SW_SHELL_VER'"

# (d) Verify asset filenames (strict), snippet directory hashes, ESM/WASM snippet consistency,
#     final main & worker asset hashes, manifest icons, apple-touch-icon, APP_SHELL_ASSETS, boot
#     SRI attributes, entrypoint hashes in `media-worker.js`, and zero stale references.
node "$TMP_SNIPPET_TOOLS" verify \
    "$STAGE" \
    "$PUBLIC_URL" \
    "$MAIN_JS" \
    "$MAIN_WASM" \
    "$MAIN_CSS" \
    "$INIT_FILE" \
    "$SW" \
    "$TMP_RENAMED_SNIPPETS" \
    "$OLD_MAIN_WASM" \
    "$LOADER_COUNT" \
    "$EXPECTED_APP_SHELL_COUNT" \
    "$OLD_MAIN_JS"

if [ "$SNIPPET_DIR_COUNT" -ge 1 ] || [ "$WASM_REF_REWRITES" -ge 1 ]; then
    ACTUAL_MAIN_JS_HASH="${MAIN_JS#e2ee_chat_web-}"
    ACTUAL_MAIN_JS_HASH="${ACTUAL_MAIN_JS_HASH%.js}"
    EXPECTED_MAIN_JS_HASH="$(hash_file "$ASSETS/$MAIN_JS")"
    [ "$ACTUAL_MAIN_JS_HASH" = "$EXPECTED_MAIN_JS_HASH" ] || \
        fail "rewritten main JS hash mismatch: $MAIN_JS (expected $EXPECTED_MAIN_JS_HASH)"
fi
