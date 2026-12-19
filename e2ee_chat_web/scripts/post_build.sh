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
trap 'rm -f "$TMP_INIT" "$TMP_INDEX" "$TMP_LOADER" "$TMP_SNIPPET_FILES" "$TMP_SNIPPET_TOOLS" "$TMP_RENAMED_SNIPPETS"' EXIT

cat <<'EOF' > "$TMP_SNIPPET_TOOLS"
'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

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
  const tokens = [];
  const len = src.length;
  let i = 0;
  let braceDepth = 0;
  const braceKindStack = [];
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
  const regexDisallowPunct = new Set([')', ']', '++', '--']);
  const memberPunct = new Set(['.', '?.', '#']);
  const punct3 = new Set(['===', '!==', '>>>', '...', '<<=', '>>=', '**=', '&&=', '||=', '??=']);
  const punct2 = new Set([
    '++', '--', '=>', '==', '!=', '<=', '>=', '&&', '||', '??', '**',
    '<<', '>>', '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=',
  ]);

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
    fail(`unterminated template literal in ${label} at offset ${start}`);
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
        if (i >= len) fail(`unterminated block comment in ${label}`);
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
            fail(`unterminated regex literal in ${label} at offset ${start}`);
          }
          i++;
        }
        if (!closed) fail(`unterminated regex literal in ${label} at offset ${start}`);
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
        if (sc === '\n' || sc === '\r') fail(`unterminated string literal in ${label} at offset ${start}`);
        i++;
      }
      if (!closed) fail(`unterminated string literal in ${label} at offset ${start}`);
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
    fail(`unbalanced braces while parsing ${label} (braceDepth=${braceDepth})`);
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
  let src = fs.readFileSync(manifestPath, 'utf8');
  src = replaceExactOnce(src, '"/icons/icon-192.png"', JSON.stringify(icon192), 'manifest icon-192');
  src = replaceExactOnce(src, '"/icons/icon-512.png"', JSON.stringify(icon512), 'manifest icon-512');
  src = replaceExactOnce(
    src,
    '"/icons/icon-maskable-192.png"',
    JSON.stringify(mask192),
    'manifest icon-maskable-192',
  );
  src = replaceExactOnce(
    src,
    '"/icons/icon-maskable-512.png"',
    JSON.stringify(mask512),
    'manifest icon-maskable-512',
  );
  JSON.parse(src);
  fs.writeFileSync(manifestPath, src, 'utf8');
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
  const re = new RegExp(`\\b${attrName}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, 'gi');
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
  // Update apple-touch-icon independently of attribute order/whitespace.
  const appleMatches = [];
  html = html.replace(/<link\b[^>]*>/gi, (tag) => {
    const rels = extractTagAttrValues(tag, 'rel');
    const hrefs = extractTagAttrValues(tag, 'href');
    if (rels.includes('apple-touch-icon') && hrefs.includes('/icons/apple-touch-icon.png')) {
      appleMatches.push(tag);
      return tag.replace(/href\s*=\s*"\/icons\/apple-touch-icon\.png"/i, `href="${appleIconUrl}"`);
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
      return `<script type="module" src="${initUrl}" integrity="${initSri}" crossorigin="anonymous"></script>`;
    }
    return tag;
  });
  if (scriptMatches.length !== 1) {
    fail(`index.html init script rewrite mismatch (found ${scriptMatches.length})`);
  }

  fs.writeFileSync(indexPath, html, 'utf8');
}

function cmdStampSw(swPath, indexPath, manifestPath, shellAssetsJson) {
  const swOrig = fs.readFileSync(swPath, 'utf8');
  const indexBytes = fs.readFileSync(indexPath);
  const manifestBytes = fs.readFileSync(manifestPath);
  const indexSha = crypto.createHash('sha256').update(indexBytes).digest('hex');
  const manifestSha = crypto.createHash('sha256').update(manifestBytes).digest('hex');
  const entrypointHashesJson = JSON.stringify({
    '/': indexSha,
    '/manifest.webmanifest': manifestSha,
  });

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

  const initSrc = fs.readFileSync(initPath, 'utf8');
  if (initSrc.includes('__MAIN_WASM_SRI__') || !initSrc.includes(JSON.stringify(expectedWasmSri))) {
    fail(`init script WASM SRI mismatch in ${initFile}`);
  }

  const swSrc = fs.readFileSync(swPath, 'utf8');
  const swAssetsMatch = swSrc.match(/^const APP_SHELL_ASSETS = (\[.*\]);$/m);
  if (!swAssetsMatch) {
    fail('missing stamped APP_SHELL_ASSETS array in media-worker.js');
  }
  const shellAssets = new Set(JSON.parse(swAssetsMatch[1]));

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
} else if (cmd === 'stamp-sw') {
  cmdStampSw(process.argv[3], process.argv[4], process.argv[5], process.argv[6]);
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

    # Content-hash worker JS if not already hashed.
    js_stem="${js_base%.js}"
    js_final="$js_base"
    case "$js_stem" in
        "${bin_name}-"*)
            if ! is_hex_hash "${js_stem#"${bin_name}-"}"; then
                js_hash="$(hash_file "$ASSETS/$js_base")"
                js_final="${bin_name}-${js_hash}.js"
                mv "$ASSETS/$js_base" "$ASSETS/$js_final"
            fi
            ;;
        *)
            js_hash="$(hash_file "$ASSETS/$js_base")"
            js_final="${bin_name}-${js_hash}.js"
            mv "$ASSETS/$js_base" "$ASSETS/$js_final"
            ;;
    esac

    # Content-hash worker WASM if not already hashed.
    wasm_stem="${wasm_base%_bg.wasm}"
    wasm_final="$wasm_base"
    case "$wasm_stem" in
        "${bin_name}-"*)
            if ! is_hex_hash "${wasm_stem#"${bin_name}-"}"; then
                wasm_hash="$(hash_file "$ASSETS/$wasm_base")"
                wasm_final="${bin_name}-${wasm_hash}_bg.wasm"
                mv "$ASSETS/$wasm_base" "$ASSETS/$wasm_final"
            fi
            ;;
        *)
            wasm_hash="$(hash_file "$ASSETS/$wasm_base")"
            wasm_final="${bin_name}-${wasm_hash}_bg.wasm"
            mv "$ASSETS/$wasm_base" "$ASSETS/$wasm_final"
            ;;
    esac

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
        (
            cd "$snippet_dir"
            find . -type f -name '*.js' | sed 's|^\./||' | LC_ALL=C sort
        ) > "$TMP_SNIPPET_FILES"
        while IFS= read -r snippet_rel; do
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
    done
fi
[ "$E2EE_CHAT_WEB_SNIPPET_COUNT" -eq 1 ] || fail "expected strictly 1 e2ee_chat_web-*/inline0.js snippet under $ASSETS/snippets, found $E2EE_CHAT_WEB_SNIPPET_COUNT"

APP_SHELL_LIST="$(printf '%s\n%s\n%s\n%s\n%s\n%s\n%s\n' \
    "$MAIN_CSS_URL" \
    "$INIT_URL" \
    "$MAIN_JS_URL" \
    "$MAIN_WASM_URL" \
    "$CORE_WORKER_URLS" \
    "$CORE_ICON_URLS" \
    "$CORE_SNIPPET_URLS" | awk 'NF > 0' | LC_ALL=C sort)"

APP_SHELL_JSON="["
APP_SHELL_FIRST=1
APP_SHELL_COUNT=0
while IFS= read -r shell_url; do
    [ -n "$shell_url" ] || continue
    case "$shell_url" in
        *preview_*) fail "preview worker must not be included in core app-shell cache: $shell_url" ;;
    esac
    if [ "$APP_SHELL_FIRST" -eq 1 ]; then
        APP_SHELL_FIRST=0
    else
        APP_SHELL_JSON="${APP_SHELL_JSON},"
    fi
    APP_SHELL_JSON="${APP_SHELL_JSON}\"${shell_url}\""
    APP_SHELL_COUNT=$((APP_SHELL_COUNT + 1))
done <<EOF_SHELL_LIST
$APP_SHELL_LIST
EOF_SHELL_LIST
APP_SHELL_JSON="${APP_SHELL_JSON}]"
# Derive expected core app-shell asset count from declared groups:
# 4 core entry assets (CSS + init + main JS + main WASM) + 3 files per core WASM worker +
# 1 standalone JS call worker + PWA icons + wasm-bindgen inline snippets.
EXPECTED_APP_SHELL_COUNT=$((4 + CORE_WORKER_COUNT * 3 + 1 + ICON_COUNT + CORE_SNIPPET_COUNT))
[ "$APP_SHELL_COUNT" -eq "$EXPECTED_APP_SHELL_COUNT" ] || fail "expected $EXPECTED_APP_SHELL_COUNT core app-shell assets, found $APP_SHELL_COUNT"

APP_SHELL_VERSION="$(node "$TMP_SNIPPET_TOOLS" stamp-sw "$SW" "$INDEX" "$MANIFEST" "$APP_SHELL_JSON")"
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

# (b) Verify every URL in `<meta name="e2ee-worker-manifest">`, every worker loader, `index.html`,
# and `init-*.js` exists on disk under `$TRUNK_STAGING_DIR`, and every file in `assets/` is hashed.
MANIFEST_FROM_HTML="$(awk '
/name="e2ee-worker-manifest"/ {
    if (match($0, /content='\''[^'\'']+'\''/)) {
        s = substr($0, RSTART + 9, RLENGTH - 10)
        print s
    }
}
' "$INDEX")"
[ -n "$MANIFEST_FROM_HTML" ] || fail "failed to extract <meta name=\"e2ee-worker-manifest\"> from index.html"

VERIFIED_WASM_LOADERS=0
VERIFIED_JS_WORKERS=0
for entry_url in $(printf '%s\n' "$MANIFEST_FROM_HTML" | awk -F'"' '{ for (i = 4; i <= NF; i += 4) print $i }'); do
    assert_stage_url "$entry_url" "manifest worker"
    case "$entry_url" in
        "${PUBLIC_URL}assets/call-crypto-worker-"[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]*.js)
            VERIFIED_JS_WORKERS=$((VERIFIED_JS_WORKERS + 1))
            ;;
        "${PUBLIC_URL}assets/"*-[0-9a-f]*_loader.js)
            loader_rel="${entry_url#"$PUBLIC_URL"}"
            loader_refs="$(awk -F'"' '{ for (i = 2; i <= NF; i += 2) if ($i ~ /\.(js|wasm)$/) print $i }' "$STAGE/$loader_rel")"
            loader_ref_count=0
            for ref in $loader_refs; do
                assert_stage_url "$ref" "worker loader ($loader_rel)"
                loader_ref_count=$((loader_ref_count + 1))
            done
            [ "$loader_ref_count" -eq 2 ] || fail "expected 2 asset URLs (JS + WASM) in $loader_rel, found $loader_ref_count"
            VERIFIED_WASM_LOADERS=$((VERIFIED_WASM_LOADERS + 1))
            ;;
        *)
            fail "manifest worker URL is neither a hashed /assets/*_loader.js nor call-crypto-worker: $entry_url"
            ;;
    esac
done
[ "$VERIFIED_WASM_LOADERS" -eq "$LOADER_COUNT" ] || fail "manifest WASM loader count mismatch: expected $LOADER_COUNT, verified $VERIFIED_WASM_LOADERS"
[ "$VERIFIED_JS_WORKERS" -eq 1 ] || fail "expected 1 standalone JS worker (call-crypto) in manifest, verified $VERIFIED_JS_WORKERS"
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

# (c) Verify `media-worker.js` and `manifest.webmanifest` remain unhashed at root, all PWA icon
#     references resolve to hashed PNGs in `/assets/`, and the stamped `APP_SHELL_ASSETS` list
#     is valid and excludes every `preview_*` worker.
[ -f "$SW" ] || fail "media-worker.js missing at staging root"
for bad_sw in "$STAGE"/media-worker-*.js "$ASSETS"/media-worker*.js; do
    [ ! -e "$bad_sw" ] || fail "media-worker.js must remain unhashed at root; found $bad_sw"
done

[ -f "$MANIFEST" ] || fail "manifest.webmanifest missing at staging root"
[ ! -e "$ICONS_DIR" ] || fail "unhashed icons directory still exists at $ICONS_DIR"
for bad_manifest in "$STAGE"/manifest-*.webmanifest "$ASSETS"/manifest*.webmanifest; do
    [ ! -e "$bad_manifest" ] || fail "manifest.webmanifest must remain unhashed at root; found $bad_manifest"
done

MANIFEST_ICON_URLS="$(awk -F'"' '/"src"[ \t]*:/ { print $4 }' "$MANIFEST")"
MANIFEST_ICON_COUNT=0
for icon_url in $MANIFEST_ICON_URLS; do
    assert_stage_url "$icon_url" "manifest icon"
    case "$icon_url" in
        "${PUBLIC_URL}assets/"*-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]*.png) ;;
        *) fail "manifest icon URL is not a hashed /assets/*.png path: $icon_url" ;;
    esac
    MANIFEST_ICON_COUNT=$((MANIFEST_ICON_COUNT + 1))
done
[ "$MANIFEST_ICON_COUNT" -eq 4 ] || fail "expected 4 icon URLs in manifest.webmanifest, found $MANIFEST_ICON_COUNT"

assert_stage_url "$APPLE_TOUCH_ICON_URL" "apple-touch-icon"

if grep -q '__APP_SHELL_VERSION__' "$SW"; then
    fail "unstamped __APP_SHELL_VERSION__ placeholder left in media-worker.js"
fi
SW_SHELL_VER="$(awk -F"'" '/^const APP_SHELL_VERSION = /{ print $2; exit }' "$SW")"
is_hex_hash "$SW_SHELL_VER" || fail "invalid APP_SHELL_VERSION in media-worker.js: '$SW_SHELL_VER'"

SW_SHELL_LINE="$(awk '/^const APP_SHELL_ASSETS = \[/{ print; exit }' "$SW")"
[ -n "$SW_SHELL_LINE" ] || fail "missing stamped APP_SHELL_ASSETS array in media-worker.js"
SW_SHELL_COUNT=0
for shell_url in $(printf '%s\n' "$SW_SHELL_LINE" | awk -F'"' '{ for (i = 2; i <= NF; i += 2) print $i }'); do
    assert_stage_url "$shell_url" "media-worker APP_SHELL_ASSETS"
    case "$shell_url" in
        *preview_*) fail "preview worker leaked into media-worker APP_SHELL_ASSETS: $shell_url" ;;
        "${PUBLIC_URL}assets/"*-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]*) ;;
        *) fail "unhashed URL in media-worker APP_SHELL_ASSETS: $shell_url" ;;
    esac
    SW_SHELL_COUNT=$((SW_SHELL_COUNT + 1))
done
[ "$SW_SHELL_COUNT" -eq "$EXPECTED_APP_SHELL_COUNT" ] || fail "expected $EXPECTED_APP_SHELL_COUNT URLs in media-worker APP_SHELL_ASSETS, found $SW_SHELL_COUNT"

# (d) Verify asset filenames (strict), snippet directory hashes, ESM/WASM snippet consistency,
#     final main WASM hash, boot SRI attributes, entrypoint hashes in `media-worker.js`, and zero
#     stale references to renamed snippet directories, old main JS, or old main WASM.
node "$TMP_SNIPPET_TOOLS" verify \
    "$STAGE" \
    "$PUBLIC_URL" \
    "$MAIN_JS" \
    "$MAIN_WASM" \
    "$MAIN_CSS" \
    "$INIT_FILE" \
    "$SW" \
    "$TMP_RENAMED_SNIPPETS" \
    "$OLD_MAIN_WASM"

if [ "$SNIPPET_DIR_COUNT" -ge 1 ] || [ "$WASM_REF_REWRITES" -ge 1 ]; then
    ACTUAL_MAIN_JS_HASH="${MAIN_JS#e2ee_chat_web-}"
    ACTUAL_MAIN_JS_HASH="${ACTUAL_MAIN_JS_HASH%.js}"
    EXPECTED_MAIN_JS_HASH="$(hash_file "$ASSETS/$MAIN_JS")"
    [ "$ACTUAL_MAIN_JS_HASH" = "$EXPECTED_MAIN_JS_HASH" ] || \
        fail "rewritten main JS hash mismatch: $MAIN_JS (expected $EXPECTED_MAIN_JS_HASH)"
fi

if [ "$OLD_MAIN_JS" != "$MAIN_JS" ]; then
    [ ! -e "$ASSETS/$OLD_MAIN_JS" ] || fail "old main JS file still exists: $ASSETS/$OLD_MAIN_JS"
    find "$STAGE" -type f \( -name '*.html' -o -name '*.js' -o -name '*.css' -o -name '*.webmanifest' -o -name '_headers' \) | LC_ALL=C sort > "$TMP_SNIPPET_FILES"
    while IFS= read -r text_file; do
        [ -n "$text_file" ] || continue
        if grep -Fq "$OLD_MAIN_JS" "$text_file"; then
            fail "stale reference to old main JS '$OLD_MAIN_JS' left in $text_file"
        fi
    done < "$TMP_SNIPPET_FILES"
fi
