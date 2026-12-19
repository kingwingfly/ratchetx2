'use strict';

/**
 * Lightweight ES module JavaScript tokenizer shared by `post_build.sh` and `.github/scripts/e2e.sh`
 * for ESM specifier rewriting and WebAssembly import verification.
 *
 * Tracks brace kinds (including function/class expressions), template literal nesting, control
 * statement parens, ECMAScript whitespace/line terminators (`U+2028`/`U+2029`/`U+00A0` etc.), and
 * contextual `for...of` header phases so `/` is accurately classified between regex and division.
 */
function tokenizeJs(src, label, onError) {
  const fail =
    typeof onError === 'function'
      ? onError
      : (msg) => {
          throw new SyntaxError(msg);
        };
  const tokens = [];
  const len = src.length;
  let i = 0;
  let braceDepth = 0;
  const braceKindStack = [];
  const templateBraceStack = [];
  const parenControlStack = [];
  const pendingExprBodyStack = [];
  const controlParenKeywords = new Set(['if', 'while', 'for', 'with']);
  const regexAllowedKeywords = new Set([
    'return', 'throw', 'case', 'default', 'delete', 'void', 'typeof',
    'yield', 'await', 'in', 'instanceof', 'new', 'else', 'do',
  ]);
  const exprBraceKeywords = new Set([
    'return', 'throw', 'case', 'delete', 'void', 'typeof',
    'yield', 'await', 'in', 'instanceof',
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
  const isLineTerminator = (ch) =>
    ch === '\n' || ch === '\r' || ch === '\u2028' || ch === '\u2029';
  const isWhitespace = (ch, code) =>
    ch === ' ' ||
    ch === '\t' ||
    ch === '\f' ||
    ch === '\v' ||
    ch === '\u00a0' ||
    ch === '\ufeff' ||
    isLineTerminator(ch) ||
    (code >= 0x2000 && code <= 0x200a) ||
    code === 0x1680 ||
    code === 0x202f ||
    code === 0x205f ||
    code === 0x3000;
  const isIdentStart = (ch, code) =>
    !isWhitespace(ch, code) &&
    ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch === '_' || ch === '$' || code >= 0x80);
  const isIdentPart = (ch, code) => isIdentStart(ch, code) || (ch >= '0' && ch <= '9');

  function prevStartsExpr(prevIdx) {
    if (prevIdx < 0) return false;
    const prev = tokens[prevIdx];
    if (prev.type === 'template_head') return true;
    if (prev.type === 'punct') return exprBracePunct.has(prev.value);
    if (prev.type === 'ident') {
      const beforePrev = prevIdx >= 1 ? tokens[prevIdx - 1] : null;
      if (beforePrev && beforePrev.type === 'punct' && memberPunct.has(beforePrev.value)) {
        return false;
      }
      return exprBraceKeywords.has(prev.value) || Boolean(prev.isForSeparator);
    }
    return false;
  }

  function isBindingOfSeparator(prev, beforePrev) {
    if (!prev || prev.type !== 'ident') return false;
    const top = parenControlStack.length > 0 ? parenControlStack[parenControlStack.length - 1] : null;
    if (
      !top ||
      top.kind !== 'for' ||
      top.hasSemicolon ||
      top.hasForSeparator ||
      top.braceDepth !== prev.braceDepth
    ) {
      return false;
    }
    if (!beforePrev) return false;
    if (beforePrev.type === 'punct') {
      return beforePrev.value === ']' || beforePrev.value === '}' || beforePrev.value === ')';
    }
    if (beforePrev.type === 'ident') {
      return beforePrev.value !== 'var' && beforePrev.value !== 'let' && beforePrev.value !== 'const';
    }
    return false;
  }

  function opensExprBrace() {
    if (
      pendingExprBodyStack.length > 0 &&
      pendingExprBodyStack[pendingExprBodyStack.length - 1].braceDepth === braceDepth &&
      pendingExprBodyStack[pendingExprBodyStack.length - 1].parenDepth === parenControlStack.length
    ) {
      const entry = pendingExprBodyStack.pop();
      return entry.isExpr;
    }
    return prevStartsExpr(tokens.length - 1);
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
      return regexAllowedKeywords.has(prev.value) || Boolean(prev.isForSeparator);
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
    while (i < len && !isLineTerminator(src[i])) i++;
  }

  while (i < len) {
    const ch = src[i];
    const code = src.charCodeAt(i);
    if (isWhitespace(ch, code)) {
      i++;
      continue;
    }
    if (ch === '/') {
      if (src[i + 1] === '/') {
        i += 2;
        while (i < len && !isLineTerminator(src[i])) i++;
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
          } else if (isLineTerminator(rc)) {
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
      while (
        pendingExprBodyStack.length > 0 &&
        pendingExprBodyStack[pendingExprBodyStack.length - 1].braceDepth > braceDepth
      ) {
        pendingExprBodyStack.pop();
      }
      const kind = braceKindStack.length > 0 ? braceKindStack.pop() : 'block';
      tokens.push({ type: 'punct', value: '}', start, end: i, braceDepth, isExpr: kind === 'expr' });
      continue;
    }
    if (ch === '(') {
      const prev = lastToken();
      const beforePrev = tokens.length >= 2 ? tokens[tokens.length - 2] : null;
      const prevIsMember = beforePrev && beforePrev.type === 'punct' && memberPunct.has(beforePrev.value);
      let kind = 'other';
      if (!prevIsMember && prev && prev.type === 'ident') {
        if (
          prev.value === 'for' ||
          (prev.value === 'await' && beforePrev && beforePrev.type === 'ident' && beforePrev.value === 'for')
        ) {
          kind = 'for';
        } else if (controlParenKeywords.has(prev.value)) {
          kind = 'control';
        }
      }
      parenControlStack.push({ kind, hasSemicolon: false, hasForSeparator: false, braceDepth });
      tokens.push({ type: 'punct', value: '(', start: i, end: i + 1, braceDepth });
      i++;
      continue;
    }
    if (ch === ')') {
      const entry = parenControlStack.length > 0 ? parenControlStack.pop() : null;
      const afterControl = Boolean(entry && (entry.kind === 'for' || entry.kind === 'control'));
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
    if (isIdentStart(ch, code)) {
      const start = i++;
      while (i < len && isIdentPart(src[i], src.charCodeAt(i))) i++;
      const value = src.slice(start, i);
      const prevIdx = tokens.length - 1;
      const prev = prevIdx >= 0 ? tokens[prevIdx] : null;
      const isMember = prev && prev.type === 'punct' && memberPunct.has(prev.value);
      let isForSeparator = false;
      if (!isMember && (value === 'of' || value === 'in')) {
        const top = parenControlStack.length > 0 ? parenControlStack[parenControlStack.length - 1] : null;
        if (
          top &&
          top.kind === 'for' &&
          !top.hasSemicolon &&
          !top.hasForSeparator &&
          top.braceDepth === braceDepth
        ) {
          if (value === 'in' || isBindingOfSeparator({ type: 'ident', value, braceDepth }, prev)) {
            top.hasForSeparator = true;
            isForSeparator = value === 'of';
          }
        }
      }
      if (!isMember && (value === 'function' || value === 'class')) {
        let beforeKeywordIdx = prevIdx;
        if (
          value === 'function' &&
          prev &&
          prev.type === 'ident' &&
          prev.value === 'async' &&
          !(prevIdx >= 1 && tokens[prevIdx - 1].type === 'punct' && memberPunct.has(tokens[prevIdx - 1].value))
        ) {
          beforeKeywordIdx = prevIdx - 1;
        }
        const isExpr = prevStartsExpr(beforeKeywordIdx);
        pendingExprBodyStack.push({
          braceDepth,
          parenDepth: parenControlStack.length,
          isExpr,
        });
      }
      tokens.push({ type: 'ident', value, start, end: i, braceDepth, isForSeparator });
      continue;
    }
    const two = src.slice(i, i + 2);
    let p = ch;
    if (src.slice(i, i + 4) === '>>>=') p = '>>>=';
    else if (punct3.has(src.slice(i, i + 3))) p = src.slice(i, i + 3);
    else if (two === '?.' && !(src[i + 2] >= '0' && src[i + 2] <= '9')) p = '?.';
    else if (punct2.has(two)) p = two;
    if (p === ';' && parenControlStack.length > 0) {
      const top = parenControlStack[parenControlStack.length - 1];
      if (top.braceDepth === braceDepth) {
        top.hasSemicolon = true;
      }
    }
    tokens.push({ type: 'punct', value: p, start: i, end: i + p.length, braceDepth });
    i += p.length;
  }

  if (braceDepth !== 0) {
    fail(`unbalanced braces while parsing ${label} (braceDepth=${braceDepth})`);
  }
  return tokens;
}

module.exports = { tokenizeJs };
