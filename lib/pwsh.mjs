// A quote-aware PowerShell lexer. Like bash.mjs, it only needs to find every command
// a script will run: statements split on ; | newline && ||, script blocks { },
// sub-expressions $( ) and @( ), here-strings, comments and backtick escapes.
//
// Output has the same shape as parseBash: { segments, subs, flags }.
// A segment that starts with the call operator (& or .) gets callOp = '&' or '.'.

import { SUB, VAR } from './bash.mjs';

export function parsePwsh(src) {
  src = String(src ?? '');
  const n = src.length;
  const segments = [];
  const subs = [];
  const flags = new Set();
  let seg = mkSeg(null);
  let word = null;
  let pendingRedirect = null;
  let i = 0;

  function mkSeg(sep) {
    return { words: [], quoted: [], redirects: [], heredocs: [], herestring: null, sep, callOp: null };
  }
  function startWord() {
    if (!word) word = { text: '', quoted: false };
  }
  function pushWord() {
    if (!word) return;
    const w = word;
    word = null;
    if (pendingRedirect) {
      seg.redirects.push({ op: pendingRedirect.op, target: w.text });
      pendingRedirect = null;
      return;
    }
    seg.words.push(w.text);
    seg.quoted.push(w.quoted);
  }
  function endSeg(sep) {
    pushWord();
    if (seg.words.length || seg.redirects.length) segments.push(seg);
    seg = mkSeg(sep);
  }
  function findClose(start, open = '(', close = ')') {
    let depth = 1;
    let k = start;
    while (k < n) {
      const c = src[k];
      if (c === '`') { k += 2; continue; }
      if (c === "'") { k = skipSingle(k + 1); continue; }
      if (c === '"') { k = skipDouble(k + 1); continue; }
      if (c === open) depth++;
      else if (c === close) { depth--; if (depth === 0) return k; }
      k++;
    }
    return n;
  }
  function skipSingle(k) {
    while (k < n) {
      if (src[k] === "'" && src[k + 1] === "'") { k += 2; continue; }
      if (src[k] === "'") return k + 1;
      k++;
    }
    return n;
  }
  function skipDouble(k) {
    while (k < n) {
      if (src[k] === '`') { k += 2; continue; }
      if (src[k] === '"' && src[k + 1] === '"') { k += 2; continue; }
      if (src[k] === '"') return k + 1;
      if (src[k] === '$' && src[k + 1] === '(') { k = findClose(k + 2) + 1; continue; }
      k++;
    }
    return n;
  }
  function readVar(k) { // src[k] === '$'
    const rest = src.slice(k + 1);
    let m = rest.match(/^\{([^}]*)\}/);
    if (m) { word.text += VAR + m[1].toLowerCase() + VAR; return k + 1 + m[0].length; }
    m = rest.match(/^(?:(?:global|script|local|private|env|using):)?[A-Za-z_][A-Za-z0-9_]*/i);
    if (m) { word.text += VAR + m[0].toLowerCase() + VAR; return k + 1 + m[0].length; }
    m = rest.match(/^[?^$_]/);
    if (m) { word.text += VAR + m[0] + VAR; return k + 2; }
    word.text += '$';
    return k + 1;
  }
  function readDouble(k) {
    while (k < n) {
      const c = src[k];
      if (c === '"' && src[k + 1] === '"') { word.text += '"'; k += 2; continue; }
      if (c === '"') return k + 1;
      if (c === '`') {
        const e = src[k + 1];
        const map = { n: '\n', t: '\t', r: '\r', '0': '\0', a: '\x07', b: '\b', e: '\x1b', f: '\f', v: '\v' };
        word.text += map[e] ?? e ?? '';
        k += 2;
        continue;
      }
      if (c === '$' && src[k + 1] === '(') {
        const j = findClose(k + 2);
        subs.push(src.slice(k + 2, j));
        word.text += SUB;
        k = j + 1;
        continue;
      }
      if (c === '$') { k = readVar(k); continue; }
      word.text += c;
      k++;
    }
    return n;
  }

  while (i < n) {
    const c = src[i];
    // here-strings @' ... '@ and @" ... "@ (closing marker at line start)
    if (c === '@' && (src[i + 1] === "'" || src[i + 1] === '"') && /^\r?\n/.test(src.slice(i + 2, i + 4))) {
      const q = src[i + 1];
      const re = new RegExp('\\n' + q + '@');
      const rest = src.slice(i + 2);
      const m = rest.match(re);
      const end = m ? i + 2 + m.index : n;
      startWord();
      word.quoted = true;
      const body = src.slice(i + 2, end).replace(/^\r?\n/, '');
      if (q === '"' && /\$\(/.test(body)) {
        for (const mm of body.matchAll(/\$\(([^()]*(?:\([^()]*\)[^()]*)*)\)/g)) subs.push(mm[1]);
        word.text += body.replace(/\$\([^)]*\)/g, SUB);
      } else word.text += body;
      i = m ? end + 3 : n;
      continue;
    }
    if (c === '<' && src[i + 1] === '#') { const j = src.indexOf('#>', i + 2); i = j < 0 ? n : j + 2; continue; }
    if (c === '#' && word === null) { const j = src.indexOf('\n', i); i = j < 0 ? n : j; continue; }
    if (c === '\n') { endSeg('\n'); i++; continue; }
    if (c === ' ' || c === '\t' || c === '\r') { pushWord(); i++; continue; }
    if (c === '`') {
      if (src[i + 1] === '\n') { i += 2; continue; }
      if (src[i + 1] === '\r' && src[i + 2] === '\n') { i += 3; continue; }
      startWord();
      word.text += src[i + 1] ?? '';
      word.quoted = true;
      i += 2;
      continue;
    }
    if (c === "'") {
      startWord();
      word.quoted = true;
      let k = i + 1;
      while (k < n) {
        if (src[k] === "'" && src[k + 1] === "'") { word.text += "'"; k += 2; continue; }
        if (src[k] === "'") break;
        word.text += src[k++];
      }
      i = k + 1;
      continue;
    }
    if (c === '"') { startWord(); word.quoted = true; i = readDouble(i + 1); continue; }
    if (c === '$' && src[i + 1] === '(') {
      const j = findClose(i + 2);
      subs.push(src.slice(i + 2, j));
      startWord();
      word.text += SUB;
      i = j + 1;
      continue;
    }
    if (c === '@' && (src[i + 1] === '(' || src[i + 1] === '{')) { endSeg('('); i += 2; continue; }
    if (c === '$') { startWord(); i = readVar(i); continue; }
    if (c === '(' && !seg.words.length && (seg.callOp || (word && (word.text === '.' || word.text === '&')))) flags.add('dynamic_call');
    if (c === '{' || c === '}' || c === '(' || c === ')') { endSeg(c); i++; continue; }
    if (c === ';') { endSeg(';'); i++; continue; }
    if (c === '|') { endSeg(src[i + 1] === '|' ? '||' : '|'); i += src[i + 1] === '|' ? 2 : 1; continue; }
    if (c === '&') {
      if (src[i + 1] === '&') { endSeg('&&'); i += 2; continue; }
      if (word === null && seg.words.length === 0) { seg.callOp = '&'; i++; continue; }
      endSeg('&');
      i++;
      continue;
    }
    if (c === '.' && word === null && seg.words.length === 0 && /\s/.test(src[i + 1] ?? '')) { seg.callOp = '.'; i++; continue; }
    if ((c === '>' || (c === '*' && src[i + 1] === '>') || (/[1-6]/.test(c) && src[i + 1] === '>')) && word === null) {
      let k = i;
      if (c !== '>') k++;
      let op = '>';
      k++;
      if (src[k] === '>') { op = '>>'; k++; }
      if (src[k] === '&') { k += 2; i = k; continue; } // 2>&1
      pendingRedirect = { op };
      i = k;
      continue;
    }
    if (c === '-' && src.slice(i, i + 3) === '--%') { // stop-parsing token: rest of line is literal
      pushWord();
      const j = src.indexOf('\n', i);
      const rest = src.slice(i + 3, j < 0 ? n : j).trim();
      for (const w of rest.split(/\s+/).filter(Boolean)) seg.words.push(w);
      i = j < 0 ? n : j;
      continue;
    }
    startWord();
    word.text += c;
    i++;
  }
  endSeg(null);
  return { segments, subs, flags };
}

// Split a parameter list into { named: Map(lowername -> value|true), positional: [] }.
// PowerShell lets you abbreviate parameter names; callers match by prefix.
export function psParams(args) {
  const named = new Map();
  const positional = [];
  for (let k = 0; k < args.length; k++) {
    const a = args[k];
    const m = /^-([A-Za-z][\w-]*)(?::(.*))?$/.exec(a);
    if (m) {
      const name = m[1].toLowerCase();
      if (m[2] !== undefined) { named.set(name, m[2]); continue; }
      const nx = args[k + 1];
      if (nx !== undefined && !/^-[A-Za-z]/.test(nx)) { named.set(name, nx); k++; } else named.set(name, true);
    } else positional.push(a);
  }
  return { named, positional };
}

// Look up a parameter by full name or any unambiguous prefix the user typed.
export function psGet(params, ...names) {
  for (const [k, v] of params.named) {
    for (const want of names) {
      const w = want.toLowerCase();
      if (k === w || (k.length >= 2 && w.startsWith(k))) return v;
    }
  }
  return undefined;
}
