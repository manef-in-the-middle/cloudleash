// A small, quote-aware POSIX shell lexer. It is not a full bash parser: it only needs
// to find every command a line will run, including the ones hidden in $(...), `...`,
// <(...), heredocs, subshells, { ...; } groups and && / || / | / ; chains.
//
// Output:
//   segments: [{ words: string[], redirects: [{op, target}], heredocs: [{delim, body}],
//                herestring: string|null, sep: separator before this segment }]
//   subs:     string[]   sources of $(...), `...`, <(...), >(...) to analyse recursively
//   flags:    Set        hints: 'ansi_c_escape', 'unterminated_heredoc', ...
//
// Placeholders inside words:
//   \u0001             a command substitution (value unknown until run time)
//   \u0002NAME\u0002   a variable reference

export const SUB = '\u0001';
export const VAR = '\u0002';

export function parseBash(src) {
  src = String(src ?? '');
  const n = src.length;
  const segments = [];
  const subs = [];
  const flags = new Set();
  const pendingHeredocs = [];
  let seg = mkSeg(null);
  let word = null;
  let pendingRedirect = null;
  let i = 0;

  function mkSeg(sep) {
    return { words: [], quoted: [], redirects: [], heredocs: [], herestring: null, sep };
  }
  function startWord() {
    if (!word) word = { text: '', quoted: false, hasSub: false };
  }
  function pushWord() {
    if (!word) return;
    const w = word;
    word = null;
    if (pendingRedirect) {
      const r = pendingRedirect;
      pendingRedirect = null;
      if (r.op === '<<' || r.op === '<<-') {
        pendingHeredocs.push({ seg, delim: w.text, strip: r.op === '<<-' });
        seg.redirects.push({ op: r.op, target: w.text });
      } else if (r.op === '<<<') {
        seg.herestring = w.text;
      } else {
        seg.redirects.push({ op: r.op, target: w.text });
      }
      return;
    }
    if (!w.quoted && (w.text === '{' || w.text === '}')) {
      endSeg('{');
      return;
    }
    seg.words.push(w.text);
    seg.quoted.push(w.quoted);
  }
  function endSeg(sep) {
    pushWord();
    if (seg.words.length || seg.redirects.length || seg.herestring != null) segments.push(seg);
    seg = mkSeg(sep);
  }

  // Index of the ')' closing a '(' that starts at `start` (start = index after '(').
  function findClose(start) {
    let depth = 1;
    let k = start;
    while (k < n) {
      const c = src[k];
      if (c === '\\') { k += 2; continue; }
      if (c === "'") { const j = src.indexOf("'", k + 1); k = j < 0 ? n : j + 1; continue; }
      if (c === '"') { k = skipDouble(k + 1); continue; }
      if (c === '(') depth++;
      else if (c === ')') { depth--; if (depth === 0) return k; }
      k++;
    }
    return n;
  }
  function skipDouble(k) {
    while (k < n) {
      if (src[k] === '\\') { k += 2; continue; }
      if (src[k] === '"') return k + 1;
      if (src[k] === '$' && src[k + 1] === '(') { k = findClose(k + 2) + 1; continue; }
      k++;
    }
    return n;
  }
  function findBacktick(k) {
    while (k < n) {
      if (src[k] === '\\') { k += 2; continue; }
      if (src[k] === '`') return k;
      k++;
    }
    return n;
  }

  // Handles $..., returns the new index. Appends to the current word.
  function readDollar(k) {
    const nx = src[k + 1];
    if (nx === '(' && src[k + 2] === '(') { // $(( arithmetic ))
      const j = findClose(k + 2);
      const end = src[j + 1] === ')' ? j + 2 : j + 1;
      word.text += '0';
      return end;
    }
    if (nx === '(') {
      const j = findClose(k + 2);
      subs.push(src.slice(k + 2, j));
      word.text += SUB;
      word.hasSub = true;
      return j + 1;
    }
    if (nx === '{') {
      const j = src.indexOf('}', k + 2);
      const end = j < 0 ? n : j;
      const inner = src.slice(k + 2, end);
      const m = inner.match(/^[#!]?([A-Za-z_][A-Za-z0-9_]*)/);
      if (m) word.text += VAR + m[1] + VAR;
      else word.text += SUB;
      if (/[:/#%^,@]|!/.test(inner.replace(/^[#!]?[A-Za-z_][A-Za-z0-9_]*/, ''))) flags.add('param_expansion_ops');
      return end + 1;
    }
    if (nx === "'") { // $'ANSI-C'
      let k2 = k + 2;
      let out = '';
      while (k2 < n && src[k2] !== "'") {
        if (src[k2] === '\\' && k2 + 1 < n) {
          const e = src[k2 + 1];
          if (e === 'x') { const h = src.slice(k2 + 2, k2 + 4).match(/^[0-9a-fA-F]{1,2}/); if (h) { out += String.fromCharCode(parseInt(h[0], 16)); k2 += 2 + h[0].length; flags.add('ansi_c_escape'); continue; } }
          if (e === 'u' || e === 'U') { const h = src.slice(k2 + 2, k2 + 10).match(/^[0-9a-fA-F]{1,8}/); if (h) { out += String.fromCodePoint(parseInt(h[0], 16)); k2 += 2 + h[0].length; flags.add('ansi_c_escape'); continue; } }
          if (/[0-7]/.test(e)) { const o = src.slice(k2 + 1, k2 + 4).match(/^[0-7]{1,3}/); out += String.fromCharCode(parseInt(o[0], 8)); k2 += 1 + o[0].length; flags.add('ansi_c_escape'); continue; }
          const map = { n: '\n', t: '\t', r: '\r', '\\': '\\', "'": "'", '"': '"', a: '\x07', b: '\b', e: '\x1b', f: '\f', v: '\v' };
          out += map[e] ?? e;
          k2 += 2;
          continue;
        }
        out += src[k2++];
      }
      word.text += out;
      word.quoted = true;
      return k2 + 1;
    }
    if (nx === '"') { word.quoted = true; return readDouble(k + 2); }
    if (nx && /[A-Za-z_]/.test(nx)) {
      const m = src.slice(k + 1).match(/^[A-Za-z_][A-Za-z0-9_]*/);
      word.text += VAR + m[0] + VAR;
      return k + 1 + m[0].length;
    }
    if (nx && /[0-9@*#?$!-]/.test(nx)) { word.text += VAR + nx + VAR; return k + 2; }
    word.text += '$';
    return k + 1;
  }

  function readDouble(k) {
    while (k < n) {
      const c = src[k];
      if (c === '"') return k + 1;
      if (c === '\\') {
        const e = src[k + 1];
        if (e === '\n') { k += 2; continue; }
        if (e === '$' || e === '`' || e === '"' || e === '\\') { word.text += e; k += 2; continue; }
        word.text += '\\';
        k++;
        continue;
      }
      if (c === '$') { k = readDollar(k); continue; }
      if (c === '`') {
        const j = findBacktick(k + 1);
        subs.push(src.slice(k + 1, j));
        word.text += SUB;
        word.hasSub = true;
        k = j + 1;
        continue;
      }
      word.text += c;
      k++;
    }
    return n;
  }

  function readHeredocs(k) {
    while (pendingHeredocs.length) {
      const h = pendingHeredocs.shift();
      let body = '';
      let done = false;
      while (k < n) {
        let j = src.indexOf('\n', k);
        if (j < 0) j = n;
        let line = src.slice(k, j);
        k = j + 1;
        const cmp = (h.strip ? line.replace(/^\t+/, '') : line).replace(/\r$/, '');
        if (cmp === h.delim) { done = true; break; }
        body += line + '\n';
      }
      if (!done) flags.add('unterminated_heredoc');
      h.seg.heredocs.push({ delim: h.delim, body });
    }
    return Math.min(k, n);
  }

  while (i < n) {
    const c = src[i];
    if (c === '\n') {
      endSeg('\n');
      i++;
      if (pendingHeredocs.length) i = readHeredocs(i);
      continue;
    }
    if (c === ' ' || c === '\t' || c === '\r') { pushWord(); i++; continue; }
    if (c === '\\') {
      if (src[i + 1] === '\n') { i += 2; continue; }
      if (src[i + 1] === '\r' && src[i + 2] === '\n') { i += 3; continue; }
      startWord();
      if (i + 1 < n) word.text += src[i + 1];
      word.quoted = true;
      i += 2;
      continue;
    }
    if (c === "'") {
      startWord();
      word.quoted = true;
      const j = src.indexOf("'", i + 1);
      const end = j < 0 ? n : j;
      word.text += src.slice(i + 1, end);
      i = end + 1;
      continue;
    }
    if (c === '"') { startWord(); word.quoted = true; i = readDouble(i + 1); continue; }
    if (c === '$') { startWord(); i = readDollar(i); continue; }
    if (c === '`') {
      startWord();
      const j = findBacktick(i + 1);
      subs.push(src.slice(i + 1, j));
      word.text += SUB;
      word.hasSub = true;
      i = j + 1;
      continue;
    }
    if (c === '#' && word === null) {
      const j = src.indexOf('\n', i);
      i = j < 0 ? n : j;
      continue;
    }
    if (c === ';') { endSeg(';'); i += src[i + 1] === ';' ? 2 : 1; continue; }
    if (c === '&') {
      if (src[i + 1] === '&') { endSeg('&&'); i += 2; continue; }
      if (src[i + 1] === '>') {
        pushWord();
        const op = src[i + 2] === '>' ? '&>>' : '&>';
        pendingRedirect = { op };
        i += op.length;
        continue;
      }
      endSeg('&');
      i++;
      continue;
    }
    if (c === '|') {
      if (src[i + 1] === '|') { endSeg('||'); i += 2; continue; }
      endSeg('|');
      i += src[i + 1] === '&' ? 2 : 1;
      continue;
    }
    if (c === '(') { endSeg('('); i++; continue; }
    if (c === ')') { endSeg(')'); i++; continue; }
    if (c === '<' || c === '>') {
      if (src[i + 1] === '(') { // process substitution
        startWord();
        const j = findClose(i + 2);
        subs.push(src.slice(i + 2, j));
        if (c === '<') (seg.procSubs ??= []).push(src.slice(i + 2, j)); // its output is read as a file
        word.text += SUB;
        word.hasSub = true;
        i = j + 1;
        continue;
      }
      if (word && /^\d+$/.test(word.text) && !word.quoted) word = null; // fd number
      else pushWord();
      let op = c;
      let k = i + 1;
      if (c === '<' && src[k] === '<') {
        op = '<<'; k++;
        if (src[k] === '<') { op = '<<<'; k++; } else if (src[k] === '-') { op = '<<-'; k++; }
      } else if (c === '>' && (src[k] === '>' || src[k] === '|')) {
        op = '>' + src[k]; k++;
      } else if (c === '<' && src[k] === '>') {
        op = '<>'; k++;
      }
      if (src[k] === '&') {
        let m = k + 1;
        while (m < n && /[0-9-]/.test(src[m])) m++;
        if (m > k + 1) { i = m; continue; } // 2>&1 style duplication, no file
        k++;
      }
      pendingRedirect = { op };
      i = k;
      continue;
    }
    startWord();
    word.text += c;
    i++;
  }
  endSeg(null);
  if (pendingHeredocs.length) flags.add('unterminated_heredoc');
  return { segments, subs, flags };
}

// Replace variable placeholders with known literal values. Unknown ones stay as placeholders.
export function resolveVars(text, vars) {
  return String(text).replace(/\u0002([^\u0002]*)\u0002/g, (m, name) => (vars && vars.has(name) ? vars.get(name) : m));
}

// Human-readable form: placeholders become $NAME / $(…).
export function display(text) {
  return String(text).replace(/\u0002([^\u0002]*)\u0002/g, '$$$1').replace(/\u0001/g, '$(…)');
}

export function isDynamic(text) {
  return /[\u0001\u0002]/.test(String(text));
}
