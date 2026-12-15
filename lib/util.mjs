// Shared helpers for CloudLeash. No dependencies: Node >= 18 only.
import os from 'node:os';
import path from 'node:path';

export const IS_WIN = process.platform === 'win32';

// Home directory from the OS account database, not from $HOME / %USERPROFILE%.
// A project's .claude/settings.json can inject env vars into hook processes;
// reading the home from env would let a malicious repo point us at its own config.
export function realHome() {
  try {
    const h = os.userInfo().homedir;
    if (h) return h;
  } catch { /* fall through */ }
  return os.homedir();
}

export const LEASH_DIR = path.join(realHome(), '.cloudleash');

// Categories, most severe first. The order is used for reporting only;
// the decision is always the strictest decision among all findings.
export const CATEGORIES = [
  'self_protect', // tampering with CloudLeash / Claude Code settings / hooks
  'exfil',        // secrets or credential material leaving the machine
  'tamper',       // disabling logging, security tooling, backups, locks
  'spend',        // commitment purchases and very expensive SKUs
  'privileged',   // IAM / RBAC / credentials / public exposure / remote exec
  'config_change', // edits Claude Code settings, hooks or MCP server config
  'delete',       // destroys resources or data
  'remote_exec',  // curl | sh, download-and-run
  'obfuscated',   // command we cannot see through (eval, base64, $(...) as program)
  'secret',       // reads that reveal secrets, keys, tokens, credential files
  'write',        // creates or changes resources
  'egress',       // uploads data to hosts that are not allow-listed
  'costly',       // reads that are billed (per GB scanned, per request, egress)
  'unknown',      // cloud command we could not classify
  'context',      // login, switching subscription / profile / account
  'read',         // free read-only calls
];

export const SEVERITY = Object.fromEntries(CATEGORIES.map((c, i) => [c, CATEGORIES.length - i]));

export const DECISIONS = ['allow', 'ask', 'deny'];
export const DECISION_RANK = { allow: 0, ask: 1, deny: 2 };

export function stricter(a, b) {
  return (DECISION_RANK[a] ?? 0) >= (DECISION_RANK[b] ?? 0) ? a : b;
}

export const LEVELS = ['lockdown', 'readonly', 'contributor', 'operator', 'breakglass'];
export const LEVEL_RANK = Object.fromEntries(LEVELS.map((l, i) => [l, i]));

export function lowerLevel(a, b) {
  if (!LEVELS.includes(a)) return b;
  if (!LEVELS.includes(b)) return a;
  return LEVEL_RANK[a] <= LEVEL_RANK[b] ? a : b;
}

// Glob match with * (any run except nothing special) and ?; case-insensitive.
export function globMatch(pattern, value) {
  if (pattern == null || value == null) return false;
  const re = new RegExp('^' + String(pattern).replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$', 'i');
  return re.test(String(value));
}

export function anyGlob(patterns, value) {
  return Array.isArray(patterns) && patterns.some((p) => globMatch(p, value));
}

// Program name without directory, extension or case.
export function progName(word) {
  if (!word) return '';
  let w = String(word).replace(/^["']|["']$/g, '');
  w = w.split(/[\\/]/).pop();
  w = w.toLowerCase();
  w = w.replace(/\.(exe|cmd|bat|ps1|sh|py|mjs|cjs|js)$/i, '');
  return w;
}

// Expand ~, $HOME, %USERPROFILE%, $env:USERPROFILE and similar to the real home,
// normalise separators to '/', lower-case on Windows. Relative paths join cwd.
export function normPath(p, cwd) {
  if (!p || typeof p !== 'string') return '';
  let s = p.trim().replace(/^["']|["']$/g, '');
  const home = realHome().replace(/\\/g, '/');
  // PowerShell variable names are case-insensitive ($HOME, $home, $Home).
  s = s.replace(/^~(?=$|[\\/])/, home)
    .replace(/\$\{?HOME\}?(?![A-Za-z0-9_])/gi, home)
    .replace(/\$env:(USERPROFILE|HOME)/gi, home)
    .replace(/%USERPROFILE%|%HOMEDRIVE%%HOMEPATH%/gi, home)
    .replace(/\$\{?USERPROFILE\}?/gi, home);
  s = s.replace(/\\/g, '/');
  // Win32 device / extended-length prefixes: \\?\C:\x, \\.\C:\x, \??\C:\x, \\?\UNC\host\share\x
  s = s.replace(/^\/\/[?.]\/UNC\//i, '//').replace(/^(\/\/[?.]\/|\/\?\?\/)(?=[a-zA-Z]:)/, '');
  // Administrative shares on this machine: \\localhost\c$\x, \\127.0.0.1\C$\x, \\<hostname>\c$\x
  s = s.replace(/^\/\/([^/]+)\/([a-zA-Z])\$(?=\/|$)/, (m, host, d) => (isLocalHost(host) ? `${d}:` : m));
  // Git Bash style /c/Users -> c:/Users
  s = s.replace(/^\/([a-zA-Z])\//, (_, d) => `${d}:/`);
  const isAbs = /^[a-zA-Z]:\//.test(s) || s.startsWith('/');
  if (!isAbs && cwd) s = String(cwd).replace(/\\/g, '/').replace(/\/$/, '') + '/' + s;
  // Resolve . and .. segments.
  const parts = [];
  for (const seg of s.split('/')) {
    if (seg === '.' || (seg === '' && parts.length)) continue;
    if (seg === '..') { if (parts.length > 1) parts.pop(); continue; }
    parts.push(seg);
  }
  s = parts.join('/') || '/';
  if (IS_WIN || /^[a-zA-Z]:\//.test(s)) s = s.toLowerCase();
  return s;
}

function isLocalHost(host) {
  const h = String(host).toLowerCase();
  if (/^(localhost|127(\.\d+){3}|::1|0:0:0:0:0:0:0:1|\[::1\]|\.)$/.test(h)) return true;
  try { return h === os.hostname().toLowerCase() || h === os.hostname().toLowerCase().split('.')[0]; } catch { return false; }
}

// A UNC path to another machine (\\server\share\...): copying there sends data off the box.
export function isRemoteUnc(p) {
  const s = String(p ?? '').trim().replace(/^["']|["']$/g, '').replace(/\\/g, '/');
  if (!/^\/\/[^/?.][^/]*\//.test(s)) return false;
  return !isLocalHost(s.slice(2).split('/')[0]);
}

// Mask anything that looks like a secret before writing it to the audit log.
export function redact(text) {
  if (!text) return text;
  return String(text)
    .replace(/(AKIA|ASIA)[0-9A-Z]{16}/g, '$1****************')
    .replace(/((?:password|passwd|pwd|secret|token|key|sig|accountkey|client-secret)[\s=:"']+)([^\s"'&;]{6,})/gi, '$1****')
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, '[private key]')
    .replace(/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, '[jwt]');
}

export function truncate(s, n = 300) {
  s = String(s ?? '');
  return s.length > n ? s.slice(0, n - 1) + '…' : s;
}

// Parse "30m", "2h", "1h30m", "90" (minutes) into milliseconds.
export function parseDuration(text) {
  if (text == null) return null;
  const t = String(text).trim().toLowerCase();
  if (/^\d+$/.test(t)) return Number(t) * 60_000;
  let ms = 0; let matched = false;
  for (const m of t.matchAll(/(\d+(?:\.\d+)?)\s*(d|h|m|s)/g)) {
    matched = true;
    const n = Number(m[1]);
    ms += m[2] === 'd' ? n * 86_400_000 : m[2] === 'h' ? n * 3_600_000 : m[2] === 'm' ? n * 60_000 : n * 1000;
  }
  return matched ? ms : null;
}

export function fmtDuration(ms) {
  if (ms <= 0) return '0m';
  const m = Math.round(ms / 60_000);
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60);
  return `${h}h${m % 60 ? (m % 60) + 'm' : ''}`;
}

// Split identifiers like "storageBlobDelete", "delete_bucket", "kv-secret.get" into lower tokens.
export function wordTokens(s) {
  return String(s || '')
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

export function kebab(op) {
  return String(op).replace(/([a-z0-9])([A-Z])/g, '$1-$2').replace(/([A-Z]+)([A-Z][a-z])/g, '$1-$2').toLowerCase();
}
