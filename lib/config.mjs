// Levels, presets, config files, elevation state and session taint.
import fs from 'node:fs';
import path from 'node:path';
import { LEASH_DIR, LEVELS, LEVEL_RANK, lowerLevel, stricter, realHome } from './util.mjs';

const D = 'deny', A = 'ask', OK = 'allow';

// What each level does with each category. self_protect is always deny.
export const PRESETS = {
  lockdown: { read: D, context: D, costly: D, unknown: D, egress: D, secret: D, write: D, obfuscated: D, remote_exec: D, config_change: D, delete: D, privileged: D, spend: D, tamper: D, exfil: D, self_protect: D },
  readonly: { read: OK, context: A, costly: A, unknown: A, egress: A, secret: A, write: D, obfuscated: A, remote_exec: A, config_change: A, delete: D, privileged: D, spend: D, tamper: D, exfil: D, self_protect: D },
  contributor: { read: OK, context: A, costly: A, unknown: A, egress: A, secret: A, write: A, obfuscated: A, remote_exec: A, config_change: A, delete: D, privileged: D, spend: D, tamper: D, exfil: D, self_protect: D },
  operator: { read: OK, context: A, costly: A, unknown: A, egress: A, secret: A, write: OK, obfuscated: A, remote_exec: A, config_change: A, delete: A, privileged: A, spend: D, tamper: D, exfil: D, self_protect: D },
  breakglass: { read: OK, context: OK, costly: A, unknown: A, egress: OK, secret: A, write: OK, obfuscated: A, remote_exec: A, config_change: A, delete: A, privileged: A, spend: A, tamper: A, exfil: A, self_protect: D },
};

export const LEVEL_INFO = {
  lockdown: 'no cloud calls at all, no uploads',
  readonly: 'free reads only; billed reads and secrets ask; writes/deletes blocked',
  contributor: 'reads; creates and updates ask; deletes, IAM and tampering blocked',
  operator: 'creates and updates run; deletes and IAM ask; tampering and purchases blocked',
  breakglass: 'everything possible, but every delete / IAM / purchase / tamper still asks',
};

// Non-cloud MCP servers (Slack, Notion, GitHub, ...): independent of the cloud level.
export const NON_CLOUD_MCP = { read: OK, context: OK, costly: OK, unknown: OK, egress: A, secret: A, write: A, obfuscated: A, remote_exec: A, config_change: A, delete: A, privileged: A, spend: A, tamper: A, exfil: D, self_protect: D };

export const DEFAULT_CONFIG = {
  level: 'readonly',
  maxElevationMinutes: 480,
  overrides: {},
  providers: {},
  contexts: [],
  allowRules: [],
  denyRules: [],
  egress: { allowHosts: ['localhost', '127.0.0.1', '::1', 'registry.npmjs.org', 'pypi.org', 'files.pythonhosted.org', 'github.com', 'api.github.com', 'objects.githubusercontent.com'] },
  mcp: { cloudServers: [], nonCloudServers: [], nonCloud: {}, serverAllowlist: [], unlistedServer: 'ask' },
  injection: { scan: true, taintSession: true, escalate: ['write', 'delete', 'privileged', 'secret', 'egress', 'costly', 'context', 'config_change'] },
  bypassMode: 'deny',
  audit: { enabled: true },
};

export const PATHS = {
  dir: LEASH_DIR,
  config: path.join(LEASH_DIR, 'config.json'),
  state: path.join(LEASH_DIR, 'state.json'),
  audit: path.join(LEASH_DIR, 'audit.jsonl'),
  taint: path.join(LEASH_DIR, 'taint'),
};

// Machine policy: written by an administrator, readable by everyone, writable by no one else.
// It can only TIGHTEN (level ceiling, stricter overrides, extra denyRules, shorter elevations).
export const MACHINE_POLICY_FILES = process.platform === 'win32'
  ? [...new Set(['C:\\ProgramData\\cloudleash\\policy.json', path.join(process.env.ProgramData || 'C:\\ProgramData', 'cloudleash', 'policy.json')])]
  : ['/etc/cloudleash/policy.json'];

export function loadMachinePolicy(files = MACHINE_POLICY_FILES) {
  for (const file of files) {
    const data = readJson(file);
    if (data) return { file, data };
  }
  return null;
}

export function readJson(file) {
  try {
    const raw = fs.readFileSync(file, 'utf8').replace(/^﻿/, '');
    return JSON.parse(raw);
  } catch (e) {
    if (e.code === 'ENOENT') return null;
    return { __error: `${file}: ${e.message}` };
  }
}

export function writeJson(file, data) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = file + '.' + process.pid + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + '\n');
  fs.renameSync(tmp, file);
}

function deepMerge(base, extra) {
  if (!extra || typeof extra !== 'object' || Array.isArray(extra)) return extra ?? base;
  const out = { ...base };
  for (const [k, v] of Object.entries(extra)) {
    out[k] = v && typeof v === 'object' && !Array.isArray(v) && base?.[k] && typeof base[k] === 'object' ? deepMerge(base[k], v) : v;
  }
  return out;
}

// Project policy (.cloudleash.json, searched from cwd up to the home dir) can only TIGHTEN:
// a cloned repo must never be able to loosen your guardrails.
export function findProjectConfig(cwd) {
  if (!cwd) return null;
  const home = path.resolve(realHome());
  let dir = path.resolve(cwd);
  for (let i = 0; i < 40; i++) {
    const f = path.join(dir, '.cloudleash.json');
    if (fs.existsSync(f)) return { file: f, data: readJson(f) };
    const parent = path.dirname(dir);
    if (parent === dir || dir === home) break;
    dir = parent;
  }
  return null;
}

// Everything the policy engine needs, loaded fresh on every hook call.
export function loadAll({ cwd, env = process.env, now = Date.now(), machine = loadMachinePolicy() } = {}) {
  const errors = [];
  const userRaw = readJson(PATHS.config);
  if (userRaw?.__error) errors.push(userRaw.__error);
  const cfg = deepMerge(DEFAULT_CONFIG, userRaw && !userRaw.__error ? userRaw : {});
  if (!LEVELS.includes(cfg.level)) { errors.push(`unknown level "${cfg.level}", using readonly`); cfg.level = 'readonly'; }

  // A broken machine policy fails closed (lockdown), it is never ignored.
  if (machine?.data?.__error) { errors.push(machine.data.__error); machine = { file: machine.file, data: { level: 'lockdown' } }; }
  const mp = machine?.data ?? null;
  if (mp) {
    if (Array.isArray(mp.denyRules)) cfg.denyRules = [...(cfg.denyRules ?? []), ...mp.denyRules];
    if (Number(mp.maxElevationMinutes) > 0) cfg.maxElevationMinutes = Math.min(Number(cfg.maxElevationMinutes) || Infinity, Number(mp.maxElevationMinutes));
    if (mp.injection?.scan === true) cfg.injection = { ...cfg.injection, scan: true, taintSession: true };
    if (mp.bypassMode === 'deny') cfg.bypassMode = 'deny';
  }

  const stateRaw = readJson(PATHS.state);
  const state = stateRaw && !stateRaw.__error ? stateRaw : {};
  let elevation = null;
  const el = state.elevation;
  if (el && LEVELS.includes(el.level)) {
    // Elevations are time-boxed: an entry that is longer than maxElevationMinutes, or dated in the
    // future, was not written by `leash elevate` and is ignored.
    const at = Date.parse(el.at), until = Date.parse(el.until);
    const maxMs = (Number(cfg.maxElevationMinutes) || 480) * 60000 + 60000;
    if (until > now && at <= now + 60000 && until - at <= maxMs) elevation = el;
    else if (until > now) errors.push('ignored an elevation in state.json that breaks the time limits');
  }

  const project = findProjectConfig(cwd);
  if (project?.data?.__error) errors.push(project.data.__error);

  let level = elevation ? elevation.level : cfg.level;
  const caps = [];
  // Session cap from the environment: tighten only.
  const envLevel = env.CLOUDLEASH_LEVEL;
  if (envLevel && LEVELS.includes(envLevel) && LEVEL_RANK[envLevel] < LEVEL_RANK[level]) { level = envLevel; caps.push(`CLOUDLEASH_LEVEL=${envLevel}`); }
  const pl = project?.data?.level;
  if (pl && LEVELS.includes(pl) && LEVEL_RANK[pl] < LEVEL_RANK[level]) { level = pl; caps.push(`${project.file} level=${pl}`); }
  const ml = mp?.level;
  if (ml && LEVELS.includes(ml) && LEVEL_RANK[ml] < LEVEL_RANK[level]) { level = ml; caps.push(`${machine.file} level=${ml}`); }

  return { cfg, state, elevation, project: project && !project.data?.__error ? project : null, machine: mp ? machine : null, level, base: cfg.level, caps, errors };
}

// Decision for one category under a level, including user overrides and project tightening.
export function categoryDecision(all, category, level, provider) {
  const { cfg, project } = all;
  let d = (PRESETS[level] ?? PRESETS.readonly)[category] ?? A;
  if (level !== 'lockdown' && category !== 'self_protect') {
    const o = cfg.overrides?.[category];
    if (['allow', 'ask', 'deny'].includes(o)) d = o;
    const po = cfg.providers?.[provider]?.overrides?.[category];
    if (['allow', 'ask', 'deny'].includes(po)) d = po;
  }
  const pjo = project?.data?.overrides?.[category];
  if (['allow', 'ask', 'deny'].includes(pjo)) d = stricter(d, pjo);
  const pjp = project?.data?.providers?.[provider]?.overrides?.[category];
  if (['allow', 'ask', 'deny'].includes(pjp)) d = stricter(d, pjp);
  const mpo = all.machine?.data?.overrides?.[category];
  if (['allow', 'ask', 'deny'].includes(mpo)) d = stricter(d, mpo);
  const mpp = all.machine?.data?.providers?.[provider]?.overrides?.[category];
  if (['allow', 'ask', 'deny'].includes(mpp)) d = stricter(d, mpp);
  if (category === 'self_protect') d = D;
  if (category === 'exfil' && d === OK) d = A;
  return d;
}

// Lowest level among matching contexts ("prod is never above readonly").
export function contextLevel(all, finding, level) {
  const contexts = all.cfg.contexts ?? [];
  if (!contexts.length || all.elevation?.breakCeilings) return { level };
  const ids = [finding.profile, finding.subscription].filter(Boolean).map(String);
  if (!ids.length) return { level };
  let out = level;
  let hit = null;
  for (const c of contexts) {
    const pats = [].concat(c.match ?? []);
    if (ids.some((id) => pats.some((p) => globLike(p, id)))) {
      const capped = lowerLevel(out, c.ceiling ?? c.level ?? 'readonly');
      if (capped !== out) hit = c.name ?? pats[0];
      out = capped;
    }
  }
  return { level: out, context: hit };
}
function globLike(p, v) {
  const re = new RegExp('^' + String(p).replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$', 'i');
  return re.test(v);
}

// ---- taint (per session) ----
export function taintFile(sessionId) {
  const safe = String(sessionId || 'unknown').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 80) || 'unknown';
  return path.join(PATHS.taint, safe + '.json');
}
export function getTaint(sessionId) {
  const t = readJson(taintFile(sessionId));
  return t && !t.__error ? t : null;
}
export function setTaint(sessionId, info) {
  try {
    const prev = getTaint(sessionId);
    writeJson(taintFile(sessionId), { since: prev?.since ?? new Date().toISOString(), events: [...(prev?.events ?? []).slice(-19), { at: new Date().toISOString(), ...info }] });
  } catch { /* best effort */ }
}
export function clearTaint(sessionId) {
  try { if (sessionId) fs.rmSync(taintFile(sessionId), { force: true }); else fs.rmSync(PATHS.taint, { recursive: true, force: true }); } catch { /* ignore */ }
}
export function pruneTaint(maxAgeDays = 7) {
  try {
    const cutoff = Date.now() - maxAgeDays * 86_400_000;
    for (const f of fs.readdirSync(PATHS.taint)) {
      const p = path.join(PATHS.taint, f);
      if (fs.statSync(p).mtimeMs < cutoff) fs.rmSync(p, { force: true });
    }
  } catch { /* ignore */ }
}
