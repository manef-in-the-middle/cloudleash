#!/usr/bin/env node
// leash: the CloudLeash control CLI.
//   leash status                       current level, elevation, taint
//   leash elevate <level> --for 30m    temporary elevation (human + real terminal only)
//   leash drop                         end the elevation now
//   leash level <level>                change the base level (human + real terminal only)
//   leash test [--level L] [--tool T] -- <command>   dry-run a command through the policy
//   leash log [-n 30] [--decision deny]
//   leash matrix                       what each level does
//   leash untaint [--all]              clear prompt-injection taint (human only)
//   leash doctor                       self-checks
//   leash init                         write ~/.cloudleash/config.json with defaults
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import readline from 'node:readline';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { PATHS, PRESETS, LEVEL_INFO, DEFAULT_CONFIG, loadAll, readJson, writeJson, clearTaint } from '../lib/config.mjs';
import { LEVELS, LEVEL_RANK, CATEGORIES, parseDuration, fmtDuration } from '../lib/util.mjs';
import { analyzeTool } from '../lib/analyze.mjs';
import { decide, levelLine } from '../lib/policy.mjs';
import { appendAudit } from '../lib/hook.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const tty = process.stdout.isTTY;
const c = (code) => (s) => (tty ? `\x1b[${code}m${s}\x1b[0m` : String(s));
const red = c('31'), green = c('32'), yellow = c('33'), cyan = c('36'), dim = c('2'), bold = c('1');
const paint = (d) => (d === 'deny' ? red(d) : d === 'ask' ? yellow(d) : green(d));

const argv = process.argv.slice(2);
const cmd = argv[0] ?? 'status';
const flag = (name) => { const i = argv.indexOf(name); return i >= 0 ? (argv[i + 1] ?? true) : undefined; };

function die(msg, code = 1) { console.error(red('✖ ') + msg); process.exit(code); }

// Loosening the leash must be a human at a real keyboard, never the agent.
async function requireHuman(action) {
  if (process.env.CLAUDECODE || process.env.CLAUDE_CODE_ENTRYPOINT) die(`refusing to ${action} from inside a Claude Code session. Open your own terminal and run it there.`, 3);
  if (!process.stdin.isTTY || !process.stdout.isTTY) die(`refusing to ${action}: this needs an interactive terminal (stdin and stdout must be a TTY).\n  Git Bash/mintty: run it from PowerShell or Windows Terminal, or prefix with \`winpty\`.`, 3);
  const code = crypto.randomBytes(3).toString('hex').slice(0, 4).toUpperCase();
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  const answer = await new Promise((res) => rl.question(`${bold('Confirm')}: type ${cyan(code)} to ${action}: `, res));
  rl.close();
  if (String(answer).trim().toUpperCase() !== code) die('confirmation code did not match; nothing changed.', 4);
}

function loadState() { const s = readJson(PATHS.state); return s && !s.__error ? s : {}; }
function loadUserConfig() { const s = readJson(PATHS.config); if (s?.__error) die(s.__error); return s ?? {}; }

async function main() {
  switch (cmd) {
    case 'status': return status();
    case 'elevate': return elevate();
    case 'drop': return drop();
    case 'level': return setLevel();
    case 'test': return test();
    case 'log': return log();
    case 'matrix': return matrix();
    case 'untaint': return untaint();
    case 'doctor': return doctor();
    case 'init': return init();
    case 'help': case '-h': case '--help': return help();
    default: help(); process.exit(1);
  }
}

function status() {
  const all = loadAll({ cwd: process.cwd() });
  console.log(`${bold('CloudLeash')} ${levelLine(all)}`);
  console.log(`  ${LEVEL_INFO[all.level]}`);
  if (all.elevation) console.log(`  elevation: ${yellow(all.elevation.level)} until ${all.elevation.until}${all.elevation.reason ? ` — "${all.elevation.reason}"` : ''}`);
  if (all.machine) console.log(`  machine policy: ${all.machine.file} (set by an admin; can only tighten)`);
  if (all.project) console.log(`  project policy: ${all.project.file} (can only tighten)`);
  if (all.cfg.contexts?.length) console.log(`  contexts: ${all.cfg.contexts.map((x) => `${x.name ?? x.match} ≤ ${x.ceiling ?? x.level}`).join(', ')}`);
  let tainted = 0;
  try { tainted = fs.readdirSync(PATHS.taint).length; } catch { /* none */ }
  if (tainted) console.log(`  ${yellow('tainted sessions')}: ${tainted} (prompt injection suspected; run \`leash untaint --all\` after review)`);
  if (all.errors.length) console.log(red(`  config errors: ${all.errors.join('; ')}`));
  console.log(dim(`  config ${PATHS.config}\n  audit  ${PATHS.audit}`));
}

async function elevate() {
  const level = argv[1];
  if (!LEVELS.includes(level)) die(`usage: leash elevate <${LEVELS.join('|')}> [--for 30m] [--reason "why"] [--break-ceilings]`);
  const all = loadAll({ cwd: process.cwd() });
  const ms = parseDuration(flag('--for') ?? '30m');
  if (!ms || ms <= 0) die('bad --for duration (examples: 15m, 2h, 1h30m)');
  const max = (all.cfg.maxElevationMinutes ?? 480) * 60_000;
  if (ms > max) die(`--for is longer than maxElevationMinutes (${fmtDuration(max)})`);
  if (LEVEL_RANK[level] <= LEVEL_RANK[all.base]) die(`${level} is not above the base level (${all.base}); nothing to elevate.`);
  await requireHuman(`elevate to ${level} for ${fmtDuration(ms)}`);
  const state = loadState();
  const until = new Date(Date.now() + ms).toISOString();
  state.elevation = { level, until, at: new Date().toISOString(), reason: typeof flag('--reason') === 'string' ? flag('--reason') : undefined, breakCeilings: argv.includes('--break-ceilings') || undefined };
  writeJson(PATHS.state, state);
  appendAudit({ event: 'elevate', level, until, reason: state.elevation.reason });
  console.log(green('✔ ') + `elevated to ${bold(level)} until ${until} (${fmtDuration(ms)}). ${dim('`leash drop` ends it early.')}`);
}

function drop() {
  const state = loadState();
  if (!state.elevation) { console.log('no active elevation'); return; }
  delete state.elevation;
  writeJson(PATHS.state, state);
  appendAudit({ event: 'drop' });
  console.log(green('✔ ') + 'elevation ended');
}

async function setLevel() {
  const level = argv[1];
  if (!LEVELS.includes(level)) die(`usage: leash level <${LEVELS.join('|')}>`);
  const user = loadUserConfig();
  const current = LEVELS.includes(user.level) ? user.level : 'readonly';
  if (LEVEL_RANK[level] > LEVEL_RANK[current]) await requireHuman(`raise the base level from ${current} to ${level}`);
  user.level = level;
  writeJson(PATHS.config, user);
  appendAudit({ event: 'level', from: current, to: level });
  console.log(green('✔ ') + `base level is now ${bold(level)}: ${LEVEL_INFO[level]}`);
}

function test() {
  const dd = argv.indexOf('--');
  const command = dd >= 0 ? argv.slice(dd + 1).join(' ') : argv.slice(1).filter((a, i, arr) => !a.startsWith('--') && !(arr[i - 1] ?? '').startsWith('--')).join(' ');
  const tool = typeof flag('--tool') === 'string' ? flag('--tool') : 'Bash';
  const json = flag('--json');
  const all = loadAll({ cwd: process.cwd() });
  const lvl = flag('--level');
  if (typeof lvl === 'string') { if (!LEVELS.includes(lvl)) die('unknown level'); all.level = lvl; all.elevation = null; all.caps = []; }
  const input = { tool_name: tool, tool_input: typeof json === 'string' ? JSON.parse(json) : { command }, cwd: process.cwd(), permission_mode: flag('--mode') ?? 'default' };
  const findings = analyzeTool(input, all.cfg);
  const r = decide(findings, all, input, { taint: argv.includes('--tainted') });
  console.log(`${bold(paint(r.decision).toUpperCase())}  ${dim(levelLine(all))}`);
  if (!r.findings.length) console.log(dim('  no findings: CloudLeash has no objection; Claude Code\'s own permissions decide.'));
  for (const f of r.findings) console.log(`  ${paint(f.decision).padEnd(tty ? 14 : 5)} ${f.category.padEnd(13)} ${f.summary}${f.note ? dim(' — ' + f.note) : ''} ${dim('[' + f.rule + ']')}`);
  if (r.bypassNote) console.log(yellow('  ' + r.bypassNote));
  process.exitCode = r.decision === 'deny' ? 2 : r.decision === 'ask' ? 1 : 0;
}

function log() {
  const n = Number(flag('-n') ?? 30);
  const only = flag('--decision');
  let lines = [];
  try { lines = fs.readFileSync(PATHS.audit, 'utf8').trim().split('\n'); } catch { console.log('no audit log yet'); return; }
  const rows = lines.map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean).filter((e) => !only || e.decision === only);
  for (const e of rows.slice(-n)) {
    const t = dim(e.at.replace('T', ' ').slice(0, 19));
    if (e.event === 'decision') console.log(`${t} ${paint(e.decision).padEnd(tty ? 14 : 5)} ${e.level.padEnd(11)} ${String(e.tool).padEnd(12)} ${e.input.slice(0, 90)}`);
    else console.log(`${t} ${cyan(e.event)} ${JSON.stringify({ ...e, at: undefined, event: undefined })}`);
  }
}

function matrix() {
  const cats = CATEGORIES.slice().reverse();
  const w = 14;
  console.log(bold('category'.padEnd(w)) + LEVELS.map((l) => bold(l.padEnd(12))).join(''));
  for (const cat of cats) console.log(cat.padEnd(w) + LEVELS.map((l) => { const d = PRESETS[l][cat]; return paint(d) + ' '.repeat(12 - d.length); }).join(''));
  console.log();
  for (const l of LEVELS) console.log(`${bold(l.padEnd(12))} ${LEVEL_INFO[l]}`);
}

async function untaint() {
  await requireHuman('clear the prompt-injection taint');
  if (argv.includes('--all')) clearTaint(null); else if (argv[1]) clearTaint(argv[1]); else die('usage: leash untaint <session-id> | --all');
  appendAudit({ event: 'untaint', which: argv[1] });
  console.log(green('✔ ') + 'taint cleared');
}

function init() {
  if (fs.existsSync(PATHS.config) && !argv.includes('--force')) { console.log(`${PATHS.config} already exists`); return; }
  const { mcp, injection, egress, ...rest } = DEFAULT_CONFIG;
  writeJson(PATHS.config, {
    ...rest,
    contexts: [
      { name: 'production', match: ['prod', '*-prod', 'prod-*', '*production*'], ceiling: 'readonly' },
    ],
    egress,
    mcp,
    injection,
  });
  console.log(green('✔ ') + `wrote ${PATHS.config} (level readonly). Edit it to tune; the README explains every key.`);
}

function doctor() {
  let ok = true;
  const check = (label, pass, hint) => { console.log(`${pass ? green('✔') : red('✖')} ${label}${!pass && hint ? dim('  → ' + hint) : ''}`); if (!pass) ok = false; };
  const major = Number(process.versions.node.split('.')[0]);
  check(`Node.js ${process.versions.node}`, major >= 18, 'CloudLeash needs Node.js 18 or newer');
  const all = loadAll({ cwd: process.cwd() });
  check(`config ${fs.existsSync(PATHS.config) ? 'loaded' : 'not created yet (defaults in use: readonly)'}`, !all.errors.length, all.errors.join('; '));
  check(`effective ${levelLine(all)}`, true);
  const hook = path.join(ROOT, 'hooks', 'cloudleash.mjs');
  const sample = JSON.stringify({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'aws cloudtrail stop-logging --name trail' }, cwd: process.cwd(), session_id: 'doctor' });
  const r = spawnSync(process.execPath, [hook], { input: sample, encoding: 'utf8', timeout: 15000 });
  let decision = '';
  try { decision = JSON.parse(r.stdout).hookSpecificOutput.permissionDecision; } catch { /* ignore */ }
  check('hook blocks a test tamper command (aws cloudtrail stop-logging)', r.status === 0 && decision === 'deny', `exit ${r.status}, output ${String(r.stdout || r.stderr).slice(0, 200)}`);
  const settings = [path.join(PATHS.dir, '..', '.claude', 'settings.json')].map((f) => readJson(f)).find(Boolean);
  const enabled = settings && !settings.__error && Object.entries(settings.enabledPlugins ?? {}).find(([k]) => k.startsWith('cloudleash@'));
  check(`plugin ${enabled ? (enabled[1] ? 'enabled' : 'DISABLED') + ' in ~/.claude/settings.json' : 'not listed in ~/.claude/settings.json enabledPlugins (fine if loaded with --plugin-dir or enabled by default)'}`, !enabled || enabled[1] !== false, 'enable it with /plugin');
  if (settings?.disableAllHooks) check('disableAllHooks is set in ~/.claude/settings.json', false, 'that switches every hook off, including CloudLeash');
  console.log(ok ? green('\nall good') : red('\nproblems found'));
  process.exitCode = ok ? 0 : 1;
}

function help() {
  console.log(`${bold('leash')} — CloudLeash control CLI

  leash status                         show the active level, elevation and taint
  leash elevate <level> --for 30m      temporary elevation (you, in a real terminal)
        [--reason "text"] [--break-ceilings]
  leash drop                           end the elevation now
  leash level <level>                  change the base level (raising needs a real terminal)
  leash test [--level L] [--tool T] [--json '{..}'] [--mode bypassPermissions] -- <command>
  leash log [-n 30] [--decision deny|ask]
  leash matrix                         what every level allows, asks or denies
  leash untaint <session>|--all        clear prompt-injection taint (real terminal)
  leash doctor                         self-checks
  leash init [--force]                 write ~/.cloudleash/config.json

levels: ${LEVELS.join(' < ')}`);
}

main().catch((e) => die(e.stack || e.message));
