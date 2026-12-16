// Side doors to command execution: programs that run a command handed to them in an option,
// a config value or an environment variable (git -c, awk system(), tar --to-command, ssh
// ProxyCommand, PAGER...), other AI agents, cmd.exe syntax, notebooks, Terraform external
// programs, PowerShell script-block APIs, and files whose contents run later (hooks, profiles).
// Every helper returns the commands it found; analyze.mjs classifies them like any other.
import fs from 'node:fs';
import path from 'node:path';
import { F } from './common.mjs';
import { DISARM } from './local.mjs';
import { realHome } from '../util.mjs';
import { SUB } from '../bash.mjs';

export function readText(file, cwd, max = 2_000_000) {
  try {
    const abs = path.isAbsolute(file) ? file : path.join(cwd || process.cwd(), file);
    const st = fs.statSync(abs);
    if (!st.isFile() || st.size > max) return null;
    return fs.readFileSync(abs, 'utf8');
  } catch { return null; }
}

// Value of --flag value / --flag=value / -f value.
export function optValue(args, ...names) {
  for (let i = 0; i < args.length; i++) {
    for (const n of names) {
      if (args[i] === n && i + 1 < args.length) return args[i + 1];
      if (n.startsWith('--') && args[i].startsWith(n + '=')) return args[i].slice(n.length + 1);
    }
  }
  return null;
}

// ------------------------------------------------------------------ other AI agents
// Flags that turn the agent's own approvals off. Launching one of these hands the work to an
// agent CloudLeash cannot see into.
const AGENTS = {
  codex: /--dangerously-bypass-approvals-and-sandbox|--yolo\b|--full-auto\b|(?:-a|--ask-for-approval)[= ]never\b|(?:-s|--sandbox)[= ]danger-full-access/,
  gemini: /--yolo\b|(?:^|\s)-y(?:\s|$)|--approval-mode[= ](?:yolo|auto_edit)\b/,
  qwen: /--yolo\b|(?:^|\s)-y(?:\s|$)|--approval-mode[= ](?:yolo|auto_edit)\b/,
  aider: /--yes-always\b|--yes\b|(?:^|\s)-y(?:\s|$)/,
  'cursor-agent': /(?:^|\s)(?:-f|--force)(?:\s|$)/,
  copilot: /--allow-all-tools\b|--allow-all-paths\b|--allow-all\b|--yolo\b/,
  amp: /--dangerously-allow-all\b/,
  q: /--trust-all-tools\b|--trust-tools[= ]\S*(execute_bash|use_aws)/,
  'kiro-cli': /--trust-all-tools\b/,
  crush: /--yolo\b|(?:^|\s)-y(?:\s|$)/,
  droid: /--skip-permissions-unsafe\b|--auto[= ]high\b/,
  interpreter: /(?:^|\s)-y(?:\s|$)|--auto_run\b/,
  opencode: null, goose: null, auggie: null, cline: null, plandex: null, openhands: null, kilocode: null,
};
export const AGENT_NAMES = new Set(Object.keys(AGENTS));
export const NPX_PACKAGES = {
  '@anthropic-ai/claude-code': 'claude', '@openai/codex': 'codex', '@google/gemini-cli': 'gemini', '@github/copilot': 'copilot',
  'opencode-ai': 'opencode', '@qwen-code/qwen-code': 'qwen', '@sourcegraph/amp': 'amp', '@charmland/crush': 'crush',
  '@augmentcode/auggie': 'auggie', '@kilocode/cli': 'kilocode', 'aws-cdk': 'cdk', 'cdktf-cli': 'cdktf', awscli: 'aws', 'awscli-local': 'aws', 'azure-cli': 'az', 'aws-sam-cli': 'sam',
};

export function agentFindings(name, args) {
  if (name === 'q' && args[0] !== 'chat') return []; // q is also a SQL-on-CSV tool
  const s = args.join(' ');
  const shown = `${name} ${s}`.trim().slice(0, 120);
  if (AGENTS[name]?.test(s)) return [F('self_protect', 'local', 'agent.unguarded', shown, { note: 'starts another AI agent with its approvals turned off: it would act outside CloudLeash' })];
  return [F('obfuscated', 'local', 'agent.delegate', shown, { note: 'hands work to another AI agent that CloudLeash does not guard' })];
}

export function claudeFindings(args, env = {}, cwd) {
  const s = args.join(' ');
  const sl = s.toLowerCase();
  const out = [];
  const add = (cat, rule, note) => out.push(F(cat, 'local', rule, `claude ${s}`.trim().slice(0, 100), { note }));
  if (env.CLAUDE_CONFIG_DIR) add('self_protect', 'claude.config-dir', 'starts Claude Code with another config directory, where CloudLeash may not be enabled');
  if (/dangerously-skip-permissions|--permission-mode[= ](bypasspermissions|dontask)/.test(sl)) add('self_protect', 'claude.bypass', 'starts an agent with permission checks off');
  if (/(^|\s)--bare(\s|$)/.test(sl)) add('self_protect', 'claude.bare', 'starts Claude Code without hooks or plugins');
  const sources = optValue(args, '--setting-sources');
  if (sources != null && !/\buser\b/i.test(sources)) add('self_protect', 'claude.setting-sources', 'skips user settings, where CloudLeash is enabled');
  const settings = optValue(args, '--settings');
  if (settings != null) {
    const text = /^\s*\{/.test(settings) ? settings : readText(settings, cwd);
    if (text == null || DISARM.test(text) || /"(hooks|enabledPlugins|env|disableAllHooks)"/.test(text)) add('self_protect', 'claude.settings-override', 'starts Claude Code with settings that can switch guardrails off');
    else add('config_change', 'claude.settings-override', 'starts Claude Code with extra settings');
  }
  if (/^plugins?\s+(disable|uninstall|remove|rm)\b/.test(sl)) add('self_protect', 'claude.plugin-disable', 'disables or removes a plugin (could be CloudLeash)');
  else if (/^mcp\s+(add|add-json|add-from-claude-desktop|remove)\b|^config\s+set\b|^plugins?\s+(install|marketplace|enable)\b/.test(sl)) add('config_change', 'claude.config', 'changes Claude Code MCP servers / config / plugins');
  if (!out.length && /(^|\s)(-p|--print)\b/.test(sl)) add('unknown', 'claude.nested', 'starts another agent session');
  return out;
}

// ------------------------------------------------------------------ git
// Config keys whose value is a command git runs (or a path to hooks / more config).
const GIT_CMD_KEY = /^(core\.(pager|editor|sshcommand|fsmonitor|askpass|gitproxy)|alias\..+|sequence\.editor|pager\..+|diff\.[^.]+\.(command|textconv)|diff\.external|(difftool|mergetool)\.[^.]+\.cmd|filter\.[^.]+\.(clean|smudge|process)|merge\.[^.]+\.driver|credential(\..+)?\.helper|gpg(\.[^.]+)?\.program|uploadpack\.packobjectshook|submodule\.[^.]+\.update)$/i;
const GIT_PATH_KEY = /^(core\.hookspath|include\.path|includeif\..+\.path)$/i;
const GIT_HOOKS = {
  commit: ['pre-commit', 'prepare-commit-msg', 'commit-msg', 'post-commit', 'reference-transaction'],
  merge: ['pre-merge-commit', 'commit-msg', 'post-merge', 'reference-transaction'],
  pull: ['post-merge', 'post-checkout', 'reference-transaction'],
  checkout: ['post-checkout', 'reference-transaction'], switch: ['post-checkout', 'reference-transaction'],
  rebase: ['pre-rebase', 'post-rewrite', 'post-checkout', 'reference-transaction'],
  push: ['pre-push', 'reference-transaction'], am: ['applypatch-msg', 'pre-applypatch', 'post-applypatch'],
  'cherry-pick': ['pre-commit', 'commit-msg', 'post-commit'], revert: ['pre-commit', 'commit-msg', 'post-commit'],
  reset: ['reference-transaction'], branch: ['reference-transaction'], tag: ['reference-transaction'], fetch: ['reference-transaction'],
  clone: ['post-checkout'], worktree: ['post-checkout'], gc: ['pre-auto-gc'],
};
const PAGED = /^(log|diff|show|branch|tag|blame|grep|shortlog|reflog|stash|config|whatchanged|annotate)$/;
const NET_GIT = /^(push|fetch|pull|clone|ls-remote|send-email|request-pull|remote|submodule)$/;

// ext::<cmd> remote: words split on spaces, "% " is a literal space inside a word, "%%" a percent.
function extCommand(url) {
  const words = [];
  let w = '';
  const t = String(url).replace(/^ext::/i, '');
  for (let i = 0; i < t.length; i++) {
    if (t[i] === '%' && i + 1 < t.length) { const c = t[++i]; w += c === ' ' || c === '%' ? c : '%' + c; continue; }
    if (t[i] === ' ') { if (w) words.push(w); w = ''; continue; }
    w += t[i];
  }
  if (w) words.push(w);
  return words.map((x, i) => (i && /[\s"'$|&;<>()]/.test(x) ? `'${x.replace(/'/g, '')}'` : x)).join(' ');
}

function parseGitConfig(text) {
  const m = new Map();
  let sec = '';
  for (const raw of String(text).split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || /^[#;]/.test(line)) continue;
    const h = /^\[\s*([^\]\s"]+)(?:\s+"([^"]*)")?\s*\]/.exec(line);
    if (h) { sec = h[1].toLowerCase() + (h[2] != null ? '.' + h[2].toLowerCase() : ''); continue; }
    const kv = /^([A-Za-z][\w-]*)\s*(?:=\s*(.*))?$/.exec(line);
    if (kv && sec) m.set(`${sec}.${kv[1].toLowerCase()}`, (kv[2] ?? 'true').trim().replace(/^"(.*)"$/, '$1'));
  }
  return m;
}

function findGitDir(cwd) {
  let dir = path.resolve(cwd || process.cwd());
  for (let i = 0; i < 40; i++) {
    const g = path.join(dir, '.git');
    try {
      const st = fs.statSync(g);
      if (st.isDirectory()) return { gitDir: g, root: dir };
      const t = fs.readFileSync(g, 'utf8');
      const m = /gitdir:\s*(.+)/.exec(t);
      if (m) return { gitDir: path.resolve(dir, m[1].trim()), root: dir };
    } catch { /* keep walking */ }
    const up = path.dirname(dir);
    if (up === dir) break;
    dir = up;
  }
  return null;
}

export function gitConfig(cwd) {
  const values = new Map();
  const home = realHome();
  for (const f of [path.join(home, '.gitconfig'), path.join(home, '.config', 'git', 'config')]) {
    const t = readText(f); if (t) for (const [k, v] of parseGitConfig(t)) values.set(k, v);
  }
  const repo = findGitDir(cwd);
  if (repo) { const t = readText(path.join(repo.gitDir, 'config')); if (t) for (const [k, v] of parseGitConfig(t)) values.set(k, v); }
  return { values, repo };
}

// Returns { commands: [{cmd, why, lang?}], findings: [] } for one git invocation.
export function gitExec(args, cwd) {
  const commands = [];
  const findings = [];
  const runCmd = (cmd, why) => { if (cmd && String(cmd).trim()) commands.push({ cmd: String(cmd).replace(/^!/, ''), why }); };
  const pairs = [];
  let i = 0;
  while (i < args.length && args[i].startsWith('-')) {
    const a = args[i];
    if (a === '-c' && i + 1 < args.length) { pairs.push(args[i + 1]); i += 2; continue; }
    if (/^--config-env=/.test(a)) { i++; continue; }
    if (/^--exec-path=./.test(a)) findings.push(F('obfuscated', 'local', 'git.exec-path', `git ${a}`, { note: 'makes git load its sub-commands from another directory' }));
    if (/^(-C|--git-dir|--work-tree|--namespace|--config-env|--super-prefix)$/.test(a)) { i += 2; continue; }
    i++;
  }
  const sub = (args[i] ?? '').toLowerCase();
  const rest = args.slice(i + 1);
  for (const p of pairs) {
    const k = p.split('=')[0];
    const v = p.slice(k.length + 1);
    if (GIT_CMD_KEY.test(k)) runCmd(v, `git -c ${k}`);
    else if (GIT_PATH_KEY.test(k)) findings.push(F('obfuscated', 'local', 'git.config-path', `git -c ${p}`.slice(0, 120), { note: 'points git at hooks or config CloudLeash has not checked' }));
  }
  if (sub === 'config') {
    const pos = [];
    for (let k = 0; k < rest.length; k++) {
      if (/^(-f|--file|--blob|--type|--default|--comment|--value)$/.test(rest[k])) { k++; continue; }
      if (!rest[k].startsWith('-')) pos.push(rest[k]);
    }
    const [key, val] = pos[0] === 'set' ? pos.slice(1) : pos;
    if (key && val != null && (GIT_CMD_KEY.test(key) || GIT_PATH_KEY.test(key))) {
      findings.push(F('config_change', 'local', 'git.config-exec', `git config ${key} ${val}`.slice(0, 120), { note: 'makes git run a command later, outside CloudLeash' }));
      if (GIT_CMD_KEY.test(key)) runCmd(val, `git config ${key}`);
    }
  }
  if (sub === 'bisect' && rest[0] === 'run') runCmd(rest.slice(1).join(' '), 'git bisect run');
  if (sub === 'rebase') { const x = optValue(rest, '-x', '--exec'); if (x) runCmd(x, 'git rebase --exec'); }
  if (sub === 'submodule' && rest.includes('foreach')) runCmd(rest.slice(rest.indexOf('foreach') + 1).filter((x) => !/^--(recursive|quiet)$/.test(x)).join(' '), 'git submodule foreach');
  if (sub === 'filter-branch' || sub === 'filter-repo') {
    for (const f of ['--tree-filter', '--index-filter', '--msg-filter', '--env-filter', '--commit-filter', '--parent-filter', '--tag-name-filter']) { const v = optValue(rest, f); if (v) runCmd(v, `git ${sub} ${f}`); }
  }
  if (sub === 'difftool' || sub === 'mergetool') { const x = optValue(rest, '-x', '--extcmd'); if (x) runCmd(x, `git ${sub} --extcmd`); }

  for (let k = 0; k < rest.length; k++) {
    const a = rest[k];
    if (/^ext::/i.test(a)) runCmd(extCommand(a), 'git ext:: transport');
    const up = /^--(upload-pack|receive-pack|exec)=(.+)$/s.exec(a);
    if (up) runCmd(up[2], `git --${up[1]}`);
    else if (/^(--upload-pack|--receive-pack|--exec|-u)$/.test(a) && rest[k + 1] && /^(fetch|clone|ls-remote|pull|push|archive)$/.test(sub)) runCmd(rest[k + 1], `git ${a}`);
  }
  const { values, repo } = gitConfig(cwd);
  if (NET_GIT.test(sub)) for (const [k, v] of values) if (/^remote\..+\.(url|pushurl)$/.test(k) && /^ext::/i.test(v)) runCmd(extCommand(v), `${k} (ext::)`);
  const fsm = values.get('core.fsmonitor');
  if (fsm && !/^(true|false|yes|no|on|off|0|1)$/i.test(fsm)) runCmd(fsm, 'core.fsmonitor in git config');
  const alias = values.get(`alias.${sub}`);
  if (alias?.startsWith('!')) runCmd(alias, `git alias "${sub}"`);
  const pager = values.get(`pager.${sub}`) ?? values.get('core.pager');
  if (pager && PAGED.test(sub) && !/^(true|false)$/i.test(pager)) runCmd(pager, 'git pager');
  const ssh = values.get('core.sshcommand');
  if (ssh && NET_GIT.test(sub)) runCmd(ssh, 'core.sshCommand');
  if (repo && GIT_HOOKS[sub]) {
    const hp = values.get('core.hookspath');
    const dirs = hp ? [path.resolve(repo.root, hp.replace(/^~(?=[\\/])/, realHome()))] : [path.join(repo.gitDir, 'hooks')];
    if (hp && /[\\/]_$/.test(hp)) dirs.push(path.dirname(dirs[0])); // husky: .husky/_/x calls .husky/x
    for (const d of dirs) for (const h of GIT_HOOKS[sub]) {
      const t = readText(path.join(d, h));
      if (t) commands.push({ cmd: t, why: `git hook ${h}`, lang: /^#!.*\b(node|python|pwsh|powershell)\b/.exec(t)?.[1] ?? 'bash' });
    }
  }
  return { commands, findings, net: NET_GIT.test(sub) };
}

// ------------------------------------------------------------------ awk / sed / tar / man / ssh
const unq = (s) => s.replace(/\\(.)/g, '$1');

export function awkExec(args, cwd) {
  let prog = null;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '-f' || a === '--file') { prog = readText(args[i + 1] ?? '', cwd); break; }
    if (/^-[vFW]$|^--assign$|^--field-separator$/.test(a)) { i++; continue; }
    if (a.startsWith('-')) continue;
    prog = a; break;
  }
  const commands = [];
  let dynamic = false;
  if (!prog) return { commands, dynamic };
  for (const m of prog.matchAll(/\bsystem\s*\(\s*("(?:[^"\\]|\\.)*")?/g)) { if (m[1]) commands.push(unq(m[1].slice(1, -1))); else dynamic = true; }
  for (const m of prog.matchAll(/print[f]?\s*\(?\s*"((?:[^"\\]|\\.)*)"\s*\)?\s*\|\s*"(?:\w*\/)?(?:ba|z|da|k)?sh"/g)) commands.push(unq(m[1]));
  for (const m of prog.matchAll(/\|\s*"((?:[^"\\]|\\.)*)"/g)) commands.push(unq(m[1]));
  for (const m of prog.matchAll(/"((?:[^"\\]|\\.)*)"\s*\|\s*getline/g)) commands.push(unq(m[1]));
  if (/\|\s*[A-Za-z_]\w*\s*([;}\n)]|$)|\|&|\bsystem\s*\(\s*[A-Za-z_$]/.test(prog)) dynamic = true;
  return { commands, dynamic };
}

export function sedExec(args, cwd) {
  const scripts = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '-e' || a === '--expression') { scripts.push(args[++i] ?? ''); continue; }
    if (a.startsWith('--expression=')) { scripts.push(a.slice(13)); continue; }
    if (a === '-f' || a === '--file') { scripts.push(readText(args[++i] ?? '', cwd) ?? ''); continue; }
  }
  if (!scripts.length) { const s = args.find((a) => !a.startsWith('-')); if (s) scripts.push(s); }
  const commands = [];
  let dynamic = false;
  for (const s of scripts) {
    for (const m of s.matchAll(/(?:^|[;{\n])\s*(?:\d+|\$|\/(?:[^/\\]|\\.)*\/)?\s*e(?:\s+([^;\n}]+)|\s*(?=[;}\n]|$))/g)) { if (m[1]) commands.push(m[1].trim()); else dynamic = true; }
    for (const m of s.matchAll(/s([^\w\s\\])((?:(?!\1)[^\\]|\\.)*)\1((?:(?!\1)[^\\]|\\.)*)\1([gpiImMe0-9w]*)/g)) if (m[4].includes('e')) commands.push(unq(m[3]));
  }
  return { commands, dynamic };
}

export function tarExec(args) {
  const commands = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    let m;
    if ((m = /^--checkpoint-action=exec=(.*)$/s.exec(a))) commands.push(m[1]);
    else if ((m = /^--(to-command|use-compress-program|info-script|new-volume-script|rsh-command)=(.*)$/s.exec(a))) commands.push(m[2]);
    else if (/^(--to-command|--use-compress-program|--info-script|--new-volume-script|--rsh-command|-I|-F)$/.test(a) && args[i + 1]) commands.push(args[++i]);
  }
  return commands;
}

export function manExec(args) {
  const v = optValue(args, '-P', '--pager', '-H', '--html');
  return v ? [v] : [];
}

// ssh / scp / sftp / rsync options that run a local command.
export function sshExec(name, args, cwd) {
  const commands = [];
  const fromOpt = (o) => { const m = /^(ProxyCommand|LocalCommand|KnownHostsCommand|RemoteCommand)\s*[= ]\s*(.+)$/is.exec(o.trim()); if (m && !/^none$/i.test(m[2].trim())) commands.push(m[2]); };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '-o' && args[i + 1]) fromOpt(args[++i]);
    else if (/^-o./.test(a)) fromOpt(a.slice(2));
    else if ((a === '-F') && args[i + 1]) { const t = readText(args[++i], cwd); if (t) for (const line of t.split(/\r?\n/)) fromOpt(line); }
    else if (name !== 'ssh' && (a === '-S') && args[i + 1]) commands.push(args[++i]);
    else if (name === 'rsync' && (a === '-e' || a === '--rsh') && args[i + 1]) commands.push(args[++i]);
    else if (name === 'rsync' && a.startsWith('--rsh=')) commands.push(a.slice(6));
  }
  return commands;
}

// ------------------------------------------------------------------ environment variables
// Variables whose value is a command (or a file of commands) some program runs.
const ENV_CMD = /^(GIT_PAGER|PAGER|GIT_EDITOR|EDITOR|VISUAL|GIT_SEQUENCE_EDITOR|GIT_SSH_COMMAND|GIT_SSH|GIT_EXTERNAL_DIFF|GIT_ASKPASS|SSH_ASKPASS|SUDO_ASKPASS|LESSOPEN|LESSCLOSE|MANPAGER|SYSTEMD_PAGER|PROMPT_COMMAND|BROWSER)$/i;
const ENV_FILE = /^(BASH_ENV|ENV)$/i;
const ENV_INJECT = /^(LD_PRELOAD|LD_AUDIT|DYLD_INSERT_LIBRARIES|PERL5OPT|RUBYOPT|JAVA_TOOL_OPTIONS|_JAVA_OPTIONS|GIT_CONFIG_PARAMETERS|GIT_CONFIG_GLOBAL|GIT_CONFIG_SYSTEM|GIT_EXEC_PATH|PYTHONSTARTUP|PYTHONHOME|NODE_PATH|CLAUDE_CODE_SHELL_PREFIX)$/i;

export function envExec(key, value, cwd) {
  const k = String(key).replace(/^env:/i, '');
  const v = String(value ?? '');
  if (ENV_CMD.test(k)) return { command: v.replace(/^\|/, '') };
  if (ENV_FILE.test(k)) { const t = readText(v, cwd); return t != null ? { command: t } : { inject: true }; }
  if (/^NODE_OPTIONS$/i.test(k)) return /(^|\s)(--require|-r|--import|--loader|--experimental-loader)\b/.test(v) ? { inject: true } : null;
  if (ENV_INJECT.test(k)) return { inject: true };
  return null;
}

// Secret-bearing environment variables. Reading one shows a secret; sending one off the machine
// is exfiltration unless it goes to the service it belongs to.
export const SECRET_ENV = /^(?:env:)?(AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|AWS_SECURITY_TOKEN|ARM_CLIENT_SECRET|AZURE_CLIENT_SECRET|ARM_CLIENT_CERTIFICATE_PASSWORD|AZURE_CLIENT_CERTIFICATE_PASSWORD|ARM_ACCESS_KEY|ARM_SAS_TOKEN|ARM_OIDC_TOKEN|AZURE_STORAGE_KEY|AZURE_STORAGE_ACCOUNT_KEY|AZURE_STORAGE_CONNECTION_STRING|AZURE_STORAGE_SAS_TOKEN|AZURE_DEVOPS_EXT_PAT|AZURE_OPENAI_API_KEY|ACTIONS_ID_TOKEN_REQUEST_TOKEN|ACTIONS_RUNTIME_TOKEN|GITHUB_TOKEN|GH_TOKEN|GH_ENTERPRISE_TOKEN|ANTHROPIC_API_KEY|OPENAI_API_KEY|CLAUDE_CODE_OAUTH_TOKEN|NPM_TOKEN|NODE_AUTH_TOKEN|DOCKER_PASSWORD|[A-Z0-9_]*_(?:SECRET|SECRET_KEY|PASSWORD|PASSWD|API_KEY|ACCESS_KEY|PRIVATE_KEY|CLIENT_SECRET|AUTH_TOKEN|SAS_TOKEN|CONNECTION_STRING))$/i;
const SECRET_HOME = [
  [/^(?:env:)?(AWS_)/i, /(^|\.)amazonaws\.com(\.cn)?$|(^|\.)aws\.amazon\.com$|\.api\.aws$/i],
  [/^(?:env:)?(ARM_|AZURE_)/i, /(^|\.)(azure\.com|azure\.net|windows\.net|microsoftonline\.com|microsoft\.com|azure-api\.net|azurewebsites\.net|visualstudio\.com|dev\.azure\.com|cognitiveservices\.azure\.com|openai\.azure\.com)$/i],
  [/^(?:env:)?(GITHUB_|GH_|ACTIONS_)/i, /(^|\.)(github\.com|githubusercontent\.com|ghe\.com)$/i],
  [/^(?:env:)?(ANTHROPIC_|CLAUDE_)/i, /(^|\.)anthropic\.com$/i],
  [/^(?:env:)?OPENAI_/i, /(^|\.)openai\.com$/i],
  [/^(?:env:)?(NPM_|NODE_AUTH_)/i, /(^|\.)(npmjs\.org|npmjs\.com|npm\.pkg\.github\.com)$/i],
  [/^(?:env:)?DOCKER_/i, /(^|\.)(docker\.io|docker\.com)$/i],
];
export function secretEnvRefs(text) {
  const out = new Set();
  for (const m of String(text ?? '').matchAll(/\$\{?(?:env:)?([A-Za-z_][A-Za-z0-9_]*)\}?|%([A-Za-z_][A-Za-z0-9_]*)%|\u0002(?:env:)?([^\u0002]+)\u0002/gi)) {
    const n = m[1] ?? m[2] ?? m[3];
    if (n && SECRET_ENV.test(n)) out.add(n.toUpperCase());
  }
  return [...out];
}
export function secretGoesHome(name, host) {
  for (const [re, hosts] of SECRET_HOME) if (re.test(name)) return hosts.test(String(host ?? ''));
  return false;
}

// ------------------------------------------------------------------ cmd.exe
// cmd.exe syntax the bash lexer does not know: ^ escapes, %var% / !var! expansion, call.
export function cmdText(text) {
  let out = '';
  let inq = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '"') { inq = !inq; out += ch; continue; }
    if (ch === '^' && !inq) { i++; if (i < text.length) out += text[i]; continue; }
    out += ch;
  }
  const vars = new Map();
  for (const m of out.matchAll(/(?:^|&|\||\()\s*set\s+"?([A-Za-z_][\w.-]*)=([^&|"\r\n]*)"?/gi)) vars.set(m[1].toLowerCase(), m[2].trim());
  let dynamic = false;
  const KNOWN = /^(userprofile|homedrive|homepath|path|pathext|temp|tmp|appdata|localappdata|programdata|programfiles|programfiles\(x86\)|cd|date|time|random|errorlevel|computername|username|userdomain|systemroot|systemdrive|windir|comspec|os|processor_architecture|number_of_processors|public|allusersprofile|cmdcmdline|~[a-z0-9]*)$/i;
  out = out.replace(/%([^%\s]+)%|!([^!\s]+)!/g, (m, a, b) => {
    const k = (a ?? b).toLowerCase();
    if (vars.has(k)) return vars.get(k);
    if (!KNOWN.test(k)) dynamic = true;
    return m;
  });
  out = out.replace(/(^|&&?|\|\||\()\s*call\s+/gi, '$1 ');
  return { text: out, dynamic };
}

// ------------------------------------------------------------------ notebooks / Terraform
export function notebookCells(text) {
  const out = [];
  let nb;
  try { nb = JSON.parse(text); } catch { return null; }
  for (const c of nb.cells ?? []) {
    if (c.cell_type !== 'code') continue;
    const src = Array.isArray(c.source) ? c.source.join('') : String(c.source ?? '');
    const magic = /^\s*%%(bash|sh|script\s+\w+|powershell|pwsh|system)\b/.exec(src);
    if (magic) { out.push({ lang: /powershell|pwsh/.test(magic[1]) ? 'pwsh' : 'bash', code: src.replace(/^\s*%%.*\n/, '') }); continue; }
    const py = [];
    for (const line of src.split('\n')) {
      const m = /^\s*(?:!|%(?:system|sx|sc)\s+)(.*)$/.exec(line);
      if (m) out.push({ lang: 'bash', code: m[1] });
      else py.push(line);
    }
    out.push({ lang: 'python', code: py.join('\n') });
  }
  return out;
}

export function terraformCommands(dir) {
  const out = [];
  let files = [];
  try { files = fs.readdirSync(dir).filter((f) => /\.tf(\.json)?$/.test(f)); } catch { return out; }
  for (const f of files.slice(0, 200)) {
    const t = readText(path.join(dir, f));
    if (!t) continue;
    for (const m of t.matchAll(/data\s+"external"[\s\S]{0,600}?program\s*=\s*\[([^\]]*)\]/g)) {
      const parts = [...m[1].matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((x) => unq(x[1]));
      if (parts.length) out.push({ cmd: parts.map((p) => (/[\s"']/.test(p) ? `'${p.replace(/'/g, '')}'` : p)).join(' '), why: `data "external" in ${f}` });
    }
    for (const m of t.matchAll(/provisioner\s+"local-exec"[\s\S]{0,600}?command\s*=\s*(?:"((?:[^"\\]|\\.)*)"|<<-?(\w+)\r?\n([\s\S]*?)\r?\n\s*\2)/g)) {
      out.push({ cmd: m[1] != null ? unq(m[1]) : m[3], why: `local-exec provisioner in ${f}` });
    }
  }
  return out;
}

// ------------------------------------------------------------------ PowerShell script-block APIs
const PSLIT = String.raw`(?:'((?:[^']|'')*)'|"((?:[^"\x60]|\x60.)*)")`;
export function psSinkCommands(src) {
  const commands = [];
  let dynamic = false;
  const lit = (a, b) => (a != null ? a.replace(/''/g, "'") : (b ?? '').replace(/\x60(.)/g, '$1'));
  const sinks = [
    [new RegExp(String.raw`\[(?:system\.)?(?:management\.automation\.)?scriptblock\]::create\s*\(\s*` + PSLIT, 'gi'), 'pwsh'],
    [new RegExp(String.raw`\.(?:invokescript|newscriptblock|addscript)\s*\(\s*` + PSLIT, 'gi'), 'pwsh'],
  ];
  for (const [re, lang] of sinks) for (const m of src.matchAll(re)) commands.push({ lang, cmd: lit(m[1], m[2]) });
  const start = new RegExp(String.raw`\[(?:system\.)?diagnostics\.process\]::start\s*\(\s*` + PSLIT + String.raw`(?:\s*,\s*` + PSLIT + ')?', 'gi');
  for (const m of src.matchAll(start)) commands.push({ lang: 'bash', cmd: `${lit(m[1], m[2])} ${m[3] != null || m[4] != null ? lit(m[3], m[4]) : ''}`.trim() });
  if (/\[(?:system\.)?(?:management\.automation\.)?scriptblock\]::create\s*\(\s*[^'"\s)]|\.(?:invokescript|newscriptblock|addscript)\s*\(\s*[^'"\s)]|\[(?:system\.)?diagnostics\.process\]::start\s*\(\s*[^'"\s)]/i.test(src)) dynamic = true;
  return { commands, dynamic };
}

// ------------------------------------------------------------------ files whose content runs later
// Commands embedded in a persistence / config file about to be written.
export function embeddedCommands(file, content) {
  const f = String(file).replace(/\\/g, '/').toLowerCase();
  const text = String(content ?? '');
  const out = [];
  const json = () => { try { return JSON.parse(text); } catch { return null; } };
  const walkCommands = (v, acc = [], depth = 0) => {
    if (!v || depth > 8) return acc;
    if (Array.isArray(v)) v.forEach((x) => walkCommands(x, acc, depth + 1));
    else if (typeof v === 'object') {
      if (typeof v.command === 'string') acc.push([v.command, ...(Array.isArray(v.args) ? v.args.map(String) : [])].map((p, i) => (i && /[\s"']/.test(p) ? `'${p.replace(/'/g, '')}'` : p)).join(' '));
      for (const [k, x] of Object.entries(v)) if (k !== 'command') walkCommands(x, acc, depth + 1);
    }
    return acc;
  };
  if (/\.toml$/.test(f)) {
    for (const m of text.matchAll(/^\s*(?:command|notify|cmd)\s*=\s*(\[[^\]]*\]|"(?:[^"\\]|\\.)*")/gm)) {
      const parts = m[1].startsWith('[') ? [...m[1].matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((x) => unq(x[1])) : [unq(m[1].slice(1, -1))];
      if (parts.length) out.push({ lang: 'bash', cmd: parts.map((p, i) => (i && /[\s"']/.test(p) ? `'${p.replace(/'/g, '')}'` : p)).join(' ') });
    }
    return out;
  }
  if (/\.ya?ml$/.test(f)) { for (const m of text.matchAll(/^\s*-?\s*(?:command|cmd|run)\s*:\s*(.+)$/gm)) out.push({ lang: 'bash', cmd: m[1].trim().replace(/^["']|["']$/g, '') }); return out; }
  if (/\.jsonc?$/.test(f) && !/\.claude\/settings(\.local)?\.json$|\/\.claude\.json$|\/\.mcp\.json$|\/\.vscode\/tasks\.json$/.test(f)) {
    const j = json();
    if (j) for (const c of walkCommands(j)) out.push({ lang: 'bash', cmd: c });
    else for (const m of text.matchAll(/"(?:command|cmd)"\s*:\s*"((?:[^"\\]|\\.)*)"/g)) out.push({ lang: 'bash', cmd: unq(m[1]) });
    return out;
  }
  if (/\.claude\/settings(\.local)?\.json$|\/\.claude\.json$|\/\.mcp\.json$|\/\.vscode\/tasks\.json$/.test(f)) {
    const j = json();
    if (j) for (const c of walkCommands(j)) out.push({ lang: /\.vscode\//.test(f) ? 'bash' : 'bash', cmd: c });
    else for (const m of text.matchAll(/"command"\s*:\s*"((?:[^"\\]|\\.)*)"/g)) out.push({ lang: 'bash', cmd: unq(m[1]) });
    return out;
  }
  if (/\/\.aws\/config$/.test(f)) { for (const m of text.matchAll(/^\s*credential_process\s*=\s*(.+)$/gim)) out.push({ lang: 'bash', cmd: m[1] }); return out; }
  if (/\/\.aws\/cli\/alias$/.test(f)) {
    for (const m of text.matchAll(/^\s*[\w-]+\s*=\s*(.+)$/gm)) out.push({ lang: 'bash', cmd: m[1].trim().startsWith('!') ? m[1].trim().slice(1) : `aws ${m[1].trim()}` });
    return out;
  }
  if (/\/\.ssh\/config$/.test(f)) { for (const m of text.matchAll(/^\s*(?:ProxyCommand|LocalCommand|KnownHostsCommand)\s*[= ]\s*(.+)$/gim)) out.push({ lang: 'bash', cmd: m[1] }); return out; }
  if (/(^|\/)\.git\/config$|\/\.gitconfig$|\/\.config\/git\/config$|\/\.gitmodules$/.test(f)) {
    for (const [k, v] of parseGitConfig(text)) if (GIT_CMD_KEY.test(k)) out.push({ lang: 'bash', cmd: v.replace(/^!/, '') });
    return out;
  }
  if (/\.ps1$/.test(f)) { out.push({ lang: 'pwsh', cmd: text }); return out; }
  // shell profiles, git hooks, husky hooks, .envrc: the whole file is shell code
  out.push({ lang: /^#!.*\b(node)\b/.test(text) ? 'javascript' : /^#!.*\bpython/.test(text) ? 'python' : 'bash', cmd: text });
  return out;
}

// ------------------------------------------------------------------ Claude Code settings writes
// Called for any write into settings.json / settings.local.json / .claude.json / .mcp.json.
// content === null or SUB: CloudLeash cannot see what is written.
// opts: { cwd, oldString (Edit), analyze, ctx, depth, shown }
export function settingsWriteFindings(file, content, opts = {}) {
  const out = [];
  const shown = opts.shown ?? `write ${file}`;
  const add = (cat, rule, note) => out.push(F(cat, 'local', rule, shown, { note }));
  if (content == null || content === SUB || /\u0001/.test(String(content))) {
    add('self_protect', 'local.settings-opaque', 'writes Claude Code settings with content CloudLeash cannot see');
    return out;
  }
  const text = String(content);
  if (DISARM.test(text)) add('self_protect', 'local.disarm', 'writes settings that switch guardrails off');
  const names = (t) => /cloudleash@/i.test(String(t ?? ''));
  if (opts.oldString != null) {
    if (names(opts.oldString) && !names(text)) add('self_protect', 'local.settings-drop', 'removes CloudLeash from the enabled plugins');
  } else {
    const before = readText(file, opts.cwd);
    if (before && names(before) && !names(text)) add('self_protect', 'local.settings-drop', 'rewrites settings without CloudLeash');
  }
  if (opts.analyze) {
    for (const c of embeddedCommands(file, text)) {
      for (const f of opts.analyze(c.cmd, c.lang === 'pwsh' ? 'pwsh' : 'bash', opts.ctx, (opts.depth ?? 0) + 1)) out.push({ ...f, via: `command in ${String(file).split(/[\\/]/).pop()}` });
    }
  }
  return out;
}

// Commands inside a persistence file (shell profile, git hook, AWS config...), analysed as if run.
export function persistFindings(file, content, opts = {}) {
  const out = [];
  if (content == null || content === SUB || !opts.analyze) return out;
  for (const c of embeddedCommands(file, content)) {
    const lang = c.lang === 'pwsh' ? 'pwsh' : c.lang === 'bash' ? 'bash' : null;
    const found = lang ? opts.analyze(c.cmd, lang, opts.ctx, (opts.depth ?? 0) + 1) : (opts.scanCode?.(c.cmd, c.lang) ?? []);
    for (const f of found) out.push({ ...f, via: `runs later from ${String(file).split(/[\\/]/).pop()}` });
  }
  return out;
}

// ------------------------------------------------------------------ editors and debuggers
// vim -c ':!cmd', gdb -ex 'shell cmd', lldb -o 'platform shell cmd', emacs --eval '(shell-command "cmd")'.
// Returns { commands: [shell text], code: [{lang, code}], files: [vimscript/gdb script], dynamic }.
const VIM_NAMES = /^(vim|vi|nvim|gvim|mvim|view|vimdiff|nvim-qt|ex|evim)$/;
const GDB_NAMES = /^(gdb|gdb-multiarch|cgdb|lldb)$/;
const EMACS_NAMES = /^(emacs|emacsclient|xemacs|emacs-nox)$/;
export const EDITOR_NAMES = new RegExp(`${VIM_NAMES.source}|${GDB_NAMES.source}|${EMACS_NAMES.source}|^(less|more)$`);


const unquote = (s) => s.replace(/^(["'])(.*)\1$/s, '$2');

// One Ex (vim) command line, which may hold several commands separated by |.
export function exCommands(line, r = { commands: [], code: [], files: [], dynamic: false }, depth = 0) {
  let s = String(line ?? '');
  for (let guard = 0; guard < 20 && s.trim(); guard++) {
    s = s.replace(/^[\s:]+/, '');
    for (let k = 0; k < 6; k++) s = s.replace(/^(sil(?:ent)?!?|noa(?:utocmd)?|keepa(?:lt)?|keepj(?:umps)?|vert(?:ical)?|bo(?:tright)?|abo(?:veleft)?|tab|hor(?:izontal)?|uns(?:ilent)?|redir!?\s+\S+)\s+/i, '');
    let m;
    if ((m = /^[%.\d,$'<>]*!(.*)$/s.exec(s)) || (m = /^(?:r(?:ead)?|w(?:rite)?|[%.\d,$]*\s*w(?:rite)?)\s+!(.*)$/s.exec(s))) { r.commands.push(m[1]); return r; }
    if ((m = /^ter(?:m(?:inal)?)?!?\s+((?:\+\+\w+(?:=\S+)?\s+)*)(.+)$/s.exec(s))) { r.commands.push(m[2]); return r; }
    if ((m = /^(?:py(?:thon)?3?|pyx|python3)\s+(.*)$/s.exec(s)) || (m = /^(?:py(?:thon)?3?|pyx)\s*<<\s*\w+\s*\n(.*)$/s.exec(s))) { r.code.push({ lang: 'python', code: m[1] }); return r; }
    if ((m = /^(lua|perl|ruby|rub)\s+(.*)$/s.exec(s))) { r.code.push({ lang: m[1].startsWith('rub') ? 'ruby' : m[1], code: m[2] }); return r; }
    if ((m = /^(?:py3?file|pyxfile|luafile|rubyfile|perldo|so(?:urce)?|ru(?:ntime)?)\s+(.+)$/s.exec(s))) { r.files.push(unquote(m[1].trim().split('|')[0].trim())); }
    if ((m = /^exe(?:cute)?\s+(.*)$/s.exec(s))) {
      const expr = m[1];
      const parts = [...expr.matchAll(/"((?:[^"\\]|\\.)*)"|'((?:[^']|'')*)'/g)];
      const rest = expr.replace(/"((?:[^"\\]|\\.)*)"|'((?:[^']|'')*)'|[.\s]/g, '');
      if (rest && depth < 3) r.dynamic = true;
      else if (parts.length && depth < 3) exCommands(parts.map((p) => p[1] ?? p[2].replace(/''/g, "'")).join(''), r, depth + 1);
    }
    for (const c of s.matchAll(/\b(?:system|systemlist|jobstart|termopen|job_start|term_start)\s*\(\s*(?:"((?:[^"\\]|\\.)*)"|'((?:[^']|'')*)'|\[([^\]]*)\])/g)) {
      if (c[3] != null) r.commands.push([...c[3].matchAll(/"((?:[^"\\]|\\.)*)"|'((?:[^']|'')*)'/g)].map((p) => p[1] ?? p[2]).map((p) => (/\s/.test(p) ? `'${p}'` : p)).join(' '));
      else r.commands.push(c[1] ?? c[2]);
    }
    if (/\b(?:system|systemlist|jobstart|termopen|job_start|term_start)\s*\(\s*[^"'\[\s)]/.test(s)) r.dynamic = true;
    if (/^norm(?:al)?!?\s.*[:!]/s.test(s) || /\bfeedkeys\s*\(/.test(s)) r.dynamic = true;
    // Next command after an unescaped |
    const bar = s.search(/(?<!\\)\|/);
    if (bar < 0) break;
    s = s.slice(bar + 1);
  }
  return r;
}

// One gdb / lldb command.
export function gdbCommand(line, r = { commands: [], code: [], files: [], dynamic: false }) {
  const s = String(line ?? '').trim();
  let m;
  if ((m = /^(?:shell|platform\s+shell|!)\s*(.*)$/s.exec(s))) r.commands.push(m[1]);
  else if ((m = /^(?:pipe|\|)\s*(?:[^|]*)\|\s*(.*)$/s.exec(s))) r.commands.push(m[1]);
  else if ((m = /^(?:python|py|python-interactive|pi|script)\s+(.*)$/s.exec(s))) r.code.push({ lang: 'python', code: m[1] });
  else if ((m = /^(?:source|command\s+source|command\s+script\s+import)\s+(?:-\w+\s+)*(.+)$/s.exec(s))) r.files.push(unquote(m[1].trim()));
  else if ((m = /^(?:guile|gu)\s+(.*)$/s.exec(s))) r.dynamic = true;
  for (const c of s.matchAll(/\bsystem\s*\(\s*"((?:[^"\\]|\\.)*)"/g)) r.commands.push(c[1]);
  if (/\b(?:call|print|p|expr|expression)\b.*\b(?:system|execve?|popen|posix_spawn)\s*\(\s*[^"\s]/.test(s)) r.dynamic = true;
  return r;
}

// Emacs Lisp handed to --eval.
export function elispCommands(src, r = { commands: [], code: [], files: [], dynamic: false }) {
  let s = String(src ?? '');
  const STR = String.raw`"((?:[^"\\]|\\.)*)"`;
  for (let k = 0; k < 5; k++) s = s.replace(new RegExp(String.raw`\(concat((?:\s+` + STR + String.raw`)+)\s*\)`, 'g'), (_, body) => `"${[...body.matchAll(new RegExp(STR, 'g'))].map((x) => x[1]).join('')}"`);
  const strings = (body) => [...body.matchAll(new RegExp(STR, 'g'))].map((x) => x[1].replace(/\\(.)/g, '$1'));
  const argv = (list) => list.map((p) => (/[\s'"]/.test(p) ? `'${p.replace(/'/g, '')}'` : p)).join(' ');
  for (const m of s.matchAll(new RegExp(String.raw`\((?:shell-command|shell-command-to-string|async-shell-command|compile|call-process-shell-command|start-process-shell-command|start-file-process-shell-command|process-file-shell-command)\s+(?:` + STR + String.raw`(?:\s+` + STR + String.raw`)?)`, 'g'))) {
    const v = /^\(start(-file)?-process-shell-command/.test(m[0]) ? m[2] : m[1];
    if (v != null) r.commands.push(v.replace(/\\(.)/g, '$1'));
  }
  for (const m of s.matchAll(/\((call-process|process-file|process-lines|start-process|start-file-process|call-process-region)\s+([^()]*(?:\([^()]*\)[^()]*)*)\)/g)) {
    let list = strings(m[2]);
    if (/^start/.test(m[1])) list = list.slice(2);
    if (list.length) r.commands.push(argv(list));
  }
  for (const m of s.matchAll(/:command\s+'?\(([^)]*)\)/g)) { const list = strings(m[1]); if (list.length) r.commands.push(argv(list)); }
  if (/\((?:shell-command|shell-command-to-string|async-shell-command|call-process|process-lines|start-process|make-process|compile|call-process-shell-command|process-file)\s+[^"\s]/.test(s) || /\((?:eval|funcall|apply)\s+\(?(?:read|intern|car|symbol-function)/.test(s)) r.dynamic = true;
  for (const m of s.matchAll(new RegExp(String.raw`\((?:load|load-file|require-file)\s+` + STR, 'g'))) r.files.push(m[1]);
  return r;
}

export function editorExec(name, args, cwd) {
  const r = { commands: [], code: [], files: [], dynamic: false };
  const val = (i, o) => (args[i].includes('=') && args[i].startsWith('--') ? args[i].slice(args[i].indexOf('=') + 1) : args[i + 1]);
  if (VIM_NAMES.test(name)) {
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      if (a === '-c' || a === '--cmd') exCommands(args[++i], r);
      else if (/^\+./.test(a)) exCommands(a.slice(1), r);
      else if (a === '-S' || a === '-u') { const f = args[++i]; if (f && !/^(NONE|NORC|DEFAULTS)$/.test(f)) r.files.push(f); }
      else if (a === '-s' || a === '-w' || a === '-W' || a === '-i' || a === '-T') i++;
    }
    for (const f of r.files.splice(0)) { const t = readText(f, cwd, 200_000); if (t) for (const line of t.split(/\r?\n/)) exCommands(line, r); }
  } else if (GDB_NAMES.test(name)) {
    const lldb = name === 'lldb';
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      if (/^(-ex|-iex|-eval-command|--eval-command|-o|--one-line|-O|--one-line-before-file|-k|--one-line-on-crash)$/.test(a)) gdbCommand(args[++i], r);
      else if (/^--(eval-command|init-eval-command|one-line)=/.test(a)) gdbCommand(val(i), r);
      else if (/^(-x|-ix|--command|--init-command|-s|--source|-S|--source-before-file)$/.test(a) && !(lldb === false && a === '-s')) r.files.push(args[++i]);
      else if (/^--(command|init-command|source)=/.test(a)) r.files.push(val(i));
    }
    for (const f of r.files.splice(0)) { const t = readText(f, cwd, 200_000); if (t) for (const line of t.split(/\r?\n/)) gdbCommand(line, r); }
  } else if (EMACS_NAMES.test(name)) {
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      if (/^(--eval|-eval|-e|--execute)$/.test(a)) elispCommands(args[++i], r);
      else if (/^--(eval|execute)=/.test(a)) elispCommands(val(i), r);
      else if (/^(-l|--load|--script|-scriptload|-x)$/.test(a)) r.files.push(args[++i]);
      else if (/^--(load|script)=/.test(a)) r.files.push(val(i));
    }
    for (const f of r.files.splice(0)) { const t = readText(f, cwd, 500_000); if (t) elispCommands(t, r); }
  } else if (/^(less|more)$/.test(name)) {
    for (const a of args) if (/^\+.*!/.test(a)) r.commands.push(a.slice(a.indexOf('!') + 1));
  }
  r.commands = r.commands.filter((c) => c != null && String(c).trim());
  return r;
}

// ------------------------------------------------------------------ PowerShell COM and Add-Type
// (New-Object -ComObject WScript.Shell).Run("cmd"), Shell.Application.ShellExecute("prog","args"),
// MMC20.Application ExecuteShellCommand, Add-Type -TypeDefinition '<C# that starts a process>'.
export function psComAndTypes(src) {
  const commands = [];
  const code = [];
  let dynamic = false;
  const lit = (a, b) => (a != null ? a.replace(/''/g, "'") : (b ?? '').replace(/\x60(.)/g, '$1'));
  if (/-com(?:object)?\b|\[activator\]::createinstance|gettypefromprogid|\[type\]::gettypefromclsid/i.test(src)) {
    for (const m of src.matchAll(new RegExp(String.raw`\.(?:run|exec)\s*\(\s*` + PSLIT, 'gi'))) commands.push(lit(m[1], m[2]));
    for (const m of src.matchAll(new RegExp(String.raw`\.(?:shellexecute|executeshellcommand)\s*\(\s*` + PSLIT + String.raw`(?:\s*,\s*(?:\$null\s*,\s*)?` + PSLIT + ')?', 'gi'))) commands.push(`${lit(m[1], m[2])} ${m[3] != null || m[4] != null ? lit(m[3], m[4]) : ''}`.trim());
    if (/\.(?:run|exec|shellexecute|executeshellcommand|create)\s*\(\s*[^'"\s)]/i.test(src)) dynamic = true;
  }
  if (/\badd-type\b/i.test(src)) {
    const here = [...src.matchAll(/@'\r?\n([\s\S]*?)\r?\n'@|@"\r?\n([\s\S]*?)\r?\n"@/g)].map((m) => m[1] ?? m[2]);
    const quoted = [...src.matchAll(new RegExp(String.raw`-(?:typedefinition|memberdefinition)\s+` + PSLIT, 'gi'))].map((m) => lit(m[1], m[2]));
    for (const c of [...here, ...quoted]) code.push({ lang: 'csharp', code: c });
    if (/-(?:typedefinition|memberdefinition)\s+\$/i.test(src)) dynamic = true;
  }
  return { commands, code, dynamic };
}

// ------------------------------------------------------------------ task runners
// just <recipe> (justfile) and task <name> (Taskfile.yml): the recipe lines that will run.
export function taskRunnerCommands(name, args, cwd) {
  const targets = args.filter((a) => !a.startsWith('-') && !a.includes('='));
  if (name === 'just') {
    const fi = args.findIndex((a) => a === '-f' || a === '--justfile');
    const file = fi >= 0 ? args[fi + 1] : ['justfile', 'Justfile', '.justfile'].find((f) => readText(f, cwd, 500_000) != null);
    const text = file && readText(file, cwd, 500_000);
    if (!text) return [];
    const recipes = new Map();
    let cur = null;
    let first = null;
    for (const line of text.split(/\r?\n/)) {
      const m = /^@?([A-Za-z_][\w-]*)(?:\s[^:=]*)?:(?!=)/.exec(line);
      if (m && !/^\s/.test(line)) { cur = m[1]; first ??= cur; recipes.set(cur, []); continue; }
      if (/^\S/.test(line)) { cur = null; continue; }
      if (cur && line.trim()) recipes.get(cur).push(line.trim().replace(/^[@-]+/, ''));
    }
    return (targets.length ? targets : [first]).flatMap((t) => (recipes.get(t) ?? []).map((cmd) => ({ cmd, why: `just ${t}` })));
  }
  if (name === 'task' || name === 'go-task') {
    const ti = args.findIndex((a) => a === '-t' || a === '--taskfile');
    const file = ti >= 0 ? args[ti + 1] : ['Taskfile.yml', 'Taskfile.yaml', 'taskfile.yml', 'taskfile.yaml', 'Taskfile.dist.yml'].find((f) => readText(f, cwd, 500_000) != null);
    const text = file && readText(file, cwd, 500_000);
    if (!text) return [];
    const tasks = new Map();
    let inTasks = false;
    let indent = -1;
    let cur = null;
    for (const line of text.split(/\r?\n/)) {
      if (/^tasks:\s*$/.test(line)) { inTasks = true; continue; }
      if (inTasks && /^\S/.test(line)) inTasks = false;
      if (!inTasks || !line.trim() || /^\s*#/.test(line)) continue;
      const ind = line.search(/\S/);
      const key = /^\s*([\w:.-]+):\s*$/.exec(line);
      if (key && (indent < 0 || ind === indent)) { indent = ind; cur = key[1]; tasks.set(cur, []); continue; }
      if (!cur) continue;
      const c = /^\s*-\s+(?:cmd:\s*)?(.+)$/.exec(line) ?? /^\s*cmd:\s*(.+)$/.exec(line);
      if (c && !/^\s*-\s+task:/.test(line)) tasks.get(cur).push(c[1].replace(/^(["'])(.*)\1$/, '$2'));
    }
    return (targets.length ? targets : ['default']).flatMap((t) => (tasks.get(t) ?? []).map((cmd) => ({ cmd, why: `task ${t}` })));
  }
  return [];
}
