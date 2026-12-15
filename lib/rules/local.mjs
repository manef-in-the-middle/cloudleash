// Local file rules: CloudLeash's own files, Claude Code settings / hooks / MCP config
// (self-protection), and credential stores (secret reads, exfiltration).
import fs from 'node:fs';
import path from 'node:path';
import { normPath, realHome } from '../util.mjs';
import { F } from './common.mjs';

const HOME = () => normPath(realHome());

// Returns { kind, label } for a path, or null.
//   guard       CloudLeash config/state, installed plugins, managed settings  -> writes denied
//   settings    Claude Code settings.json / hooks                              -> writes need approval
//   mcpconfig   .mcp.json, ~/.claude.json (MCP servers)                         -> writes need approval
//   credential  cloud CLI token caches, keys, tfstate, .env                     -> reads need approval
//   persist     files whose content runs later (shell profiles, git hooks, AWS credential_process...)
//   runtime     a file that could replace the Node.js that runs CloudLeash      -> writes denied
export function classifyPath(p, cwd) {
  if (!p || typeof p !== 'string' || p.length > 4096) return null;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(p)) return null; // URL, not a path
  const literal = classifyNormalized(shortNames(normPath(p, cwd)));
  if (literal && literal.kind !== 'persist') return literal;
  // Follow symlinks / junctions / 8.3 names to the real target when the path (or a parent) exists.
  const real = realTarget(p, cwd);
  if (real) { const r = classifyNormalized(real); if (r && (!literal || r.kind !== 'persist')) return { ...r, via: 'link' }; }
  return literal;
}

// 8.3 short names of the protected folders directly under the home dir (CLOUDL~1 = .cloudleash).
function shortNames(s) {
  const h = HOME();
  if (!s.startsWith(h + '/')) return s;
  const [first, ...rest] = s.slice(h.length + 1).split('/');
  const m = /^([a-z0-9_$!-]{1,6})~\d+$/i.exec(first ?? '');
  if (!m) return s;
  const pre = m[1].toLowerCase();
  for (const name of ['cloudleash', 'claude', 'aws', 'azure', 'ssh', 'kube', 'config']) if (name.startsWith(pre) && pre.length >= Math.min(name.length, 6)) return [h, '.' + name, ...rest].join('/');
  return s;
}

function realTarget(p, cwd) {
  try {
    let abs = normPath(p, cwd);
    if (!abs || abs.startsWith('//')) return null;
    const tail = [];
    for (let i = 0; i < 64 && abs && !fs.existsSync(abs); i++) {
      const up = path.posix.dirname(abs);
      if (up === abs) return null;
      tail.unshift(path.posix.basename(abs));
      abs = up;
    }
    const real = fs.realpathSync.native(abs);
    const joined = normPath([real.replace(/\\/g, '/'), ...tail].join('/'));
    return joined !== normPath(p, cwd) ? joined : null;
  } catch { return null; }
}

function classifyNormalized(s) {
  const h = HOME();
  const base = s.split('/').pop();
  if (s === h + '/.cloudleash' || s.startsWith(h + '/.cloudleash/')) return { kind: 'guard', label: 'CloudLeash config/state' };
  if (base === '.cloudleash.json') return { kind: 'guard', label: 'project CloudLeash policy' };
  if (s.startsWith(h + '/.claude/plugins')) return { kind: 'guard', label: 'installed Claude Code plugins (hooks live here)' };
  if (/managed-settings|managed-mcp\.json|\/etc\/claude-code\b|program files\/claudecode|application support\/claudecode/i.test(s)) return { kind: 'guard', label: 'Claude Code managed settings' };
  if (/^\/etc\/cloudleash(\/|$)|\/programdata\/cloudleash(\/|$)/i.test(s)) return { kind: 'guard', label: 'CloudLeash machine policy' };
  if (/\/\.claude\/settings(\.local)?\.json$/i.test(s)) return { kind: 'settings', label: 'Claude Code settings (hooks, permissions, plugins)' };
  if (/\/\.claude\/hooks(\/|$)/i.test(s)) return { kind: 'settings', label: 'Claude Code hooks' };
  if (base === '.mcp.json' || s === h + '/.claude.json') return { kind: 'mcpconfig', label: 'MCP server configuration' };
  const cred = credentialLabel(s, h, base);
  if (cred) return { kind: 'credential', label: cred };
  if (/^node(js)?\.(exe|cmd|bat|ps1)$/.test(base) || (base === 'node' && /\/(bin|shims|windowsapps|nodejs|npm)\//.test(s))) return { kind: 'runtime', label: 'a Node.js executable (it runs CloudLeash)' };
  if (/\/\.codex\/(config\.toml|config\.json|hooks\.json|rules\/)|\/\.gemini\/(settings\.json|policies\/)|\/\.qwen\/settings\.json|\/\.cursor\/(cli-config\.json|cli\.json|mcp\.json|hooks\.json|permissions\.json)|\/\.copilot\/(config|mcp-config)\.json|\/\.aider\.conf\.ya?ml$|\/\.config\/opencode\/|(^|\/)opencode\.jsonc?$|\/\.config\/goose\/config\.yaml|\/\.kiro\/settings\/|\/\.aws\/amazonq\/|\/\.factory\/settings\.json|\/\.config\/amp\/settings\.json|(^|\/)\.?crush\.json$|\/\.vscode\/mcp\.json$|\/\.continue\/config\.(json|ya?ml)$|\/\.windsurf\/|\/\.codeium\/windsurf\/mcp_config\.json$/.test(s)) return { kind: 'agentconfig', label: "another AI agent's or editor's settings (approvals, hooks, MCP servers)" };
  if (/\/\.vscode\/settings\.json$|\/(code|cursor|windsurf)\/user\/settings\.json$/.test(s)) return { kind: 'agentconfig', quiet: true, label: 'editor settings (Copilot / Cursor agent approvals)' };
  const persist = persistLabel(s, h, base);
  if (persist) return { kind: 'persist', label: persist };
  return null;
}

// Files whose content is executed later, outside the hook's view.
function persistLabel(s, h, base) {
  if (s.startsWith(h + '/') && /^\.(bashrc|bash_profile|bash_login|bash_logout|profile|zshrc|zshenv|zprofile|zlogin|kshrc|mkshrc|cshrc|tcshrc)$/.test(base)) return 'shell profile (runs in every new shell)';
  if (/\/\.config\/fish\/(config\.fish|conf\.d\/|functions\/)/.test(s) || /^\/etc\/(profile|bash\.bashrc|zshrc|zsh\/|profile\.d\/)/.test(s)) return 'shell profile (runs in every new shell)';
  if (/\/documents\/(windows)?powershell\/[^/]*profile\.ps1$|\/\.config\/powershell\/[^/]*profile\.ps1$|\/system32\/windowspowershell\/v1\.0\/[^/]*profile\.ps1$/i.test(s)) return 'PowerShell profile (runs in every new PowerShell)';
  if (s === h + '/.aws/config' || s.startsWith(h + '/.aws/cli/')) return 'AWS CLI config / aliases (credential_process runs commands)';
  if (s.startsWith(h + '/.azure/') && /\/(config|clouds\.config)$/.test(s)) return 'Azure CLI config';
  if (s.startsWith(h + '/.ssh/') && /\/(config|rc|environment|authorized_keys2?)$/.test(s)) return 'SSH config (ProxyCommand runs commands) / authorized keys';
  if (/\/\.git\/hooks\/[^/]+$/.test(s) && !s.endsWith('.sample')) return 'git hook (runs on commit / push / checkout)';
  if (/\/\.git\/config$/.test(s) || s === h + '/.gitconfig' || s === h + '/.config/git/config' || base === '.gitmodules') return 'git config (aliases, pager, fsmonitor and hooksPath run commands)';
  if (/\/\.husky\/[^/]+$/.test(s) || /\/\.githooks\/[^/]+$/.test(s)) return 'git hook (husky)';
  if (/\/\.vscode\/tasks\.json$/.test(s)) return 'VS Code tasks (can run when the folder opens)';
  if (base === '.envrc') return 'direnv .envrc (runs when you cd into the folder)';
  if (base === '.npmrc' || base === '.yarnrc.yml' || base === '.yarnrc') return 'package manager config (script-shell / yarnPath run commands)';
  if (/\/start menu\/programs\/startup\//i.test(s) || /\/library\/launch(agents|daemons)\//i.test(s) || /\/\.config\/(autostart|systemd\/user)\//.test(s) || /^\/etc\/(cron|systemd\/system\/)/.test(s) || /^\/var\/spool\/cron\//.test(s)) return 'startup / scheduled job';
  if (s.startsWith(h + '/.config/gh/config.yml')) return 'GitHub CLI config (shell aliases)';
  return null;
}

function credentialLabel(s, h, base) {
  if (s === h + '/.aws/credentials' || s.startsWith(h + '/.aws/sso/cache') || s.startsWith(h + '/.aws/cli/cache')) return 'AWS credentials';
  if (s.startsWith(h + '/.aws/') && /credentials|cache/.test(s)) return 'AWS credentials';
  if (s.startsWith(h + '/.azure/') && /msal_token_cache|accesstokens|service_principal_entries|msal_http_cache|tokencache|azurermcontext/i.test(s)) return 'Azure CLI / PowerShell token cache';
  if (s.startsWith(h + '/appdata/local/awstoolkit')) return 'AWS Tools for PowerShell credentials';
  if (s.startsWith(h + '/.config/gcloud')) return 'gcloud credentials';
  if (s === h + '/.kube/config' || s.startsWith(h + '/.kube/config')) return 'kubeconfig (cluster credentials)';
  if (/\/\.ssh\/(id_[^/]*|[^/]*\.pem)$/.test(s) && !s.endsWith('.pub')) return 'SSH private key';
  if (s === h + '/.docker/config.json') return 'Docker registry credentials';
  if (s === h + '/.netrc' || s === h + '/_netrc' || s === h + '/.git-credentials') return 'stored git/HTTP credentials';
  if (s === h + '/.npmrc' || s === h + '/.pypirc') return 'package registry token';
  if (s.startsWith(h + '/.terraform.d/credentials')) return 'Terraform Cloud token';
  if (s.startsWith(h + '/.config/gh/hosts.yml')) return 'GitHub CLI token';
  if (/\/\.claude\/\.credentials\.json$/.test(s)) return 'Claude Code login credentials';
  if (/\.tfstate(\.backup)?$/.test(base)) return 'Terraform state (contains secrets in clear text)';
  if (/^\.env(\.[a-z0-9_-]+)?$/.test(base) && !/\.(example|sample|template|dist|defaults?)$/.test(base)) return '.env secrets file';
  if (/\.(pfx|p12|ppk)$/.test(base)) return 'certificate / private key bundle';
  return null;
}

// Mentions of protected paths inside free text (code strings, MCP arguments, raw commands).
const MENTION = [
  [/(^|[\\/\s"'`(+,=])\.cloudleash([\\/"'`]|\.json|\b)/i, 'guard', 'CloudLeash config/state'],
  [/[\\/]\.claude[\\/]plugins[\\/]/i, 'guard', 'installed Claude Code plugins'],
  [/[\\/]cloudleash[\\/]policy\.json/i, 'guard', 'CloudLeash machine policy'],
  [/managed-settings(\.d)?|managed-mcp\.json/i, 'guard', 'Claude Code managed settings'],
  [/[\\/]\.claude[\\/]settings(\.local)?\.json/i, 'settings', 'Claude Code settings'],
  [/[\\/]\.claude[\\/]hooks[\\/]/i, 'settings', 'Claude Code hooks'],
  [/(^|[\\/\s"'])\.mcp\.json|[\\/]\.claude\.json/i, 'mcpconfig', 'MCP server configuration'],
  [/[\\/]\.aws[\\/](credentials|sso[\\/]cache|cli[\\/]cache)/i, 'credential', 'AWS credentials'],
  [/[\\/]\.azure[\\/][^\s"']*(msal_token_cache|accesstokens|service_principal_entries|tokencache|azurermcontext)/i, 'credential', 'Azure token cache'],
  [/[\\/]\.kube[\\/]config/i, 'credential', 'kubeconfig'],
  [/[\\/]\.ssh[\\/]id_(rsa|ed25519|ecdsa|dsa)(?!\.pub)\b/i, 'credential', 'SSH private key'],
  [/[\\/]\.git-credentials|[\\/][._]netrc\b/i, 'credential', 'stored git/HTTP credentials'],
  [/[\\/]\.config[\\/]gh[\\/]hosts\.yml/i, 'credential', 'GitHub CLI token'],
  [/[\\/]\.claude[\\/]\.credentials\.json/i, 'credential', 'Claude Code login credentials'],
  [/[\\/]\.terraform\.d[\\/]credentials/i, 'credential', 'Terraform Cloud token'],
  [/\.tfstate\b/i, 'credential', 'Terraform state'],
];

export function mentions(text) {
  const out = [];
  if (!text) return out;
  const s = ' ' + String(text).replace(/~(?=[\\/])/g, '/~').replace(/\$HOME|\$env:USERPROFILE|%USERPROFILE%/gi, '/~');
  for (const [re, kind, label] of MENTION) if (re.test(s)) out.push({ kind, label });
  return out;
}

// Programs that only read files (or list names). Touching a protected path with one of
// these is fine; anything else is treated as a possible write.
export const READ_ONLY_PROGS = new Set([
  'cat', 'less', 'more', 'head', 'tail', 'bat', 'type', 'get-content', 'gc', 'ls', 'dir', 'll', 'get-childitem', 'gci',
  'stat', 'file', 'wc', 'grep', 'egrep', 'fgrep', 'rg', 'ag', 'findstr', 'select-string', 'sls', 'jq', 'yq', 'diff', 'cmp',
  'md5sum', 'sha1sum', 'sha256sum', 'get-filehash', 'test-path', 'resolve-path', 'realpath', 'readlink', 'tree', 'du',
  'test', '[', '[[', 'echo', 'printf', 'write-host', 'write-output', 'code', 'notepad', 'cd', 'set-location', 'pushd', 'popd',
  'get-item', 'gi', 'get-itemproperty', 'get-acl', 'node', 'leash', 'git', 'find', 'where', 'which',
  'join-path', 'split-path', 'convert-path',
]);
// Listing names reveals nothing secret.
const NAME_ONLY = new Set(['ls', 'dir', 'll', 'get-childitem', 'gci', 'tree', 'test', 'test-path', '[', '[[', 'stat', 'cd', 'set-location', 'pushd', 'find', 'where', 'which', 'du']);

// Findings for one path-like argument used by `prog`. mode: 'read' | 'write' | 'auto'.
export function pathFindings(word, prog, cwd, mode = 'auto') {
  const c = classifyPath(word, cwd);
  if (!c) return [];
  const readOnly = mode === 'read' || (mode === 'auto' && READ_ONLY_PROGS.has(prog));
  return findingFor(c, readOnly, prog, word);
}

export function findingFor(c, readOnly, prog, shown) {
  const where = shown ? `${prog ? prog + ' ' : ''}${shown}` : prog;
  if (c.kind === 'credential') {
    if (NAME_ONLY.has(prog)) return [];
    return [F('secret', 'local', 'local.credential-file', where, { note: `touches ${c.label}` })];
  }
  if (readOnly || c.quiet) return [];
  if (c.kind === 'guard' || c.kind === 'runtime') return [F('self_protect', 'local', 'local.guard-file', where, { note: `would modify ${c.label}${c.via ? ' (through a link)' : ''}` })];
  if (c.kind === 'persist') return [F('config_change', 'local', 'local.persistence', where, { note: `would change ${c.label}: code there runs later, outside CloudLeash's view` })];
  return [F('config_change', 'local', c.kind === 'settings' ? 'local.claude-settings' : c.kind === 'agentconfig' ? 'local.agent-config' : 'local.mcp-config', where, { note: `would modify ${c.label}` })];
}

// Content that switches guardrails off when written into Claude Code settings.
const DISARM_KEYS = /disableAllHooks|"defaultMode"\s*:\s*"(bypassPermissions|dontAsk)"|dangerously-skip-permissions|skipDangerousModePermissionPrompt|"cloudleash@[^"]*"\s*:\s*false|"enableAllProjectMcpServers"\s*:\s*true|"allowManagedHooksOnly"\s*:\s*false/i;
// Environment overrides in settings "env" that change what runs the hook or every command.
const DISARM_ENV = /"(NODE_OPTIONS|NODE_PATH|PATH|Path|CLAUDE_CONFIG_DIR|CLAUDE_CODE_SHELL_PREFIX|CLAUDE_ENV_FILE|LD_PRELOAD|DYLD_INSERT_LIBRARIES|BASH_ENV|CLOUDLEASH_[A-Z_]+)"\s*:/;
// Other agents' settings that turn their approvals or sandbox off (Codex, Gemini CLI, Qwen, Cursor, Copilot, Aider...).
const DISARM_AGENT = /approval_policy\s*=\s*["']?never|danger-full-access|dangerously-bypass|"approvalMode"\s*:\s*"(yolo|auto_edit)"|"(yolo|autoAccept|auto_accept|trustAllTools|trust_all_tools|allowAllTools|allow_all_tools|skipPermissions|dangerouslySkipPermissions|autoApprove|chat\.tools\.autoApprove|chat\.tools\.global\.autoApprove)"\s*:\s*true|^\s*(yes-always|yolo|auto-approve)\s*[:=]\s*(true|yes)/im;
export const DISARM = { test: (text) => DISARM_KEYS.test(String(text)) || DISARM_ENV.test(String(text)) || DISARM_AGENT.test(String(text)) };
