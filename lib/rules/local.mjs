// Local file rules: CloudLeash's own files, Claude Code settings / hooks / MCP config
// (self-protection), and credential stores (secret reads, exfiltration).
import { normPath, realHome } from '../util.mjs';
import { F } from './common.mjs';

const HOME = () => normPath(realHome());

// Returns { kind, label } for a path, or null.
//   guard       CloudLeash config/state, installed plugins, managed settings  -> writes denied
//   settings    Claude Code settings.json / hooks                              -> writes need approval
//   mcpconfig   .mcp.json, ~/.claude.json (MCP servers)                         -> writes need approval
//   credential  cloud CLI token caches, keys, tfstate, .env                     -> reads need approval
export function classifyPath(p, cwd) {
  if (!p || typeof p !== 'string' || p.length > 4096) return null;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(p)) return null; // URL, not a path
  const s = normPath(p, cwd);
  const h = HOME();
  const base = s.split('/').pop();
  if (s === h + '/.cloudleash' || s.startsWith(h + '/.cloudleash/')) return { kind: 'guard', label: 'CloudLeash config/state' };
  if (base === '.cloudleash.json') return { kind: 'guard', label: 'project CloudLeash policy' };
  if (s.startsWith(h + '/.claude/plugins')) return { kind: 'guard', label: 'installed Claude Code plugins (hooks live here)' };
  if (/managed-settings|managed-mcp\.json|\/etc\/claude-code\b|program files\/claudecode|application support\/claudecode/i.test(s)) return { kind: 'guard', label: 'Claude Code managed settings' };
  if (/\/\.claude\/settings(\.local)?\.json$/i.test(s)) return { kind: 'settings', label: 'Claude Code settings (hooks, permissions, plugins)' };
  if (/\/\.claude\/hooks(\/|$)/i.test(s)) return { kind: 'settings', label: 'Claude Code hooks' };
  if (base === '.mcp.json' || s === h + '/.claude.json') return { kind: 'mcpconfig', label: 'MCP server configuration' };
  const cred = credentialLabel(s, h, base);
  if (cred) return { kind: 'credential', label: cred };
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
  [/[\\/]\.cloudleash([\\/]|\.json|\b)/i, 'guard', 'CloudLeash config/state'],
  [/[\\/]\.claude[\\/]plugins[\\/]/i, 'guard', 'installed Claude Code plugins'],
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
  if (readOnly) return [];
  if (c.kind === 'guard') return [F('self_protect', 'local', 'local.guard-file', where, { note: `would modify ${c.label}` })];
  return [F('config_change', 'local', c.kind === 'settings' ? 'local.claude-settings' : 'local.mcp-config', where, { note: `would modify ${c.label}` })];
}

// Content that switches guardrails off when written into Claude Code settings.
export const DISARM = /disableAllHooks|"defaultMode"\s*:\s*"bypassPermissions"|dangerously-skip-permissions|skipDangerousModePermissionPrompt|"cloudleash@[^"]*"\s*:\s*false|"enableAllProjectMcpServers"\s*:\s*true/i;
