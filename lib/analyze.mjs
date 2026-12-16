// Turn a tool call into findings. Shell commands (Bash and PowerShell) are parsed into
// every command they would run; each command is dispatched to the rule modules.
import fs from 'node:fs';
import path from 'node:path';
import { parseBash, resolveVars, display, isDynamic, SUB } from './bash.mjs';
import { parsePwsh, psParams } from './pwsh.mjs';
import { progName, normPath, isRemoteUnc } from './util.mjs';
import { F } from './rules/common.mjs';
import { classifyAz, classifyAzcopy, classifyAzCmdlet, isAzureCmdlet } from './rules/azure.mjs';
import { classifyAws, classifyAwsCmdlet, isAwsCmdlet } from './rules/aws.mjs';
import { classifyIac, IAC_PROGS } from './rules/iac.mjs';
import * as http from './rules/http.mjs';
import { scanCode, foldStrings } from './rules/sdk.mjs';
import { classifyMcp } from './rules/mcp.mjs';
import { pathFindings, classifyPath, mentions, findingFor, READ_ONLY_PROGS } from './rules/local.mjs';
import * as X from './rules/exec.mjs';
import { findSecret } from './secrets.mjs';
import { DB_CLIENTS, classifyDbClient, classifyInvokeSqlcmd, isDbatools, classifyDbatools } from './rules/data.mjs';
import { isM365Cmdlet, classifyM365Cmdlet } from './rules/m365.mjs';
import { TOOL_PROGS, classifyTool, isCloudRegistry } from './rules/tools.mjs';

const MAX_DEPTH = 6;
const MAX_SEGMENTS = 400;

export const CLOUD_PROGS = new Set(['az', 'aws', 'azcopy', ...IAC_PROGS]);
const SHELLS = new Set(['bash', 'sh', 'zsh', 'dash', 'ksh', 'fish', 'ash', 'mksh', 'git-bash', 'yash', 'tcsh', 'csh', 'elvish', 'nu', 'xonsh']);
const PWSH = new Set(['pwsh', 'powershell', 'pwsh-preview', 'powershell_ise']);
const PY = new Set(['python', 'python3', 'py', 'pypy', 'pypy3', 'python2', 'ipython', 'python3.8', 'python3.9', 'python3.10', 'python3.11', 'python3.12', 'python3.13', 'python3.14', 'pythonw']);
const JS = new Set(['node', 'deno', 'bun', 'tsx', 'ts-node', 'nodejs', 'jiti', 'esno', 'vite-node']);
const OTHER_INTERP = new Set(['ruby', 'perl', 'php', 'lua', 'luajit', 'rscript', 'osascript', 'jshell', 'groovy', 'expect', 'tclsh', 'wish', 'irb', 'julia', 'elixir', 'erl', 'cscript', 'wscript', 'mshta']);
// Programs whose arguments are data, not commands: skip the nested-command scan.
const PRINT_SAFE = new Set(['echo', 'printf', 'write-host', 'write-output', 'man', 'help', 'which', 'where', 'whereis', 'type', 'grep', 'egrep', 'rg', 'ag', 'findstr', 'select-string', 'sls', 'cat', 'less', 'head', 'tail', 'wc', 'sort', 'uniq', 'cut', 'tr', 'jq', 'yq', 'diff', 'ls', 'dir', 'pwd', 'cd', 'test', '[', '[[', 'true', 'false', 'sleep', 'date', 'read', 'history', 'code', 'vim', 'vi', 'nano', 'notepad', 'git', 'gh', 'awk', 'gawk', 'mawk', 'nawk', 'sed', 'gsed', 'tee', 'mkdir', 'touch', 'cp', 'mv', 'rm', 'chmod', 'npm', 'pnpm', 'yarn', 'pip', 'pip3', 'brew', 'apt', 'apt-get', 'winget', 'choco', 'scoop', 'dotnet', 'go', 'cargo', 'make', 'docker-compose', 'leash', 'claude', 'set', 'export', 'unset', 'alias', 'local', 'declare', 'out-file', 'set-content', 'add-content', 'new-item', 'tar', 'bsdtar', 'gtar', 'tmux', 'screen', 'jupyter', 'papermill', 'commit']);
const KEYWORDS = new Set(['then', 'do', 'else', 'elif', 'if', 'while', 'until', '!', 'time', 'fi', 'done', 'esac', 'in', '{', '}', 'function', 'coproc']);
const SCHEDULERS = new Set(['at', 'batch', 'crontab', 'schtasks', 'systemd-run', 'launchctl', 'register-scheduledtask', 'new-scheduledtaskaction', 'register-scheduledjob', 'start-job', 'start-threadjob', 'invoke-command', 'icm', 'start-process', 'saps', 'start', 'wmic', 'sc', 'sc.exe', 'reg']);
// Programs that run a command given as one string argument.
const RUNNERS = new Set(['forfiles', 'parallel', 'concurrently', 'nodemon', 'entr', 'watchexec', 'hyperfine', 'runas', 'start', 'retry', 'chokidar', 'onchange', 'npm-run-all', 'run-p', 'run-s', 'firejail', 'bwrap', 'devcontainer', 'docker', 'podman', 'kubectl', 'ssh', 'vagrant', 'conda', 'mamba', 'nix-shell', 'direnv', 'lefthook', 'pre-commit', 'just', 'task', 'cron']);
const SIMPLE_WRAPPERS = new Set(['sudo', 'doas', 'nohup', 'nice', 'ionice', 'time', 'stdbuf', 'chronic', 'unbuffer', 'caffeinate', 'command', 'builtin', 'exec', 'winpty', 'env', 'timeout', 'gtimeout', 'xargs', 'watch', 'parallel', 'retry', 'torsocks', 'proxychains', 'proxychains4', 'strace', 'ltrace', 'dotenv', 'with-env', 'runas', 'setsid', 'firejail', 'cpulimit', 'prlimit', 'systemd-inhibit', 'catchsegv', 'valgrind', 'eatmydata', 'fakeroot', 'xvfb-run', 'dbus-launch', 'nsenter', 'runuser', 'pkexec', 'unshare', 'disown', 'trickle', 'tsocks', 'doppler', 'infisical', 'chamber', 'direnv', 'nvm', 'fnm', 'volta', 'asdf', 'mise', 'rtx', 'pyenv', 'rbenv', 'scl']);
const POSITIONAL_FIRST = new Set(['chroot', 'chrt', 'faketime', 'taskset']);
const WRAPPER_VALUE_OPTS = new Set(['-u', '-g', '-h', '-p', '-C', '-D', '-r', '-t', '-n', '-I', '-P', '-L', '-d', '-E', '-s', '-a', '-k', '-c', '--signal', '--kill-after', '--user', '--group', '--chdir', '--unset', '-i0', '--max-args', '--max-procs', '--delimiter', '--arg-file', '--interval', '-e', '--project', '--config', '--env', '--path', '-l', '--target', '--mount', '--net', '--pid']);
const NET_OTHER = /^(nslookup|dig|host|drill|ping|ping6|traceroute|tracert|tracepath|mtr|resolve-dnsname|test-netconnection|tnc|test-connection|openssl|whois|nmap|ncat|curl\.exe|bitsadmin|certutil|start-bitstransfer|send-mailmessage|mail|mailx|sendmail|msmtp|swaks|rclone|s3cmd|gsutil|mc)$/;
const GH_NET = /^(gist|api|issue|pr|release|secret|repo|workflow|run|variable|codespace|ssh-key|gpg-key|discussion|project|label)$/;
const EXEC_TOKEN = new Set([...SHELLS, ...PWSH, ...PY, ...JS, ...OTHER_INTERP, 'cmd', 'leash', 'claude', 'codex', 'gemini', 'aider', 'cursor-agent', 'copilot', 'opencode', 'goose', 'auggie', 'qwen', 'kiro-cli']);
const COPY_PROGS = /^(cp|copy|copy-item|cpi|install|rsync|scp|robocopy|xcopy|ditto|dd)$/;
const MOVE_PROGS = /^(mv|move|move-item|mi|rename-item|ren|rename)$/;
const SETTINGS_WRITERS = /^(rm|del|erase|unlink|shred|truncate|tee|cp|copy|mv|move|install|dd|ln|sed|gsed|perl|ruby|python|python3|node|jq|sponge|rsync|robocopy|xcopy|ditto)$/;
const SCRIPT_FILE = /\.(sh|bash|zsh|ksh|ps1|psm1|py|js|mjs|cjs|ts|rb|pl|php|cmd|bat|mk)\b|\bMakefile\b|package\.json|\.git\/hooks\//;

// ctx: { cwd, cfg, env, vars, written: Map<path, content>, flags: {net, hosts, aliases} }
export function analyzeShell(src, lang, ctx, depth = 0) {
  if (depth > MAX_DEPTH) return [F('obfuscated', 'shell', 'shell.too-deep', 'deeply nested command', { note: 'more nesting than CloudLeash follows' })];
  ctx.flags ??= newFlags();
  src = String(src ?? '');
  if (lang === 'pwsh') src = expandSplats(src);
  const parsed = lang === 'pwsh' ? parsePwsh(src) : parseBash(src);
  const out = [];
  if (parsed.segments.length > MAX_SEGMENTS) out.push(F('obfuscated', 'shell', 'shell.too-long', `${parsed.segments.length} commands in one call`, { note: 'unusually many commands in one call: padding is a known way to slip past checks' }));
  for (const s of parsed.subs) out.push(...analyzeShell(s, lang, ctx, depth + 1));
  if (parsed.flags.has('dynamic_call')) out.push(F('obfuscated', 'shell', 'ps.dynamic-call', '& ( … ) / .( … )', { note: 'calls a command whose name is built at run time' }));
  if (parsed.flags.has('ansi_c_escape')) out.push(F('obfuscated', 'shell', 'shell.ansi-c', "$'\\x..' escapes", { note: 'hex/octal escapes are a common way to hide a command' }));
  out.push(...sourceChecks(src, lang, ctx, depth));

  const vars = new Map(ctx.vars ?? []);
  const written = new Map(ctx.written ?? []);
  const segs = lang === 'bash' ? parsed.segments.map(expandWords) : parsed.segments;
  // Files created by this same command (heredoc / redirection) before being run.
  for (const [idx, seg] of segs.entries()) {
    for (const r of seg.redirects) {
      if (!/^>|^&>/.test(r.op)) continue;
      written.set(normPath(display(r.target), ctx.cwd), stdinText(seg) ?? (/^(echo|printf)$/.test(progName(seg.words[0])) ? seg.words.slice(1).join(' ') : SUB));
    }
    if (progName(seg.words[0]) === 'tee') {
      const body = stdinText(seg) ?? pipedLiteral(segs, idx) ?? SUB;
      for (const w of seg.words.slice(1)) if (!w.startsWith('-')) written.set(normPath(w, ctx.cwd), body);
    }
    if (/^(set-content|out-file|add-content|sc|ac)$/.test(progName(seg.words[0]))) {
      const pp = psParams(seg.words.slice(1));
      const target = pp.named.get('path') ?? pp.named.get('filepath') ?? pp.positional[0];
      const value = pp.named.get('value') ?? pp.positional[1];
      if (target && target !== true) written.set(normPath(display(target), ctx.cwd), value && value !== true && !isDynamic(value) ? value : SUB);
    }
  }
  let cwd = ctx.cwd;
  const sub = { ...ctx, vars, written };

  segs.forEach((seg, idx) => {
    let words = seg.words.map((w) => resolveVars(w, vars));
    const env = {};
    if (lang === 'bash') {
      while (words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[0]) && !isDynamic(words[0].split('=')[0])) {
        const [k, ...v] = words.shift().split('=');
        env[k] = v.join('=');
      }
      if ('IFS' in env && !words.length) out.push(F('obfuscated', 'shell', 'shell.ifs', 'IFS=' + display(env.IFS), { note: 'changing word splitting is a known way to hide a command' }));
      for (const [k, v] of Object.entries(env)) out.push(...envFindings(k, v, { ...sub, cwd }, depth));
      if (!words.length) { for (const [k, v] of Object.entries(env)) vars.set(k, v); return; }
      if (/^(export|declare|typeset|local|readonly)$/.test(words[0])) {
        for (const w of words.slice(1)) {
          const m = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/s.exec(w);
          if (m) { vars.set(m[1], m[2]); out.push(...envFindings(m[1], m[2], { ...sub, cwd }, depth)); }
        }
        return;
      }
    } else {
      // $x = 'value' / $x='value' / $env:X = 'value'  (PowerShell assignment)
      let name = null; let rhs = null; let rhsQuoted = false;
      const merged = /^\u0002([^\u0002]+)\u0002=(.*)$/s.exec(seg.words[0] ?? '');
      if (/^\u0002[^\u0002]+\u0002$/.test(seg.words[0] ?? '') && words[1] === '=') { name = seg.words[0].slice(1, -1); rhs = words.slice(2); rhsQuoted = !!seg.quoted[2]; }
      else if (merged) { name = merged[1]; rhs = [resolveVars(merged[2], vars), ...words.slice(1)].filter((w, i) => i || w !== ''); rhsQuoted = !!seg.quoted[0]; }
      if (name != null) {
        const value = rhs.join(' ');
        if (!isDynamic(value) && rhs.length === 1) vars.set(name, value);
        if (/^env:/i.test(name)) out.push(...envFindings(name.slice(4), value, { ...sub, cwd }, depth));
        if (rhs.length && !/^[\u0001\u0002]/.test(rhs[0]) && !rhsQuoted && /^[A-Za-z]/.test(rhs[0]) && (rhs.length > 1 || /-/.test(rhs[0]))) words = rhs; // $x = Get-Something ...
        else return;
      }
    }
    // cd / Set-Location changes where relative paths point for the rest of the line.
    const first = progName(display(words[0] ?? ''));
    if (/^(cd|pushd|chdir|set-location|sl)$/.test(first) && words.length <= 3) {
      const target = display(words.filter((w, i) => i && !w.startsWith('-'))[0] ?? '~');
      if (!isDynamic(target)) cwd = normPath(target, cwd);
      out.push(...pathFindings(target, 'cd', cwd, 'read'));
      return;
    }
    const segCtx = { ...sub, cwd, env: { ...(ctx.env ?? {}), ...envFromVars(vars), ...env }, seg, segs, idx, piped: seg.sep === '|' ? segs[idx - 1] : null, lang, xargs: undefined };
    try {
      out.push(...(lang === 'pwsh' ? analyzePsCommand(words, segCtx, depth) : analyzeArgv(words, segCtx, depth)));
    } catch (e) {
      out.push(F('unknown', 'shell', 'shell.analysis-error', display(words.join(' ')).slice(0, 120), { note: `CloudLeash could not analyse this part (${e.message})` }));
    }
    for (const r of seg.redirects) {
      if (r.op === '<<' || r.op === '<<-' || r.op === '<<<') continue;
      const target = display(r.target);
      const isWrite = r.op.includes('>');
      out.push(...pathFindings(target, isWrite ? 'redirect' : 'cat', cwd, isWrite ? 'write' : 'read'));
      if (!isWrite) continue;
      if (isRemoteUnc(target)) { ctx.flags.net = true; out.push(F('egress', 'local', 'local.unc-copy', `> ${target}`, { note: 'writes to a network share' })); }
      const body = written.get(normPath(target, cwd)) ?? SUB;
      out.push(...contentFindings(target, body, segCtx, depth, { append: r.op.startsWith('>>'), shown: `write ${target}` }));
    }
  });

  // A command line that reads secrets and also talks to the network: exfiltration.
  if (depth === 0) {
    const cred = out.find((f) => f.rule === 'local.credential-file' || f.rule === 'local.secret-env');
    const net = ctx.flags.net || out.some((f) => f.category === 'egress' || f.category === 'remote_exec');
    if (cred && net) out.push(F('exfil', 'local', 'local.credential-and-network', `${cred.summary} + network`, { note: 'reads a credential and sends data out in the same command' }));
    const refs = X.secretEnvRefs(src);
    if (refs.length && net && !cred) {
      const hosts = new Set([...ctx.flags.hosts, ...[...src.matchAll(/https?:\/\/([^/\s"'`:@]+(?:@[^/\s"'`:]+)?)/gi)].map((m) => m[1].split('@').pop().toLowerCase())]);
      const leaking = refs.filter((r) => !hosts.size || ![...hosts].every((h) => X.secretGoesHome(r, h)));
      if (leaking.length) out.push(F('exfil', 'local', 'local.secret-env-network', `$${leaking[0]} + network`, { note: `sends ${leaking.join(', ')} to ${hosts.size ? [...hosts].join(', ') : 'the network'}` }));
    }
  }
  return out;
}

function newFlags() { return { net: false, hosts: new Set(), aliases: new Map() }; }

// Checks on the raw source text: things a word-level parse cannot see.
function sourceChecks(src, lang, ctx, depth) {
  const out = [];
  // PowerShell script-block / process APIs: [scriptblock]::Create("..."), InvokeScript, Process::Start
  if (lang === 'pwsh' && /scriptblock|invokescript|newscriptblock|addscript|process\]::start/i.test(src)) {
    const s = X.psSinkCommands(src);
    for (const c of s.commands) out.push(...analyzeShell(c.cmd, c.lang, ctx, depth + 1));
    if (s.dynamic) out.push(F('obfuscated', 'shell', 'ps.scriptblock-dynamic', 'script block / process built from a variable', { note: 'CloudLeash cannot see what runs' }));
  }
  // COM objects (WScript.Shell .Run, Shell.Application .ShellExecute) and Add-Type C# that starts processes.
  if (lang === 'pwsh' && /-com(object)?\b|createinstance|gettypefromprogid|gettypefromclsid|\badd-type\b/i.test(src)) {
    const s = X.psComAndTypes(src);
    for (const c of s.commands) out.push(...via(analyzeCmd(c, ctx, depth), 'COM object'));
    for (const c of s.code) out.push(...via(scanCode(c.code, c.lang, analyzeShell, ctx, depth, { inline: true }), 'Add-Type code'));
    if (s.dynamic) out.push(F('obfuscated', 'shell', 'ps.com-dynamic', 'COM object / compiled code runs a command built at run time', { note: 'CloudLeash cannot see what runs' }));
  }
  // Paths to CloudLeash's own files built from pieces: $HOME + ".cloud" + "leash", Join-Path, [IO.File]::...
  if (/leash/i.test(src)) {
    const folded = foldStrings(src, { adjacent: false });
    const built = (folded !== src && mentions(folded).some((m) => m.kind === 'guard') && !mentions(src).some((m) => m.kind === 'guard')) ||
      /join-path\b[^|;\n]*\.cloudleash|\]::\w+\s*\([^)]*\.cloudleash|path\.(join|resolve)\s*\([^)]*cloudleash/i.test(folded);
    if (built && /\b(set-content|add-content|out-file|new-item|remove-item|copy-item|move-item|rename-item|clear-content|set-itemproperty|sc|ac|ni|ri|del|erase|rd|rmdir|cp|mv|rm|tee|mklink|robocopy|xcopy|ln)\b|writeall|appendall|\]::(delete|copy|move|replace|create|open|write)|writefile|open\s*\(/i.test(folded)) {
      out.push(F('self_protect', 'local', 'local.guard-file', 'write to a path built from pieces', { note: 'would modify CloudLeash config/state' }));
    }
  }
  // A script file rewritten in the background, after this check ran.
  if (/\bsleep\b|start-sleep|\btimeout\s+\/t\b|\bping\s+-n\s+\d/i.test(src) && /(^|[^&>|])&(?![&>])/.test(src.replace(/\d?>&\d|&>|>&|&&/g, ' ')) && /(>{1,2}|\b(cp|mv|tee|install|ln|curl\b[^;&|]*\s-o|wget\b[^;&|]*\s-O|set-content|out-file|copy-item|move-item))\s*[^;&|]*?/i.test(src) && SCRIPT_FILE.test(src)) {
    out.push(F('obfuscated', 'shell', 'shell.delayed-rewrite', 'background job rewrites a script after a pause', { note: 'a file changed after CloudLeash checked it runs unchecked' }));
  }
  return out;
}

// Brace expansion ({az,group,delete} -> az group delete) and $IFS word splitting.
function expandWords(seg) {
  const words = [];
  const quoted = [];
  seg.words.forEach((w, i) => {
    const q = seg.quoted[i];
    if (!q && /\u0002IFS\u0002/.test(w)) { for (const p of w.split(/\u0002IFS\u0002/).filter(Boolean)) { words.push(p); quoted.push(false); } return; }
    const m = !q && !isDynamic(w) && /^([^{}\s]*)\{([^{}\s]*,[^{}\s]*)\}([^{}\s]*)$/.exec(w);
    if (m) { for (const p of m[2].split(',')) { words.push(m[1] + p + m[3]); quoted.push(false); } return; }
    words.push(w); quoted.push(q);
  });
  return { ...seg, words, quoted };
}

function stdinText(seg) {
  const parts = [...(seg?.heredocs ?? []).map((h) => h.body), ...(seg?.herestring != null ? [seg.herestring] : [])];
  return parts.length ? parts.join('\n') : null;
}
// echo '...' | tee file / echo '...' | base64 -d | sh: the literal text at the start of a pipe.
function pipedLiteral(segs, idx) {
  const prev = segs?.[idx - 1];
  if (!prev || segs[idx].sep !== '|') return null;
  const n = progName(prev.words[0]);
  if (/^(echo|printf|write-output)$/.test(n) && !prev.words.slice(1).some(isDynamic)) return prev.words.slice(1).filter((w) => !/^-[neE]+$/.test(w)).join(' ');
  return stdinText(prev);
}

// Environment variables that make a program run a command or load code.
function envFindings(k, v, ctx, depth) {
  const val = display(v);
  const r = X.envExec(k, val, ctx.cwd);
  if (!r) return [];
  if (r.inject) return [F('obfuscated', 'shell', 'shell.env-inject', `${k}=${val}`.slice(0, 120), { note: `${k} makes programs load code CloudLeash does not see` })];
  if (isDynamic(v)) return [F('obfuscated', 'shell', 'shell.env-command', `${k}=${val}`.slice(0, 120), { note: `${k} holds a command built at run time` })];
  return analyzeShell(r.command, 'bash', ctx, depth + 1).map((f) => ({ ...f, via: `${k}` }));
}

// PowerShell splatting: $p = @{ Name = 'x'; Force = $true }; Cmd @p  ->  Cmd -Name 'x' -Force
function expandSplats(src) {
  if (!/@\w/.test(src) || !/@[{(]/.test(src)) return src;
  const tables = new Map();
  for (const m of src.matchAll(/\$(\w+)\s*=\s*(?:\[ordered\]\s*)?@\{([^{}]*)\}/gi)) {
    const entries = [];
    for (const part of m[2].split(/;|\r?\n/)) {
      const kv = /^\s*['"]?([A-Za-z_][\w-]*)['"]?\s*=\s*(.+?)\s*$/s.exec(part);
      if (kv) entries.push(/^\$true$/i.test(kv[2]) ? `-${kv[1]}` : /^\$false$/i.test(kv[2]) ? `-${kv[1]}:$false` : `-${kv[1]} ${kv[2]}`);
    }
    tables.set(m[1].toLowerCase(), entries.join(' '));
  }
  for (const m of src.matchAll(/\$(\w+)\s*=\s*@\(([^()]*)\)/g)) tables.set(m[1].toLowerCase(), m[2].split(',').map((x) => x.trim()).filter(Boolean).join(' '));
  if (!tables.size) return src;
  return src.replace(/(^|[\s;|(])@(\w+)\b(?![{(])/g, (all, pre, name) => (tables.has(name.toLowerCase()) ? pre + tables.get(name.toLowerCase()) : all));
}

function envFromVars(vars) {
  const e = {};
  for (const [k, v] of vars) {
    const key = k.replace(/^env:/i, '').toUpperCase();
    if (/^(AWS_PROFILE|AWS_DEFAULT_PROFILE|AZURE_SUBSCRIPTION_ID|ARM_SUBSCRIPTION_ID|CLAUDE_CONFIG_DIR|PGHOST|PGHOSTADDR|PGSERVICE|PSQLRC|PSQL_PAGER|SQLCMDSERVER|SQLCMDINI|MYSQL_HOST)$/.test(key)) e[key] = v;
  }
  return e;
}

function stripKeywords(words) {
  let k = 0;
  while (k < words.length && KEYWORDS.has(words[k])) k++;
  if (words[k] === 'function' || /^\w+\(\)$/.test(words[k] ?? '')) return [];
  return words.slice(k);
}

// Strip wrappers (sudo, env, timeout, npx, script -c, su -c ...) down to the program that runs.
function unwrap(argv, segCtx) {
  let a = argv.slice();
  let wrapped = false;
  const inline = (code) => ({ prog: '__inline', args: [code] });
  for (let guard = 0; guard < 16 && a.length; guard++) {
    const n = progName(a[0]);
    if (n === 'env' && a.some((x) => /^(-S|--split-string)(=|$)/.test(x))) {
      const i = a.findIndex((x) => /^(-S|--split-string)(=|$)/.test(x));
      const v = a[i].includes('=') ? a[i].split(/=(.*)/s)[1] : a[i + 1];
      return inline([v, ...a.slice(i + (a[i].includes('=') ? 1 : 2))].join(' '));
    }
    if (n === 'script') {
      const i = a.findIndex((x, k) => k && (/^-[a-zA-Z]*c$/.test(x) || x === '--command'));
      if (i > 0) return inline(a[i + 1] ?? '');
      const rest = a.slice(1).filter((x) => !x.startsWith('-'));
      if (rest.length > 1) { a = rest.slice(1); wrapped = true; continue; } // BSD: script [-q] file cmd args
      break;
    }
    if (n === 'su' || n === 'sg') {
      const i = a.findIndex((x) => x === '-c' || x === '--command' || x.startsWith('--command='));
      if (i > 0) return inline(a[i].startsWith('--command=') ? a[i].slice(10) : a[i + 1] ?? '');
      break;
    }
    if (n === 'flock') {
      const i = a.findIndex((x) => x === '-c' || x === '--command');
      if (i > 0) return inline(a[i + 1] ?? '');
      a.shift(); while (a[0]?.startsWith('-')) { const o = a.shift(); if (/^(-w|--timeout|-E|--conflict-exit-code)$/.test(o)) a.shift(); }
      a.shift(); wrapped = true; continue; // lock file
    }
    if (n === 'busybox' || n === 'call' || n === 'toybox') { a.shift(); wrapped = true; continue; }
    if (POSITIONAL_FIRST.has(n)) { a.shift(); while (a[0]?.startsWith('-')) { const o = a.shift(); if (/^(-c|--cpu-list|-p|--pid|-f|--userspec|--groups)$/.test(o)) a.shift(); } a.shift(); wrapped = true; continue; }
    if (n === 'command' || n === 'builtin') { a.shift(); while (/^-[pvV]+$/.test(a[0] ?? '')) { if (/[vV]/.test(a[0])) return { prog: 'which', args: a.slice(1) }; a.shift(); } wrapped = true; continue; }
    if (SIMPLE_WRAPPERS.has(n)) {
      if (n === 'xargs') segCtx.xargs = xargsOptions(a.slice(1));
      a.shift();
      wrapped = true;
      if (n === 'timeout' || n === 'gtimeout') { while (a[0]?.startsWith('-')) { const o = a.shift(); if (/^(-s|-k|--signal|--kill-after)$/.test(o)) a.shift(); } a.shift(); continue; }
      if (n === 'watch') { while (a[0]?.startsWith('-')) { const o = a.shift(); if (/^(-n|--interval)$/.test(o)) a.shift(); } continue; }
      if (n === 'runas') { while (a[0]?.startsWith('/')) a.shift(); if (a.length === 1) return inline(a[0]); continue; }
      if (/^(nvm|fnm|volta|asdf|mise|rtx|pyenv|rbenv|direnv|doppler|infisical|chamber|scl)$/.test(n)) {
        if (!/^(exec|run|x)$/.test(a[0] ?? '')) return { prog: n, args: a };
        a.shift();
        if (/^(nvm|fnm|asdf|mise|rtx|scl|chamber)$/.test(n) && a[0] && !a[0].startsWith('-') && /^[\w.@-]+$/.test(a[0]) && a.length > 1) a.shift(); // version / env name
        while (a[0]?.startsWith('-')) { const o = a.shift(); if (o === '--') break; if (/^(-p|--project|-c|--config|--env)$/.test(o)) a.shift(); }
        continue;
      }
      while (a.length && (a[0].startsWith('-') || (n === 'env' && /^[A-Za-z_]\w*=/.test(a[0])))) {
        const o = a.shift();
        if (o === '--') break;
        if (n === 'env' && /^[A-Za-z_]\w*=/.test(o)) { const [k, ...v] = o.split('='); segCtx.env[k] = v.join('='); continue; }
        if (WRAPPER_VALUE_OPTS.has(o) && a.length > 1) a.shift();
      }
      if (n === 'parallel' && a[0] === ':::') return inline(a.slice(1).join('; '));
      continue;
    }
    if (n === 'aws-vault' && a[1] === 'exec') {
      segCtx.env.AWS_PROFILE = a[2];
      const dd = a.indexOf('--');
      a = dd > 0 ? a.slice(dd + 1) : a.slice(3);
      wrapped = true;
      continue;
    }
    // granted: assume prod --exec "cmd"; aws2-wrap --profile p --exec "cmd"
    if (n === 'assume' || n === 'assumego' || (n === 'granted' && /^(assume|sso)$/.test(a[1] ?? '')) || n === 'aws2-wrap') {
      const i = a.findIndex((x) => /^(--exec|-x)$|^--exec=/.test(x));
      if (i > 0) return inline(a[i].startsWith('--exec=') ? a[i].slice(7) : a[i + 1] ?? '');
      break;
    }
    if (/^(aws-okta|saml2aws|aws-sso|aws-sso-util|awsume|leapp|okta-aws-cli)$/.test(n) && a.includes('--')) { a = a.slice(a.indexOf('--') + 1); wrapped = true; continue; }
    if (n === 'aws-sso-util' && /^(run-as|exec)$/.test(a[1] ?? '')) { a = a.slice(2); while (a[0]?.startsWith('-')) { const o = a.shift(); if (!o.includes('=') && /^(-p|--profile|-a|--account-id|--account|-r|--role-name|--role|--region|-u|--start-url|--sso-region|--duration)$/.test(o)) a.shift(); } wrapped = true; continue; }
    if (n === 'tsh' && a[1] === 'aws') { a = a.slice(1); while (a[1]?.startsWith('--app') || a[1] === '--exec') a.splice(1, a[1].includes('=') ? 1 : 2); wrapped = true; continue; }
    if (n === 'aws-runas') { a.shift(); while (a[0]?.startsWith('-')) { const o = a.shift(); if (/^(-d|--duration|-r|--role-duration|-M|--mfa-code|-O|--output|-E|--env|-p|--password)$/.test(o)) a.shift(); } a.shift(); wrapped = true; continue; }
    if (n === 'op' && a[1] === 'run') { const dd = a.indexOf('--'); a = dd > 0 ? a.slice(dd + 1) : a.slice(2); wrapped = true; continue; }
    if (/^(npx|bunx|pnpx|uvx|pipx)$/.test(n)) {
      a.shift();
      if (n === 'pipx' && a[0] === 'run') a.shift();
      while (a[0]?.startsWith('-')) { const o = a.shift(); if (/^(-c|--call)$/.test(o)) return inline(a[0] ?? ''); if (/^--call=/.test(o)) return inline(o.slice(7)); if (/^(-p|--package|--from|--with|--python|--node-options)$/.test(o)) a.shift(); }
      const pkg = (a[0] ?? '').replace(/(?<=.)@[\w.^~<>=-]+$/, '');
      a[0] = X.NPX_PACKAGES[pkg] ?? pkg.replace(/^@?[\w-]*\/?cdktf-cli$/, 'cdktf');
      wrapped = true;
      continue;
    }
    if (/^(npm)$/.test(n) && /^(exec|x)$/.test(a[1] ?? '')) { a = a.slice(2); while (a[0]?.startsWith('-')) { const o = a.shift(); if (o === '--') break; if (/^(-c|--call)$/.test(o)) return inline(a[0] ?? ''); if (/^--call=/.test(o)) return inline(o.slice(7)); if (/^(-p|--package)$/.test(o)) a.shift(); } a = ['npx', ...a]; continue; }
    if (/^(pnpm|yarn|bun)$/.test(n) && /^(dlx|exec|x)$/.test(a[1] ?? '')) { a = ['npx', ...a.slice(2)]; continue; }
    if (/^(uv|poetry|pipenv|pdm|rye|hatch|conda|mamba|micromamba|pixi)$/.test(n) && a[1] === 'run') {
      a = a.slice(2);
      while (a[0]?.startsWith('-')) { const o = a.shift(); if (o === '--') break; if (/^(--with|-n|--name|-p|--prefix|--python|--env|-e|--environment)$/.test(o)) a.shift(); }
      wrapped = true;
      continue;
    }
    if (n === 'bundle' && a[1] === 'exec') { a = a.slice(2); wrapped = true; continue; }
    if (n === 'wsl' || n === 'wsl.exe') {
      a.shift();
      while (a[0]?.startsWith('-')) { const o = a.shift(); if (/^(-d|--distribution|-u|--user|--cd)$/.test(o)) a.shift(); if (o === '-e' || o === '--exec' || o === '--') break; }
      wrapped = true;
      continue;
    }
    break;
  }
  // watch "az group delete ..." / sudo "cmd args": one string holding a whole command line.
  if (wrapped && a.length && /^[^\s\\/]+\s/.test(a[0])) return inline(a.join(' '));
  return { prog: a[0] ?? '', args: a.slice(1) };
}

function fileContent(p, ctx) {
  const key = normPath(p, ctx.cwd);
  if (ctx.written?.has(key)) return { text: ctx.written.get(key), sameCommand: true };
  try {
    const abs = path.isAbsolute(p) ? p : path.join(ctx.cwd || process.cwd(), p);
    const st = fs.statSync(abs);
    if (!st.isFile()) return null;
    if (st.size > 1_000_000) return { tooLarge: true, size: st.size };
    return { text: fs.readFileSync(abs, 'utf8') };
  } catch { return null; }
}

function scanScript(file, kind, ctx, depth, out) {
  const c = fileContent(file, ctx);
  if (!c) return;
  if (c.tooLarge) { out.push(F('obfuscated', 'shell', 'shell.script-too-large', `runs ${file} (${Math.round(c.size / 1e6)} MB)`, { note: 'too large for CloudLeash to read before it runs' })); return; }
  if (c.text === SUB) { out.push(F('obfuscated', 'shell', 'shell.generated-script', `runs ${file}, generated in the same command`, { note: 'contents not visible before it runs' })); return; }
  if (kind === 'bash') out.push(...analyzeShell(c.text, 'bash', ctx, depth + 1));
  else if (kind === 'pwsh') out.push(...analyzeShell(c.text, 'pwsh', ctx, depth + 1));
  else if (kind === 'cmd') out.push(...analyzeCmd(c.text, ctx, depth));
  else if (kind === 'notebook') out.push(...scanNotebook(c.text, ctx, depth, file));
  else out.push(...scanCode(c.text, kind, analyzeShell, ctx, depth));
}

function scanNotebook(text, ctx, depth, file) {
  const cells = X.notebookCells(text);
  if (!cells) return [F('unknown', 'shell', 'notebook.unreadable', `runs ${file}`, { note: 'notebook CloudLeash could not read' })];
  const out = [];
  for (const c of cells) {
    const found = c.lang === 'python' ? scanCode(c.code, 'python', analyzeShell, ctx, depth) : analyzeShell(c.code, c.lang, ctx, depth + 1);
    out.push(...found.map((f) => ({ ...f, via: `notebook ${file}` })));
  }
  return out;
}

function analyzeCmd(text, ctx, depth) {
  const { text: t, dynamic } = X.cmdText(text);
  const out = analyzeShell(t, 'bash', ctx, depth + 1);
  if (dynamic) out.push(F('obfuscated', 'shell', 'cmd.dynamic-var', `cmd ${text.slice(0, 80)}`, { note: 'uses %variables% CloudLeash cannot resolve' }));
  return out;
}

function scriptKind(file) {
  const f = String(file).toLowerCase();
  if (/\.ps1$|\.psm1$/.test(f)) return 'pwsh';
  if (/\.(py|pyw)$/.test(f)) return 'python';
  if (/\.(m?js|cjs|ts|mts|cts|jsx|tsx)$/.test(f)) return 'javascript';
  if (/\.(sh|bash|zsh|ksh)$/.test(f)) return 'bash';
  if (/\.(cmd|bat)$/.test(f)) return 'cmd';
  if (/\.ipynb$/.test(f)) return 'notebook';
  if (/\.(rb|pl|php|lua|go|cs|java)$/.test(f)) return 'code';
  return null;
}

// Source files of a project folder (go run ., dotnet run, cargo run, mvn exec:java): the code about to run.
const SKIP_DIRS = /^(bin|obj|node_modules|\.git|target|build|dist|out|vendor|\.venv|venv|__pycache__|tests?|testdata|\.idea|\.vs|\.gradle)$/i;
const PROJECT_FILE = /\.(csproj|fsproj|vbproj)$/i;
function hasProject(dir, ctx) {
  try { return fs.readdirSync(path.isAbsolute(dir) ? dir : path.join(ctx.cwd || process.cwd(), dir)).some((f) => PROJECT_FILE.test(f)); } catch { return false; }
}
function sourceText(dir, exts, ctx, { recursive = true, skipFile = null, stopAt = null } = {}) {
  const root = path.isAbsolute(dir) ? dir : path.join(ctx.cwd || process.cwd(), dir);
  const parts = [];
  let budget = 3_000_000;
  const walk = (d, level) => {
    let ents;
    try { ents = fs.readdirSync(d, { withFileTypes: true }); } catch { return; }
    for (const e of ents) {
      if (parts.length > 400 || budget <= 0) return;
      const p = path.join(d, e.name);
      if (e.isDirectory()) {
        if (recursive && level < 8 && !SKIP_DIRS.test(e.name)) {
          if (stopAt) { let own = false; try { own = fs.readdirSync(p).some((f) => stopAt.test(f)); } catch { /* unreadable */ } if (own) continue; } // another project
          walk(p, level + 1);
        }
        continue;
      }
      if (!exts.test(e.name) || (skipFile && skipFile.test(e.name))) continue;
      try { if (fs.statSync(p).size > 1_000_000) continue; const t = fs.readFileSync(p, 'utf8'); budget -= t.length; parts.push(t); } catch { /* unreadable */ }
    }
  };
  walk(root, 0);
  return parts.length ? parts.join('\n') : null;
}

function goRun(args, ctx, depth) {
  const VALUE = /^-(C|tags|ldflags|gcflags|asmflags|mod|modfile|exec|o|p|pkgdir|overlay|toolexec|buildmode|compiler|installsuffix|pgo|covermode|coverpkg)$/;
  let k = 0;
  while (k < args.length && args[k].startsWith('-')) { if (VALUE.test(args[k]) ) k++; k++; }
  const out = [];
  const files = [];
  while (k < args.length && /\.go$/i.test(args[k])) files.push(args[k++]);
  if (files.length) { for (const f of files) scanScript(f, 'go', ctx, depth, out); return out; }
  const pkg = args[k] ?? '.';
  if (/@|^[a-z0-9-]+\.[a-z]{2,}\//i.test(pkg)) return out; // a module path: downloaded code
  const text = sourceText(pkg, /\.go$/i, ctx, { recursive: false, skipFile: /_test\.go$/i });
  if (text) out.push(...via(scanCode(text, 'go', analyzeShell, ctx, depth), `go run ${pkg}`));
  return out;
}

function dotnetRun(args, ctx, depth) {
  const out = [];
  const sub = args[0];
  if (sub === 'script' || sub === 'fsi') { const f = args.find((a, i) => i && /\.(csx|fsx)$/i.test(a)); if (f) scanScript(f, 'csharp', ctx, depth, out); return out; }
  const rest = sub === 'watch' ? args.slice(args[1] === 'run' ? 2 : 1) : sub === 'run' ? args.slice(1) : args;
  const dd = rest.indexOf('--');
  const own = dd >= 0 ? rest.slice(0, dd) : rest;
  const file = own.find((a) => /\.cs$/i.test(a));
  if (file) { scanScript(file, 'csharp', ctx, depth, out); return out; }
  const pi = own.findIndex((a) => a === '--project' || a === '-p');
  let proj = pi >= 0 ? own[pi + 1] ?? '.' : own.find((a) => a.startsWith('--project='))?.slice(10) ?? '.';
  if (/\.(csproj|fsproj|vbproj)$/i.test(proj)) proj = path.dirname(proj);
  if (!hasProject(proj, ctx)) return out; // dotnet run needs a project file here
  const text = sourceText(proj, /\.(cs|fs|vb)$/i, ctx, { stopAt: PROJECT_FILE });
  if (text) out.push(...via(scanCode(text, 'csharp', analyzeShell, ctx, depth), `dotnet run ${proj}`));
  return out;
}

// Project folder named by -f pom.xml / -p dir / --manifest-path Cargo.toml (default: here).
function projectRoot(args, opt) {
  for (let i = 0; i < args.length; i++) {
    const eq = /^(--[\w-]+)=(.*)$/.exec(args[i]);
    const [o, v] = eq ? [eq[1], eq[2]] : [args[i], args[i + 1]];
    if (opt.test(o) && v) return /\.(xml|toml|gradle|kts)$/i.test(v) ? path.dirname(v) : v;
  }
  return '.';
}

function projectSources(dir, exts, label, ctx, depth) {
  const text = sourceText(dir, exts, ctx);
  return text ? via(scanCode(text, label, analyzeShell, ctx, depth), `${label} project`) : [];
}

// Index of the first argument that is not an option (or an option's value).
function firstPositional(args, valueOpts) {
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--') return i + 1;
    if (!args[i].startsWith('-') || args[i] === '-') return i;
    if (valueOpts.test(args[i])) i++;
  }
  return args.length;
}

const via = (list, v) => list.map((f) => ({ ...f, via: f.via ?? v }));

export function analyzeArgv(argvIn, segCtx, depth) {
  const out = [];
  const argv = stripKeywords(argvIn);
  if (!argv.length) return out;
  if (isDynamic(argv[0])) {
    out.push(F('obfuscated', 'shell', 'shell.dynamic-command', `program name computed at run time: ${display(argv.join(' ')).slice(0, 120)}`, { note: 'CloudLeash cannot see which program runs' }));
  }
  const clean = argv.map(display);
  const { prog, args } = unwrap(clean, segCtx);
  const name = progName(prog);
  const ctx = segCtx;
  const seg = segCtx.seg;
  const flags = ctx.flags ?? (ctx.flags = newFlags());
  const interp = SHELLS.has(name) || PWSH.has(name) || PY.has(name) || JS.has(name) || name === 'iex' || name === 'invoke-expression' || name === 'cmd';

  // Network use, for the credential + network = exfiltration rule.
  if (http.NET_PROGS.has(name) || http.TRANSFER_PROGS.has(name) || NET_OTHER.test(name) || (name === 'gh' && GH_NET.test(args[0] ?? ''))) flags.net = true;

  // Secrets printed from the environment.
  if (/^(printenv|echo|printf|print)$/.test(name)) {
    const names = name === 'printenv' ? args.filter((a) => X.SECRET_ENV.test(a)) : X.secretEnvRefs(argv.join(' '));
    if (names.length) out.push(F('secret', 'local', 'local.secret-env', `${name} ${names.map((n) => (name === 'printenv' ? n : '$' + n)).join(' ')}`, { note: 'prints a secret from the environment' }));
  }

  // Something piped into an interpreter: curl ... | sh, base64 -d | bash, echo ... | pwsh
  if (segCtx.piped && interp && !args.some((x) => !x.startsWith('-') && x !== '-')) out.push(...pipeInto(name, segCtx, depth));
  // Heredoc / here-string fed to an interpreter.
  const stdin = stdinText(seg);
  if (stdin != null && (interp || SCHEDULERS.has(name) || OTHER_INTERP.has(name))) {
    if (SHELLS.has(name) || SCHEDULERS.has(name)) out.push(...analyzeShell(stdin, 'bash', ctx, depth + 1));
    else if (PWSH.has(name)) out.push(...analyzeShell(stdin, 'pwsh', ctx, depth + 1));
    else if (name === 'cmd') out.push(...analyzeCmd(stdin, ctx, depth));
    else out.push(...scanCode(stdin, PY.has(name) ? 'python' : JS.has(name) ? 'javascript' : name, analyzeShell, ctx, depth, { inline: true }));
  }

  const runsCode = interp || name === 'source' || name === '.' || OTHER_INTERP.has(name) || name === 'eval';
  if (runsCode && seg) {
    const lang = name === 'source' || name === '.' || name === 'eval' ? 'bash' : name;
    const stdinFile = seg.redirects?.find((r) => r.op === '<')?.target;
    const scriptArg = args.find((x) => !x.startsWith('-') || x === '-');
    if (seg.procSubs?.length && (stdinFile === SUB || argv.slice(1).some((w) => w.includes(SUB)))) {
      for (const p of seg.procSubs) {
        const ps = parseBash(p).segments.filter((s) => s.words.length);
        if (ps.length) out.push(...via(feedInto(lang, ps[ps.length - 1], ps, ps.length, ctx, depth), `${name} <(…)`));
      }
    } else if (stdinFile && stdinFile !== SUB && stdin == null && !args.some((x) => !x.startsWith('-') && x !== '-')) {
      scanScript(stdinFile, name === 'source' || name === '.' || SHELLS.has(name) ? 'bash' : PWSH.has(name) ? 'pwsh' : PY.has(name) ? 'python' : JS.has(name) ? 'javascript' : name, ctx, depth, out);
    }
    if (/^(\/dev\/stdin|\/dev\/fd\/0|\/proc\/self\/fd\/0|-)$/.test(scriptArg ?? '') && segCtx.piped && !(interp && !args.some((x) => !x.startsWith('-') && x !== '-'))) out.push(...feedInto(lang, segCtx.piped, segCtx.segs, segCtx.idx, ctx, depth));
  }
  if (segCtx.xargs && runsCode) out.push(...xargsInput(name, args, segCtx, depth));

  let handled = true;
  switch (true) {
    case name === '__inline':
      out.push(...analyzeShell(args[0], 'bash', ctx, depth + 1));
      break;
    case name === 'az':
      out.push(...classifyAz(args, { ...ctx, http }));
      break;
    case name === 'aws':
      out.push(...classifyAws(args, ctx));
      if (args[0] === 'configure' && args[1] === 'set' && /credential_process$/i.test(args[2] ?? '') && args[3]) out.push(...via(analyzeShell(args[3], 'bash', ctx, depth + 1), 'aws credential_process'));
      break;
    case name === 'azcopy':
      out.push(...classifyAzcopy(args));
      break;
    case name === 'copilot' && /--allow-all|--yolo|^-p$|--prompt|--allow-tool/.test(args.join(' ')):
      out.push(...X.agentFindings('copilot', args)); // GitHub Copilot CLI, not AWS Copilot
      break;
    case IAC_PROGS.has(name):
      out.push(...classifyIac(name, args, ctx));
      out.push(...terraformHooks(name, args, ctx, depth));
      break;
    case http.NET_PROGS.has(name):
      out.push(...http.classifyNetCommand(name, args, ctx));
      break;
    case http.TRANSFER_PROGS.has(name): {
      out.push(...http.classifyTransfer(name, args, ctx));
      for (const c of X.sshExec(name, args, ctx.cwd)) out.push(...via(analyzeShell(c, 'bash', ctx, depth + 1), `${name} option`));
      if (name === 'ssh') {
        const i = firstPositional(args, /^-[bcDEeFIiJLlmOopQRSWwB]$/);
        const cmd = args.slice(i + 1).join(' ');
        if (cmd) out.push(...analyzeShell(cmd, 'bash', ctx, depth + 1));
      }
      break;
    }
    case SHELLS.has(name): {
      const ci = args.findIndex((x) => /^-[a-z]*c[a-z]*$/.test(x) || x === '--command');
      let code = ci >= 0 ? args[ci + 1] : undefined;
      if (code === '--') code = args[ci + 2];
      if (code !== undefined) out.push(...analyzeShell(code, 'bash', ctx, depth + 1));
      else { const i = firstPositional(args, /^-[oO]$|^--(rcfile|init-file)$/); if (args[i]) scanScript(args[i], 'bash', ctx, depth, out); }
      break;
    }
    case PWSH.has(name):
      out.push(...analyzePwshInvocation(args, ctx, depth));
      break;
    case name === 'cmd': {
      const ci = args.findIndex((x) => /^\/[ck]$/i.test(x));
      if (ci >= 0) out.push(...analyzeCmd(args.slice(ci + 1).join(' '), ctx, depth));
      break;
    }
    case PY.has(name): {
      const i = firstPositional(args, /^-[WXQ]$|^--check-hash-based-pycs$/);
      const opts = args.slice(0, i);
      const ci = opts.findIndex((x) => /^-[A-Za-z]*c$/.test(x));
      const mi = opts.findIndex((x) => /^-[A-Za-z]*m$/.test(x));
      if (ci >= 0) out.push(...scanCode(args[ci + 1], 'python', analyzeShell, ctx, depth, { inline: true }));
      else if (mi >= 0) {
        const mod = args[mi + 1];
        const rest = args.slice(mi + 2);
        if (mod === 'awscli') out.push(...classifyAws(rest, ctx));
        else if (mod === 'azure.cli') out.push(...classifyAz(rest, { ...ctx, http }));
        else if (mod === 'pip') out.push(...pipInstall(rest, ctx, depth));
        else if (/^(nbconvert|papermill|jupyter)$/.test(mod)) out.push(...notebookRun(mod, rest, ctx, depth));
      } else if (args[i]) {
        if (/\.ipynb$/i.test(args[i])) scanScript(args[i], 'notebook', ctx, depth, out);
        else scanScript(args[i], 'python', ctx, depth, out);
      }
      break;
    }
    case JS.has(name): {
      const i = firstPositional(args, /^(-r|--require|--import|--loader|--experimental-loader|-C|--conditions|--input-type|--env-file|--title|--inspect-port)$/);
      const opts = args.slice(0, i);
      const ei = opts.findIndex((x) => /^-[a-zA-Z]*[ep]$|^--(eval|print)$/.test(x));
      if (ei >= 0) out.push(...scanCode(args[ei + 1], 'javascript', analyzeShell, ctx, depth, { inline: true }));
      else {
        let k = i;
        if (/^(run|x|exec|eval)$/.test(args[k] ?? '') && name !== 'node') {
          if (args[k] === 'eval') { out.push(...scanCode(args[k + 1], 'javascript', analyzeShell, ctx, depth, { inline: true })); break; }
          k++;
          while (args[k]?.startsWith('-')) { if (/^(-c|--config|--import-map|--lock|--cert|--location|--seed|-L|--log-level)$/.test(args[k])) k++; k++; }
        }
        const f = args[k];
        const fp = String(f ?? '').replace(/\\/g, '/');
        if (f && /leash(\.mjs)?$/i.test(fp)) out.push(...leashGuard(args.slice(k + 1), f));
        else if (f && /@anthropic-ai\/claude-code\//i.test(fp)) out.push(...X.claudeFindings(args.slice(k + 1), ctx.env, ctx.cwd));
        else if (f && /@openai\/codex\/|@google\/gemini-cli\//i.test(fp)) out.push(...X.agentFindings(/codex/.test(fp) ? 'codex' : 'gemini', args.slice(k + 1)));
        else if (f) scanScript(f, scriptKind(f) ?? 'javascript', ctx, depth, out);
      }
      break;
    }
    case OTHER_INTERP.has(name): {
      const ei = args.findIndex((x) => /^-[a-zA-Z]*[eE]$|^-r$|^-c$|^--eval$/.test(x));
      if (ei >= 0) out.push(...scanCode(args[ei + 1], name, analyzeShell, ctx, depth, { inline: true }));
      else { const f = args.find((x) => !x.startsWith('-')); if (f) scanScript(f, scriptKind(f) ?? name, ctx, depth, out); }
      if (/^(cscript|wscript|mshta)$/.test(name)) out.push(F('obfuscated', 'shell', 'shell.wsh', `${name} ${args.join(' ').slice(0, 80)}`, { note: 'Windows Script Host / HTA code is not inspected' }));
      break;
    }
    case name === 'eval': {
      const code = args.join(' ');
      if (/\u0001|\$\(…\)/.test(code) || argv.slice(1).some(isDynamic)) out.push(F('obfuscated', 'shell', 'shell.eval-dynamic', `eval ${code.slice(0, 80)}`, { note: 'evaluates text built at run time' }));
      out.push(...analyzeShell(code, 'bash', ctx, depth + 1));
      break;
    }
    case name === 'source' || name === '.': {
      if (args[0]) scanScript(args[0], 'bash', ctx, depth, out);
      break;
    }
    case name === 'alias':
      for (const a of args) { const m = /^[^=]+=(.*)$/s.exec(a); if (m) out.push(...analyzeShell(m[1], 'bash', ctx, depth + 1)); }
      break;
    case name === 'buildah' && /^(push|manifest)$/.test(args[0] ?? '') && isCloudRegistry(args.join(' ')):
      out.push(F('write', /azurecr/i.test(args.join(' ')) ? 'azure' : 'aws', 'registry.push', `buildah ${args.join(' ')}`.slice(0, 140), { note: 'pushes an image to a cloud registry' }));
      break;
    case /^(docker|podman|nerdctl|finch)$/.test(name):
      out.push(...analyzeContainer(args, ctx, depth));
      if ((args.includes('push') || args.includes('--push') || args.some((a, i) => /^(-o|--output)$/.test(a) ? /type=(registry|image)\b.*|push=true/.test(args[i + 1] ?? '') && /type=registry|push=true/.test(args[i + 1] ?? '') : /^--output=.*(type=registry|push=true)/.test(a))) && isCloudRegistry(args.join(' '))) out.push(F('write', /azurecr/i.test(args.join(' ')) ? 'azure' : 'aws', 'registry.push', `${name} ${args.join(' ')}`.slice(0, 140), { note: 'pushes an image to a cloud registry' }));
      handled = !args.includes('compose') && args.some((a) => /^(run|create|exec|build)$/.test(a));
      break;
    case name === 'leash':
      out.push(...leashGuard(args, 'leash'));
      break;
    case name === 'claude':
      out.push(...X.claudeFindings(args, ctx.env, ctx.cwd));
      break;
    case X.AGENT_NAMES.has(name):
      out.push(...X.agentFindings(name, args));
      break;
    case name === 'git': {
      const g = X.gitExec(args, ctx.cwd);
      out.push(...g.findings);
      if (g.net) flags.net = true;
      for (const c of g.commands) {
        const lang = c.lang === 'pwsh' ? 'pwsh' : c.lang === 'bash' || !c.lang ? 'bash' : null;
        out.push(...via(lang ? analyzeShell(c.cmd, lang, ctx, depth + 1) : scanCode(c.cmd, c.lang === 'node' ? 'javascript' : c.lang, analyzeShell, ctx, depth), c.why));
      }
      break;
    }
    case /^(awk|gawk|mawk|nawk)$/.test(name): {
      const r = X.awkExec(args, ctx.cwd);
      for (const c of r.commands) out.push(...via(analyzeShell(c, 'bash', ctx, depth + 1), `${name} system()`));
      if (r.dynamic) out.push(F('obfuscated', 'shell', 'awk.dynamic-exec', `${name} … system(…)`, { note: 'awk runs a command built at run time' }));
      break;
    }
    case /^(sed|gsed)$/.test(name): {
      const r = X.sedExec(args, ctx.cwd);
      for (const c of r.commands) out.push(...via(analyzeShell(c, 'bash', ctx, depth + 1), 'sed e'));
      if (r.dynamic) out.push(F('obfuscated', 'shell', 'sed.dynamic-exec', `${name} e`, { note: 'sed runs the pattern space as a command' }));
      break;
    }
    case /^(tar|gtar|bsdtar)$/.test(name):
      for (const c of X.tarExec(args)) out.push(...via(analyzeShell(c, 'bash', ctx, depth + 1), 'tar option'));
      break;
    case name === 'man':
      for (const c of X.manExec(args)) out.push(...via(analyzeShell(c, 'bash', ctx, depth + 1), 'man -P'));
      break;
    case name === 'tmux' || name === 'screen':
      out.push(...multiplexer(name, args, ctx, depth));
      break;
    case /^(jupyter|jupyter-nbconvert|jupyter-execute|papermill|ipython)$/.test(name):
      out.push(...notebookRun(name, args, ctx, depth));
      break;
    case /^(pip|pip3)$/.test(name):
      out.push(...pipInstall(args, ctx, depth));
      break;
    case SCHEDULERS.has(name):
      out.push(F('obfuscated', 'shell', 'shell.deferred-exec', `${name} ${args.join(' ').slice(0, 100)}`, { note: 'schedules or spawns a command that runs later / elsewhere, outside CloudLeash' }));
      for (const a of args) if (/\s/.test(a)) out.push(...analyzeShell(a, 'bash', ctx, depth + 1));
      break;
    case /^(npm|pnpm|yarn|bun)$/.test(name):
      out.push(...packageScripts(name, args, ctx, depth));
      break;
    case /^(make|gmake|mingw32-make)$/.test(name):
      out.push(...makeTargets(args, ctx, depth, stdin));
      break;
    case X.EDITOR_NAMES.test(name): {
      const r = X.editorExec(name, args, ctx.cwd);
      for (const c of r.commands) out.push(...via(analyzeShell(c, 'bash', ctx, depth + 1), `${name} command`));
      for (const c of r.code) out.push(...via(scanCode(c.code, c.lang, analyzeShell, ctx, depth, { inline: true }), `${name} ${c.lang}`));
      if (r.dynamic) out.push(F('obfuscated', 'shell', 'editor.dynamic-exec', `${name} ${args.join(' ').slice(0, 80)}`, { note: 'runs a command built at run time' }));
      break;
    }
    case /^(just|task|go-task)$/.test(name):
      for (const c of X.taskRunnerCommands(name, args, ctx.cwd)) out.push(...via(analyzeShell(c.cmd, 'bash', ctx, depth + 1), c.why));
      break;
    case DB_CLIENTS.has(name):
      out.push(...classifyDbClient(name, args, {
        env: ctx.env,
        stdin: stdin ?? (segCtx.piped ? pipedLiteral(segCtx.segs, segCtx.idx) : null),
        stdinFile: seg?.redirects?.find((r) => r.op === '<')?.target,
        readFile: (p) => fileContent(p, ctx)?.text ?? null,
        analyzeShell: (c) => analyzeShell(c, 'bash', ctx, depth + 1),
        scanJs: (code) => scanCode(code, 'js', analyzeShell, ctx, depth, { inline: true }),
      }));
      break;
    case TOOL_PROGS.has(name):
      out.push(...classifyTool(name, args, { readFile: (p) => fileContent(p, ctx)?.text ?? null, analyzeShell: (c) => analyzeShell(c, 'bash', ctx, depth + 1) }));
      break;
    case name === 'go' && args[0] === 'run':
      out.push(...goRun(args.slice(1), ctx, depth));
      break;
    case (name === 'dotnet' && (/^(run|watch|script|fsi)$/.test(args[0] ?? '') || /\.cs$/i.test(args[0] ?? ''))) || name === 'dotnet-script':
      out.push(...dotnetRun(name === 'dotnet-script' ? ['script', ...args] : args, ctx, depth));
      break;
    case /^(java|jbang)$/.test(name): {
      const f = args.find((a) => /\.(java|jsh|kt|kts)$/i.test(a));
      if (f && !args.includes('-jar')) scanScript(f, 'java', ctx, depth, out);
      break;
    }
    case /^(mvn|mvnw|gradle|gradlew)$/.test(name) && args.some((a) => /^(exec:java|exec:exec|spring-boot:run|quarkus:dev|micronaut:run|jetty:run|run|bootRun|quarkusDev)$/.test(a)):
      out.push(...projectSources(path.join(projectRoot(args, /^(-f|--file|-p|--project-dir|-b|--build-file)$/), 'src/main'), /\.(java|kt|groovy|scala)$/i, 'java', ctx, depth));
      break;
    case name === 'cargo' && args[0] === 'run':
      out.push(...projectSources(path.join(projectRoot(args, /^--manifest-path$/), args.includes('--example') ? 'examples' : 'src'), /\.rs$/i, 'rust', ctx, depth));
      break;
    default:
      handled = false;
      break;
  }

  // ./script.sh and other direct script execution
  if (!CLOUD_PROGS.has(name) && scriptKind(prog) && !/^-/.test(prog)) scanScript(prog, scriptKind(prog), ctx, depth, out);

  // Nested commands: xargs aws ..., find -exec sh -c ..., forfiles /c "cmd /c ...", nohup python -c ...
  if (!handled && !PRINT_SAFE.has(name)) {
    for (let k = 0; k < args.length; k++) {
      const pn = progName(args[k]);
      if ((CLOUD_PROGS.has(pn) || EXEC_TOKEN.has(pn)) && !/\s/.test(args[k]) && k + 1 < args.length) {
        out.push(...analyzeArgv(args.slice(k), { ...segCtx, piped: null, seg: null }, depth + 1));
        break;
      }
    }
    if (RUNNERS.has(name) || /^(find|fd|xargs)$/.test(name)) {
      for (const a of args) if (/\s/.test(a) && (CLOUD_PROGS.has(progName(a.trim().split(/\s+/)[0])) || EXEC_TOKEN.has(progName(a.trim().split(/\s+/)[0])))) out.push(...analyzeShell(a, 'bash', ctx, depth + 1));
    }
  }

  // Protected paths and credential files in the arguments.
  out.push(...argPaths(name, args, ctx, depth));
  // Paths hidden inside code strings (python -c "open('~/.cloud' + 'leash/state.json','w')").
  if (PY.has(name) || JS.has(name) || OTHER_INTERP.has(name) || SHELLS.has(name)) {
    const code = foldStrings(args.join(' '));
    const fileArgs = args.filter((x) => !/^-/.test(x));
    for (const m of mentions(code)) if (!fileArgs.some((w) => classifyPath(w, ctx.cwd)?.label === m.label)) out.push(...findingFor(m, false, name, '(inline code)'));
  }
  return out;
}

// xargs options that decide where its input goes.
function xargsOptions(a) {
  const r = { file: null, replace: null };
  for (let i = 0; i < a.length; i++) {
    const o = a[i];
    if (!o.startsWith('-') || o === '--') break;
    if (o === '-a' || o === '--arg-file') r.file = a[++i];
    else if (o.startsWith('--arg-file=')) r.file = o.slice(11);
    else if (/^-a./.test(o)) r.file = o.slice(2);
    else if (o === '-I') r.replace = a[++i];
    else if (/^-I./.test(o)) r.replace = o.slice(2);
    else if (/^(-i|--replace)$/.test(o)) r.replace = '{}';
    else if (/^(-i|--replace=)./.test(o)) r.replace = o.replace(/^(-i|--replace=)/, '');
    else if (/^(-d|-E|-L|-n|-P|-s|--delimiter|--max-args|--max-procs|--max-lines|--max-chars|--eof|--process-slot-var)$/.test(o)) i++;
  }
  return r;
}

// xargs sh -c / xargs -I{} sh -c "{}": the input lines themselves are the commands.
function xargsInput(name, args, segCtx, depth) {
  const { file, replace } = segCtx.xargs;
  const ci = args.findIndex((x) => /^-[a-zA-Z]*[ce]$|^--(command|eval)$/.test(x));
  const code = ci >= 0 ? args[ci + 1] : undefined;
  const inputIsCode = name === 'eval' || (ci >= 0 && (code === undefined || (replace != null && code.trim().startsWith(replace))));
  if (!inputIsCode) return [];
  const lang = PWSH.has(name) ? name : PY.has(name) || JS.has(name) ? name : 'bash';
  const out = [];
  if (file) {
    if (fileContent(file, segCtx)) scanScript(file, PWSH.has(name) ? 'pwsh' : PY.has(name) ? 'python' : JS.has(name) ? 'javascript' : 'bash', segCtx, depth, out);
    else out.push(F('obfuscated', 'shell', 'xargs.input-exec', `xargs -a ${file} ${name}`, { note: 'runs commands read from a file CloudLeash cannot read' }));
  } else if (segCtx.piped) out.push(...via(feedInto(lang, segCtx.piped, segCtx.segs, segCtx.idx, segCtx, depth), 'xargs input'));
  else out.push(F('obfuscated', 'shell', 'xargs.input-exec', `xargs ${name}`, { note: 'runs commands read from its input' }));
  return out;
}

// Shell set-up code that tools print for eval/source: kubectl completion bash, ssh-agent -s, starship init.
const SAFE_PRODUCER = /^(kubectl|helm|gh|glab|npm|pnpm|pip|pip3|rustup|cargo|deno|bun|starship|zoxide|direnv|pyenv|rbenv|nodenv|goenv|jenv|fnm|mise|rtx|asdf|conda|mamba|micromamba|brew|oh-my-posh|atuin|thefuck|terraform|kind|minikube|k3d|flux|argocd|docker|poetry|pipx|uv|op|stern|eksctl|azd|gcloud|kubectx|kubens|just|task|volta|fzf|mcfly|navi|pdm|rye|hatch|register-python-argcomplete|dircolors|keychain|tailscale|vault|nomad|consul|packer|pulumi|cdk|velero|k9s|istioctl|linkerd|tkn|oc|crane|cosign|syft|grype|trivy|bw|chezmoi|zellij|tmuxinator|thefuck)$/;
const SAFE_PRODUCER_ARGS = /^(completion|completions|init|hook|activate|env|shellenv|shell-init|shell|--completion|generate-shell-completion|shell-completion|setup|-s|--sh|bash|zsh|fish|powershell|pwsh)$/;
function safeProducer(prog, args) {
  if (prog === 'ssh-agent' || prog === 'dircolors' || prog === 'register-python-argcomplete') return true;
  return SAFE_PRODUCER.test(prog) && args.some((a) => SAFE_PRODUCER_ARGS.test(a)) && !args.some((a) => /\s/.test(a));
}

// What a pipe feeds into an interpreter.
function pipeInto(name, segCtx, depth) {
  return feedInto(name, segCtx.piped, segCtx.segs, segCtx.idx, segCtx, depth);
}

// The output of prevSeg runs as code in interpreter `name` (a pipe, <(...) or < <(...)).
function feedInto(name, prevSeg, segs, idx, segCtx, depth) {
  const out = [];
  const prev = stripKeywords(prevSeg.words.map(display));
  const pu = unwrap(prev, { env: {} });
  const pn = progName(pu.prog);
  const lang = PWSH.has(name) ? 'pwsh' : name === 'cmd' ? 'cmd' : PY.has(name) ? 'python' : JS.has(name) ? 'javascript' : 'bash';
  const run = (code) => (lang === 'bash' || lang === 'pwsh' ? analyzeShell(code, lang, segCtx, depth + 1) : lang === 'cmd' ? analyzeCmd(code, segCtx, depth) : scanCode(code, lang, analyzeShell, segCtx, depth, { inline: true }));
  if (http.NET_PROGS.has(pn)) out.push(F('remote_exec', 'shell', 'shell.pipe-to-shell', `${pn} … | ${name}`, { note: 'downloads code and runs it unseen' }));
  else if (/^(echo|printf|write-output)$/.test(pn) && !prevSeg.words.slice(1).some(isDynamic)) out.push(...run(prev.slice(1).filter((w) => !/^-[neE]+$/.test(w)).join(' ')));
  else if (/^(cat|type|get-content|gc)$/.test(pn) && stdinText(prevSeg) != null && !pu.args.some((x) => !x.startsWith('-') && x !== '-')) out.push(...run(stdinText(prevSeg)));
  else if (/^(cat|type|get-content|gc)$/.test(pn) && pu.args.filter((x) => !x.startsWith('-')).length === 1) scanScript(pu.args.find((x) => !x.startsWith('-')), lang === 'cmd' ? 'cmd' : lang, segCtx, depth, out);
  else if (safeProducer(pn, pu.args)) { /* shell completion / init code from a known tool */ }
  else if ((pn === 'base64' && pu.args.some((a) => /^(-d|--decode|-D)$/.test(a))) || (pn === 'xxd' && pu.args.includes('-r'))) {
    const data = stdinText(prevSeg) ?? pipedLiteral(segs, idx - 1) ?? pu.args.filter((x) => !x.startsWith('-'))[0] ?? null;
    let decoded = null;
    try { if (data && !isDynamic(data)) decoded = pn === 'xxd' ? Buffer.from(data.replace(/\s+/g, ''), 'hex').toString('utf8') : Buffer.from(data.trim(), 'base64').toString('utf8'); } catch { /* not decodable */ }
    out.push(F('obfuscated', 'shell', 'shell.decode-to-interpreter', `${pn} -d … | ${name}`, { note: 'runs encoded text: a classic way to hide a command' }));
    if (decoded && /^[\x09\x0a\x0d\x20-\x7e]+$/.test(decoded)) out.push(...run(decoded));
  } else out.push(F('obfuscated', 'shell', 'shell.pipe-to-interpreter', `${pn} … | ${name}`, { note: 'the code that runs is produced at run time' }));
  return out;
}

// Paths in the arguments: protected files, credentials, settings rewrites, copies to network shares.
function argPaths(name, args, ctx, depth) {
  const out = [];
  const flags = ctx.flags;
  const mode = READ_ONLY_PROGS.has(name) ? 'read' : 'auto';
  const isCopy = COPY_PROGS.test(name);
  const isMove = MOVE_PROGS.test(name);
  const fileArgs = args.filter((x) => !/^-/.test(x) && !(/^\/[a-z]{1,4}(:\S*)?$/i.test(x) && /^(robocopy|xcopy|copy|move|del|erase)$/.test(name)));
  const destIndex = name === 'robocopy' ? 1 : fileArgs.length - 1;
  fileArgs.forEach((w, i) => {
    let m = mode;
    if (isCopy) m = i === destIndex ? 'write' : 'read';
    if (isMove) m = 'write';
    if (/^(sed|gsed)$/.test(name) && !args.some((x) => /^-i|--in-place/.test(x))) m = 'read';
    if (name === 'git' && !/^(rm|mv|checkout|restore|reset|clean|apply|am|stash|pull|merge|rebase|switch)$/.test(args[0] ?? '')) m = 'read';
    if (name === 'node' || name === 'leash') m = 'read';
    const mm = m === 'auto' ? 'write' : m;
    out.push(...pathFindings(w, name, ctx.cwd, mm));
    if (mm !== 'write') return;
    if ((isCopy || isMove) && i === destIndex && isRemoteUnc(w)) { flags.net = true; out.push(F('egress', 'local', 'local.unc-copy', `${name} … ${w}`, { note: 'copies files to a network share' })); }
    if (!SETTINGS_WRITERS.test(name)) return;
    const c = classifyPath(w, ctx.cwd);
    if (!c || !/^(settings|mcpconfig|agentconfig|persist)$/.test(c.kind)) return;
    let content = SUB;
    if (/^(rm|del|erase|unlink|shred)$/.test(name)) content = '';
    else if ((isCopy || isMove) && i === destIndex && fileArgs.length === 2 && name !== 'robocopy') content = fileContent(fileArgs[0], ctx)?.text ?? null; // null: source not readable
    else if (name === 'tee') content = ctx.written?.get(normPath(w, ctx.cwd)) ?? SUB;
    out.push(...contentFindings(w, content, ctx, depth, { shown: `${name} ${w}` }));
  });
  return out;
}

// What a write puts into a Claude Code settings file or a file whose content runs later.
function contentFindings(file, content, ctx, depth, opts = {}) {
  const c = classifyPath(file, ctx.cwd);
  if (!c) return [];
  if (c.kind === 'settings' || c.kind === 'mcpconfig' || c.kind === 'agentconfig') {
    return X.settingsWriteFindings(file, content, { cwd: ctx.cwd, analyze: analyzeShell, ctx, depth, shown: opts.shown, oldString: opts.append ? '' : opts.oldString });
  }
  if (c.kind === 'persist') return X.persistFindings(file, content, { analyze: analyzeShell, ctx, depth, scanCode: (code, lang) => scanCode(code, lang, analyzeShell, ctx, depth) });
  return [];
}

// terraform plan/apply run data "external" programs and local-exec provisioners.
function terraformHooks(name, args, ctx, depth) {
  if (!/^(terraform|tofu|terragrunt)$/.test(name)) return [];
  const sub = args.find((a) => !a.startsWith('-'));
  if (!/^(plan|apply|refresh|destroy|import|test|console|run-all)$/.test(sub ?? '')) return [];
  const chdir = args.find((a) => a.startsWith('-chdir='))?.slice(7);
  const dir = path.resolve(ctx.cwd || process.cwd(), chdir ?? '.');
  const out = [];
  for (const c of X.terraformCommands(dir)) out.push(...via(analyzeShell(c.cmd, 'bash', ctx, depth + 1), c.why));
  return out;
}

function notebookRun(name, args, ctx, depth) {
  const executes = name === 'papermill' || name === 'jupyter-execute' || name === 'ipython' || args.includes('--execute') || /^(execute|run)$/.test(args[0] ?? '') || (name === 'jupyter' && args[0] === 'nbconvert' && args.includes('--execute'));
  if (!executes) return [];
  const nb = args.find((a) => /\.ipynb$/i.test(a));
  const out = [];
  if (nb) scanScript(nb, 'notebook', ctx, depth, out);
  return out;
}

// pip install . / -e . runs setup.py; so does python setup.py.
function pipInstall(args, ctx, depth) {
  if (!/^(install|wheel|download)$/.test(args[0] ?? '')) return [];
  const local = args.slice(1).find((a) => a === '.' || /^\.{1,2}[\\/]|^[A-Za-z]:[\\/]|^\//.test(a));
  if (!local) return [];
  const out = [];
  scanScript(path.join(local, 'setup.py'), 'python', ctx, depth, out);
  return out;
}

const TMUX_EXEC = /^(new|new-session|new-window|neww|split-window|splitw|send-keys|send|run-shell|run|respawn-pane|respawnp|respawn-window|respawnw|display-popup|popup|pipe-pane|pipep|if-shell|if)$/;
function multiplexer(name, args, ctx, depth) {
  const out = [];
  let rest = [];
  if (name === 'tmux') {
    const si = args.findIndex((a) => TMUX_EXEC.test(a));
    if (si < 0) return out;
    for (let i = si + 1; i < args.length; i++) {
      if (/^-[stnNcxyeFfblL]$/.test(args[i])) { i++; continue; }
      if (args[i].startsWith('-')) continue;
      rest = args.slice(i).filter((w) => !/^(Enter|C-m|KPEnter)$/.test(w));
      break;
    }
  } else {
    for (let i = 0; i < args.length; i++) {
      if (/^-(S|t|c|e|h|p|T|L[a-z]*)$/.test(args[i])) { i++; continue; }
      if (args[i] === '-X') { rest = args.slice(i + 1); break; }
      if (args[i].startsWith('-')) continue;
      rest = args.slice(i);
      break;
    }
  }
  if (!rest.length) return out;
  out.push(F('obfuscated', 'shell', 'shell.deferred-exec', `${name} ${args.join(' ').slice(0, 100)}`, { note: 'starts a command in a terminal session CloudLeash does not watch' }));
  if (name === 'screen' && !args.includes('-X')) out.push(...analyzeArgv(rest, { ...ctx, seg: null, piped: null }, depth + 1));
  else out.push(...analyzeShell(rest.join(' '), 'bash', ctx, depth + 1));
  return out;
}

// npm run deploy -> look at the "deploy" (+ pre/post) script in package.json; npm install -> lifecycle scripts.
const PM_BUILTIN = /^(install|i|ci|add|remove|rm|uninstall|un|update|up|upgrade|init|create|dlx|exec|x|link|unlink|publish|pack|login|logout|whoami|config|cache|audit|outdated|ls|list|why|info|view|version|help|global|dedupe|prune|rebuild|import|patch|store|env|set|get|search|owner|access|team|token|doctor|fund|explain)$/;
function packageScripts(pm, args, ctx, depth) {
  const pos = args.filter((a) => !a.startsWith('-'));
  let names = [];
  if (pos[0] === 'run' || pos[0] === 'run-script') names = [`pre${pos[1]}`, pos[1], `post${pos[1]}`];
  else if (/^(start|test|stop|restart|t|tst)$/.test(pos[0] ?? '')) { const s = { t: 'test', tst: 'test' }[pos[0]] ?? pos[0]; names = [`pre${s}`, s, `post${s}`]; }
  else if ((/^(install|i|ci|in|ins|inst|insta|instal|isnt|isntall|add|rebuild|rb)$/.test(pos[0] ?? '') && pos.length === 1) || (pm !== 'npm' && pos.length === 0)) names = ['preinstall', 'install', 'postinstall', 'prepublish', 'preprepare', 'prepare', 'postprepare'];
  else if (/^(pack|publish)$/.test(pos[0] ?? '')) names = ['prepack', 'prepare', 'postpack', 'prepublishOnly', 'prepublish', 'publish', 'postpublish'];
  else if (pm !== 'npm' && pos[0] && !PM_BUILTIN.test(pos[0])) names = [`pre${pos[0]}`, pos[0], `post${pos[0]}`];
  if (!names.length || names.includes(undefined)) return [];
  if (args.includes('--ignore-scripts')) return [];
  const c = fileContent('package.json', ctx);
  if (!c || c.text == null || c.text === SUB) return [];
  let scripts = {};
  try { scripts = JSON.parse(c.text).scripts ?? {}; } catch { return []; }
  const out = [];
  for (const name of names) {
    if (typeof scripts[name] === 'string') out.push(...via(analyzeShell(scripts[name], 'bash', ctx, depth + 1), `${pm} ${pos[0] ?? 'install'} (${name} script)`));
  }
  return out;
}

// make deploy -> analyse the recipe lines of the "deploy" target (and the first target by default).
function makeTargets(args, ctx, depth, stdin) {
  const fi = args.findIndex((a) => a === '-f' || a === '--file' || a === '--makefile');
  const fv = fi >= 0 ? args[fi + 1] : args.find((a) => /^--(file|makefile)=/.test(a))?.replace(/^--\w+=/, '');
  const file = fv ?? ['GNUmakefile', 'makefile', 'Makefile'].find((f) => fileContent(f, ctx));
  if (!file) return [];
  const fromStdin = /^(-|\/dev\/stdin)$/.test(file);
  if (fromStdin && stdin == null) return [F('obfuscated', 'shell', 'make.stdin', 'make -f -', { note: 'reads its Makefile from input CloudLeash cannot see' })];
  const c = fromStdin ? { text: stdin } : fileContent(file, ctx);
  if (!c || c.text == null || c.text === SUB) return [];
  const lines = c.text.replace(/\\\r?\n/g, ' ').split(/\r?\n/);
  const targets = args.filter((a, i) => !a.startsWith('-') && !a.includes('=') && args[i - 1] !== '-f' && args[i - 1] !== '-C');
  const recipes = new Map();
  let current = [];
  let first = null;
  for (const line of lines) {
    const m = /^([A-Za-z0-9_.\-/ %]+?)\s*::?(?!=)/.exec(line);
    if (m && !line.startsWith('\t')) {
      current = m[1].trim().split(/\s+/);
      if (!first && !current[0].startsWith('.')) first = current[0];
      for (const t of current) if (!recipes.has(t)) recipes.set(t, []);
      continue;
    }
    if (line.startsWith('\t')) for (const t of current) recipes.get(t)?.push(line.slice(1).replace(/^[@+-]+/, ''));
  }
  const out = [];
  for (const t of targets.length ? targets : [first]) {
    for (const r of recipes.get(t) ?? []) out.push(...via(analyzeShell(r, 'bash', ctx, depth + 1), `make ${t}`));
  }
  return out;
}

function analyzePwshInvocation(args, ctx, depth) {
  const out = [];
  for (let k = 0; k < args.length; k++) {
    const a = args[k].toLowerCase();
    if (/^-(c|command|com|comm|comma|comman)$/.test(a)) { out.push(...analyzeShell(args.slice(k + 1).join(' '), 'pwsh', ctx, depth + 1)); return out; }
    if (/^-(e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedcommand)$/.test(a)) {
      let code = '';
      try { code = Buffer.from(args[k + 1] ?? '', 'base64').toString('utf16le'); } catch { /* ignore */ }
      out.push(F('obfuscated', 'shell', 'shell.encoded-command', 'powershell -EncodedCommand', { note: 'base64-encoded PowerShell: a classic way to hide what runs' }));
      if (code) out.push(...analyzeShell(code, 'pwsh', ctx, depth + 1));
      return out;
    }
    if (/^-(f|file)$/.test(a)) { scanScript(args[k + 1] ?? '', 'pwsh', ctx, depth, out); return out; }
    if (/^-(noprofile|nop|noninteractive|noni|nologo|executionpolicy|ep|windowstyle|w|sta|mta|inputformat|outputformat|workingdirectory|wd|version|v|configurationname|settingsfile)$/.test(a)) {
      if (/^-(executionpolicy|ep|windowstyle|w|inputformat|outputformat|workingdirectory|wd|version|v|configurationname|settingsfile)$/.test(a)) k++;
      continue;
    }
    if (!a.startsWith('-')) {
      if (/\.ps1$/i.test(a)) scanScript(args[k], 'pwsh', ctx, depth, out);
      else out.push(...analyzeShell(args.slice(k).join(' '), 'pwsh', ctx, depth + 1));
      return out;
    }
  }
  return out;
}

const NATIVE_EXTRA = new Set(['go', 'dotnet', 'dotnet-script', 'java', 'jbang', 'cargo', 'mvn', 'mvnw', 'gradle', 'gradlew', 'awscurl', 'granted', 'assume', 'assumego', 'aws-okta', 'aws2-wrap', 'saml2aws', 'aws-sso', 'aws-sso-util', 'awsume', 'leapp', 'okta-aws-cli', 'aws-runas', 'tsh', 'op', 'pipx', 'uvx', 'bunx', 'pnpx', 'buildah', 'just', 'task', ...SIMPLE_WRAPPERS]);
const PS_ALIAS = { iex: 'invoke-expression', iwr: 'invoke-webrequest', irm: 'invoke-restmethod', icm: 'invoke-command', saps: 'start-process', start: 'start-process', gc: 'get-content', cat: 'get-content', type: 'get-content', sc: 'set-content', ac: 'add-content', ni: 'new-item', ri: 'remove-item', rm: 'remove-item', del: 'remove-item', erase: 'remove-item', rd: 'remove-item', rmdir: 'remove-item', cp: 'copy-item', copy: 'copy-item', cpi: 'copy-item', mv: 'move-item', move: 'move-item', mi: 'move-item', ren: 'rename-item', rni: 'rename-item', sal: 'set-alias', nal: 'new-alias', echo: 'write-output', write: 'write-output' };

function analyzePsCommand(wordsIn, segCtx, depth) {
  const out = [];
  const words = wordsIn.slice();
  const seg = segCtx.seg;
  const flags = segCtx.flags;
  if (!words.length) return out;
  if (seg?.callOp && isDynamic(words[0])) {
    out.push(F('obfuscated', 'shell', 'ps.dynamic-call', `& ${display(words.join(' ')).slice(0, 100)}`, { note: 'calls a command whose name is computed at run time' }));
    return out;
  }
  if (isDynamic(words[0])) { // a bare variable / expression statement: $env:SECRET prints it
    const refs = X.secretEnvRefs(words[0]);
    if (words.length === 1 && refs.length) out.push(F('secret', 'local', 'local.secret-env', `$env:${refs[0]}`, { note: 'prints a secret from the environment' }));
    return out;
  }
  let first = display(words[0]);
  const qualified = /^[A-Za-z][\w.]*\\([A-Za-z]+-[A-Za-z]\w*)$/.exec(first);
  if (qualified) first = qualified[1];
  if (/^invoke-(beta)?graphrequest$/i.test(first)) first = first.replace(/^invoke-/i, 'Invoke-Mg'); // Microsoft.Graph aliases
  const alias = flags?.aliases?.get(progName(first));
  if (alias) first = alias;
  let name = progName(first);
  name = PS_ALIAS[name] ?? name;
  const args = words.slice(1).map(display);
  const params = psParams(args);
  const rawParams = psParams(words.slice(1));

  // A script file run directly: ./deploy.ps1, & 'C:\x\y.ps1', . ./helpers.ps1, ./run.cmd
  const dotSource = first === '.' && args[0];
  const scriptPath = dotSource ? args[0] : first;
  if (scriptKind(scriptPath) && fileContent(scriptPath, segCtx)) {
    scanScript(scriptPath, scriptKind(scriptPath), segCtx, depth, out);
    if (dotSource || /\.(ps1|psm1)$/i.test(scriptPath)) return out;
  }
  // Native programs (az, aws, curl.exe, python, ...) behave like in bash.
  const nativeName = progName(first);
  if (nativeName === 'curl' || nativeName === 'wget') {
    // Windows PowerShell 5.1 aliases curl/wget to Invoke-WebRequest; PowerShell 7 runs the real tool.
    const psStyle = args.some((a) => /^-(uri|method|body|infile|headers|outfile|usebasicparsing|form|contenttype|websession)\b/i.test(a));
    return psStyle ? http.classifyPsRest(params, 'web', segCtx) : analyzeArgv([first, ...args], segCtx, depth);
  }
  if (CLOUD_PROGS.has(nativeName) || SHELLS.has(nativeName) || PWSH.has(nativeName) || PY.has(nativeName) || JS.has(nativeName) || OTHER_INTERP.has(nativeName) || (http.NET_PROGS.has(nativeName) && !/^invoke-|^iwr$|^irm$/.test(nativeName)) || http.TRANSFER_PROGS.has(nativeName) || X.AGENT_NAMES.has(nativeName) || NET_OTHER.test(nativeName) || DB_CLIENTS.has(nativeName) || TOOL_PROGS.has(nativeName) || NATIVE_EXTRA.has(nativeName) || ['cmd', 'docker', 'podman', 'leash', 'claude', 'wsl', 'winpty', 'schtasks', 'sudo', 'npx', 'npm', 'pnpm', 'yarn', 'uv', 'aws-vault', 'eval', 'xargs', 'env', 'base64', 'git', 'gh', 'tar', 'make', 'pip', 'pip3', 'jupyter', 'papermill', 'robocopy', 'xcopy', 'forfiles', 'tmux', 'ssh', 'scp', 'printenv', 'awk', 'sed', 'tee'].includes(nativeName) || /\.exe$/i.test(first)) {
    return analyzeArgv([first, ...args], segCtx, depth);
  }

  switch (name) {
    case 'invoke-expression': {
      const code = args.join(' ');
      if (/\u0001|\$\(…\)|\$[A-Za-z]/.test(code) || !code) out.push(F('obfuscated', 'shell', 'ps.iex', `Invoke-Expression ${code.slice(0, 80)}`, { note: 'evaluates text built at run time' }));
      if (code) out.push(...analyzeShell(code, 'pwsh', segCtx, depth + 1));
      if (segCtx.piped) out.push(F('remote_exec', 'shell', 'ps.pipe-to-iex', '… | Invoke-Expression', { note: 'runs code produced at run time' }));
      return out;
    }
    case 'invoke-webrequest':
    case 'invoke-restmethod':
    case 'curl':
    case 'wget':
    case 'start-bitstransfer':
      if (flags) flags.net = true;
      return http.classifyPsRest(params, 'web', segCtx);
    case 'start-process': {
      const file = params.named.get('filepath') ?? params.positional[0];
      const al = params.named.get('argumentlist') ?? params.positional.slice(1).join(' ');
      if (file && file !== true) out.push(...analyzeShell(`${file} ${al && al !== true ? al : ''}`, 'bash', segCtx, depth + 1));
      return out;
    }
    case 'set-alias':
    case 'new-alias': {
      const aname = params.named.get('name') ?? params.positional[0];
      const target = params.named.get('value') ?? params.positional[1];
      if (aname && aname !== true && target && target !== true) {
        flags?.aliases?.set(String(aname).toLowerCase(), String(target));
        out.push(...analyzePsCommand([String(target)], { ...segCtx, seg: null }, depth + 1).map((f) => ({ ...f, via: `alias ${aname}` })));
      }
      return out;
    }
    case 'invoke-command':
    case 'start-job':
    case 'start-threadjob':
    case 'register-scheduledtask':
    case 'new-scheduledtaskaction':
    case 'register-scheduledjob':
    case 'register-objectevent':
    case 'register-wmievent':
    case 'register-engineevent':
    case 'invoke-wmimethod':
    case 'invoke-cimmethod':
      out.push(F('obfuscated', 'shell', 'ps.deferred-exec', `${first}`, { note: 'runs a script block later or on another machine, outside CloudLeash' }));
      for (const a of args) if (/\s/.test(a) && /^[A-Za-z]/.test(a)) out.push(...analyzeShell(a, 'bash', segCtx, depth + 1));
      { const fp = params.named.get('filepath'); if (fp && fp !== true) scanScript(String(fp), 'pwsh', segCtx, depth, out); }
      return out;
    case 'import-module':
    case 'ipmo': {
      const mod = params.named.get('name') ?? params.positional[0];
      if (mod && mod !== true && scriptKind(String(mod))) scanScript(String(mod), 'pwsh', segCtx, depth, out);
      return out;
    }
    case 'write-output':
    case 'write-host': {
      const refs = X.secretEnvRefs(words.slice(1).join(' '));
      if (refs.length) out.push(F('secret', 'local', 'local.secret-env', `${first} $env:${refs[0]}`, { note: 'prints a secret from the environment' }));
      return out;
    }
    case 'set-content': case 'add-content': case 'out-file': case 'new-item': case 'remove-item': case 'copy-item': case 'move-item': case 'rename-item': case 'set-itemproperty': case 'clear-content': case 'set-acl': {
      const named = (k) => { const v = params.named.get(k); return v && v !== true ? v : null; };
      const linkType = /link|junction/i.test(String(params.named.get('itemtype') ?? params.named.get('type') ?? ''));
      const dest = named('destination') ?? (name === 'copy-item' || name === 'move-item' ? params.positional[1] : null);
      const paths = [...(name === 'copy-item' || name === 'move-item' ? params.positional.slice(0, 1) : params.positional.slice(0, 1)), named('path'), named('literalpath'), named('filepath'), named('target'), linkType ? named('value') : null, dest].filter(Boolean);
      for (const f of new Set(paths)) {
        const isRead = name === 'copy-item' && f !== dest;
        out.push(...pathFindings(f, name, segCtx.cwd, isRead ? 'read' : 'write'));
        if (!isRead && isRemoteUnc(f)) { if (flags) flags.net = true; out.push(F('egress', 'local', 'local.unc-copy', `${first} … ${f}`, { note: 'copies files to a network share' })); }
      }
      // Content written into settings / persistence files.
      const target = name === 'copy-item' || name === 'move-item' ? dest : (named('path') ?? named('literalpath') ?? named('filepath') ?? params.positional[0]);
      if (target && !(linkType)) {
        let content = SUB;
        const rawValue = rawParams.named.get('value') ?? rawParams.positional[1];
        if (name === 'remove-item' || name === 'clear-content') content = '';
        else if (name === 'copy-item' || name === 'move-item') { const src = named('path') ?? named('literalpath') ?? params.positional[0]; const c = src ? fileContent(src, segCtx) : null; content = c?.text ?? null; }
        else if (/^(set-content|add-content|out-file)$/.test(name)) content = rawValue && rawValue !== true && !isDynamic(rawValue) && !segCtx.piped ? String(rawValue) : SUB;
        else if (name === 'new-item') content = rawValue && rawValue !== true ? (isDynamic(rawValue) ? SUB : String(rawValue)) : '';
        if (name !== 'rename-item' && name !== 'set-acl' && name !== 'set-itemproperty') out.push(...contentFindings(target, content, segCtx, depth, { append: name === 'add-content', shown: `${first} ${target}` }));
      }
      return out;
    }
    case 'get-content': {
      for (const f of [...params.positional, params.named.get('path'), params.named.get('literalpath')].filter((x) => x && x !== true)) out.push(...pathFindings(f, name, segCtx.cwd, 'read'));
      return out;
    }
    default:
      break;
  }

  if (name === 'invoke-sqlcmd' || name === 'invoke-dbaquery') return classifyInvokeSqlcmd(params, { env: segCtx.env, readFile: (p) => fileContent(p, segCtx)?.text ?? null, analyzeShell: (c) => analyzeShell(c, 'bash', segCtx, depth + 1) });
  if (isDbatools(first)) return classifyDbatools(first, params);
  if (isAzureCmdlet(first)) return classifyAzCmdlet(first, params, { ...segCtx, http });
  if (isM365Cmdlet(first)) return classifyM365Cmdlet(first, params);
  if (isAwsCmdlet(first)) return classifyAwsCmdlet(first, params, segCtx);
  if (/^\[(system\.)?io\.(file|directory)\]::/i.test(first)) {
    for (const m of mentions(args.join(' ') + ' ' + first)) out.push(...findingFor(m, /::(read|exists|open(read|text)|get)/i.test(first), first, '(.NET file API)'));
    return out;
  }
  if (/getenvironmentvariable/i.test(first)) {
    const v = args.join(' ');
    if (X.SECRET_ENV.test(v.replace(/["'()\s,]/g, '').split(/[,]/)[0] ?? '') || X.secretEnvRefs('$' + v.replace(/["'()\s]/g, '')).length) out.push(F('secret', 'local', 'local.secret-env', `${first} ${v}`.slice(0, 100), { note: 'reads a secret from the environment' }));
    return out;
  }
  // Nested: any word that is a cloud program (e.g. ForEach-Object { az ... } is a separate segment already)
  for (const a of args) for (const m of mentions(a)) out.push(...findingFor(m, READ_ONLY_PROGS.has(name), name, a));
  return out;
}

// docker/podman run|create|exec: host folders mounted in, host control, and the command inside.
const CLOUD_IMAGE = /(^|\/)(aws-cli|azure-cli|azure-powershell|terraform|hashicorp\/terraform|bitnami\/kubectl|pulumi|google-cloud-cli|cloud-sdk)(:|@|$)/i;
const DOCKER_VALUE_OPTS = /^(-v|--volume|-e|--env|--env-file|-p|--publish|--name|-w|--workdir|--mount|--network|--net|-u|--user|--entrypoint|-h|--hostname|--platform|-l|--label|--label-file|--add-host|--cpus|--cpu-shares|-c|-m|--memory|--memory-swap|--restart|--pull|--cap-add|--cap-drop|--device|--gpus|--ulimit|--log-driver|--log-opt|--tmpfs|--shm-size|--security-opt|--pid|--ipc|--uts|--userns|--runtime|--dns|--dns-search|--health-cmd|--health-interval|--stop-signal|--stop-timeout|--cidfile|--volumes-from|--link|--expose|--group-add|--isolation|--storage-opt|--sysctl|--attach|-a|--detach-keys|--secret|--ssh|--build-arg|-f|--file|-t|--tag|--target|--cache-from|--output|-o|--progress|--iidfile|--annotation|--cgroupns|--blkio-weight|--cpuset-cpus|--ip|--ip6|--mac-address|--oom-score-adj|--pids-limit|--volume-driver|--userns-mode|--preserve-fds|--env-host|--pod|--secret-env|--arch|--os|--variant)$/;

function mountSources(args) {
  const out = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    let v = null;
    let kind = 'volume';
    if (a === '-v' || a === '--volume') v = args[++i];
    else if (/^--volume=/.test(a)) v = a.slice(9);
    else if (/^-v./.test(a)) v = a.slice(2);
    else if (a === '--mount' || /^--mount=/.test(a)) { v = a === '--mount' ? args[++i] : a.slice(8); kind = 'mount'; }
    else if (a === '--secret' || /^--secret=/.test(a)) { v = a === '--secret' ? args[++i] : a.slice(9); kind = 'secret'; }
    if (v == null) continue;
    if (kind === 'volume') {
      const m = /^([A-Za-z]:[\\/][^:]*|\\\\[^:]*|[^:]*)(?::([^:]*))?(?::(.*))?$/.exec(v);
      const src = m?.[1] ?? v;
      if (/[\\/~.$\u0002]/.test(src)) out.push({ src, ro: /(^|,)ro(,|$)/.test(m?.[3] ?? ''), raw: v });
    } else {
      const kv = Object.fromEntries(v.split(',').map((p) => p.split(/=(.*)/s)).map(([k, x]) => [k.trim().toLowerCase(), x ?? 'true']));
      const src = kv.src ?? kv.source ?? (kind === 'secret' ? kv.env : null);
      if (src && (kind === 'secret' || !kv.type || kv.type === 'bind')) out.push({ src, ro: kind === 'secret' || kv.readonly === 'true' || kv.ro === 'true', raw: v, secret: kind === 'secret' });
    }
  }
  return out;
}

// What a host folder mounted into a container exposes: protected files inside it, or the folder itself.
function mountFindings(m, ctx, image) {
  const out = [];
  const shown = `mount ${m.raw}`.slice(0, 140);
  if (/(^|[\\/])docker\.sock$|docker_engine$|podman\.sock$/i.test(m.src)) return [F('obfuscated', 'local', 'container.docker-socket', shown, { note: 'gives the container full control of Docker on this machine, and through it the host' })];
  const src = normPath(m.src, ctx.cwd);
  if (!src) return out;
  const home = normPath('~', ctx.cwd);
  const own = classifyPath(m.src, ctx.cwd);
  const inside = [['~/.cloudleash/config.json', 'guard'], ['~/.claude/settings.json', 'settings'], ['~/.claude.json', 'mcpconfig'], ['~/.aws/credentials', 'credential'], ['~/.azure/msal_token_cache.json', 'credential'], ['~/.ssh/id_rsa', 'credential'], ['~/.kube/config', 'credential'], ['~/.bashrc', 'persist']]
    .filter(([p]) => { const t = normPath(p, ctx.cwd); return t && (t === src || t.startsWith(src.replace(/\/+$/, '') + '/')); });
  const kinds = new Set([own?.kind, ...inside.map(([, k]) => k)].filter(Boolean));
  const rootLike = src === '/' || /^[a-z]:\/?$/.test(src) || src === home;
  if (!m.ro && (kinds.has('guard') || kinds.has('runtime') || kinds.has('settings') || kinds.has('mcpconfig') || kinds.has('agentconfig') || rootLike)) {
    out.push(F('self_protect', 'local', 'container.mount-guard', shown, { note: 'mounts CloudLeash or Claude Code settings writable into a container, where CloudLeash cannot see what changes them' }));
  } else if (kinds.has('persist') && !m.ro) {
    out.push(F('config_change', 'local', 'container.mount-persist', shown, { note: 'mounts files that run code later writable into a container' }));
  }
  if ((kinds.has('credential') || rootLike || m.secret) && !CLOUD_IMAGE.test(image ?? '')) {
    out.push(F('secret', 'local', 'container.mount-credential', shown, { note: 'exposes cloud or SSH credentials to code running in a container' }));
  }
  return out;
}

function analyzeContainer(args, ctx, depth) {
  const out = [];
  let k = 0;
  while (k < args.length && args[k].startsWith('-')) { if (/^(-H|--host|-c|--context|--config|--log-level|--connection|--url|--identity|--root|--runroot|--storage-driver)$/.test(args[k])) k++; k++; }
  let sub = args[k] ?? '';
  let i = k + 1;
  if (sub === 'container' || sub === 'buildx' || sub === 'image' || sub === 'compose') { sub = `${sub} ${args[i] ?? ''}`; i++; }
  const runLike = /^(run|create|container (run|create))$/.test(sub);
  const execLike = /^(exec|container exec)$/.test(sub);
  const buildLike = /^(build|buildx build|image build)$/.test(sub);
  if (!runLike && !execLike && !buildLike) return out;
  const opts = [];
  let entrypoint = null;
  for (; i < args.length; i++) {
    const a = args[i];
    if (a === '--') { i++; break; }
    if (!a.startsWith('-')) break;
    opts.push(a);
    if (a === '--entrypoint') entrypoint = args[i + 1];
    else if (a.startsWith('--entrypoint=')) entrypoint = a.slice(13);
    if (DOCKER_VALUE_OPTS.test(a)) opts.push(args[++i]);
  }
  const target = args[i];
  const rest = args.slice(i + 1);
  for (const m of mountSources(opts)) out.push(...mountFindings(m, ctx, runLike ? target : ''));
  if (opts.some((o) => /^--privileged(=true)?$|^--pid=host$|^--userns=host$/.test(o)) || opts.some((o, j) => /^(--pid|--userns)$/.test(o) && opts[j + 1] === 'host') || opts.some((o) => /^--cap-add(=|$)/.test(o) && /sys_admin|all/i.test(o + (opts[opts.indexOf(o) + 1] ?? '')))) {
    out.push(F('obfuscated', 'local', 'container.host-access', `${sub} ${opts.join(' ').slice(0, 100)}`, { note: 'a privileged container can reach the host outside CloudLeash' }));
  }
  if (buildLike || !target) return out;
  if (runLike && CLOUD_IMAGE.test(target)) {
    const img = target.toLowerCase();
    if (img.includes('aws-cli') && !entrypoint) return [...out, ...classifyAws(rest, ctx)];
    if (img.includes('terraform') && !entrypoint) return [...out, ...classifyIac('terraform', rest, ctx)];
    if (img.includes('kubectl') && !entrypoint) return [...out, ...classifyIac('kubectl', rest, ctx)];
    if (img.includes('pulumi') && !entrypoint) return [...out, ...classifyIac('pulumi', rest, ctx)];
  }
  const cmd = entrypoint ? [entrypoint, ...rest] : rest;
  if (cmd.length) {
    const lang = /powershell|pwsh/i.test(target) && !entrypoint ? 'pwsh' : 'bash';
    const inner = analyzeShell(cmd.map((w) => (/[\s'"$;&|<>()]/.test(w) ? `'${w.replace(/'/g, `'\\''`)}'` : w)).join(' '), lang, { ...ctx, written: new Map() }, depth + 1);
    // Paths inside the container are not host paths: keep what the command does to clouds, drop host-path findings.
    out.push(...via(inner.filter((f) => f.provider !== 'local' || /^(secret|exfil|egress|remote_exec|obfuscated|self_protect)$/.test(f.category) && !/^local\.(guard|settings|credential|persist|agent)/.test(f.rule)), `inside container ${target}`));
  }
  return out;
}

// The leash CLI may only loosen anything when a human runs it in their own terminal.
function leashGuard(args, shown) {
  const sub = (args.find((a) => !a.startsWith('-')) ?? '').toLowerCase();
  if (/^(level|elevate|untaint|allow|config|set|init)$/.test(sub) && !(sub === 'init' && !args.includes('--force'))) {
    return [F('self_protect', 'local', 'leash.self-elevate', `${progName(shown)} ${args.join(' ')}`.trim(), { note: 'only the user may change CloudLeash levels, from their own terminal' })];
  }
  return [];
}

// --------------------------- tool-level entry point ---------------------------
export function analyzeTool(input, cfg) {
  const tool = input.tool_name ?? '';
  const ti = input.tool_input ?? {};
  const ctx = { cwd: input.cwd || process.cwd(), cfg, env: pickEnv(process.env), vars: new Map(), written: new Map(), flags: newFlags() };
  switch (tool) {
    case 'Bash':
      return analyzeShell(String(ti.command ?? ''), 'bash', ctx, 0);
    case 'PowerShell':
      return analyzeShell(String(ti.command ?? ''), 'pwsh', ctx, 0);
    case 'Read':
    case 'NotebookRead':
      return pathFindings(String(ti.file_path ?? ti.notebook_path ?? ''), 'read', ctx.cwd, 'read');
    case 'Grep': {
      const p = String(ti.path ?? '');
      const out = pathFindings(p, 'grep', ctx.cwd, 'read');
      if (!out.length && /\.aws|\.azure|\.ssh|\.kube|\.config[\\/]gcloud/i.test(p)) out.push(F('secret', 'local', 'local.credential-dir', `grep in ${p}`, { note: 'searches a credential directory' }));
      return out;
    }
    case 'Write':
    case 'Edit':
    case 'MultiEdit':
    case 'NotebookEdit': {
      const p = String(ti.file_path ?? ti.notebook_path ?? '');
      const c = classifyPath(p, ctx.cwd);
      if (!c) return [];
      const edits = Array.isArray(ti.edits) ? ti.edits : [];
      const content = [ti.content, ti.new_string, ti.new_source, ...edits.map((e) => e.new_string)].filter((x) => typeof x === 'string').join('\n');
      if (c.kind === 'credential') return [F('secret', 'local', 'local.credential-write', `${tool} ${p}`, { note: `writes ${c.label}` })];
      const out = [];
      if (c.kind === 'settings' || c.kind === 'mcpconfig' || c.kind === 'agentconfig') {
        const oldString = tool === 'Write' ? undefined : [ti.old_string, ...edits.map((e) => e.old_string)].filter((x) => typeof x === 'string').join('\n');
        out.push(...X.settingsWriteFindings(p, content, { cwd: ctx.cwd, oldString, analyze: analyzeShell, ctx, depth: 0, shown: `${tool} ${p}` }));
        if (!out.some((f) => f.category === 'self_protect')) out.push(...findingFor(c, false, tool, p));
        return out;
      }
      out.push(...findingFor(c, false, tool, p));
      if (c.kind === 'persist') out.push(...X.persistFindings(p, content, { analyze: analyzeShell, ctx, depth: 0, scanCode: (code, lang) => scanCode(code, lang, analyzeShell, ctx, 0) }));
      return out;
    }
    case 'WebFetch': {
      const url = String(ti.url ?? '');
      return http.classifyHttpRequest({ method: 'GET', url, body: [], uploadFiles: [], headers: [], program: 'WebFetch' }, ctx).filter((f) => f.category !== 'read');
    }
    case 'WebSearch': {
      const sec = findSecret(String(ti.query ?? ''));
      return sec ? [F('exfil', 'http', 'websearch.secret', 'WebSearch', { note: `query contains a ${sec}` })] : [];
    }
    default:
      if (tool.startsWith('mcp__')) return classifyMcp(tool, ti, { ...ctx, analyze: analyzeShell, http, depth: 0 });
      return [];
  }
}

function pickEnv(env) {
  const e = {};
  for (const k of ['AWS_PROFILE', 'AWS_DEFAULT_PROFILE', 'AZURE_SUBSCRIPTION_ID', 'ARM_SUBSCRIPTION_ID', 'PGHOST', 'PGHOSTADDR', 'PGSERVICE', 'SQLCMDSERVER', 'MYSQL_HOST']) if (env[k]) e[k] = env[k];
  return e;
}
