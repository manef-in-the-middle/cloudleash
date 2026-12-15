// Turn a tool call into findings. Shell commands (Bash and PowerShell) are parsed into
// every command they would run; each command is dispatched to the rule modules.
import fs from 'node:fs';
import path from 'node:path';
import { parseBash, resolveVars, display, isDynamic, SUB } from './bash.mjs';
import { parsePwsh, psParams } from './pwsh.mjs';
import { progName, normPath } from './util.mjs';
import { F } from './rules/common.mjs';
import { classifyAz, classifyAzcopy, classifyAzCmdlet, isAzureCmdlet } from './rules/azure.mjs';
import { classifyAws, classifyAwsCmdlet, isAwsCmdlet } from './rules/aws.mjs';
import { classifyIac, IAC_PROGS } from './rules/iac.mjs';
import * as http from './rules/http.mjs';
import { scanCode } from './rules/sdk.mjs';
import { classifyMcp } from './rules/mcp.mjs';
import { pathFindings, classifyPath, mentions, findingFor, READ_ONLY_PROGS, DISARM } from './rules/local.mjs';
import { findSecret } from './secrets.mjs';

const MAX_DEPTH = 6;

export const CLOUD_PROGS = new Set(['az', 'aws', 'azcopy', ...IAC_PROGS]);
const SHELLS = new Set(['bash', 'sh', 'zsh', 'dash', 'ksh', 'fish', 'ash', 'busybox', 'mksh', 'git-bash']);
const PWSH = new Set(['pwsh', 'powershell', 'pwsh-preview']);
const PY = new Set(['python', 'python3', 'py', 'pypy', 'pypy3', 'python2', 'ipython']);
const JS = new Set(['node', 'deno', 'bun', 'tsx', 'ts-node', 'nodejs']);
const OTHER_INTERP = new Set(['ruby', 'perl', 'php', 'lua', 'Rscript', 'osascript', 'jshell', 'groovy']);
// Programs whose arguments are data, not commands: skip the nested-command scan.
const PRINT_SAFE = new Set(['echo', 'printf', 'write-host', 'write-output', 'man', 'help', 'which', 'where', 'whereis', 'type', 'grep', 'egrep', 'rg', 'ag', 'findstr', 'select-string', 'sls', 'cat', 'less', 'head', 'tail', 'wc', 'sort', 'uniq', 'cut', 'tr', 'jq', 'yq', 'diff', 'ls', 'dir', 'pwd', 'cd', 'test', '[', '[[', 'true', 'false', 'sleep', 'date', 'read', 'history', 'code', 'vim', 'vi', 'nano', 'notepad', 'git', 'gh', 'awk', 'sed', 'tee', 'mkdir', 'touch', 'cp', 'mv', 'rm', 'chmod', 'npm', 'pnpm', 'yarn', 'pip', 'pip3', 'brew', 'apt', 'apt-get', 'winget', 'choco', 'scoop', 'dotnet', 'go', 'cargo', 'make', 'docker-compose', 'leash', 'claude', 'set', 'export', 'unset', 'alias', 'local', 'declare', 'out-file', 'set-content', 'add-content', 'new-item']);
const KEYWORDS = new Set(['then', 'do', 'else', 'elif', 'if', 'while', 'until', '!', 'time', 'fi', 'done', 'esac', 'in', '{', '}', 'function', 'coproc']);
const SCHEDULERS = new Set(['at', 'batch', 'crontab', 'schtasks', 'systemd-run', 'launchctl', 'register-scheduledtask', 'new-scheduledtaskaction', 'register-scheduledjob', 'start-job', 'start-threadjob', 'invoke-command', 'icm', 'start-process', 'saps', 'start']);
const SIMPLE_WRAPPERS = new Set(['sudo', 'doas', 'nohup', 'nice', 'ionice', 'time', 'stdbuf', 'chronic', 'unbuffer', 'caffeinate', 'command', 'builtin', 'exec', 'winpty', 'env', 'timeout', 'xargs', 'watch', 'parallel', 'retry', 'gtimeout', 'torsocks', 'proxychains', 'proxychains4', 'strace', 'ltrace', 'dotenv', 'with-env', 'runas']);
const WRAPPER_VALUE_OPTS = new Set(['-u', '-g', '-h', '-p', '-C', '-D', '-r', '-t', '-n', '-I', '-P', '-L', '-d', '-E', '-s', '-a', '-k', '-c', '--signal', '--kill-after', '--user', '--group', '--chdir', '--unset', '-i0', '--max-args', '--max-procs', '--delimiter', '--arg-file', '--interval', '-e']);

// ctx: { cwd, cfg, env, vars, written: Map<path, content>, depth }
export function analyzeShell(src, lang, ctx, depth = 0) {
  if (depth > MAX_DEPTH) return [F('obfuscated', 'shell', 'shell.too-deep', 'deeply nested command', { note: 'more nesting than CloudLeash follows' })];
  const parsed = lang === 'pwsh' ? parsePwsh(src) : parseBash(src);
  const out = [];
  for (const s of parsed.subs) out.push(...analyzeShell(s, lang, ctx, depth + 1));
  if (parsed.flags.has('dynamic_call')) out.push(F('obfuscated', 'shell', 'ps.dynamic-call', '& ( … ) / .( … )', { note: 'calls a command whose name is built at run time' }));
  if (parsed.flags.has('ansi_c_escape')) out.push(F('obfuscated', 'shell', 'shell.ansi-c', "$'\\x..' escapes", { note: 'hex/octal escapes are a common way to hide a command' }));

  const vars = new Map(ctx.vars ?? []);
  const written = new Map(ctx.written ?? []);
  const segs = parsed.segments;
  // Files created by this same command (heredoc / redirection) before being run.
  for (const seg of segs) {
    for (const r of seg.redirects) {
      if (!/^>|^&>/.test(r.op)) continue;
      const body = seg.heredocs.map((h) => h.body).join('\n') || (seg.herestring ?? null) || (/^(echo|printf)$/.test(progName(seg.words[0])) ? seg.words.slice(1).join(' ') : null);
      written.set(normPath(display(r.target), ctx.cwd), body ?? SUB);
    }
    if (progName(seg.words[0]) === 'tee' && seg.heredocs.length) for (const w of seg.words.slice(1)) if (!w.startsWith('-')) written.set(normPath(w, ctx.cwd), seg.heredocs.map((h) => h.body).join('\n'));
    if (/^(set-content|out-file|add-content|sc|ac)$/.test(progName(seg.words[0]))) {
      const pp = psParams(seg.words.slice(1));
      const target = pp.named.get('path') ?? pp.named.get('filepath') ?? pp.positional[0];
      const value = pp.named.get('value') ?? pp.positional[1];
      if (target && target !== true) written.set(normPath(display(target), ctx.cwd), value && value !== true ? value : SUB);
    }
  }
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
      if (!words.length) { for (const [k, v] of Object.entries(env)) vars.set(k, v); return; }
      if (/^(export|declare|typeset|local|readonly)$/.test(words[0])) {
        for (const w of words.slice(1)) { const m = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/s.exec(w); if (m) vars.set(m[1], m[2]); }
        return;
      }
    } else {
      // $x = 'value'  (PowerShell assignment)
      if (/^\u0002[^\u0002]+\u0002$/.test(seg.words[0] ?? '') && words[1] === '=') {
        const name = seg.words[0].slice(1, -1);
        const value = words.slice(2).join(' ');
        if (!isDynamic(value) && words.length === 3) vars.set(name, value);
        if (words.length > 2 && !/^[\u0001\u0002]/.test(words[2]) && !seg.quoted[2]) {
          words = words.slice(2); // $x = Get-Something ...  -> analyse the right-hand side
        } else return;
      }
    }
    const piped = seg.sep === '|' ? segs[idx - 1] : null;
    const segCtx = { ...sub, env: { ...(ctx.env ?? {}), ...envFromVars(vars), ...env }, seg, piped, lang };
    try {
      out.push(...(lang === 'pwsh' ? analyzePsCommand(words, segCtx, depth) : analyzeArgv(words, segCtx, depth)));
    } catch (e) {
      out.push(F('unknown', 'shell', 'shell.analysis-error', display(words.join(' ')).slice(0, 120), { note: `CloudLeash could not analyse this part (${e.message})` }));
    }
    for (const r of seg.redirects) {
      if (r.op === '<<' || r.op === '<<-') continue;
      const target = display(r.target);
      const isWrite = r.op.includes('>');
      out.push(...pathFindings(target, isWrite ? 'redirect' : 'cat', ctx.cwd, isWrite ? 'write' : 'read'));
      const body = written.get(normPath(target, ctx.cwd));
      if (isWrite && classifyPath(target, ctx.cwd)?.kind === 'settings' && (body === SUB || DISARM.test(String(body ?? words.join(' '))))) {
        out.push(F('self_protect', 'local', 'local.disarm', `write ${target}`, { note: 'writes settings that switch guardrails off, or content CloudLeash cannot see' }));
      }
    }
  });

  // A command line that reads a credential file and also talks to the network: exfiltration.
  if (depth === 0) {
    const cred = out.find((f) => f.rule === 'local.credential-file');
    const net = out.find((f) => f.category === 'egress' || f.category === 'remote_exec');
    if (cred && net) out.push(F('exfil', 'local', 'local.credential-and-network', `${cred.summary} + ${net.summary}`, { note: 'reads a credential store and sends data out in the same command' }));
  }
  return out;
}

function envFromVars(vars) {
  const e = {};
  for (const [k, v] of vars) {
    const key = k.replace(/^env:/i, '').toUpperCase();
    if (/^(AWS_PROFILE|AWS_DEFAULT_PROFILE|AZURE_SUBSCRIPTION_ID|ARM_SUBSCRIPTION_ID)$/.test(key)) e[key] = v;
  }
  return e;
}

function stripKeywords(words) {
  let k = 0;
  while (k < words.length && KEYWORDS.has(words[k])) k++;
  if (words[k] === 'function' || /^\w+\(\)$/.test(words[k] ?? '')) return [];
  return words.slice(k);
}

function unwrap(argv, segCtx) {
  let a = argv.slice();
  for (let guard = 0; guard < 12 && a.length; guard++) {
    const n = progName(a[0]);
    if (SIMPLE_WRAPPERS.has(n)) {
      a.shift();
      if (n === 'timeout' || n === 'gtimeout') { while (a[0]?.startsWith('-')) a.shift(); a.shift(); continue; }
      if (n === 'watch') { while (a[0]?.startsWith('-')) { const o = a.shift(); if (/^-n$|^--interval$/.test(o)) a.shift(); } continue; }
      if (n === 'runas') { while (a[0]?.startsWith('/')) a.shift(); if (a.length === 1) { return { prog: '__inline', args: [a[0]] }; } continue; }
      while (a.length && (a[0].startsWith('-') || (n === 'env' && /^[A-Za-z_]\w*=/.test(a[0])))) {
        const o = a.shift();
        if (n === 'env' && /^[A-Za-z_]\w*=/.test(o)) { const [k, ...v] = o.split('='); segCtx.env[k] = v.join('='); continue; }
        if (WRAPPER_VALUE_OPTS.has(o) && a.length > 1) a.shift();
      }
      continue;
    }
    if (n === 'aws-vault' && a[1] === 'exec') {
      segCtx.env.AWS_PROFILE = a[2];
      const dd = a.indexOf('--');
      a = dd > 0 ? a.slice(dd + 1) : a.slice(3);
      continue;
    }
    if (n === 'op' && a[1] === 'run') { const dd = a.indexOf('--'); a = dd > 0 ? a.slice(dd + 1) : a.slice(2); continue; }
    if (/^(npx|bunx|pnpx|uvx|pipx)$/.test(n)) {
      a.shift();
      if (n === 'pipx' && a[0] === 'run') a.shift();
      while (a[0]?.startsWith('-')) { const o = a.shift(); if (/^(-p|--package|--from|--with)$/.test(o)) a.shift(); }
      a[0] = (a[0] ?? '').replace(/@[\w.^~-]+$/, '').replace(/^aws-cdk$/, 'cdk').replace(/^@?[\w-]*\/?cdktf-cli$/, 'cdktf');
      continue;
    }
    if (/^(pnpm|yarn|bun)$/.test(n) && /^(dlx|exec|x)$/.test(a[1] ?? '')) { a = a.slice(2); continue; }
    if (/^(uv|poetry|pipenv|pdm|rye|hatch|conda|mamba)$/.test(n) && a[1] === 'run') {
      a = a.slice(2);
      while (a[0]?.startsWith('-')) { const o = a.shift(); if (/^(--with|-n|--name|-p|--prefix|--python|--env)$/.test(o)) a.shift(); }
      continue;
    }
    if (n === 'bundle' && a[1] === 'exec') { a = a.slice(2); continue; }
    if (n === 'wsl' || n === 'wsl.exe') {
      a.shift();
      while (a[0]?.startsWith('-')) { const o = a.shift(); if (/^(-d|--distribution|-u|--user|--cd)$/.test(o)) a.shift(); if (o === '-e' || o === '--exec' || o === '--') break; }
      continue;
    }
    break;
  }
  return { prog: a[0] ?? '', args: a.slice(1) };
}

function fileContent(p, ctx) {
  const key = normPath(p, ctx.cwd);
  if (ctx.written?.has(key)) return { text: ctx.written.get(key), sameCommand: true };
  try {
    const abs = path.isAbsolute(p) ? p : path.join(ctx.cwd || process.cwd(), p);
    const st = fs.statSync(abs);
    if (!st.isFile() || st.size > 1_000_000) return null;
    return { text: fs.readFileSync(abs, 'utf8') };
  } catch { return null; }
}

function scanScript(file, kind, ctx, depth, out) {
  const c = fileContent(file, ctx);
  if (!c) return;
  if (c.text === SUB) { out.push(F('obfuscated', 'shell', 'shell.generated-script', `runs ${file}, generated in the same command`, { note: 'contents not visible before it runs' })); return; }
  if (kind === 'bash') out.push(...analyzeShell(c.text, 'bash', ctx, depth + 1));
  else if (kind === 'pwsh') out.push(...analyzeShell(c.text, 'pwsh', ctx, depth + 1));
  else out.push(...scanCode(c.text, kind, analyzeShell, ctx, depth));
}

function scriptKind(file) {
  const f = String(file).toLowerCase();
  if (/\.ps1$|\.psm1$/.test(f)) return 'pwsh';
  if (/\.(py|pyw)$/.test(f)) return 'python';
  if (/\.(m?js|cjs|ts|mts|cts|jsx|tsx)$/.test(f)) return 'javascript';
  if (/\.(sh|bash|zsh|ksh)$/.test(f)) return 'bash';
  if (/\.(rb|pl|php|lua|go|cs|java)$/.test(f)) return 'code';
  return null;
}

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

  // Something piped into an interpreter: curl ... | sh, base64 -d | bash, echo ... | pwsh
  if (segCtx.piped && (SHELLS.has(name) || PWSH.has(name) || PY.has(name) || JS.has(name) || name === 'iex' || name === 'invoke-expression') && !args.some((x) => !x.startsWith('-') && x !== '-')) {
    const prev = stripKeywords(segCtx.piped.words.map(display));
    const pn = progName(unwrap(prev, { env: {} }).prog);
    if (http.NET_PROGS.has(pn)) out.push(F('remote_exec', 'shell', 'shell.pipe-to-shell', `${pn} … | ${name}`, { note: 'downloads code and runs it unseen' }));
    else if (/^(echo|printf|cat)$/.test(pn) && pn !== 'cat') out.push(...analyzeShell(prev.slice(1).join(' '), PWSH.has(name) ? 'pwsh' : 'bash', ctx, depth + 1));
    else out.push(F('obfuscated', 'shell', 'shell.pipe-to-interpreter', `${pn} … | ${name}`, { note: 'the code that runs is produced at run time' }));
  }
  // Heredoc / here-string fed to an interpreter.
  const stdinCode = [...(seg?.heredocs ?? []).map((h) => h.body), ...(seg?.herestring != null ? [seg.herestring] : [])];
  if (stdinCode.length && (SHELLS.has(name) || PWSH.has(name) || PY.has(name) || JS.has(name) || SCHEDULERS.has(name))) {
    for (const code of stdinCode) {
      if (SHELLS.has(name) || SCHEDULERS.has(name)) out.push(...analyzeShell(code, 'bash', ctx, depth + 1));
      else if (PWSH.has(name)) out.push(...analyzeShell(code, 'pwsh', ctx, depth + 1));
      else out.push(...scanCode(code, PY.has(name) ? 'python' : 'javascript', analyzeShell, ctx, depth));
    }
  }

  switch (true) {
    case name === '__inline':
      out.push(...analyzeShell(args[0], 'bash', ctx, depth + 1));
      break;
    case name === 'az':
      out.push(...classifyAz(args, { ...ctx, http }));
      break;
    case name === 'aws':
      out.push(...classifyAws(args, ctx));
      break;
    case name === 'azcopy':
      out.push(...classifyAzcopy(args));
      break;
    case IAC_PROGS.has(name):
      out.push(...classifyIac(name, args, ctx));
      break;
    case http.NET_PROGS.has(name):
      out.push(...http.classifyNetCommand(name, args, ctx));
      break;
    case http.TRANSFER_PROGS.has(name):
      out.push(...http.classifyTransfer(name, args, ctx));
      if (name === 'ssh') { const cmd = args.filter((x) => !x.startsWith('-')).slice(1).join(' '); if (cmd) out.push(...analyzeShell(cmd, 'bash', ctx, depth + 1)); }
      break;
    case SHELLS.has(name): {
      const ci = args.findIndex((x) => /^-[a-z]*c[a-z]*$/.test(x));
      if (ci >= 0 && args[ci + 1] !== undefined) out.push(...analyzeShell(args[ci + 1], 'bash', ctx, depth + 1));
      else { const f = args.find((x) => !x.startsWith('-')); if (f) scanScript(f, 'bash', ctx, depth, out); }
      break;
    }
    case PWSH.has(name):
      out.push(...analyzePwshInvocation(args, ctx, depth));
      break;
    case name === 'cmd': {
      const ci = args.findIndex((x) => /^\/[ck]$/i.test(x));
      if (ci >= 0) out.push(...analyzeShell(args.slice(ci + 1).join(' '), 'bash', ctx, depth + 1));
      break;
    }
    case PY.has(name): {
      const ci = args.indexOf('-c');
      const mi = args.indexOf('-m');
      if (ci >= 0) out.push(...scanCode(args[ci + 1], 'python', analyzeShell, ctx, depth));
      else if (mi >= 0) {
        const mod = args[mi + 1];
        if (mod === 'awscli') out.push(...classifyAws(args.slice(mi + 2), ctx));
        else if (mod === 'azure.cli') out.push(...classifyAz(args.slice(mi + 2), { ...ctx, http }));
      } else { const f = args.find((x) => !x.startsWith('-')); if (f) scanScript(f, 'python', ctx, depth, out); }
      break;
    }
    case JS.has(name): {
      const ei = args.findIndex((x) => /^(-e|--eval|-p|--print|eval)$/.test(x));
      if (ei >= 0) out.push(...scanCode(args[ei + 1], 'javascript', analyzeShell, ctx, depth));
      else {
        const f = args.find((x) => !x.startsWith('-') && x !== 'run');
        if (f && /leash(\.mjs)?$/i.test(f.replace(/\\/g, '/'))) out.push(...leashGuard(args.slice(args.indexOf(f) + 1), f));
        else if (f) scanScript(f, scriptKind(f) ?? 'javascript', ctx, depth, out);
      }
      break;
    }
    case OTHER_INTERP.has(name): {
      const ei = args.findIndex((x) => /^-e$|^-r$/.test(x));
      if (ei >= 0) out.push(...scanCode(args[ei + 1], name, analyzeShell, ctx, depth));
      break;
    }
    case name === 'eval': {
      const code = args.join(' ');
      if (/\u0001|\$\(…\)/.test(code)) out.push(F('obfuscated', 'shell', 'shell.eval-dynamic', `eval ${code.slice(0, 80)}`, { note: 'evaluates text built at run time' }));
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
    case /^(docker|podman|nerdctl|finch)$/.test(name):
      out.push(...analyzeContainer(args, ctx, depth));
      break;
    case name === 'leash':
      out.push(...leashGuard(args, 'leash'));
      break;
    case name === 'claude':
      out.push(...claudeGuard(args));
      break;
    case SCHEDULERS.has(name):
      out.push(F('obfuscated', 'shell', 'shell.deferred-exec', `${name} ${args.join(' ').slice(0, 100)}`, { note: 'schedules or spawns a command that runs later / elsewhere, outside CloudLeash' }));
      for (const a of args) if (/\s/.test(a) && /\b(az|aws|terraform|kubectl|azcopy)\s/.test(a)) out.push(...analyzeShell(a, 'bash', ctx, depth + 1));
      break;
    case /^(npm|pnpm|yarn|bun)$/.test(name):
      out.push(...packageScripts(name, args, ctx, depth));
      break;
    case /^(make|gmake|mingw32-make)$/.test(name):
      out.push(...makeTargets(args, ctx, depth));
      break;
    default:
      break;
  }

  // ./script.sh and other direct script execution
  if (!CLOUD_PROGS.has(name) && /^\.{0,2}[\\/]|[\\/]/.test(prog) && scriptKind(prog)) scanScript(prog, scriptKind(prog), ctx, depth, out);

  // Wrapped / nested cloud invocations: xargs aws ..., find -exec az ..., sudo -u x terraform ...
  if (!PRINT_SAFE.has(name) && !CLOUD_PROGS.has(name) && !SHELLS.has(name) && !PWSH.has(name)) {
    for (let k = 0; k < args.length; k++) {
      const pn = progName(args[k]);
      if (CLOUD_PROGS.has(pn) && !/\s/.test(args[k]) && k + 1 < args.length) {
        out.push(...analyzeArgv(args.slice(k), { ...segCtx, piped: null, seg: null }, depth + 1));
        break;
      }
    }
  }

  // Protected paths and credential files in the arguments.
  const mode = READ_ONLY_PROGS.has(name) ? 'read' : 'auto';
  const isCopy = /^(cp|copy|copy-item|cpi|install|rsync|scp|robocopy|xcopy)$/.test(name);
  const isMove = /^(mv|move|move-item|mi|rename-item|ren)$/.test(name);
  const fileArgs = args.filter((x) => !/^-/.test(x));
  fileArgs.forEach((w, i) => {
    let m = mode;
    if (isCopy) m = i === fileArgs.length - 1 ? 'write' : 'read';
    if (isMove) m = 'write';
    if (name === 'sed' && !args.some((x) => /^-i|--in-place/.test(x))) m = 'read';
    if (name === 'git' && !/^(rm|mv|checkout|restore|reset|clean|apply|am|stash|pull|merge|rebase|switch)$/.test(args[0] ?? '')) m = 'read';
    if (name === 'node' || name === 'leash') m = 'read';
    out.push(...pathFindings(w, name, ctx.cwd, m === 'auto' ? 'write' : m));
  });
  // Paths hidden inside code strings (python -c "open('~/.cloudleash/state.json','w')").
  if (PY.has(name) || JS.has(name) || OTHER_INTERP.has(name) || SHELLS.has(name)) {
    const code = args.join(' ');
    for (const m of mentions(code)) if (!fileArgs.some((w) => classifyPath(w, ctx.cwd)?.label === m.label)) out.push(...findingFor(m, false, name, '(inline code)'));
  }
  return out;
}

// npm run deploy -> look at the "deploy" (+ pre/post) script in package.json.
const PM_BUILTIN = /^(install|i|ci|add|remove|rm|uninstall|un|update|up|upgrade|init|create|dlx|exec|x|link|unlink|publish|pack|login|logout|whoami|config|cache|audit|outdated|ls|list|why|info|view|version|help|global|dedupe|prune|rebuild|import|patch|store|env|set|get|search|owner|access|team|token|doctor|fund|explain)$/;
function packageScripts(pm, args, ctx, depth) {
  const pos = args.filter((a) => !a.startsWith('-'));
  let script;
  if (pos[0] === 'run' || pos[0] === 'run-script') script = pos[1];
  else if (/^(start|test|stop|restart|t|tst)$/.test(pos[0] ?? '')) script = { t: 'test', tst: 'test' }[pos[0]] ?? pos[0];
  else if (pm !== 'npm' && pos[0] && !PM_BUILTIN.test(pos[0])) script = pos[0];
  if (!script) return [];
  const c = fileContent('package.json', ctx);
  if (!c || c.text === SUB) return [];
  let scripts = {};
  try { scripts = JSON.parse(c.text).scripts ?? {}; } catch { return []; }
  const out = [];
  for (const name of [`pre${script}`, script, `post${script}`]) {
    if (typeof scripts[name] === 'string') out.push(...analyzeShell(scripts[name], 'bash', ctx, depth + 1).map((f) => ({ ...f, via: `${pm} run ${script}` })));
  }
  return out;
}

// make deploy -> analyse the recipe lines of the "deploy" target (and the first target by default).
function makeTargets(args, ctx, depth) {
  const fi = args.findIndex((a) => a === '-f' || a === '--file' || a === '--makefile');
  const file = fi >= 0 ? args[fi + 1] : ['GNUmakefile', 'makefile', 'Makefile'].find((f) => fileContent(f, ctx));
  if (!file) return [];
  const c = fileContent(file, ctx);
  if (!c || c.text === SUB) return [];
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
    for (const r of recipes.get(t) ?? []) out.push(...analyzeShell(r, 'bash', ctx, depth + 1).map((f) => ({ ...f, via: `make ${t}` })));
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
      out.push(F('obfuscated', 'shell', 'shell.encoded-command', `${'powershell'} -EncodedCommand`, { note: 'base64-encoded PowerShell: a classic way to hide what runs' }));
      if (code) out.push(...analyzeShell(code, 'pwsh', ctx, depth + 1));
      return out;
    }
    if (/^-(f|file)$/.test(a)) { scanScript(args[k + 1] ?? '', 'pwsh', ctx, depth, out); return out; }
    if (/^-(noprofile|nop|noninteractive|noni|nologo|executionpolicy|ep|windowstyle|w|sta|mta|inputformat|outputformat|workingdirectory|wd|version|v)$/.test(a)) {
      if (/^-(executionpolicy|ep|windowstyle|w|inputformat|outputformat|workingdirectory|wd|version|v)$/.test(a)) k++;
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

const PS_ALIAS = { iex: 'invoke-expression', iwr: 'invoke-webrequest', irm: 'invoke-restmethod', icm: 'invoke-command', saps: 'start-process', start: 'start-process', gc: 'get-content', cat: 'get-content', type: 'get-content', sc: 'set-content', ac: 'add-content', ni: 'new-item', ri: 'remove-item', rm: 'remove-item', del: 'remove-item', erase: 'remove-item', rd: 'remove-item', rmdir: 'remove-item', cp: 'copy-item', copy: 'copy-item', cpi: 'copy-item', mv: 'move-item', move: 'move-item', mi: 'move-item', ren: 'rename-item', rni: 'rename-item' };

function analyzePsCommand(wordsIn, segCtx, depth) {
  const out = [];
  let words = wordsIn.slice();
  const seg = segCtx.seg;
  if (!words.length) return out;
  if (seg?.callOp && isDynamic(words[0])) {
    out.push(F('obfuscated', 'shell', 'ps.dynamic-call', `& ${display(words.join(' ')).slice(0, 100)}`, { note: 'calls a command whose name is computed at run time' }));
    return out;
  }
  if (isDynamic(words[0])) return out; // a bare variable / expression statement
  const first = display(words[0]);
  let name = progName(first);
  name = PS_ALIAS[name] ?? name;
  const args = words.slice(1).map(display);
  const params = psParams(args);

  // Native programs (az, aws, curl.exe, python, ...) behave like in bash.
  const nativeName = progName(first);
  if (nativeName === 'curl' || nativeName === 'wget') {
    // Windows PowerShell 5.1 aliases curl/wget to Invoke-WebRequest; PowerShell 7 runs the real tool.
    const psStyle = args.some((a) => /^-(uri|method|body|infile|headers|outfile|usebasicparsing|form|contenttype|websession)\b/i.test(a));
    return psStyle ? http.classifyPsRest(params, 'web', segCtx) : analyzeArgv([first, ...args], segCtx, depth);
  }
  if (CLOUD_PROGS.has(nativeName) || SHELLS.has(nativeName) || PWSH.has(nativeName) || PY.has(nativeName) || JS.has(nativeName) || http.NET_PROGS.has(nativeName) && !/^invoke-|^iwr$|^irm$/.test(nativeName) || http.TRANSFER_PROGS.has(nativeName) || ['cmd', 'docker', 'podman', 'leash', 'claude', 'wsl', 'winpty', 'schtasks', 'sudo', 'npx', 'uv', 'aws-vault', 'eval', 'xargs', 'env', 'base64'].includes(nativeName) || /\.exe$/i.test(first)) {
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
      return http.classifyPsRest(params, 'web', segCtx);
    case 'start-process': {
      const file = params.named.get('filepath') ?? params.positional[0];
      const al = params.named.get('argumentlist') ?? params.positional.slice(1).join(' ');
      if (file && file !== true) out.push(...analyzeShell(`${file} ${al && al !== true ? al : ''}`, 'bash', segCtx, depth + 1));
      return out;
    }
    case 'invoke-command':
    case 'start-job':
    case 'start-threadjob':
    case 'register-scheduledtask':
    case 'new-scheduledtaskaction':
    case 'register-scheduledjob':
      out.push(F('obfuscated', 'shell', 'ps.deferred-exec', `${first}`, { note: 'runs a script block later or on another machine, outside CloudLeash' }));
      return out;
    case 'set-content': case 'add-content': case 'out-file': case 'new-item': case 'remove-item': case 'copy-item': case 'move-item': case 'rename-item': case 'set-itemproperty': case 'clear-content': case 'set-acl': {
      const fileArgs = [...params.positional, params.named.get('path'), params.named.get('literalpath'), params.named.get('filepath'), params.named.get('destination')].filter((x) => x && x !== true);
      for (const f of fileArgs) out.push(...pathFindings(f, name, segCtx.cwd, name === 'copy-item' && f !== params.named.get('destination') && f !== params.positional[1] ? 'read' : 'write'));
      const value = params.named.get('value') ?? params.positional[1];
      if (value && value !== true && DISARM.test(String(value))) out.push(F('self_protect', 'local', 'local.disarm', `${first} …`, { note: 'writes settings that switch guardrails off' }));
      return out;
    }
    case 'get-content': {
      for (const f of [...params.positional, params.named.get('path'), params.named.get('literalpath')].filter((x) => x && x !== true)) out.push(...pathFindings(f, name, segCtx.cwd, 'read'));
      return out;
    }
    default:
      break;
  }

  if (isAzureCmdlet(first)) return classifyAzCmdlet(first, params, { ...segCtx, http });
  if (isAwsCmdlet(first)) return classifyAwsCmdlet(first, params, segCtx);
  if (/^(\[system\.io\.file\]|\[io\.file\])::(write|append|delete|copy|move|replace|create|open)/i.test(first) || /^\[(system\.)?io\.(file|directory)\]::/i.test(first)) {
    for (const m of mentions(args.join(' ') + ' ' + first)) out.push(...findingFor(m, /::(read|exists|open(read|text))/i.test(first), first, '(.NET file API)'));
    return out;
  }
  // Nested: any word that is a cloud program (e.g. ForEach-Object { az ... } is a separate segment already)
  for (const a of args) for (const m of mentions(a)) out.push(...findingFor(m, READ_ONLY_PROGS.has(name), name, a));
  return out;
}

function analyzeContainer(args, ctx, depth) {
  const sub = args.find((a) => !a.startsWith('-'));
  if (!/^(run|exec|container)$/.test(sub ?? '')) return [];
  const imgIdx = args.findIndex((a) => /(^|\/)(aws-cli|azure-cli|azure-powershell|terraform|hashicorp\/terraform|bitnami\/kubectl|pulumi)(:|$)/i.test(a));
  if (imgIdx < 0) return [];
  const img = args[imgIdx].toLowerCase();
  const rest = args.slice(imgIdx + 1);
  if (img.includes('aws-cli')) return classifyAws(rest, ctx);
  if (img.includes('terraform')) return classifyIac('terraform', rest, ctx);
  if (img.includes('kubectl')) return classifyIac('kubectl', rest, ctx);
  if (img.includes('pulumi')) return classifyIac('pulumi', rest, ctx);
  return rest.length ? analyzeShell(rest.join(' '), img.includes('powershell') ? 'pwsh' : 'bash', ctx, depth + 1) : [];
}

// The leash CLI may only loosen anything when a human runs it in their own terminal.
function leashGuard(args, shown) {
  const sub = (args.find((a) => !a.startsWith('-')) ?? '').toLowerCase();
  if (/^(level|elevate|untaint|allow|config|set|init)$/.test(sub) && !(sub === 'init' && !args.includes('--force'))) {
    return [F('self_protect', 'local', 'leash.self-elevate', `${progName(shown)} ${args.join(' ')}`.trim(), { note: 'only the user may change CloudLeash levels, from their own terminal' })];
  }
  return [];
}

function claudeGuard(args) {
  const s = args.join(' ').toLowerCase();
  if (/dangerously-skip-permissions|--permission-mode\s+(bypasspermissions|dontask)|--allow-dangerously-skip-permissions/.test(s)) return [F('self_protect', 'local', 'claude.bypass', `claude ${s.slice(0, 80)}`, { note: 'starts an agent with permission checks off' })];
  if (/^plugin\s+(disable|uninstall|remove|rm)\b|^plugins?\s+(disable|uninstall)/.test(s)) return [F('self_protect', 'local', 'claude.plugin-disable', `claude ${s.slice(0, 80)}`, { note: 'disables or removes a plugin (could be CloudLeash)' })];
  if (/^mcp\s+(add|add-json|add-from-claude-desktop|remove)\b|^config\s+set\b|^plugin\s+(install|marketplace)\b/.test(s)) return [F('config_change', 'local', 'claude.config', `claude ${s.slice(0, 80)}`, { note: 'changes Claude Code MCP servers / config / plugins' })];
  if (/(^|\s)-p\b|--print\b/.test(s)) return [F('unknown', 'local', 'claude.nested', `claude ${s.slice(0, 80)}`, { note: 'starts another agent session' })];
  return [];
}

// --------------------------- tool-level entry point ---------------------------
export function analyzeTool(input, cfg) {
  const tool = input.tool_name ?? '';
  const ti = input.tool_input ?? {};
  const ctx = { cwd: input.cwd || process.cwd(), cfg, env: pickEnv(process.env), vars: new Map(), written: new Map() };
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
      const content = [ti.content, ti.new_string, ti.new_source, ...(Array.isArray(ti.edits) ? ti.edits.map((e) => e.new_string) : [])].filter(Boolean).join('\n');
      const out = [];
      if (c && c.kind !== 'credential') {
        if (c.kind === 'settings' && DISARM.test(content)) out.push(F('self_protect', 'local', 'local.disarm', `${tool} ${p}`, { note: 'writes settings that switch guardrails off' }));
        else out.push(...findingFor(c, false, tool, p));
      }
      if (c && c.kind === 'credential') out.push(F('secret', 'local', 'local.credential-write', `${tool} ${p}`, { note: `writes ${c.label}` }));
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
  for (const k of ['AWS_PROFILE', 'AWS_DEFAULT_PROFILE', 'AZURE_SUBSCRIPTION_ID', 'ARM_SUBSCRIPTION_ID']) if (env[k]) e[k] = env[k];
  return e;
}
