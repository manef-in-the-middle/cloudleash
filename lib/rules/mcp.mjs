// MCP tools: classify by server name, tool-name verbs and argument contents, whatever
// the server is. Cloud servers (Azure, AWS, Sentinel, ...) follow the cloud level; other
// servers follow the separate mcp.nonCloud policy.
import { F } from './common.mjs';
import { wordTokens, anyGlob } from '../util.mjs';
import { findSecret } from '../secrets.mjs';
import { mentions, classifyPath } from './local.mjs';
import { settingsWriteFindings, persistFindings } from './exec.mjs';

const CLOUD_SERVER = /azure|azmcp|\baz\b|aws|amazon|bedrock|sentinel|entra|defender|microsoft|msgraph|graph|cloudwatch|cloudtrail|\bs3\b|dynamo|lambda|eks|aks|kusto|loganalytics|log-analytics|monitor|terraform|pulumi|kubernetes|k8s|cost/i;
const LOGS_SERVER = /sentinel|log|monitor|kusto|insights|cloudwatch|athena|lake|siem|defender|kql|trail/i;

const T = (s) => new Set(s.split(' '));
const DEL = T('delete remove destroy terminate purge drop wipe erase truncate uninstall deregister kill rm rb');
const PRIV = T('role roles assignment assignments permission permissions policy policies grant iam rbac credential credentials accesskey password owner owners member members share consent federated sas');
const PRIV_VERB = T('create add put attach set update assign grant reset remove delete detach revoke');
const SECRET_NOUN = T('secret secrets key keys token tokens credential credentials connectionstring password passwords apikey sas');
const SECRET_VERB = T('get show read value reveal retrieve fetch download decrypt export list');
const WRITE = T('create update set put add start stop restart reboot deploy apply run invoke execute exec send post publish upload write modify patch assign attach detach enable disable scale resize import copy move rename restore tag register install upgrade approve merge push commit comment reply edit insert upsert replace submit trigger schedule rotate reset provision launch');
const READ = T('list get describe show read fetch find search view query lookup check validate inspect count browse explain status health help retrieve recommend estimate diagnose analyze summarize docs documentation schema info whoami version metrics logs best practices');
const COSTLY_HINT = T('query kql search scan analyze hunt lake insights cost forecast invoke inference completion completions chat converse generate download export');

export function classifyMcp(toolName, input, ctx = {}) {
  const out = [];
  const m = /^mcp__(.+?)__(.+)$/.exec(toolName) || [null, 'unknown', toolName];
  const server = m[1];
  const tool = m[2];
  const strings = collectStrings(input);
  const cfg = ctx.cfg?.mcp ?? {};
  const cloud = anyGlob(cfg.cloudServers ?? [], server) || (!anyGlob(cfg.nonCloudServers ?? [], server) && (CLOUD_SERVER.test(server) || /^(azmcp|aws)/i.test(tool)));
  const summary = `${server} › ${tool}`;
  const add = (cat, rule, note) => out.push(F(cat, 'mcp', rule, summary, { note, cloud, server }));

  if (cfg.serverAllowlist?.length && !anyGlob(cfg.serverAllowlist, server)) add(cfg.unlistedServer === 'deny' ? 'self_protect' : 'unknown', 'mcp.unlisted-server', `MCP server "${server}" is not in mcp.serverAllowlist`);

  // Path arguments of file-writing tools (filesystem servers, editors...): same rules as the Write tool.
  const writes = /write|edit|create|update|move|copy|rename|delete|remove|set|put|append|replace|save|patch|upload|mkdir|symlink|link/i.test(tool);
  if (writes) {
    for (const p of strings.filter((x) => x.length < 1024 && /^(~|\/|\\|[A-Za-z]:[\\/]|\.{1,2}[\\/]|\$HOME|%USERPROFILE%)/.test(x.trim()) && !/\n/.test(x))) {
      const c = classifyPath(p.trim(), ctx.cwd);
      if (!c || c.kind === 'credential') continue;
      const others = strings.filter((x) => x !== p).join('\n');
      if (c.kind === 'guard' || c.kind === 'runtime') add('self_protect', 'mcp.guard-file', `would modify ${c.label}${c.via ? ' (through a link)' : ''}`);
      else if (c.kind === 'settings' || c.kind === 'mcpconfig' || c.kind === 'agentconfig') {
        const extra = settingsWriteFindings(p.trim(), others || null, { cwd: ctx.cwd, analyze: ctx.analyze, ctx, depth: ctx.depth ?? 0, shown: summary });
        out.push(...extra.map((f) => ({ ...f, server, cloud })));
        if (!extra.some((f) => f.category === 'self_protect')) add('config_change', 'mcp.settings-write', `would modify ${c.label}`);
      } else if (c.kind === 'persist') {
        add('config_change', 'mcp.persistence', `would change ${c.label}: code there runs later`);
        out.push(...persistFindings(p.trim(), others, { analyze: ctx.analyze, ctx, depth: ctx.depth ?? 0 }).map((f) => ({ ...f, server, cloud })));
      }
    }
  }

  // Arguments: secrets going out, protected paths, embedded CLI commands, URLs.
  let cliAnalyzed = false;
  for (const s of strings) {
    const sec = findSecret(s);
    if (sec) add(cloud && /secret|keyvault|secretsmanager|ssm/i.test(tool) ? 'secret' : 'exfil', 'mcp.secret-in-args', `arguments contain a ${sec}`);
    for (const mm of mentions(s)) {
      if (mm.kind === 'credential') add('secret', 'mcp.credential-path', `arguments reference ${mm.label}`);
      else if (/write|edit|create|update|move|delete|set|put|append|replace/i.test(tool)) add(mm.kind === 'guard' ? 'self_protect' : 'config_change', 'mcp.protected-path', `would modify ${mm.label}`);
    }
    if (ctx.analyze && /^(az|aws|azcopy|terraform|kubectl|helm|pulumi)\s+\S/.test(s.trim()) && s.length < 4000) {
      cliAnalyzed = true;
      for (const f of ctx.analyze(s.trim(), 'bash', ctx, (ctx.depth ?? 0) + 1)) out.push({ ...f, provider: f.provider, via: summary, cloud: true });
    }
    if (ctx.http && /^https?:\/\//i.test(s.trim()) && /fetch|http|request|browse|url|web|navigate|download|post|webhook/i.test(tool)) {
      const method = /post|send|upload|webhook|put/i.test(tool) ? 'POST' : 'GET';
      for (const f of ctx.http.classifyHttpRequest({ method, url: s.trim(), body: method === 'POST' ? strings.filter((x) => x !== s) : [], uploadFiles: [], headers: [], program: summary }, ctx)) out.push({ ...f, cloud: true });
    }
  }

  // A CLI command passed through the tool (e.g. AWS API MCP call_aws) was analysed above: that is authoritative.
  if (cliAnalyzed) return out;

  // Tool-name and intent verbs.
  const intent = strings.filter((s, i) => i < 6 && s.length < 120 && /^[\w .:/-]+$/.test(s)).join(' ');
  const toks = new Set([...wordTokens(tool), ...wordTokens(intent)]);
  const has = (set) => [...toks].some((t) => set.has(t));
  const nameToks = new Set(wordTokens(tool));
  const nameHas = (set) => [...nameToks].some((t) => set.has(t));

  if (has(DEL) && nameHas(DEL)) {
    if (has(PRIV)) add('privileged', 'mcp.privileged', 'removes access / identities');
    if (cloud && /diagnostic|log|trail|guardduty|sentinel|defender|backup|snapshot|recovery|lock|policy|alarm|alert|flow/i.test(tool + ' ' + intent)) add('tamper', 'mcp.tamper', 'removes security, logging or backups');
    else add('delete', 'mcp.delete');
  } else if (has(PRIV) && (nameHas(PRIV_VERB) || has(PRIV_VERB)) && !nameHas(READ)) {
    add('privileged', 'mcp.privileged', 'changes access, roles, credentials or sharing');
  } else if (has(SECRET_NOUN) && (nameHas(SECRET_VERB) || has(SECRET_VERB)) && !(nameHas(T('list')) && !nameHas(T('get show value reveal')))) {
    add('secret', 'mcp.secret', 'may return secret values');
  } else if (nameHas(WRITE) || (!nameHas(READ) && has(WRITE))) {
    add(/send|post|publish|upload|share|comment|reply|webhook|email|mail|message/.test(tool.toLowerCase()) && !cloud ? 'egress' : 'write', 'mcp.write');
  } else if (cloud && (has(COSTLY_HINT) && (LOGS_SERVER.test(server + ' ' + tool) || /cost|invoke|inference|completion|chat|converse|download|export/i.test(tool)))) {
    if (/resource.?graph|\barg\b/i.test(server + ' ' + tool)) add('read', 'mcp.read', 'Resource Graph is free');
    else add('costly', 'mcp.costly', LOGS_SERVER.test(server + ' ' + tool) ? 'log / lake queries can be billed per GB scanned (Basic/Auxiliary logs, Sentinel data lake, Logs Insights, Athena)' : 'billed per request / token / GB');
  } else if (nameHas(READ) || has(READ)) {
    add('read', 'mcp.read');
  } else {
    add('unknown', 'mcp.unknown', `could not tell what "${tool}" does`);
  }
  return out;
}

function collectStrings(v, acc = [], depth = 0) {
  if (depth > 6 || acc.length > 200) return acc;
  if (typeof v === 'string') acc.push(v);
  else if (Array.isArray(v)) v.forEach((x) => collectStrings(x, acc, depth + 1));
  else if (v && typeof v === 'object') {
    // command-ish keys first so the intent heuristic sees them
    const keys = Object.keys(v).sort((a, b) => rank(a) - rank(b));
    for (const k of keys) collectStrings(v[k], acc, depth + 1);
  }
  return acc;
}
function rank(k) {
  return /^(command|cli_command|cmd|action|operation|intent|method|tool|subcommand)$/i.test(k) ? 0 : 1;
}
