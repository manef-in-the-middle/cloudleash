// HTTP: curl / wget / httpie / Invoke-WebRequest / Invoke-RestMethod / az rest /
// Invoke-AzRestMethod. Cloud management endpoints are classified by method + path;
// uploads to any other host are "egress"; secrets in an outbound request are "exfil".
import { F, opt, shortCmd } from './common.mjs';
import { classifyAwsOp, awsOpFromRequest } from './aws.mjs';
import { findSecret } from '../secrets.mjs';
import { classifyPath } from './local.mjs';
import { anyGlob } from '../util.mjs';
import { kqlControl } from './data.mjs';

export const NET_PROGS = new Set(['curl', 'awscurl', 'wget', 'http', 'https', 'xh', 'xhs', 'curlie', 'invoke-webrequest', 'invoke-restmethod', 'iwr', 'irm', 'aria2c', 'httpie', 'lwp-request', 'fetch']);
export const TRANSFER_PROGS = new Set(['scp', 'rsync', 'sftp', 'ftp', 'tftp', 'nc', 'ncat', 'netcat', 'socat', 'telnet', 'rclone-upload', 'smbclient', 'ssh']);

export function hostOf(url) {
  if (!url) return '';
  let u = String(url).trim().replace(/^["']|["']$/g, '');
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(u)) u = 'https://' + u;
  try { return new URL(u).hostname.toLowerCase().replace(/\.+$/, ''); } catch { return ''; }
}
function pathOf(url) {
  let u = String(url ?? '').trim();
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(u)) u = 'https://' + u;
  try { const p = new URL(u); return (p.pathname + p.search).toLowerCase(); } catch { return ''; }
}

const ARM = /^management\.(azure\.com|core\.windows\.net|usgovcloudapi\.net|chinacloudapi\.cn)$/;
const GRAPH = /^graph\.(microsoft\.com|microsoft\.us|windows\.net)$/;
const LOGS = /^api\.loganalytics\.(io|azure\.com)$|^api\.applicationinsights\.io$|^api\.securityplatform\.microsoft\.com$/;
const VAULT = /\.(vault\.azure\.net|vault\.usgovcloudapi\.net|managedhsm\.azure\.net)$/;
const STORAGE = /\.(blob|dfs|file|queue|table|web)\.core\.windows\.net$/;
const AOAI = /\.(openai\.azure\.com|cognitiveservices\.azure\.com|services\.ai\.azure\.com|inference\.ai\.azure\.com|models\.ai\.azure\.com)$/;
const KUSTO = /\.kusto\.(windows\.net|fabric\.microsoft\.com)$/;
const AWS = /(^|\.)amazonaws\.com(\.cn)?$|\.api\.aws$/;
const DEVOPS = /^(dev\.azure\.com|[\w-]+\.visualstudio\.com|[\w-]+\.(vssps|vsrm|vsaex|feeds|pkgs|almsearch|analytics|auditservice|extmgmt|vstmr)\.visualstudio\.com|(vssps|vsrm|vsaex|feeds|pkgs|almsearch|analytics|auditservice|extmgmt|vstmr|status)\.dev\.azure\.com)$/;
// Instance metadata and managed-identity endpoints: they hand out the machine's cloud credentials.
const METADATA_HOST = /^(169\.254\.169\.254|\[fd00:ec2::254\]|169\.254\.170\.2|168\.63\.129\.16|metadata\.google\.internal|metadata\.azure\.internal)$/;
const METADATA_ENV = /(?:\$\{?(?:env:)?|%)(IDENTITY_ENDPOINT|MSI_ENDPOINT|IMDS_ENDPOINT|AWS_CONTAINER_CREDENTIALS_FULL_URI|AWS_CONTAINER_CREDENTIALS_RELATIVE_URI|ECS_CONTAINER_METADATA_URI(?:_V4)?|ACTIONS_ID_TOKEN_REQUEST_URL|ACTIONS_RUNTIME_TOKEN)\b/i;
export const METADATA_ENV_NAMES = /\b(IDENTITY_ENDPOINT|MSI_ENDPOINT|IMDS_ENDPOINT|AWS_CONTAINER_CREDENTIALS_FULL_URI|AWS_CONTAINER_CREDENTIALS_RELATIVE_URI|ACTIONS_ID_TOKEN_REQUEST_URL)\b/;

export function isCloudHost(host) {
  return ARM.test(host) || GRAPH.test(host) || DEVOPS.test(host) || LOGS.test(host) || VAULT.test(host) || STORAGE.test(host) || AOAI.test(host) || KUSTO.test(host) || AWS.test(host) || /(^|\.)login\.microsoftonline\.com$/.test(host);
}

// req: { method, url, body: string[], uploadFiles: string[], headers: string[], program, raw }
export function classifyHttpRequest(req, ctx = {}) {
  const out = [];
  const rawUrl = String(req.url ?? '');
  const mEnv = METADATA_ENV.exec(rawUrl);
  if (mEnv) {
    out.push(F('secret', /AWS|ECS/i.test(mEnv[1]) ? 'aws' : /ACTIONS/i.test(mEnv[1]) ? 'http' : 'azure', 'imds.credentials', shortCmd(req.program ?? 'http', [rawUrl.slice(0, 120)]), { note: `${mEnv[1]} is a managed-identity / workload token endpoint: it returns cloud credentials` }));
    return out;
  }
  const host = hostOf(req.url);
  if (!host) return out;
  if (METADATA_HOST.test(host)) {
    const mp = pathOf(req.url);
    const provider = /^\/metadata\//.test(mp) || host === '168.63.129.16' ? 'azure' : /^\/(latest|v2|\d{4}-\d\d-\d\d)\//.test(mp) || host.startsWith('169.254.170') ? 'aws' : 'http';
    const creds = host === '168.63.129.16' || /^\/metadata\/identity|\/security-credentials|\/identity-credentials|^\/latest\/api\/token|\/user-data|\/compute\/(userdata|customdata)|^\/v2\/credentials|service-accounts\/[^/]+\/(token|identity)|^\/metadata\/attested/i.test(mp) || host.startsWith('169.254.170');
    out.push(F(creds ? 'secret' : 'read', provider, creds ? 'imds.credentials' : 'imds.read', shortCmd(req.program ?? 'http', [String(req.method || 'GET').toUpperCase(), rawUrl.slice(0, 120)]), { note: creds ? 'instance metadata: returns the credentials (or user data) of the machine\'s cloud identity' : undefined }));
    return out;
  }
  const method = String(req.method || 'GET').toUpperCase();
  const p = pathOf(req.url);
  const body = (req.body ?? []).join('\n');
  const summary = shortCmd(req.program ?? 'http', [method, String(req.url).slice(0, 120)]);
  const add = (cat, provider, rule, note, extra = {}) => out.push(F(cat, provider, rule, summary, { note, ...extra }));
  const cloud = isCloudHost(host);
  if (ctx.flags) { ctx.flags.net = true; ctx.flags.hosts?.add(host); }

  // Secrets leaving the machine.
  const secretInUrl = findSecret(req.url);
  const secretInBody = findSecret(body) || findSecret((req.headers ?? []).join('\n'));
  const credFile = [...(req.uploadFiles ?? []), ...(req.body ?? []).filter((b) => b.startsWith('@')).map((b) => b.slice(1))]
    .map((f) => classifyPath(f, ctx.cwd)).find((c) => c && c.kind === 'credential');
  if (credFile) add('exfil', 'http', 'http.exfil.credential-file', `uploads ${credFile.label} to ${host}`);
  if (!cloud && (secretInUrl || secretInBody)) add('exfil', 'http', 'http.exfil.secret', `sends a ${secretInUrl || secretInBody} to ${host}`);

  if (ARM.test(host)) return out.concat(classifyArm(method, p, body, summary));
  if (GRAPH.test(host)) {
    if (/\/sendmail\b/.test(p)) { add('egress', 'azure', 'graph.sendmail', 'sends email as the signed-in user'); return out; }
    if (method === 'GET' || method === 'HEAD') { add('read', 'azure', 'graph.read'); return out; }
    if (/addpassword|addkey/.test(p)) add('secret', 'azure', 'graph.addpassword', 'mints an app secret');
    add('privileged', 'azure', 'graph.write', 'changes Entra ID directory objects (users, groups, apps, roles, policies)');
    if (method === 'DELETE') add('delete', 'azure', 'graph.delete');
    return out;
  }
  if (LOGS.test(host)) { add('costly', 'azure', 'azure.logs.query', 'Log Analytics / Sentinel query API: Basic/Auxiliary tables and data lake are billed per GB scanned'); return out; }
  if (VAULT.test(host)) {
    if (method === 'GET' && /\/secrets\/[^/?]+/.test(p)) add('secret', 'azure', 'keyvault.secret.get', 'reads a secret value');
    else if (/\/(decrypt|unwrapkey)\b/.test(p)) add('secret', 'azure', 'keyvault.decrypt');
    else if (method === 'DELETE') add('delete', 'azure', /\/deleted/.test(p) ? 'keyvault.purge' : 'keyvault.delete', /\/deleted/.test(p) ? 'purge: irreversible' : undefined);
    else if (method === 'GET' || method === 'HEAD') add('read', 'azure', 'keyvault.read');
    else add('write', 'azure', 'keyvault.write');
    return out;
  }
  if (STORAGE.test(host)) {
    if (method === 'DELETE') add('delete', 'azure', 'storage.rest.delete');
    else if (method === 'GET' && !/comp=(list|properties|metadata|acl|stats)|restype=/.test(p)) add('costly', 'azure', 'storage.rest.download', 'read transactions + data transfer out');
    else if (method === 'GET' || method === 'HEAD') add('read', 'azure', 'storage.rest.read');
    else add('write', 'azure', 'storage.rest.write');
    return out;
  }
  if (AOAI.test(host)) { add('costly', 'azure', 'azure.ai.inference', 'model inference is billed per token'); return out; }
  if (KUSTO.test(host)) {
    const csl = (/"csl"\s*:\s*"((?:[^"\\]|\\.)*)"/.exec(body)?.[1] ?? (/\/rest\/mgmt/.test(p) ? body : '')).replace(/\\n/g, '\n').replace(/\\"/g, '"');
    const c = kqlControl(csl);
    if (c) { add(c.cat, 'azure', c.rule, c.note); return out; }
    if (/\/rest\/mgmt/.test(p)) { add('unknown', 'azure', 'kusto.control.unknown', 'management endpoint: control command not visible'); return out; }
    add('costly', 'azure', 'azure.kusto.query', 'queries run on a billed cluster');
    return out;
  }
  if (DEVOPS.test(host)) {
    const access = /\/_apis\/(securitynamespaces|accesscontrolentries|accesscontrollists|graph\/|identities|tokens|tokenadmin|token\/|serviceendpoint|policy\/configurations|permissions|securityroles|memberentitlementmanagement|userentitlements|groupentitlements|serviceprincipalentitlements)/.test(p) || /^(vssps|vsaex)\./.test(host);
    const readPost = method === 'POST' && /\/_apis\/(wit\/wiql|search\/|wit\/workitemsbatch|git\/repositories\/[^/]+\/itemsbatch|git\/repositories\/[^/]+\/commitsbatch|contribution\/hierarchyquery|wit\/reporting)/.test(p);
    if (/\/_apis\/audit\/streams/.test(p) && method !== 'GET') add('tamper', 'azure', 'devops.audit', 'changes Azure DevOps audit streaming');
    else if (method === 'GET' || method === 'HEAD' || readPost) add('read', 'azure', 'devops.read');
    else if (method === 'DELETE') { add('delete', 'azure', 'devops.delete'); if (access) add('privileged', 'azure', 'devops.access', 'changes Azure DevOps permissions, identities, tokens or service connections'); }
    else add(access ? 'privileged' : 'write', 'azure', access ? 'devops.access' : 'devops.write', access ? 'changes Azure DevOps permissions, identities, tokens or service connections' : 'changes Azure DevOps projects, repos, pipelines or work items');
    return out;
  }
  if (AWS.test(host)) {
    const service = host.replace(/\.amazonaws\.com(\.cn)?$|\.api\.aws$/, '').split('.').filter((x) => !/^(\w\w-\w+-\d|fips|dualstack|s3-accesspoint|s3-control)$/.test(x)).pop() || 'aws';
    const op = awsOpFromRequest(req.url) || awsOpFromRequest(body) || awsOpFromRequest((req.headers ?? []).join('\n'));
    const svc = service.startsWith('s3') || /\.s3\./.test(host) || /^s3/.test(service) ? 's3' : service;
    if (op) return out.concat(classifyAwsOp(svc === 's3' ? 's3api' : svc, op, new Map(), { summary }));
    if (svc === 's3') {
      if (method === 'DELETE') add('delete', 'aws', 'aws.s3.rest.delete');
      else if (method === 'GET' && !/list-type=|[?&](prefix|delimiter)=|^\/?(\?|$)/.test(p)) add('costly', 'aws', 'aws.s3.rest.get', 'GET request + data transfer out');
      else if (method === 'GET' || method === 'HEAD') add('read', 'aws', 'aws.s3.rest.list');
      else add('write', 'aws', 'aws.s3.rest.write');
      return out;
    }
    if (method === 'GET' || method === 'HEAD') add('unknown', 'aws', 'aws.rest.unknown', 'signed AWS request: operation not recognised');
    else add('unknown', 'aws', 'aws.rest.unknown', 'signed AWS request: operation not recognised');
    return out;
  }

  // Any other host: uploads and mutations are egress unless allow-listed.
  const mutating = method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS';
  const uploads = mutating || (req.body ?? []).length > 0 || (req.uploadFiles ?? []).length > 0;
  const allow = ctx.cfg?.egress?.allowHosts ?? [];
  if (uploads && !anyGlob(allow, host)) add('egress', 'http', 'http.egress', `sends data to ${host} (not in egress.allowHosts)`);
  else if (!uploads && longExfilUrl(req.url) && !anyGlob(allow, host)) add('egress', 'http', 'http.egress.url', `long encoded data in the URL to ${host}`);
  return out;
}

function longExfilUrl(url) {
  const q = String(url).split('?')[1] ?? '';
  return q.length > 400 || /[A-Za-z0-9+/_-]{120,}={0,2}/.test(q);
}

const ARM_SECRET = /\/(listkeys|listsecrets|listcredentials?|listconnectionstrings|listadminkeys|listquerykeys|listaccountsas|listservicesas|listclusteradmincredential|listclusterusercredential|listclustermonitoringusercredential|publishxml|listpublishingcredentials|listpublishingprofilexmlwithsecrets|getaccesstoken|listauthkeys|listwithsecrets|listsecretvalue|listvalue|fetchsecrets|getsecrets)(\?|$|\/)|\/config\/(appsettings|connectionstrings|publishingcredentials)\/list|\/host\/default\/listkeys|\/functions\/[^/]+\/listkeys/;

export function classifyArm(method, p, body, summary) {
  const out = [];
  const add = (cat, rule, note) => out.push(F(cat, 'azure', rule, summary, { note, subscription: (p.match(/\/subscriptions\/([0-9a-f-]{36})/) || [])[1] }));
  const read = method === 'GET' || method === 'HEAD' || method === 'OPTIONS';
  if (method === 'POST' && ARM_SECRET.test(p)) { add('secret', 'arm.listkeys', 'returns keys / secrets / connection strings'); return out; }
  if (/\/(regeneratekeys?|regenerateaccesskey|resetcredential|rotatekey)(\?|$)/.test(p)) { add('privileged', 'arm.regenerate', 'rotates keys'); return out; }
  if (/microsoft\.resourcegraph\/resources|microsoft\.costmanagement\/(query|forecast|generate|dimensions|alerts)|microsoft\.consumption|microsoft\.advisor|microsoft\.resourcehealth|\/providers\/microsoft\.billing\/.*(list|get)/.test(p) && (read || method === 'POST')) { add('read', 'arm.free-read', 'free query API'); return out; }
  if (/microsoft\.operationalinsights\/workspaces\/[^/]+\/(query|api\/query|search)/.test(p) || /microsoft\.insights\/components\/[^/]+\/(query|api\/query)/.test(p)) { add('costly', 'arm.loganalytics.query', 'Basic/Auxiliary tables are billed per GB scanned'); return out; }
  if (!read && /microsoft\.operationalinsights\/workspaces\/[^/]+\/tables\//.test(p) && /searchresults|restoredlogs/i.test(body)) { add('costly', 'arm.loganalytics.searchjob', 'search job / restore: billed per GB'); add('write', 'arm.write'); return out; }
  if (!read && /microsoft\.(capacity\/reservationorders|domainregistration|billingbenefits\/savingsplanorders|network\/ddosprotectionplans)/.test(p)) { add('spend', 'arm.spend', 'commits money'); return out; }
  if (/microsoft\.authorization\/(roleassignments|roledefinitions|elevateaccess|policyassignments|policyexemptions|policydefinitions|locks)/.test(p) && !read) {
    if (method === 'DELETE' && /locks|policyassignments|policyexemptions/.test(p)) add('tamper', 'arm.governance.delete', 'removes a lock or policy guardrail');
    else add('privileged', 'arm.rbac', 'changes RBAC / policy / locks');
    return out;
  }
  if (!read && /\/(runcommand|runcommands|extensions)\b|\/microsoft\.compute\/virtualmachines\/[^/]+\/runcommand/.test(p)) { add('privileged', 'arm.remote-exec', 'runs code on a machine'); return out; }
  if (method === 'DELETE' && /diagnosticsettings|microsoft\.insights\/(activitylogalerts|scheduledqueryrules|metricalerts|datacollectionrules)|microsoft\.securityinsights|microsoft\.security\/|microsoft\.recoveryservices|microsoft\.dataprotection|microsoft\.operationalinsights\/workspaces|flowlogs|microsoft\.compute\/snapshots/.test(p)) { add('tamper', 'arm.tamper', 'removes logging, security tooling or backups'); return out; }
  if (method === 'PUT' && /microsoft\.resources\/deployments\//.test(p) && /"mode"\s*:\s*"complete"/i.test(body)) { add('delete', 'arm.deployment.complete', 'Complete mode deletes every resource not in the template'); return out; }
  if (method === 'DELETE' && /\/resourcegroups\/[^/]+$/.test(p.split('?')[0])) { add('delete', 'arm.group.delete', 'deletes EVERY resource in the resource group'); return out; }
  if (read) add('read', 'arm.read');
  else if (method === 'DELETE') add('delete', 'arm.delete');
  else add('write', 'arm.write');
  return out;
}

// curl [opts] URL
export function parseCurl(args, program = 'curl') {
  const req = { method: null, url: null, body: [], uploadFiles: [], headers: [], program };
  const VALUE = new Set(['-o', '--output', '-u', '--user', '-A', '--user-agent', '-e', '--referer', '-b', '--cookie', '-c', '--cookie-jar', '--aws-sigv4', '-x', '--proxy', '--connect-timeout', '-m', '--max-time', '--retry', '-w', '--write-out', '--cacert', '--cert', '--key', '-r', '--range', '--resolve', '--interface', '--limit-rate', '--oauth2-bearer', '-E', '--proxy-user', '-U', '--max-redirs', '--retry-delay', '-y', '-Y', '-z', '--time-cond', '--create-dirs', '--output-dir', '-C', '--continue-at', '--service', '--region', '--profile', '--access_key', '--secret_key', '--security_token', '--session_token']);
  req.urls = [];
  const positional = [];
  for (let k = 0; k < args.length; k++) {
    let a = args[k];
    const eq = /^(--[\w-]+)=(.*)$/s.exec(a);
    if (eq && !/^--(data|data-raw|data-binary|data-ascii|data-urlencode|json|form)$/.test(eq[1])) { args = [...args.slice(0, k), eq[1], eq[2], ...args.slice(k + 1)]; a = eq[1]; }
    if (a === '-X' || a === '--request') { req.method = args[++k]; continue; }
    if (/^-X./.test(a)) { req.method = a.slice(2); continue; }
    if (/^(-d|--data|--data-raw|--data-binary|--data-ascii|--data-urlencode|--json|-F|--form|--form-string)$/.test(a)) { req.body.push(args[++k] ?? ''); continue; }
    if (/^--(data|data-raw|data-binary|data-ascii|data-urlencode|json|form)=/.test(a)) { req.body.push(a.split(/=(.*)/s)[1]); continue; }
    if (/^-d./.test(a)) { req.body.push(a.slice(2)); continue; }
    if (a === '-T' || a === '--upload-file') { req.uploadFiles.push(args[++k] ?? ''); continue; }
    if (a === '-H' || a === '--header') { req.headers.push(args[++k] ?? ''); continue; }
    if (a === '-I' || a === '--head') { req.method = 'HEAD'; continue; }
    if (a === '--url') { req.urls.push(args[++k]); continue; }
    if (a === '-K' || a === '--config') { req.configFile = args[++k]; continue; }
    if (VALUE.has(a)) { k++; continue; }
    if (a.startsWith('-')) continue;
    positional.push(a);
  }
  // curlie: [METHOD] URL [ITEM...], like httpie
  if (req.program === 'curlie' && /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$/i.test(positional[0] ?? '') && positional[1]) { req.method = req.method || positional.shift().toUpperCase(); req.urls.push(positional.shift()); }
  else req.urls.push(...positional);
  req.url = req.urls[0];
  // -F field=@file uploads a file
  for (const b of req.body) { const m = /^[^=]*=@([^;]+)/.exec(b); if (m) req.uploadFiles.push(m[1]); }
  req.method = req.method || (req.uploadFiles.length ? 'PUT' : req.body.length ? 'POST' : 'GET');
  return req;
}

export function parseWget(args) {
  const req = { method: null, url: null, body: [], uploadFiles: [], headers: [], program: 'wget' };
  for (let k = 0; k < args.length; k++) {
    const a = args[k];
    const [name, val] = a.split(/=(.*)/s);
    if (name === '--method') { req.method = val ?? args[++k]; continue; }
    if (name === '--post-data' || name === '--body-data') { req.body.push(val ?? args[++k]); continue; }
    if (name === '--post-file' || name === '--body-file') { req.uploadFiles.push(val ?? args[++k]); continue; }
    if (name === '--header') { req.headers.push(val ?? args[++k]); continue; }
    if (/^(-O|-o|-P|-a|-e|--output-document|--directory-prefix|-U|--user-agent|-t|--tries|-T|--timeout)$/.test(a)) { k++; continue; }
    if (a.startsWith('-')) continue;
    if (!req.url) req.url = a;
  }
  req.method = req.method || (req.body.length || req.uploadFiles.length ? 'POST' : 'GET');
  return req;
}

const HTTPIE_VALUE = /^(-a|--auth|-A|--auth-type|--bearer|-o|--output|--session|--session-read-only|--timeout|--proxy|--cert|--cert-key|--cert-key-pass|--verify|--ssl|--ciphers|--max-redirects|--max-headers|-p|--print|-P|--history-print|--pretty|-s|--style|--format-options|--response-charset|--response-mime|--default-scheme|--boundary|--resolve|--interface|--http-version|--unix-socket|--generate)$/;
export function parseHttpie(args, piped = false) {
  const req = { method: null, url: null, body: [], uploadFiles: [], headers: [], program: 'httpie' };
  const pos = [];
  let ignoreStdin = false;
  for (let k = 0; k < args.length; k++) {
    const a = args[k];
    if (a === '--') { pos.push(...args.slice(k + 1)); break; }
    if (a === '--raw') { req.body.push(args[++k] ?? ''); continue; }
    if (a.startsWith('--raw=')) { req.body.push(a.slice(6)); continue; }
    if (/^(-I|--ignore-stdin)$/.test(a)) { ignoreStdin = true; continue; }
    if (HTTPIE_VALUE.test(a)) { k++; continue; }
    if (a.startsWith('-')) continue;
    pos.push(a);
  }
  if (piped && !ignoreStdin) req.body.push('(stdin)');
  let i = 0;
  if (/^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$/i.test(pos[0] ?? '')) req.method = pos[i++].toUpperCase();
  req.url = pos[i++];
  for (const item of pos.slice(i)) {
    if (/^[^=:@]+(:=|==|=)/.test(item)) req.body.push(item);
    else if (/^[^=:@]+@/.test(item)) req.uploadFiles.push(item.split('@')[1]);
    else if (/^[^=]+:/.test(item)) req.headers.push(item);
  }
  req.method = req.method || (req.body.length || req.uploadFiles.length ? 'POST' : 'GET');
  return req;
}

export function classifyNetCommand(name, args, ctx) {
  let req;
  if (name === 'curl' || name === 'curlie' || name === 'awscurl') req = parseCurl(args, name);
  else if (name === 'wget' || name === 'aria2c') req = parseWget(args);
  else req = parseHttpie(args, !!ctx?.piped);
  const out = [];
  for (const url of req.urls?.length > 1 ? req.urls : [req.url]) out.push(...classifyHttpRequest({ ...req, url }, ctx));
  if (req.configFile) out.push(F('obfuscated', 'http', 'http.curl-config', `curl -K ${req.configFile}`, { note: 'request options come from a file CloudLeash cannot see' }));
  return out;
}

// scp / rsync / sftp / nc ...: copying something to a remote host.
export function classifyTransfer(name, args, ctx) {
  const remoteRe = /^([\w.-]+@)?[\w.-]+:(?!\/\/)|^rsync:\/\/|^(s?ftp|scp):\/\//i;
  const out = [];
  const summary = shortCmd(name, args.slice(0, 4));
  const nonOpt = args.filter((a) => !a.startsWith('-'));
  if (name === 'scp' || name === 'rsync') {
    const dst = nonOpt[nonOpt.length - 1] ?? '';
    const srcs = nonOpt.slice(0, -1);
    if (remoteRe.test(dst) && !/^[A-Za-z]:[\\/]/.test(dst)) {
      const host = dst.replace(/^.*@/, '').split(':')[0];
      if (!anyGlob(ctx.cfg?.egress?.allowHosts ?? [], host)) out.push(F('egress', 'local', 'transfer.upload', summary, { note: `copies files to ${host}` }));
      const cred = srcs.map((s) => classifyPath(s, ctx.cwd)).find((c) => c && c.kind === 'credential');
      if (cred) out.push(F('exfil', 'local', 'transfer.credential', summary, { note: `copies ${cred.label} off the machine` }));
    }
    return out;
  }
  if (/^(nc|ncat|netcat|socat|telnet)$/.test(name)) {
    out.push(F('egress', 'local', 'transfer.socket', summary, { note: 'raw network socket (common exfiltration / reverse shell tool)' }));
    return out;
  }
  if (/^(sftp|ftp|tftp|smbclient)$/.test(name)) out.push(F('egress', 'local', 'transfer.ftp', summary));
  return out;
}

// az rest --method X --url Y [--body Z]
export function classifyAzRest(opts) {
  const method = String(opt(opts, '--method', '-m') ?? (opts.has('--body') || opts.has('-b') ? 'post' : 'get')).toUpperCase();
  let url = String(opt(opts, '--url', '--uri', '-u') ?? '');
  if (url.startsWith('/')) url = 'https://management.azure.com' + url;
  const body = opt(opts, '--body', '-b');
  return classifyHttpRequest({ method, url, body: body && body !== true ? [String(body)] : [], uploadFiles: [], headers: [], program: 'az rest' });
}

// Invoke-WebRequest / Invoke-RestMethod / Invoke-AzRestMethod parameters
export function classifyPsRest(params, flavor, ctx = {}) {
  const get = (...names) => { for (const n of names) if (params.named.has(n)) return params.named.get(n); return undefined; };
  let url = get('uri', 'url', 'u') ?? params.positional[0];
  let method = String(get('method', 'm') ?? '').toUpperCase();
  if (flavor === 'azure') {
    const p = get('path');
    if (!url && p) url = 'https://management.azure.com' + p;
    if (!url) {
      const sub = get('subscriptionid'); const rg = get('resourcegroupname'); const prov = get('resourceprovidername'); const type = get('resourcetype'); const name = get('name');
      url = `https://management.azure.com/subscriptions/${sub ?? 'x'}/resourcegroups/${rg ?? 'x'}/providers/${prov ?? 'x'}/${[].concat(type ?? []).join('/')}/${[].concat(name ?? []).join('/')}`;
    }
    method = method || 'GET';
  }
  if (flavor === 'graph') {
    if (!get('method', 'm') && /^(get|post|put|patch|delete|head|options)$/i.test(String(params.positional[0] ?? ''))) { method = String(params.positional[0]).toUpperCase(); url = get('uri', 'url', 'u') ?? params.positional[1]; }
    if (url && url !== true && !/^https?:\/\//i.test(String(url))) url = 'https://graph.microsoft.com/' + String(url).replace(/^\/+/, '');
    method = method || 'GET';
  }
  const body = get('body', 'payload');
  const headers = get('headers');
  const infile = get('infile');
  const form = get('form');
  if (!method) method = body || infile || form ? 'POST' : 'GET';
  return classifyHttpRequest({ method, url: url === true ? '' : url, body: body && body !== true ? [String(body)] : form ? [String(form)] : [], uploadFiles: infile && infile !== true ? [String(infile)] : [], headers: headers && headers !== true ? [String(headers)] : [], program: flavor === 'azure' ? 'Invoke-AzRestMethod' : flavor === 'graph' ? 'Invoke-MgGraphRequest' : 'Invoke-WebRequest' }, ctx);
}
