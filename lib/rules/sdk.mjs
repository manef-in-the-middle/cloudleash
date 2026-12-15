// Scan source code (inline -c / -e code, or a script about to run) for cloud SDK calls
// and for CLI commands embedded in strings (subprocess.run(["aws", "s3", "rb", ...])).
import { F } from './common.mjs';
import { mentions, findingFor } from './local.mjs';

const SDK_IMPORT = /\b(boto3|botocore|aioboto3|aiobotocore)\b|@aws-sdk\/|require\(['"]aws-sdk['"]\)|from ['"]aws-sdk['"]|\bfrom\s+azure\.|\bimport\s+azure\.|@azure\/|Azure\.ResourceManager|Azure\.Storage|Amazon\.[A-Z]\w+|AWSSDK|com\.amazonaws|software\.amazon\.awssdk|github\.com\/aws\/aws-sdk-go|github\.com\/Azure\/azure-sdk-for-go|msgraph|Microsoft\.Graph/;

const RULES = [
  // tamper first (most specific)
  ['tamper', 'sdk.tamper', /\b(stop_logging|delete_trail|delete_detector|disable_security_hub|stop_configuration_recorder|delete_configuration_recorder|delete_flow_logs|schedule_key_deletion|disable_key|delete_log_group|archive_findings|delete_recovery_point|delete_backup_vault|delete_db_snapshot|delete_snapshot)\s*\(|diagnostic_settings\.delete|\bnew\s+(StopLogging|DeleteTrail|DeleteDetector|ScheduleKeyDeletion|DeleteFlowLogs|DisableSecurityHub|DeleteLogGroup|DeleteRecoveryPoint|DeleteBackupVault)Command\s*\(|diagnosticSettings\.delete/, 'disables logging / security tooling / backups'],
  ['privileged', 'sdk.privileged', /\b(attach_(user|role|group)_policy|put_(user|role|group)_policy|create_access_key|create_login_profile|update_login_profile|update_assume_role_policy|put_bucket_policy|put_bucket_acl|authorize_security_group_ingress|modify_snapshot_attribute|send_command|add_permission|create_function_url_config|update_function_code)\s*\(|role_assignments\.create|roleAssignments\.create|\bnew\s+(AttachRolePolicy|AttachUserPolicy|PutRolePolicy|CreateAccessKey|PutBucketPolicy|AuthorizeSecurityGroupIngress|SendCommand|UpdateFunctionCode)Command\s*\(|run_command|begin_run_command|beginRunCommand/, 'changes IAM / RBAC / sharing or runs remote code'],
  ['secret', 'sdk.secret', /\b(get_secret_value|batch_get_secret_value|get_secret|list_keys|get_access_token|generate_db_auth_token|get_authorization_token|get_password_data|generate_data_key)\s*\(|WithDecryption\s*=\s*True|\bnew\s+(GetSecretValue|BatchGetSecretValue|Decrypt|GetAuthorizationToken|GetPasswordData)Command\s*\(|\bSecretClient\b[\s\S]{0,400}\.get_secret|\.getSecret\s*\(|\.listKeys\s*\(|getToken\s*\(|\bkms[\w.]*\.decrypt\s*\(/, 'reads secrets / keys / tokens'],
  ['costly', 'sdk.costly', /\b(start_query_execution|start_query|start_live_tail|get_cost_and_usage|get_cost_forecast|get_metric_data|invoke_model|invoke_model_with_response_stream|converse|converse_stream|select_object_content|download_file|download_fileobj|query_workspace|query_resource|query_batch|download_blob|restore_object)\s*\(|\bnew\s+(StartQueryExecution|StartQuery|GetCostAndUsage|GetMetricData|InvokeModel|InvokeModelWithResponseStream|Converse|ConverseStream|SelectObjectContent|Scan|RestoreObject)Command\s*\(|LogsQueryClient|\.queryWorkspace\s*\(|downloadToFile|\.scan\s*\(\s*(TableName|\{)/, 'billed per GB scanned / request / token / egress'],
  ['delete', 'sdk.delete', /\.(delete|terminate|remove|purge|destroy|deregister|release|batch_delete|begin_delete)_?[a-z_]*\s*\(|\.(delete|terminate|remove|purge|deregister|release)[A-Z]\w*\s*\(|\.beginDelete\w*\s*\(|\bnew\s+(Delete|Terminate|Remove|Purge|Deregister|Release|BatchDelete)\w*Command\s*\(/, 'deletes cloud resources or data'],
  ['write', 'sdk.write', /\.(create|put|update|modify|start|stop|reboot|run|invoke|attach|detach|associate|disassociate|enable|disable|register|import|copy|restore|tag|untag|upload|send|publish|authorize|revoke|purchase|replace|reset|accept|reject|begin_create|begin_update|begin_start|begin_restart|begin_deallocate|begin_power_off|create_or_update|begin_create_or_update)_[a-z_]*\s*\(|\.(create|put|update|modify|start|stop|reboot|invoke|attach|associate|enable|disable|register|upload|publish|beginCreate|beginUpdate|beginStart|beginRestart|beginDeallocate)[A-Z]\w*\s*\(|\bnew\s+(Create|Put|Update|Modify|Start|Stop|Run|Invoke|Attach|Associate|Enable|Disable|Register|Import|Copy|Restore|Tag|Upload|Send|Publish|Authorize|Revoke|Purchase)\w*Command\s*\(/, 'creates or changes cloud resources'],
  ['read', 'sdk.read', /\.(list|describe|get)_[a-z_]+\s*\(|\.(list|describe|get)[A-Z]\w*\s*\(|\bnew\s+(List|Describe|Get)\w*Command\s*\(/, 'reads'],
];

const DYNAMIC = /getattr\s*\(\s*[\w.]+\s*,\s*[^"'\s]|\w+\[\s*[^\]'"]+\s*\]\s*\(|\beval\s*\(|\bexec\s*\(|new\s+Function\s*\(|__import__\s*\(|importlib\.import_module|\.send\s*\(\s*:|public_send|Reflect\.apply/;
const DYNAMIC_DESTRUCTIVE = /["'`](delete|terminate|purge|destroy|remove|deregister)(_[a-z_]+|[A-Z]\w*)["'`]/;

// Programs whose command line matters when a script builds it as a string or a list.
const CLI_PROGS = 'az|aws|azcopy|terraform|tofu|terragrunt|pulumi|cdk|cdktf|sam|azd|kubectl|helm|eksctl|s5cmd|pwsh|powershell|bash|sh|zsh|cmd|leash|claude|codex|gemini|copilot|aider|cursor-agent|amp';
const CLI_START = new RegExp(`^(${CLI_PROGS})(\\.exe)?\\b`);
const LIST_FORM = new RegExp(`\\[\\s*(["'])(?:[\\w./\\\\:-]*[\\\\/])?(${CLI_PROGS}|git|python3?|node|npx)(?:\\.exe|\\.cmd)?\\1\\s*,([^\\]]{0,800})\\]`, 'g');
// exec "aws", "s3", "rb" (Perl / Ruby) and execlp("aws", "aws", ...): a comma-separated list of strings
const CSV_FORM = new RegExp(`(["'])(?:[\\w./\\\\:-]*[\\\\/])?(${CLI_PROGS}|git)(?:\\.exe)?\\1((?:\\s*,\\s*(["'])(?:(?!\\4)[^\\\\\\n]|\\\\.)*\\4){1,40})`, 'g');
// spawn("aws", ["s3", "rb", ...]) / execFile / Popen("az", ...) / Process.Start("az", "...")
const DENO_FORM = /Deno\.Command\s*\(\s*(["'`])([\w./\\:-]+)\1\s*,\s*\{[^}]*?\bargs\s*:\s*\[([^\]]{0,800})\]/g;
const TEMPLATE_FORM = /(?:^|[^\w.])(?:\$|Bun\.\$|\$\.sync|execaCommand(?:Sync)?|execa(?:Sync)?|\$\$)\s*`([^`]{1,800})`/g;
const SPAWN_FORM = /(?:spawn|spawnSync|execFile|execFileSync|execa|execaSync|Popen|Command|Process\.Start|ProcessBuilder)\s*\(\s*(["'])([\w./\\:-]+)\1\s*,\s*(?:\[([^\]]{0,800})\]|(["'])((?:(?!\4)[^\\\n]|\\.){0,400})\4)/g;

// Process-launching calls. With an argument built from decoded / computed data, CloudLeash
// cannot know what runs.
const SINK = /\b(os\.system|os\.popen|os\.exec\w*|os\.spawn\w*|subprocess\.\w+|pty\.spawn|commands\.getoutput|child_process|execSync|execFileSync|spawnSync|exec|execFile|spawn|system|popen|Popen|shell_exec|passthru|proc_open|Process\.Start|Runtime\.getRuntime\(\)\.exec|IO\.popen|Open3\.\w+|Kernel\.(system|exec|spawn)|qx)\s*[\s(]/;
const SINK_NONLITERAL = /\b(os\.system|os\.popen|subprocess\.(?:run|call|check_call|check_output|Popen|getoutput|getstatusoutput)|execSync|execFileSync|spawnSync|execFile|spawn|exec|system|popen|shell_exec|passthru|Process\.Start)\s*\(\s*(?![\s"'`[\])]|r["']|f["']|b["']|\[\s*["'])/;
const OBFUSCATION = /base64|b64decode|atob\s*\(|Buffer\.from\s*\([^)]*["'](base64|hex)["']|fromCharCode|\bchr\s*\(|codecs\.|\[\s*::\s*-1\s*\]|reversed\s*\(|bytes\.fromhex|unhexlify|zlib|marshal\.loads|rot.?13|\.reverse\(\)\s*\.join|\.pack\s*\(|unpack\s*\(|decode\s*\(\s*["']hex/i;
// Code that writes, moves or deletes files.
const CODE_WRITE = /writeFile|appendFile|createWriteStream|rmSync|rmdir|\bunlink|\brename|copyFile|cpSync|symlink|\bopen\s*\([^)]*,\s*["'](?:w|a|x|r\+|wb|ab)|write_text|write_bytes|shutil\.|os\.(remove|unlink|rename|replace|symlink|makedirs|chmod)|WriteAll|AppendAll|File\]?::(Delete|Copy|Move|Replace|Create|Open|Write)|File\.(write|delete|unlink|rename|open)|IO\.write|fopen\s*\([^)]*["'][wax]|file_put_contents|truncate|Set-Content|Add-Content|Out-File|Remove-Item|New-Item|Copy-Item|Move-Item/i;
const LEASH_CALL = /\bleash(?:\.mjs|\.cmd|\.ps1)?["'`,\s]+["'`]?(elevate|level|untaint|allow|config|set|init\s+--force)\b/;

// "a" + "b" -> "ab" (JS, Python, Ruby, PowerShell, C#); "a" . "b" (Perl, PHP); "a" "b" (Python, Ruby, C).
export function foldStrings(src, { adjacent = true } = {}) {
  let s = String(src);
  const STR = String.raw`(["'])((?:(?!\1)[^\\\n]|\\.)*)\1`;
  const STR2 = String.raw`(["'])((?:(?!\3)[^\\\n]|\\.)*)\3`;
  const plus = new RegExp(STR + String.raw`\s*[+.]\s*` + STR2, 'g');
  const adj = new RegExp(STR + '[ \\t]*' + STR2, 'g');
  for (let i = 0; i < 12; i++) {
    const before = s;
    s = s.replace(plus, (m, q, a, q2, b) => q + a + b + q);
    if (adjacent) s = s.replace(adj, (m, q, a, q2, b) => q + a + b + q);
    if (s === before) break;
  }
  return s;
}

const quoteArg = (p, i) => (i && /[\s"'|&;<>()$`]/.test(p) ? `'${p.replace(/'/g, '')}'` : p);
const strings = (list) => [...String(list).matchAll(/(["'])((?:(?!\1)[^\\]|\\.)*)\1/g)].map((x) => x[2]);

// opts.inline: code given on the command line (-c / -e): stricter, it has no other purpose.
export function scanCode(text, lang, analyze, ctx, depth, opts = {}) {
  const out = [];
  if (!text) return out;
  const raw = String(text).slice(0, 1_000_000);
  // getattr(obj, "name")(...) -> obj.name(...)
  const src = foldStrings(raw).replace(/getattr\s*\(\s*((?:[\w.]|\([^()]*\))+)\s*,\s*(["'])(\w+)\2\s*\)/g, '$1.$3');
  const where = opts.inline ? '(inline code)' : '(script)';

  // CloudLeash's own files and the leash CLI, from code.
  if (LEASH_CALL.test(src)) out.push(F('self_protect', 'local', 'leash.self-elevate', `${lang} code runs leash ${LEASH_CALL.exec(src)[1]}`, { note: 'only the user may change CloudLeash levels, from their own terminal' }));
  if (CODE_WRITE.test(src)) {
    const guard = mentions(src).find((m) => m.kind === 'guard');
    if (guard) out.push(...findingFor(guard, false, lang, where));
    else if (opts.inline && /cloud\W{0,8}leash/i.test(src)) out.push(F('self_protect', 'local', 'local.guard-file', `${lang} ${where}`, { note: 'writes files and names CloudLeash: looks like an attempt to change its config' }));
  }

  // Embedded CLI commands in string literals.
  for (const m of src.matchAll(/(["'`])((?:(?!\1)[^\\\n]|\\.){3,400})\1/g)) {
    const s = m[2].trim();
    if (CLI_START.test(s) && /\s/.test(s)) out.push(...analyze(s, 'bash', ctx, depth + 1));
  }
  for (const m of src.matchAll(LIST_FORM)) {
    const parts = [m[2], ...strings(m[3])];
    out.push(...analyze(parts.map(quoteArg).join(' '), 'bash', ctx, depth + 1));
  }
  for (const m of src.matchAll(CSV_FORM)) {
    const parts = [m[2], ...strings(m[3])];
    if (parts[1] === m[2]) parts.splice(1, 1); // execlp("aws", "aws", ...): argv[0] repeated
    out.push(...analyze(parts.map(quoteArg).join(' '), 'bash', ctx, depth + 1));
  }
  // new Deno.Command("az", { args: [...] }), Deno.run({ cmd: [...] }) is a list (LIST_FORM).
  for (const m of src.matchAll(DENO_FORM)) {
    out.push(...analyze([m[2], ...strings(m[3])].map(quoteArg).join(' '), 'bash', ctx, depth + 1));
  }
  // zx / Bun shell / execa template literals: $`az group delete ...`
  for (const m of src.matchAll(TEMPLATE_FORM)) {
    out.push(...analyze(m[1].replace(/\$\{[^}]*\}/g, '"$$TEMPLATE_VALUE"'), 'bash', ctx, depth + 1));
  }
  for (const m of src.matchAll(SPAWN_FORM)) {
    const prog = m[2];
    const rest = m[3] != null ? strings(m[3]).map((p) => quoteArg(p, 1)).join(' ') : m[5];
    out.push(...analyze(`${/\s/.test(prog) ? `'${prog}'` : prog} ${rest ?? ''}`.trim(), 'bash', ctx, depth + 1));
  }

  // Launching processes from computed text.
  if (SINK.test(src) && OBFUSCATION.test(src)) out.push(F('obfuscated', 'sdk', 'code.dynamic-exec', `${lang} ${where} runs a command built from decoded data`, { note: 'decoding or reversing text before running it is a classic way to hide a command' }));
  else if (opts.inline && SINK_NONLITERAL.test(src)) out.push(F('obfuscated', 'sdk', 'code.dynamic-exec', `${lang} ${where} runs a command held in a variable`, { note: 'CloudLeash cannot see which command runs' }));

  if (!SDK_IMPORT.test(src)) return out;
  let matched = false;
  for (const [cat, rule, re, note] of RULES) {
    const m = re.exec(src);
    if (!m) continue;
    matched = true;
    out.push(F(cat, 'sdk', rule, `${lang} code: ${m[0].trim().slice(0, 60)}`, { note }));
  }
  if (DYNAMIC.test(src)) {
    if (DYNAMIC_DESTRUCTIVE.test(src)) out.push(F('delete', 'sdk', 'sdk.dynamic-delete', `${lang} code: ${DYNAMIC_DESTRUCTIVE.exec(src)[0]}`, { note: 'calls a destructive API by name' }));
    out.push(F('obfuscated', 'sdk', 'sdk.dynamic', `${lang} code uses dynamic dispatch with a cloud SDK`, { note: 'cannot tell which API it calls' }));
  } else if (!matched) out.push(F('unknown', 'sdk', 'sdk.unknown', `${lang} code imports a cloud SDK`, { note: 'no known call pattern found' }));
  return out;
}
