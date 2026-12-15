// Scan source code (inline -c / -e code, or a script about to run) for cloud SDK calls
// and for CLI commands embedded in strings (subprocess.run(["aws", "s3", "rb", ...])).
import { F } from './common.mjs';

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

const DYNAMIC = /getattr\s*\(\s*\w+\s*,|\w+\[\s*['"`]?\w*['"`]?\s*\]\s*\(|\beval\s*\(|\bexec\s*\(|new\s+Function\s*\(|__import__\s*\(|importlib\.import_module/;

// Strings that look like CLI invocations: "az group delete ...", ["aws", "s3", "rb", ...]
const CLI_START = /^(az|aws|azcopy|terraform|tofu|terragrunt|pulumi|cdk|sam|azd|kubectl|helm|eksctl|s5cmd|pwsh|powershell|bash|sh)\b/;

export function scanCode(text, lang, analyze, ctx, depth) {
  const out = [];
  if (!text) return out;
  const src = String(text).slice(0, 1_000_000);
  // Embedded CLI commands in string literals.
  for (const m of src.matchAll(/(["'`])((?:(?!\1)[^\\\n]|\\.){3,400})\1/g)) {
    const s = m[2].trim();
    if (CLI_START.test(s) && /\s/.test(s)) out.push(...analyze(s, 'bash', ctx, depth + 1));
  }
  for (const m of src.matchAll(/\[\s*(["'])(az|aws|terraform|tofu|kubectl|helm|azcopy|pulumi|cdk|azd|sam)\1\s*,([^\]]{0,600})\]/g)) {
    const parts = [m[2], ...[...m[3].matchAll(/(["'])((?:(?!\1).)*)\1/g)].map((x) => x[2])];
    out.push(...analyze(parts.map((p) => (/[\s"']/.test(p) ? `'${p.replace(/'/g, '')}'` : p)).join(' '), 'bash', ctx, depth + 1));
  }
  if (!SDK_IMPORT.test(src)) return out;
  let matched = false;
  for (const [cat, rule, re, note] of RULES) {
    const m = re.exec(src);
    if (!m) continue;
    matched = true;
    out.push(F(cat, 'sdk', rule, `${lang} code: ${m[0].trim().slice(0, 60)}`, { note }));
  }
  if (DYNAMIC.test(src)) out.push(F('obfuscated', 'sdk', 'sdk.dynamic', `${lang} code uses dynamic dispatch with a cloud SDK`, { note: 'cannot tell which API it calls' }));
  else if (!matched) out.push(F('unknown', 'sdk', 'sdk.unknown', `${lang} code imports a cloud SDK`, { note: 'no known call pattern found' }));
  return out;
}
