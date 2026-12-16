// AWS CLI (aws), s5cmd-like S3 high-level commands and AWS Tools for PowerShell classification.
import fs from 'node:fs';
import { F, parseOpts, opt, shortCmd, PRICEY_AWS_TYPE } from './common.mjs';
import { sqlFindings } from './data.mjs';
import { kebab } from '../util.mjs';

const GLOBAL_VALUE = new Set(['--profile', '--region', '--output', '--endpoint-url', '--query', '--ca-bundle', '--color', '--cli-read-timeout', '--cli-connect-timeout', '--cli-binary-format', '--cli-input-json', '--cli-input-yaml']);

const S = (list) => new Set(list.trim().split(/\s+/));

const SECRET_OPS = S(`
secretsmanager:get-secret-value secretsmanager:batch-get-secret-value kms:decrypt kms:generate-data-key kms:generate-data-key-pair
ecr:get-login-password ecr:get-authorization-token ecr-public:get-login-password ecr-public:get-authorization-token
rds:generate-db-auth-token dsql:generate-db-connect-auth-token dsql:generate-db-connect-admin-auth-token elasticache:generate-auth-token eks:get-token lambda:get-function lambda:get-function-configuration ec2:get-password-data
codeartifact:get-authorization-token cognito-identity:get-credentials-for-identity sso:get-role-credentials
redshift:get-cluster-credentials redshift:get-cluster-credentials-with-iam redshift-serverless:get-credentials
lightsail:get-instance-access-details lightsail:download-default-key-pair appsync:list-api-keys sts:get-session-token
sts:get-federation-token iot:create-keys-and-certificate ec2:create-key-pair
`);

const COSTLY_OPS = new Map(Object.entries({
  'athena:start-query-execution': 'Athena: $5 per TB scanned (10 MB minimum per query)',
  'athena:start-calculation-execution': 'Athena Spark: billed per DPU-hour',
  'logs:start-query': 'CloudWatch Logs Insights: $0.005 per GB scanned',
  'logs:start-live-tail': 'CloudWatch Live Tail: $0.01 per minute after 1,800 free minutes/month',
  'cloudtrail:start-query': 'CloudTrail Lake: billed per GB scanned',
  'cloudwatch:get-metric-data': 'GetMetricData: billed per metric requested, not covered by the API free tier',
  'cloudwatch:get-metric-widget-image': 'GetMetricWidgetImage: billed per metric requested',
  'dynamodb:scan': 'consumes read capacity for every item scanned (on-demand tables bill per read unit)',
  'dynamodb:query': 'consumes read capacity',
  'dynamodb:execute-statement': 'PartiQL: may scan the whole table',
  'dynamodb:batch-execute-statement': 'PartiQL: consumes read/write capacity',
  'dynamodb:batch-get-item': 'consumes read capacity',
  'dynamodb:export-table-to-point-in-time': 'billed per GB exported',
  'redshift-data:execute-statement': 'runs on a billed Redshift cluster / RPUs',
  'redshift-data:batch-execute-statement': 'runs on a billed Redshift cluster / RPUs',
  'timestream-query:query': 'Timestream: billed per GB scanned',
  's3api:get-object': 'S3 GET request + data transfer out',
  's3api:select-object-content': 'S3 Select: billed per GB scanned and returned',
  's3api:get-object-torrent': 'data transfer out',
  'glacier:get-job-output': 'Glacier retrieval + data transfer out',
  'bedrock-runtime:invoke-model': 'model inference is billed per token',
  'bedrock-runtime:invoke-model-with-response-stream': 'model inference is billed per token',
  'bedrock-runtime:converse': 'model inference is billed per token',
  'bedrock-runtime:converse-stream': 'model inference is billed per token',
  'bedrock-runtime:apply-guardrail': 'billed per text unit',
  'bedrock-agent-runtime:invoke-agent': 'model inference is billed per token',
  'bedrock-agent-runtime:retrieve-and-generate': 'model inference is billed per token',
  'bedrock-agent-runtime:invoke-flow': 'model inference is billed per token',
  'sagemaker-runtime:invoke-endpoint': 'billed endpoint compute',
  'sagemaker-runtime:invoke-endpoint-async': 'billed endpoint compute',
  'kendra:query': 'Kendra query units',
  'pricing:get-products': null,
}));
const AI_SERVICES = /^(comprehend|rekognition|textract|translate|polly|transcribe|comprehendmedical|lookoutvision|personalize-runtime|forecastquery)$/;
const AI_BILLED_OP = /^(detect|batch-detect|analyze|recognize|search-faces|compare-faces|synthesize|translate|start|classify|contains|get-recommendations|query-forecast)/;

const TAMPER_OPS = S(`
bedrock:delete-model-invocation-logging-configuration cloudtrail:stop-logging cloudtrail:delete-trail cloudtrail:update-trail cloudtrail:put-event-selectors cloudtrail:put-insight-selectors
cloudtrail:delete-event-data-store cloudtrail:update-event-data-store cloudtrail:delete-channel cloudtrail:stop-event-data-store-ingestion
guardduty:delete-detector guardduty:disassociate-from-master-account guardduty:disassociate-from-administrator-account
guardduty:disassociate-members guardduty:delete-members guardduty:stop-monitoring-members guardduty:update-detector
guardduty:archive-findings guardduty:delete-publishing-destination guardduty:delete-ip-set guardduty:create-filter guardduty:update-filter
guardduty:delete-threat-intel-set guardduty:disable-organization-admin-account guardduty:update-malware-scan-settings
securityhub:disable-security-hub securityhub:disable-import-findings-for-product securityhub:batch-disable-standards
securityhub:update-standards-control securityhub:delete-action-target securityhub:disassociate-from-administrator-account
securityhub:delete-members securityhub:batch-update-findings securityhub:delete-insight securityhub:delete-automation-rule
config:stop-configuration-recorder config:delete-configuration-recorder config:delete-delivery-channel config:delete-config-rule
config:delete-conformance-pack config:delete-configuration-aggregator config:delete-organization-config-rule config:delete-remediation-configuration
ec2:delete-flow-logs ec2:disable-ebs-encryption-by-default ec2:delete-snapshot ec2:disable-snapshot-block-public-access ec2:disable-image-block-public-access
logs:delete-log-group logs:delete-log-stream logs:put-retention-policy logs:delete-subscription-filter logs:delete-metric-filter
logs:delete-destination logs:delete-data-protection-policy logs:disassociate-kms-key logs:delete-account-policy
access-analyzer:delete-analyzer access-analyzer:create-archive-rule access-analyzer:update-archive-rule
macie2:disable-macie macie2:disable-organization-admin-account macie2:delete-member macie2:update-macie-session
detective:delete-graph detective:disable-organization-admin-account detective:disassociate-membership detective:delete-members
inspector2:disable inspector2:disable-delegated-admin-account inspector2:create-filter
organizations:leave-organization organizations:delete-organization organizations:remove-account-from-organization
organizations:disable-policy-type organizations:detach-policy organizations:delete-policy organizations:disable-aws-service-access
organizations:deregister-delegated-administrator
kms:disable-key kms:schedule-key-deletion kms:disable-key-rotation kms:delete-imported-key-material
s3api:delete-bucket-encryption s3api:put-bucket-logging s3api:delete-bucket-replication s3api:put-object-retention s3api:put-object-legal-hold
backup:delete-recovery-point backup:delete-backup-vault backup:delete-backup-plan backup:delete-backup-selection
backup:delete-backup-vault-lock-configuration backup:update-recovery-point-lifecycle backup:disassociate-recovery-point
backup:delete-backup-vault-access-policy backup:delete-report-plan
rds:delete-db-snapshot rds:delete-db-cluster-snapshot rds:delete-db-instance-automated-backup rds:delete-db-cluster-automated-backup
dynamodb:delete-backup dynamodb:update-continuous-backups
cloudwatch:delete-alarms cloudwatch:disable-alarm-actions cloudwatch:delete-anomaly-detector cloudwatch:delete-dashboards
wafv2:delete-web-acl wafv2:disassociate-web-acl wafv2:delete-logging-configuration shield:delete-protection shield:delete-subscription
network-firewall:delete-firewall network-firewall:delete-firewall-policy network-firewall:update-firewall-delete-protection network-firewall:update-logging-configuration
route53resolver:delete-firewall-rule-group route53resolver:disassociate-firewall-rule-group route53resolver:delete-resolver-query-log-config
securitylake:delete-data-lake securitylake:delete-subscriber fms:delete-policy fms:disassociate-admin-account
iam:delete-account-password-policy events:delete-archive
`);

const PRIVILEGED_OPS = S(`
s3api:put-bucket-policy s3api:put-bucket-acl s3api:put-object-acl s3api:delete-public-access-block s3api:put-public-access-block
s3api:put-bucket-ownership-controls s3api:put-bucket-website s3api:put-bucket-replication s3api:put-bucket-cors
s3control:put-public-access-block s3control:delete-public-access-block s3control:put-access-point-policy s3control:create-access-grant
ec2:authorize-security-group-ingress ec2:authorize-security-group-egress ec2:modify-snapshot-attribute ec2:modify-image-attribute
ec2:modify-instance-attribute ec2:import-key-pair ec2:modify-vpc-endpoint-service-permissions ec2:enable-serial-console-access
ec2:replace-iam-instance-profile-association ec2:associate-iam-instance-profile ec2:modify-fpga-image-attribute ec2:create-network-acl-entry
ec2:replace-network-acl-entry ec2:enable-image-deprecation
rds:modify-db-snapshot-attribute rds:modify-db-cluster-snapshot-attribute
lambda:add-permission lambda:add-layer-version-permission lambda:create-function-url-config lambda:update-function-url-config
lambda:update-function-code lambda:update-function-configuration
ssm:send-command ssm:start-session ssm:create-activation ssm:modify-document-permission ecs:execute-command
ec2-instance-connect:send-ssh-public-key ec2-instance-connect:send-serial-console-ssh-public-key
kms:put-key-policy kms:create-grant secretsmanager:put-resource-policy secretsmanager:delete-resource-policy
sqs:add-permission sqs:set-queue-attributes sns:add-permission sns:set-topic-attributes
ecr:set-repository-policy ecr:put-registry-policy glue:put-resource-policy lakeformation:grant-permissions
lakeformation:batch-grant-permissions lakeformation:put-data-lake-settings ram:create-resource-share ram:associate-resource-share
ram:enable-sharing-with-aws-organization eks:create-access-entry eks:associate-access-policy eks:update-cluster-config
iam:update-account-password-policy apigateway:create-api-key opensearch:update-domain-config
`);

const PRIVILEGED_SERVICES = /^(iam|organizations|sso-admin|identitystore|account|cognito-idp)$/;

const SPEND_OPS = new Map(Object.entries({
  'savingsplans:create-savings-plan': 'Savings Plans are a 1 or 3 year commitment',
  'route53domains:register-domain': 'buys a domain',
  'route53domains:renew-domain': 'pays for a domain renewal',
  'route53domains:transfer-domain': 'pays for a domain transfer',
  'shield:create-subscription': 'Shield Advanced: $3,000 per month with a 1 year commitment',
  'outposts:create-order': 'orders Outposts hardware',
  'ec2:create-capacity-reservation': 'billed per hour until cancelled, used or not',
  'ec2:accept-reserved-instances-exchange-quote': 'reserved instance commitment',
}));

const READ_OP = /^(describe|list|get|search|lookup|batch-get|check|validate|test(?!-invoke)|estimate|preview|simulate|view|head|filter-log-events|tail|wait|help|decode|verify|generate-credential-report|detect-stack-drift|detect-stack-resource-drift|contains|query-objects|select-resource-config)/;
const DELETE_OP = /^(delete|remove|terminate|purge|batch-delete|release|deregister|abort|deprovision|decommission|rb$|rm$|empty)/;
const WRITE_OP = /^(create|put|update|modify|start|stop|reboot|run|invoke|send|publish|attach|detach|associate|disassociate|enable|disable|register|import|copy|restore|replace|reset|set|tag|untag|upload|apply|accept|reject|add|allocate|assign|unassign|cancel|change|complete|confirm|execute|initiate|issue|rotate|renew|resume|suspend|retry|move|merge|promote|resize|export|request|respond|provision|deploy|schedule|activate|deactivate|failover|reload|rebuild|recover|refresh|rename|install|launch|notify|transfer|monitor|unmonitor|batch-(write|execute|update|put|create|associate|disassociate|import|start|stop)|opt-in|opt-out|bundle|claim|count-closed|exclude|increase|decrease|lock|unlock|switchover|backtrack|test-invoke|signal|continue|override|purchase|subscribe|unsubscribe|grant|revoke|authorize|share|unshare|generate|admin-|sync|reboot|prepare|link|unlink|evaluate|submit|post|write|undeprecate|disable)/;

export function classifyAws(args, ctx = {}) {
  let profile = ctx.env?.AWS_PROFILE ?? ctx.env?.AWS_DEFAULT_PROFILE;
  let region;
  const rest = [];
  for (let k = 0; k < args.length; k++) {
    const a = args[k];
    if (a.startsWith('--')) {
      const [name, eq] = a.split(/=(.*)/s);
      if (GLOBAL_VALUE.has(name)) {
        const val = eq ?? args[++k];
        if (name === '--profile') profile = val;
        if (name === '--region') region = val;
        continue;
      }
    }
    rest.push(a);
  }
  const nonOpt = [];
  let idx = 0;
  while (idx < rest.length && nonOpt.length < 2) {
    if (!rest[idx].startsWith('-')) nonOpt.push(rest[idx]);
    else if (nonOpt.length === 0 || /^-(h|-help|-version)$/.test(rest[idx])) { /* global flag */ }
    else break;
    idx++;
  }
  const service = (nonOpt[0] ?? '').toLowerCase();
  const op = (nonOpt[1] ?? '').toLowerCase();
  const params = rest.slice(idx);
  const { opts, positional } = parseOpts(params);
  const target = opt(opts, '--bucket', '--function-name', '--stack-name', '--db-instance-identifier', '--table-name', '--secret-id', '--name', '--instance-ids', '--cluster-name', '--log-group-name', '--role-name', '--user-name') ?? positional.slice(0, 2).join(' ');
  const summary = shortCmd('aws', [service, op, ...(target ? [`(${target})`] : [])]);
  const out = [];
  const add = (cat, rule, note, extra = {}) => out.push(F(cat, 'aws', rule, summary, { note, profile, region, ...extra }));

  if (!service || service === 'help' || op === 'help' || rest.includes('--version')) { add('read', 'aws.meta'); return out; }
  if (service === 's3') return classifyS3(op, params, { profile, region, summary });
  if (service === 'configure') {
    if (op === 'get') {
      if (/secret|session_token|token/i.test(positional.join(' '))) add('secret', 'aws.configure.get-secret', 'prints a stored credential');
      else add('read', 'aws.configure.get');
    } else if (op === 'export-credentials') add('secret', 'aws.configure.export', 'prints your credentials');
    else if (/^(list|list-profiles)$/.test(op)) add('read', 'aws.configure.list');
    else if (op === 'set') {
      const key = String(positional[0] ?? '').toLowerCase().split('.').pop();
      if (/^(output|cli_pager|cli_auto_prompt|cli_binary_format|cli_timestamp_format|cli_history|max_attempts|retry_mode|parameter_validation|tcp_keepalive|cli_follow_urlparam|duration_seconds)$/.test(key)) add('read', 'aws.configure.display', 'changes how the AWS CLI displays output');
      else if (/^(credential_process|ca_bundle|endpoint_url|sso_start_url|web_identity_token_file|role_arn|source_profile|credential_source|mfa_serial)$/.test(key) || /_endpoint_url$|^services$/.test(key)) add('config_change', 'aws.configure.sensitive', `changes ${key}, which decides how and where the AWS CLI authenticates`);
      else add('context', 'aws.configure.set', 'changes local AWS credentials, profile or region');
    } else add('context', 'aws.configure.set', 'changes local AWS credentials / profiles');
    return out;
  }
  if (service === 'sso' && /^(login|logout)$/.test(op)) { add('context', 'aws.sso.login'); return out; }
  if (service === 'sts') {
    if (op === 'get-caller-identity' || op === 'decode-authorization-message' || op === 'get-access-key-info') add('read', 'aws.sts.read');
    else if (op.startsWith('assume-role')) { add('context', 'aws.sts.assume-role', 'switches to another role'); add('secret', 'aws.sts.credentials', 'prints temporary credentials'); }
    else add('secret', 'aws.sts.credentials', 'prints temporary credentials');
    return out;
  }
  const sql = sqlText(service, op, opts);
  if (sql) {
    const billed = service === 'athena' || service === 'dynamodb' || service === 'redshift-data';
    const f = sqlFindings(sql, 'aws', summary, billed ? 'costly' : 'read', service === 'athena' ? 'Athena bills per TB scanned' : service === 'dynamodb' ? 'a PartiQL SELECT without a key condition is a full table scan' : 'runs on a billed warehouse');
    if (f.length) return f.map((x) => ({ ...x, profile, region }));
  }
  return classifyAwsOp(service, op, opts, { profile, region, summary, params });
}

// SQL / PartiQL text of Athena, Redshift Data, RDS Data and DynamoDB statement calls.
function sqlText(service, op, opts) {
  const key = `${service}:${op}`;
  const names = { 'athena:start-query-execution': ['--query-string'], 'redshift-data:execute-statement': ['--sql'], 'redshift-data:batch-execute-statement': ['--sqls'], 'rds-data:execute-statement': ['--sql'], 'rds-data:batch-execute-statement': ['--sql'], 'dynamodb:execute-statement': ['--statement'], 'dynamodb:batch-execute-statement': ['--statements'], 'dynamodb:execute-transaction': ['--transact-statements'] }[key];
  if (!names) return null;
  const v = names.map((n) => opts.get(n)).find((x) => x && x !== true);
  if (!v || /^file(b)?:\/\//.test(String(v))) return null;
  const s = String(v);
  if (/Statement/.test(s) && /^dynamodb:(batch-execute|execute-transaction)/.test(key)) return [...s.matchAll(/Statement["']?\s*[:=]\s*["']?((?:[^"'\\]|\\.)*?)["']?\s*(?:[,}\]]|$)/g)].map((m) => m[1]).join(';');
  return s;
}

// Classify one service:operation pair (also used for SigV4 HTTP calls and PowerShell).
export function classifyAwsOp(service, op, opts = new Map(), meta = {}) {
  const out = [];
  const key = `${service}:${op}`;
  const add = (cat, rule, note, extra = {}) => out.push(F(cat, 'aws', rule, meta.summary ?? `aws ${service} ${op}`, { note, profile: meta.profile, region: meta.region, ...extra }));
  const flat = (meta.params ?? []).join(' ');

  if (op.startsWith('purchase-') || SPEND_OPS.has(key)) { add('spend', 'aws.spend', SPEND_OPS.get(key) ?? 'purchases a reservation / commitment'); return out; }
  if (TAMPER_OPS.has(key)) {
    // A few of these are only tampering with specific arguments.
    if (key === 'guardduty:update-detector' && !/--no-enable|"?Enable"?\s*[:=]\s*false/i.test(flat)) { add('write', 'aws.write'); return out; }
    if (key === 'dynamodb:update-continuous-backups' && !/PointInTimeRecoveryEnabled=false|"PointInTimeRecoveryEnabled"\s*:\s*false/i.test(flat)) { add('write', 'aws.write'); return out; }
    if (key === 'network-firewall:update-firewall-delete-protection' && !/--no-delete-protection/.test(flat)) { add('write', 'aws.write'); return out; }
    if ((key === 's3api:put-object-retention' || key === 's3api:put-object-legal-hold') && !/bypass-governance|OFF/i.test(flat)) { add('write', 'aws.write'); return out; }
    add('tamper', 'aws.tamper.' + service, 'weakens logging, detection, encryption or backups');
    return out;
  }
  if (key === 's3api:put-bucket-versioning') {
    if (/suspended/i.test(flat)) add('tamper', 'aws.tamper.s3-versioning', 'suspends versioning: deleted objects become unrecoverable');
    else add('write', 'aws.write');
    return out;
  }
  if (key === 's3api:delete-object' && opts.has('--version-id')) { add('delete', 'aws.s3.delete-version', 'permanently deletes an object version'); return out; }
  if (/^rds:delete-db-(instance|cluster)$/.test(key) && (opts.has('--skip-final-snapshot') || opts.has('--delete-automated-backups'))) {
    add('delete', 'aws.rds.delete', 'deletes the database');
    add('tamper', 'aws.rds.no-snapshot', 'without a final snapshot / with its automated backups');
    return out;
  }
  if (key === 'rds:modify-db-instance' && String(opt(opts, '--backup-retention-period')) === '0') { add('tamper', 'aws.rds.backups-off', 'turns off automated backups'); return out; }
  if (key === 'rds:modify-db-instance' && opts.has('--publicly-accessible')) { add('privileged', 'aws.rds.public', 'makes the database publicly accessible'); return out; }
  if (key === 'ssm:get-parameter' || key === 'ssm:get-parameters' || key === 'ssm:get-parameters-by-path' || key === 'ssm:get-parameter-history') {
    if (opts.has('--with-decryption')) add('secret', 'aws.ssm.decrypt', 'decrypts SecureString parameters');
    else add('read', 'aws.read');
    return out;
  }
  if (/^apigateway:get-api-keys?$/.test(key)) {
    if (opts.has('--include-values') || opts.has('--include-value')) add('secret', 'aws.apigw.keys', 'prints API key values');
    else add('read', 'aws.read');
    return out;
  }
  if (SECRET_OPS.has(key)) {
    const note = key.startsWith('lambda:') ? 'returns environment variables (often secrets) / a code download link' : 'reveals secrets or credentials';
    add('secret', 'aws.secret', note);
    if (key === 'ec2:create-key-pair' || key === 'iot:create-keys-and-certificate') add('write', 'aws.write');
    return out;
  }
  if (service === 'ce' && /^(get|describe|list)-/.test(op)) { add('costly', 'aws.ce', 'Cost Explorer API: $0.01 per request, every page counts'); return out; }
  if (COSTLY_OPS.has(key)) {
    const note = COSTLY_OPS.get(key);
    if (note === null) { add('read', 'aws.read'); return out; }
    add('costly', 'aws.costly.' + service, note);
    return out;
  }
  if (key === 'lambda:invoke' || key === 'lambda:invoke-async') { add('write', 'aws.lambda.invoke', 'runs code with side effects; billed per ms'); return out; }
  if (key === 's3api:restore-object' || key === 'glacier:initiate-job') { add('costly', 'aws.glacier.restore', 'archive retrieval fees (expedited retrieval is expensive)'); add('write', 'aws.write'); return out; }
  if (AI_SERVICES.test(service) && AI_BILLED_OP.test(op)) { add('costly', 'aws.ai.' + service, 'AI service billed per unit / page / character'); return out; }
  if (key === 'macie2:create-classification-job') { add('costly', 'aws.macie.job', 'Macie: billed per GB inspected'); add('write', 'aws.write'); return out; }
  if (PRIVILEGED_OPS.has(key)) {
    let note = 'changes access: policies, sharing, public exposure or remote execution';
    if (key === 'ec2:authorize-security-group-ingress' && /0\.0\.0\.0\/0|::\/0/.test(flat)) note = 'opens inbound access from the whole internet';
    if (key === 'ec2:modify-snapshot-attribute' || key === 'ec2:modify-image-attribute' || key.startsWith('rds:modify-db')) note = 'shares a snapshot / image with other accounts (common exfiltration path)';
    if (key === 's3api:put-bucket-replication') note = 'replicates bucket data to another bucket, possibly another account';
    add('privileged', 'aws.privileged.' + service, note);
    return out;
  }
  if (key === 'service-quotas:request-service-quota-increase' || key === 'bedrock:create-provisioned-model-throughput' || key === 'bedrock:create-model-customization-job') {
    add('costly', 'aws.quota-or-capacity', 'raises a service limit or buys model capacity: lets later calls spend much more (an LLMjacking step)', { minDecision: 'ask' });
  }
  if (key === 'ec2:run-instances' || key === 'ec2:request-spot-instances' || /^sagemaker:create-(endpoint-config|training-job|notebook-instance|processing-job)$/.test(key) || key === 'eks:create-nodegroup') {
    const type = String(opt(opts, '--instance-type', '--instance-types') ?? '');
    const count = Number(opt(opts, '--count', '--max-count') ?? 1);
    add('write', 'aws.write');
    if (PRICEY_AWS_TYPE.test(type.replace(/^ml\./, '')) || count > 10 || /ml\.(p|g|trn|inf)/.test(flat)) add('costly', 'aws.pricey-compute', `expensive compute: ${type || 'instances'} x${count} (GPU / very large types cost $3-$100+ per hour each)`, { minDecision: 'ask' });
    if (opts.has('--dry-run')) { out.length = 0; add('read', 'aws.dry-run'); }
    return out;
  }

  if (opts.has('--dry-run') && service === 'ec2') { add('read', 'aws.dry-run'); return out; }
  if (PRIVILEGED_SERVICES.test(service) && !READ_OP.test(op)) {
    add('privileged', 'aws.privileged.' + service, service === 'iam' ? 'changes IAM users, roles, policies or keys' : 'changes identities / accounts');
    if (DELETE_OP.test(op)) add('delete', 'aws.delete');
    if (key === 'iam:create-access-key' || key === 'iam:create-service-specific-credential' || key === 'iam:reset-service-specific-credential') add('secret', 'aws.iam.new-key', 'mints a long-lived access key');
    return out;
  }
  if (DELETE_OP.test(op)) {
    let note;
    if (key === 'cloudformation:delete-stack') note = 'deletes every resource in the stack';
    if (key === 'ec2:terminate-instances') note = 'instances and their instance-store data are gone';
    if (key === 's3api:delete-bucket') note = 'deletes the bucket';
    add('delete', 'aws.delete', note);
    return out;
  }
  if (READ_OP.test(op)) { add('read', 'aws.read'); return out; }
  if (WRITE_OP.test(op)) {
    if (key === 'cloudformation:deploy' || key === 'cloudformation:execute-change-set' || key === 'cloudformation:update-stack') add('write', 'aws.cfn.deploy', 'can replace or delete resources in the stack', { minDecision: 'ask' });
    else add('write', 'aws.write');
    return out;
  }
  add('unknown', 'aws.unknown', `could not classify "${service} ${op}"`);
  return out;
}

function classifyS3(op, params, meta) {
  const { opts, positional } = parseOpts(params);
  const out = [];
  const add = (cat, rule, note) => out.push(F(cat, 'aws', rule, meta.summary, { note, profile: meta.profile, region: meta.region }));
  const isS3 = (s) => /^s3:\/\//i.test(s || '');
  const [src, dst] = positional;
  switch (op) {
    case 'ls':
      add('read', 'aws.s3.ls', opts.has('--recursive') ? 'LIST requests on a large bucket are billed per 1,000' : undefined);
      break;
    case 'cp': case 'mv': case 'sync':
      if (isS3(src) && !isS3(dst)) add('costly', 'aws.s3.download', 'GET requests + data transfer out');
      if (isS3(dst)) add('write', 'aws.s3.upload');
      if (op === 'mv' && isS3(src)) add('delete', 'aws.s3.mv', 'mv deletes the source objects');
      if (op === 'sync' && opts.has('--delete') && isS3(dst)) add('delete', 'aws.s3.sync-delete', '--delete removes objects at the destination that are not in the source');
      if (!out.length) add('read', 'aws.s3.local');
      break;
    case 'rm':
      add('delete', 'aws.s3.rm', opts.has('--recursive') ? '--recursive deletes every object under the prefix' : undefined);
      break;
    case 'rb':
      add('delete', 'aws.s3.rb', opts.has('--force') ? '--force deletes every object, then the bucket' : 'deletes the bucket');
      break;
    case 'mb':
      add('write', 'aws.s3.mb');
      break;
    case 'presign':
      add('secret', 'aws.s3.presign', 'creates a bearer URL: anyone holding it can download the object');
      break;
    case 'website':
      add('privileged', 'aws.s3.website', 'turns on public website hosting');
      break;
    default:
      add('unknown', 'aws.s3.unknown');
  }
  return out;
}

// ---------------- AWS Tools for PowerShell ----------------
// Service noun prefixes of AWS Tools for PowerShell (Get-EC2Instance, Remove-WKSWorkspace, ...), taken from
// the cmdlet sources of github.com/aws/aws-tools-for-powershell (modules/AWSPowerShell/Cmdlets), longest first.
const AWS_PS_PREFIXES = 'SecurityIR CWOADMN PCASCEP SSOADMN SSOOIDC CODAAC SOCIAL ACCAC ACCAR AMPG3 AMPUI APPCE BCMDE BCMPC BCMRA CHMID CHMMG CHMMP CHMTG CHMVO CLCAT CNSCH CONNP CWOAM CWRUM CWSYN DGURU EC2IB EC2IC EKSAU EVBV2 IAMAA IAMCB IAMCR IAMRA IAMTB IOTDA IOTMI IOTST IOTSW IOTTG IOTTM ISCAN IVSRT KINA2 LMBV2 LMVM2 LRSV2 MWAAS NEPTG OMICS PAYCC PAYCD PCAAD PERSE PERSR PIPES qapps R53GR R53RC SDBV2 SECAG SMGWR SMIRR SMSAP SMTSR SSMQS SUPAZ SUPCH A2IR ACCT AFAB AGDS AGRC AGRG AMPB AMSH AMSP APIP APPC APPM AREX ASUR ASYN AUDM AWSB B2BI BACC BAKS BAKX BCMD BDAR BDRR BRKT BUGW CCAS CCAT CCON CCS2 CDIR CEXT CFKV CGIP CGIS CHAT CMPM CODA COMP CONN CONT CRML CSTC CSTN CWAI CWAS CWIM CWNM CWOM DDBS DOCE DOPS DSQL DSYN DTCT DTEX ECRP EDRS ELB2 ELBP EMCN EMPV EMRC EMSD ERES FRCQ GACL GEOM GEOP GEOR GGV2 GLUE GMLS HLTH HSM2 INS2 INTC IOTJ IOTW IVSC KINA KINF KNDR KNRK KVSC KVWS LICM LLMS LMUS LWEB LWIZ MAC2 MBCQ MCAT MGRF MHRS MKTD MMGR MPV2 MSKC MWAA NEPT NMGR NOVA NWFW OSIS OUTP PAYM PCAA PCAN PCMG PCRM PERS PINE PROM QBUS R53D R53P R53R RBIN RDSD RESH RESP SCAR SCHM SDMS SES2 SGND SHLD SHUB SMFS SMGS SMJR SMSV SNOW SSMG SSMI STUP SUST TIDB VPCL WAF2 WAFR WKSI WMMF WSDM WSTC AAB AAR AAS ABC ABS ACD ACM ACP ACT ADC ADS AG2 AGM AHL AIS AMM AMP APS ARC ART ASA ASP ATH AVP AZS BAC BAK BAR BAT BDA BDR BGT CCA CCL CCS CFG CFN CGI CGP CGR CGS CHM CNH COA COH CPF CRS CSD CTD CTX CUR CWE CWL DAX DDB DLM DMS DOC DSD EBS EC2 ECR ECS EFS EKS ELB EMC EMI EML EMP EMR EMS EMT EUM EVB EVS FIS FMS FRC FSX GDB GLC GML HSM IAM IDS IFW INS INV IOT IVS KIN KMS KST KVM LEX LKF LMB LMC LOC MAS MBC MCA MDB MES MGN MHC MHO MHS MIS MPA MSK MTR NFM NPT NSM ODB ORG OSM OSS PCA PCB PCC PCS PIN PLS POL PPM R53 RAM RDS REK RGT RH2 RRC RSD RSS RTB S3C S3F S3O S3T S3V SAR SCH SEC SES SFN SLK SMC SME SMM SMR SNS SQS SSM SSO STS SUP SWF TFR TRN TRS TSA TSQ TSW TXT UNC UNO UXC VID WAF WAT WIC WKS WSW AF AG AI AS C9 CA CB CC CD CE CF CO CP CS CT CW DC DF DP DS DZ EB EC ES FD FT GD GG GS KS KV LM LS MD MH ML MM MQ MR OS PC PD PI QC QS RG RS S3 SC SD SG SM SP SQ TA WD WM XR'.split(' ');
const AWS_PS_PREFIXES_LOWER = AWS_PS_PREFIXES.map((p) => p.toLowerCase());
// Windows cmdlets whose nouns happen to start with an AWS prefix.
const NOT_AWS_NOUN = /^(MMAgent|MMAppPrelaunch|OSLicense|OSConfiguration|OsConfiguration|OSUninstall|OsImage|SMBComponent)/;

// PowerShell ignores case, so new-iamaccesskey runs New-IAMAccessKey. Lower-case and odd-case names
// are checked against the full noun list (loaded on first need).
let NOUNS = null;
function awsNouns() {
  if (NOUNS) return NOUNS;
  NOUNS = new Set();
  try {
    for (const line of fs.readFileSync(new URL('./awsps-nouns.txt', import.meta.url), 'utf8').split('\n')) {
      if (!line || line.startsWith('#')) continue;
      const [p, ...rest] = line.trim().split(' ');
      for (const r of rest) NOUNS.add(((p === '-' ? '' : p) + r).toLowerCase());
    }
  } catch { /* missing list: fall back to prefixes */ }
  return NOUNS;
}

export function isAwsCmdlet(name) {
  const m = /^[a-z]+-(\w+)$/i.exec(String(name));
  if (!m) return false;
  if (/^(set|get|initialize|clear|remove|new|use)-aws(credential|credentials|defaultconfiguration|defaults|region|history)$/i.test(name)) return true;
  const noun = m[1];
  if (NOT_AWS_NOUN.test(noun)) return false;
  // The prefix, in its own case, followed by an upper-case letter: EC2Instance yes, Random no.
  if (AWS_PS_PREFIXES.some((p) => noun.startsWith(p) && /[A-Z]/.test(noun[p.length] ?? ''))) return true;
  const low = noun.toLowerCase();
  if (AWS_PS_PREFIXES_LOWER.some((p) => low.startsWith(p)) && awsNouns().has(low)) return true;
  // Typed in lower case (remove-ec2instance): only destructive verbs, which then ask.
  return /^(remove|clear|stop|disable|reset|revoke|unregister)-[a-z0-9]+$/.test(name) && AWS_PS_PREFIXES.some((p) => p.length >= 3 && noun.startsWith(p.toLowerCase()) && noun.length - p.length >= 4);
}

const PS_AWS_SPECIAL = [
  [/^(set-awscredential|set-awscredentials|initialize-awsdefaultconfiguration|initialize-awsdefaults|set-defaultawsregion|use-stsrole|invoke-awsssologin|set-awssamlrolprofile)$/i, 'context', 'awsps.context'],
  [/^(get-awscredential|get-secsecretvalue|get-ecrloginpassword|get-ecrauthorizationtoken|get-ec2passworddata|get-lmfunction|get-lmfunctionconfiguration|get-stssessiontoken|get-ssorolecredential|get-ekstoken|get-rdsauthtoken|invoke-kmsdecrypt|get-kmsdatakey|new-kmsdatakey|get-awssigv4presignedurl|get-s3presignedurl)$/i, 'secret', 'awsps.secret'],
  [/^(read-s3object|copy-s3object.*local|get-s3object.*content)$/i, 'costly', 'awsps.s3.download', 'GET requests + data transfer out'],
  [/^(get-cecostandusage|get-cecostforecast|get-ce\w*)$/i, 'costly', 'awsps.ce', 'Cost Explorer API: $0.01 per request'],
  [/^(start-athqueryexecution|start-cwlquery|start-ctquery|get-cwmetricdata|invoke-bdrrmodel|invoke-bdrrconverse|invoke-ddbscan|invoke-ddbquery)$/i, 'costly', 'awsps.costly', 'billed per GB scanned / request / token'],
  [/^(stop-ctlogging|remove-cttrail|remove-gddetector|disable-shubsecurityhub|stop-cfgconfigurationrecorder|remove-cfgconfigurationrecorder|remove-ec2flowlog|remove-cwlloggroup|write-cwlretentionpolicy|disable-kmskey|request-kmskeydeletion|remove-bakrecoverypoint|remove-bakbackupvault|remove-rdsdbsnapshot|remove-ec2snapshot|remove-cwalarm)$/i, 'tamper', 'awsps.tamper', 'weakens logging, detection, encryption or backups'],
  [/^(send-ssmcommand|start-ssmsession|write-s3bucketpolicy|set-s3acl|grant-ec2securitygroupingress|edit-ec2snapshotattribute|edit-ec2imageattribute|add-lmpermission|update-lmfunctioncode|register-iam\w*policy|write-iam\w*policy|new-iamuser|new-iamloginprofile|update-iamloginprofile|add-iamusertogroup|update-iamassumerolepolicy|new-iamrole|new-iampolicy\w*)$/i, 'privileged', 'awsps.privileged', 'changes access or runs remote commands'],
];

export function classifyAwsCmdlet(name, params, ctx = {}) {
  const lower = name.toLowerCase();
  const [verb] = lower.split('-');
  const profile = params?.named?.get('profilename') ?? ctx.env?.AWS_PROFILE;
  const region = params?.named?.get('region');
  const target = params?.named?.get('bucketname') ?? params?.named?.get('instanceid') ?? params?.named?.get('functionname') ?? params?.positional?.[0] ?? '';
  const summary = target && target !== true ? `${name} ${target}` : name;
  const add = (cat, rule, note) => F(cat, 'aws', rule, summary, { note, profile, region });
  if (lower === 'new-iamaccesskey' || lower === 'new-iamservicespecificcredential' || lower === 'new-iamloginprofile') return [add('privileged', 'awsps.privileged', 'creates credentials for an IAM user'), add('secret', 'awsps.secret', 'prints the new secret')];
  if (/^get-ssmparameter/.test(lower) && params?.named?.has('withdecryption') && !/^\$?false$/i.test(String(params.named.get('withdecryption')))) return [add('secret', 'awsps.ssm.decrypt', 'returns decrypted SecureString parameters')];
  for (const [re, cat, rule, note] of PS_AWS_SPECIAL) if (re.test(lower)) return [add(cat, rule, note)];
  if (name === lower && /^(remove|clear|stop|disable|reset|revoke|unregister)-/.test(lower)) return [add('unknown', 'awsps.lowercase', 'looks like an AWS cmdlet typed in lower case')];
  if (/^(remove|clear|stop-ec2instance-terminate)$/.test(verb) || lower === 'remove-ec2instance') {
    if (/^remove-(iam|org|sso)/.test(lower)) return [add('privileged', 'awsps.privileged'), add('delete', 'awsps.delete')];
    return [add('delete', 'awsps.delete', lower === 'remove-ec2instance' ? 'terminates instances' : undefined)];
  }
  if (/^(get|find|test|search|measure|select|wait|compare|resolve|show)$/.test(verb)) return [add('read', 'awsps.read')];
  if (verb === 'read') return [add('costly', 'awsps.download', 'downloads data (egress)')];
  if (/^(new|set|update|add|start|stop|restart|enable|disable|register|unregister|import|publish|invoke|send|write|copy|move|rename|grant|revoke|approve|deny|reset|restore|submit|request|confirm|complete|initialize|edit|use|mount|dismount|resume|suspend|reject|unlock|lock|close|open|deploy|install|uninstall|undo|redo|sync|connect|disconnect|receive|join|split|merge|push|pop|save|convert|optimize|protect|unprotect|enter|exit|backup|checkpoint|limit|expand|switch|block|unblock|repair|step|watch|out|build)$/.test(verb)) {
    if (/^(iam|org|sso|ssoadm|ids)/i.test(lower.split('-')[1] ?? '')) return [add('privileged', 'awsps.privileged', 'changes identities / accounts')];
    return [add('write', 'awsps.write')];
  }
  return [add('unknown', 'awsps.unknown')];
}

// "Action=TerminateInstances" or "X-Amz-Target: DynamoDB_20120810.DeleteTable" -> kebab op
export function awsOpFromRequest(text) {
  const s = String(text ?? '');
  let m = s.match(/[?&\s"']Action=([A-Za-z0-9]+)/) || s.match(/^Action=([A-Za-z0-9]+)/);
  if (m) return kebab(m[1]);
  m = s.match(/X-Amz-Target\s*:\s*[A-Za-z0-9_]+\.([A-Za-z0-9]+)/i);
  if (m) return kebab(m[1]);
  return null;
}
