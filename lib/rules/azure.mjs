// Azure CLI (az), azcopy and Azure PowerShell / Microsoft Graph PowerShell classification.
import { F, parseOpts, opt, shortCmd, PRICEY_AZURE_SIZE } from './common.mjs';
import { sqlFindings } from './data.mjs';

const LA_NOTE = 'Log Analytics: queries on Analytics tables are free, but Basic and Auxiliary tables are billed per GB scanned (the whole time range), and so are Sentinel data lake queries';

// Ordered: first matching rule wins for the primary category. `also` adds findings.
const AZ_RULES = [
  // --- help / free reads -------------------------------------------------------------
  [/^(version|find|feedback|survey|interactive|upgrade --dry-run)\b/, 'read', 'az.meta'],
  [/^graph query$/, 'read', 'az.graph.query', 'Resource Graph queries are free'],
  [/^(costmanagement|consumption|advisor recommendation) (query|list|show)/, 'read', 'az.cost.read', 'Cost Management / Consumption APIs are free'],
  [/^(deployment (group|sub|mg|tenant) (what-if|validate)|bicep (build|decompile|format|lint|generate-params|version))$/, 'read', 'az.whatif'],
  [/^stack (group|sub|mg) validate$/, 'read', 'az.whatif'],

  // --- identity / context ------------------------------------------------------------
  [/^(login|logout)$/, 'context', 'az.login', 'changes the signed-in identity'],
  [/^account (set|clear)$/, 'context', 'az.account.set', 'switches the active subscription'],
  [/^cloud (set|register|update)$/, 'context', 'az.cloud.set'],
  [/^config (set|unset)$/, 'context', 'az.config', 'changes local az defaults'],
  [/^(extension (add|update|remove)|bicep (install|upgrade|uninstall)|upgrade)$/, 'context', 'az.extension', 'installs or removes CLI code'],

  // --- secrets -------------------------------------------------------------------------
  [/^account get-access-token$/, 'secret', 'az.token', 'prints a bearer token for your identity'],
  [/^keyvault (secret (show|download|show-deleted)|certificate download --encoding|key download)$/, 'secret', 'az.keyvault.secret', 'reveals a Key Vault secret value'],
  [/^aks get-credentials$/, 'secret', 'az.aks.credentials', 'writes cluster credentials to kubeconfig'],
  [/(^| )(keys? (renew|regenerate)|regenerate-keys?|renew-keys?|credential renew|key renew|keys? rotate)$/, 'privileged', 'az.keys.rotate', 'rotates access keys: breaks apps that use the old key'],
  [/(^| )(keys? (list|show)|list-keys|show-keys?|key (list|show)|connection-strings? (list|show)|show-connection-string|list-connection-strings?|credentials? (show|list)|list-credentials?|generate-sas|list-publishing-(profiles|credentials)|admin-key show|query-key list|list-secrets|appsettings list|api-key (show|list)|secret show)$/, 'secret', 'az.secret.read', 'reveals keys, tokens or connection strings'],
  [/^acr login$/, 'context', 'az.acr.login'],

  // --- tamper: logging, security tooling, backups, locks, policy ------------------
  [/^monitor diagnostic-settings (subscription )?delete$/, 'tamper', 'az.diag.delete', 'stops resource / activity logs from being collected'],
  [/^monitor (activity-log alert|metrics alert|scheduled-query|log-analytics workspace|log-analytics workspace table|log-analytics workspace data-export|data-collection rule( association)?|action-group) delete$/, 'tamper', 'az.monitor.delete', 'removes logging / alerting'],
  [/^sentinel .*(delete|disable)/, 'tamper', 'az.sentinel.delete', 'removes Sentinel detections or data'],
  [/^security .*(delete|disable)$/, 'tamper', 'az.defender.delete', 'weakens Microsoft Defender for Cloud'],
  [/^network watcher flow-log delete$/, 'tamper', 'az.flowlog.delete'],
  [/^(lock|group lock|resource lock|account lock) (delete|update)$/, 'tamper', 'az.lock.delete', 'removes a delete/read-only lock'],
  [/^policy (assignment|exemption|definition|set-definition|remediation) delete$/, 'tamper', 'az.policy.delete', 'removes a governance guardrail'],
  [/^(backup (protection disable|vault delete|item delete|policy delete|recoverypoint delete|protection undelete)|dataprotection .* delete|snapshot delete|restore-point .*delete|recovery-services .*delete)/, 'tamper', 'az.backup.delete', 'destroys backups or recovery points (ransomware pattern)'],

  // --- privileged: RBAC, Entra ID, remote execution, exposure ----------------------
  [/^role (assignment|definition) (create|delete|update)$/, 'privileged', 'az.rbac', 'changes who can do what (RBAC)'],
  [/^ad (sp|app) credential (reset|delete)$/, 'privileged', 'az.ad.credential', 'mints or removes app credentials'],
  [/^ad sp create-for-rbac$/, 'privileged', 'az.ad.sp-rbac', 'creates a service principal with a role and prints its secret'],
  [/^ad (app permission (grant|admin-consent|add|delete)|(user|group|sp|app)( owner| member)? (create|update|delete|add|remove|reset)|app federated-credential (create|update|delete))$/, 'privileged', 'az.ad.change', 'changes Entra ID identities or consent'],
  [/^identity federated-credential (create|update|delete)$/, 'privileged', 'az.identity.federation', 'lets an outside identity act as this managed identity'],
  [/^keyvault (set-policy|delete-policy)$/, 'privileged', 'az.keyvault.policy', 'changes who can read secrets'],
  [/^policy (assignment|exemption|definition|set-definition) (create|update)$/, 'privileged', 'az.policy.change'],
  [/^((vm|vmss) run-command (invoke|create|update)|(vm|vmss) extension set|aks command invoke|containerapp exec|webapp ssh|webapp create-remote-connection|(vm|vmss) user (update|reset-ssh|delete)|vm open-port|network bastion (ssh|rdp|tunnel)|ssh (vm|config|arc)|serial-console connect)$/, 'privileged', 'az.remote-exec', 'runs code on, or opens remote access to, a machine'],

  // --- spend --------------------------------------------------------------------------
  [/^(reservations reservation-order purchase|reservations .*purchase|appservice domain create|network ddos-protection create|capacity reservation (group )?create|savings-plan|billing .*(create|update)|marketplace .*(create|accept|purchase))/, 'spend', 'az.spend', 'commits money (reservations, domains, DDoS plans ~ $2,944/month)'],

  // --- costly reads -------------------------------------------------------------------
  [/^monitor (log-analytics|app-insights) query$/, 'costly', 'az.loganalytics.query', LA_NOTE],
  [/^monitor log-analytics workspace table search-job (create|cancel)$/, 'costly', 'az.loganalytics.searchjob', 'search jobs are billed per GB scanned, plus ingestion of the results', { also: ['write'] }],
  [/^monitor log-analytics workspace table restore (create)$/, 'costly', 'az.loganalytics.restore', 'restore is billed per GB per day with a 2 TB / 12 hour minimum', { also: ['write'] }],
  [/^storage (blob|file|fs file|fs directory|azcopy blob) (download|download-batch)$/, 'costly', 'az.storage.download', 'read transactions + data transfer out; archive-tier blobs cost extra to rehydrate'],
  [/^storage (blob|fs file) (copy start|copy start-batch)$/, 'write', 'az.storage.copy', 'copies data (transactions, possibly cross-region egress)'],
  [/^storage copy$/, 'write', 'az.storage.copy', 'azcopy transfer: transactions and egress', { also: ['costly'] }],
  [/^network (firewall|vnet-gateway|express-route|application-gateway|bastion|vpn-gateway|vhub|virtual-appliance) create$|^sql mi create$|^(synapse workspace|databricks workspace|kusto cluster|hdinsight) create$/, 'write', 'az.pricey.create', 'billed per hour from the moment it exists', { min: 'ask', also: ['costly'] }],

  // --- deployments ---------------------------------------------------------------------
  [/^deployment (group|sub|mg|tenant) create$/, 'write', 'az.deployment.create', 'ARM/Bicep deployment', { deployment: true }],
  [/^stack (group|sub|mg) (create|set)$/, 'write', 'az.stack.create', 'deployment stack', { stack: true }],

  // --- the classic big ones ---------------------------------------------------------
  [/^group delete$/, 'delete', 'az.group.delete', 'deletes EVERY resource in the resource group'],
  [/^(account management-group|account) .*delete$/, 'delete', 'az.mg.delete'],
  [/(^| )purge$/, 'delete', 'az.purge', 'irreversible: bypasses soft-delete'],
];

const READ_VERB = /^(list|show|get|exists|check|wait|query|browse|tail|export|version|what-if|validate|preview|diff|test|search|describe|history|logs?|status|count|download-logs|show-[\w-]+|list-[\w-]+|get-[\w-]+|check-[\w-]+|test-[\w-]+|validate-[\w-]+|summarize|stream)$/;
const DELETE_VERB = /^(delete|remove|purge|clear|destroy|terminate|wipe|prune|cleanup|delete-[\w-]+|remove-[\w-]+|purge-[\w-]+|clear-[\w-]+)$/;
const WRITE_VERB = /^(create|update|set|add|start|stop|restart|deallocate|generalize|capture|resize|scale|import|upload|upload-batch|assign|enable|disable|register|unregister|invoke|run|swap|deploy|publish|attach|detach|move|rename|copy|sync|restore|backup|approve|reject|apply|install|upgrade|renew|reset|rotate|link|unlink|append|tag|flush|redeploy|reimage|reboot|connect|disconnect|execute|submit|trigger|cancel|rollback|put|patch|post|mount|convert|failover|migrate|promote|recover|repair|refresh|retry|resume|suspend|pause|lock|unlock|push|build|up|config|simulate-eviction|perform-maintenance|undelete|regenerate|grant|revoke|(create|update|set|add|start|stop|enable|disable|assign|deploy|import|config|restart|reset|run)-[\w-]+)$/;
const SECURITY_GROUP = /^(monitor (diagnostic-settings|activity-log|log-analytics)|security|sentinel|network watcher|backup|dataprotection|policy|lock|defender)/;

export function classifyAz(args, ctx = {}) {
  const pos = [];
  let k = 0;
  while (k < args.length && !/^-/.test(args[k])) pos.push(args[k++]);
  const { opts } = parseOpts(args.slice(k));
  const path = pos.map((s) => s.toLowerCase()).join(' ');
  const subscription = opt(opts, '--subscription') ?? ctx.env?.AZURE_SUBSCRIPTION_ID;
  const target = opt(opts, '--name', '-n') ?? opt(opts, '--resource-group', '-g') ?? opt(opts, '--ids') ?? '';
  const summary = shortCmd('az', [...pos, ...(target ? [`(${target})`] : [])]);
  const out = [];
  const add = (cat, rule, note, extra = {}) => out.push(F(cat, 'azure', rule, summary, { note, subscription, ...extra }));

  if (!pos.length || opts.has('-h') || opts.has('--help')) { add('read', 'az.meta'); return out; }
  if (path === 'rest' || path.startsWith('rest ')) return ctx.http ? ctx.http.classifyAzRest(opts, ctx) : out;
  if (path === 'interactive') { add('unknown', 'az.interactive', 'interactive shell: commands typed there are not checked by CloudLeash'); return out; }
  if (/^(postgres|mysql) flexible-server execute$/.test(path)) {
    const q = opt(opts, '--querytext', '-q');
    if (q && q !== true) { const f = sqlFindings(String(q), 'azure', summary); if (f.length) return f; }
    add('write', 'az.sql.execute', 'runs SQL from a file CloudLeash does not read');
    return out;
  }
  if (pos[0]?.toLowerCase() === 'config') {
    const op = (pos[1] ?? '').toLowerCase();
    const keys = pos.slice(2).map((p) => p.split('=')[0].toLowerCase());
    if (op === 'get' || !op) add('read', 'az.config.get');
    else if (keys.length && keys.every((k) => /^(core\.(output|only_show_errors|no_color|collect_telemetry|survey_message|error_recommendation|display_region_identified|login_experience_v2)|logging\.\w+|output\.\w+)$/.test(k))) add('read', 'az.config.display', 'changes how the Azure CLI displays output');
    else if (keys.length && keys.every((k) => /^defaults\.\w+$/.test(k))) add('context', 'az.config.defaults', 'changes the default resource group / location used by later commands');
    else add('config_change', 'az.config.set', 'changes Azure CLI behaviour');
    return out;
  }

  for (const [re, cat, rule, note, extra = {}] of AZ_RULES) {
    if (!re.test(path)) continue;
    if (extra.deployment) {
      const mode = String(opt(opts, '--mode') ?? '').toLowerCase();
      if (opts.has('--what-if') || opts.has('-w')) { add('read', 'az.whatif'); return out; }
      if (mode === 'complete') { add('delete', 'az.deployment.complete', 'Complete mode DELETES every resource in the scope that is not in the template'); return out; }
      add('write', rule, note, { minDecision: undefined });
      return out;
    }
    if (extra.stack) {
      const aou = String(opt(opts, '--action-on-unmanage', '--aou') ?? '').toLowerCase();
      if (/delete/.test(aou)) { add('delete', 'az.stack.delete-unmanaged', `--action-on-unmanage ${aou} deletes resources removed from the template`); return out; }
      add('write', rule, note);
      return out;
    }
    if (rule === 'az.aks.credentials' && (opts.has('--admin') || opts.has('-a'))) { add('privileged', 'az.aks.admin', 'cluster-admin credentials (bypasses Entra RBAC)'); return out; }
    if (rule === 'az.storage.download' && opts.has('--file') && String(opt(opts, '--file')) === '/dev/stdout') { /* same cost */ }
    add(cat, rule, note, extra.min ? { minDecision: extra.min } : {});
    for (const a of extra.also ?? []) add(a, rule + '.' + a, note);
    return out;
  }

  // Option-sensitive checks before the generic verb rule.
  const verb = pos[pos.length - 1].toLowerCase();
  const exposure = exposureCheck(path, opts);
  if (exposure) { add('privileged', 'az.exposure', exposure); }
  if (/^(vm|vmss) create$|^aks (create|nodepool add)$/.test(path)) {
    const size = String(opt(opts, '--size', '--node-vm-size', '-s') ?? '');
    const count = Number(opt(opts, '--count', '-c', '--instance-count', '--node-count') ?? 1);
    if (PRICEY_AZURE_SIZE.test(size) || count > 10) add('costly', 'az.pricey-vm', `expensive compute: ${size || ''} x${count} (GPU / HPC / very large sizes cost $3-$100+ per hour each)`, { minDecision: 'ask' });
  }
  if (/^security pricing create$/.test(path)) {
    const tier = String(opt(opts, '--tier') ?? '').toLowerCase();
    if (tier === 'free') { add('tamper', 'az.defender.free', 'turns a Microsoft Defender for Cloud plan off'); return out; }
    add('write', 'az.defender.plan', 'enabling Defender plans is billed per resource', { minDecision: 'ask' });
    return out;
  }
  if (/^(backup vault backup-properties set|storage account blob-service-properties update|keyvault update)$/.test(path)) {
    const flat = [...opts.entries()].map(([a, b]) => `${a}=${b}`).join(' ').toLowerCase();
    if (/soft-delete-feature-state=disable|enable-delete-retention=false|enable-versioning=false|enable-soft-delete=false|enable-container-delete-retention=false|immutability.*=disabled/.test(flat)) {
      add('tamper', 'az.softdelete.off', 'turns off soft-delete / versioning protection');
      return out;
    }
  }
  if (/^monitor log-analytics workspace update$/.test(path) && opts.has('--retention-time')) add('tamper', 'az.retention', 'changes log retention');

  if (DELETE_VERB.test(verb)) {
    if (SECURITY_GROUP.test(path)) add('tamper', 'az.security.delete', 'removes security / logging / backup configuration');
    else add('delete', 'az.delete', path.includes('blob') && opts.has('--delete-snapshots') ? 'also deletes snapshots' : undefined);
  } else if (/^disable$|^disable-/.test(verb) && SECURITY_GROUP.test(path)) {
    add('tamper', 'az.security.disable', 'disables security / logging');
  } else if (/^(revoke|grant)$/.test(verb)) {
    add('privileged', 'az.grant');
  } else if (WRITE_VERB.test(verb)) {
    if (!exposure) add('write', 'az.write');
  } else if (READ_VERB.test(verb)) {
    if (!out.length) add('read', 'az.read');
  } else if (/^download/.test(verb)) {
    add('costly', 'az.download', 'downloads data (egress)');
  } else if (!out.length) {
    add('unknown', 'az.unknown', `could not classify "${verb}"`);
  }
  return out;
}

function exposureCheck(path, opts) {
  const v = (n) => String(opt(opts, n) ?? '').toLowerCase();
  if (/^storage account (create|update)$/.test(path) && v('--allow-blob-public-access') === 'true') return 'allows anonymous public blob access';
  if (/^storage container (create|set-permission)$/.test(path) && /^(blob|container)$/.test(v('--public-access'))) return 'makes a storage container public';
  if (/^network nsg rule (create|update)$/.test(path)) {
    const src = v('--source-address-prefixes') || v('--source-address-prefix') || '*';
    const access = v('--access') || 'allow';
    const dir = v('--direction') || 'inbound';
    const ports = v('--destination-port-ranges') || v('--destination-port-range') || '*';
    if (access === 'allow' && dir === 'inbound' && /(^|\s)(\*|internet|0\.0\.0\.0\/0|any)(\s|$)/.test(src)) return `opens inbound ports ${ports} to the whole internet`;
  }
  if (/^(keyvault|storage account|sql server|cosmosdb|acr|redis|search service|cognitiveservices account) (create|update)$/.test(path)) {
    if (v('--public-network-access') === 'enabled' || v('--default-action') === 'allow') return 'enables public network access';
  }
  if (/^sql server firewall-rule (create|update)$/.test(path) && v('--start-ip-address') === '0.0.0.0' && v('--end-ip-address') === '255.255.255.255') return 'opens the SQL server to the whole internet';
  if (/^(webapp|functionapp) (cors add|config access-restriction (add|set))$/.test(path) && /\*/.test(v('--allowed-origins') + v('--ip-address'))) return 'opens the app to any origin';
  return null;
}

// azcopy copy|cp|sync|remove|rm|list|ls|make|login ...
export function classifyAzcopy(args) {
  const sub = String(args[0] ?? '').toLowerCase();
  const { opts, positional } = parseOpts(args.slice(1));
  const summary = shortCmd('azcopy', args.slice(0, 3));
  const remote = (s) => /^https?:\/\//i.test(s || '');
  const [src, dst] = positional;
  if (/^(remove|rm)$/.test(sub)) return [F('delete', 'azure', 'azcopy.remove', summary)];
  if (/^(list|ls|jobs|env|doc|--version|-v)$/.test(sub) || !sub) return [F('read', 'azure', 'azcopy.read', summary)];
  if (/^(login|logout)$/.test(sub)) return [F('context', 'azure', 'azcopy.login', summary)];
  if (/^(make|bench|set-properties)$/.test(sub)) return [F('write', 'azure', 'azcopy.write', summary)];
  if (/^(copy|cp|sync)$/.test(sub)) {
    const out = [];
    if (remote(dst)) out.push(F('write', 'azure', 'azcopy.upload', summary));
    if (remote(src) && !remote(dst)) out.push(F('costly', 'azure', 'azcopy.download', summary, { note: 'download: transactions + data transfer out' }));
    if (sub === 'sync' && /^true|prompt$/i.test(String(opt(opts, '--delete-destination') ?? ''))) out.push(F('delete', 'azure', 'azcopy.sync-delete', summary, { note: '--delete-destination removes files at the destination' }));
    return out.length ? out : [F('unknown', 'azure', 'azcopy.unknown', summary)];
  }
  return [F('unknown', 'azure', 'azcopy.unknown', summary)];
}

// ---------------- PowerShell: Az, AzureAD, Microsoft Graph, Entra modules ----------------
const PS_SPECIAL = [
  [/^(connect-azaccount|disconnect-azaccount|set-azcontext|select-azsubscription|select-azcontext|connect-mggraph|disconnect-mggraph|connect-azuread|connect-entra|clear-azcontext|import-azcontext)$/, 'context', 'azps.context'],
  [/^(get-azaccesstoken|get-azkeyvaultsecret|get-azstorageaccountkey|get-azwebapppublishingprofile|get-azcosmosdbaccountkey|get-azrediscachekey|get-azservicebuskey|get-azeventhubkey|get-azcognitiveservicesaccountkey|get-azsearchadminkey|get-azbatchaccountkey|get-azcontainerregistrycredential|get-azfunctionappsetting|get-azsignalrkey|get-azrelaykey|get-aznotificationhubaccesskey|get-azapimanagementsubscriptionkey|get-azakscredential|import-azakscredential|new-azstorageaccountsastoken|new-azstoragecontainersastoken|new-azstorageblobsastoken|get-azkeyvaultcertificate.*-asplaintext)$/, 'secret', 'azps.secret', 'reveals keys, tokens or secrets'],
  [/^(invoke-azoperationalinsightsquery|invoke-azapplicationinsightsquery|search-azgraph-costly)$/, 'costly', 'azps.loganalytics.query', LA_NOTE],
  [/^(search-azgraph)$/, 'read', 'azps.graph', 'Resource Graph queries are free'],
  [/^(new-azstoragecontext)$/, 'read', 'azps.storage.context', 'builds a local connection object'],
  [/^(get-azstorageblobcontent|get-azstoragefilecontent|get-azdatalakegen2itemcontent|start-azstorageblobcopy)$/, 'costly', 'azps.storage.download', 'read transactions + data transfer out'],
  [/^(new-azroleassignment|remove-azroleassignment|set-azroleassignment|new-azroledefinition|set-azroledefinition|remove-azroledefinition|new-azadspcredential|new-azadappcredential|remove-azadspcredential|remove-azadappcredential|new-azadserviceprincipal|set-azkeyvaultaccesspolicy|remove-azkeyvaultaccesspolicy|new-azfederatedidentitycredential|new-mgserviceprincipalapproleassignment|new-mguserapproleassignment|new-mgoauth2permissiongrant|add-mgapplicationpassword|add-mgserviceprincipalpassword|add-mgapplicationkey|new-mgrolemanagementdirectoryroleassignment|new-mgdirectoryrolemember(byref)?|new-mggroupmember(byref)?|new-mggroupowner(byref)?|update-mguser|reset-mguserauthenticationmethodpassword|new-mguser|new-mgapplication|update-mgapplication|new-mgserviceprincipal|set-azureaduserpassword|add-azureaddirectoryrolemember|new-azureadapplicationpasswordcredential|new-entra\w*|set-entra\w*|add-entra\w*|remove-entra\w*|update-mgpolicy\w*|new-mgidentityconditionalaccesspolicy|update-mgidentityconditionalaccesspolicy|remove-mgidentityconditionalaccesspolicy)$/, 'privileged', 'azps.identity', 'changes Entra ID identities, credentials, consent or RBAC'],
  [/^(invoke-azvmruncommand|invoke-azvmssvmruncommand|set-azvmcustomscriptextension|set-azvmextension|set-azvmssextension|invoke-azakscommand|enable-azvmssh|set-azvmaccessextension|enter-azvm)$/, 'privileged', 'azps.remote-exec', 'runs code on a machine'],
  [/^(remove-azdiagnosticsetting|remove-azsubscriptiondiagnosticsetting|remove-azactivitylogalert|remove-azmetricalertrulev2|remove-azscheduledqueryrule|remove-azoperationalinsightsworkspace|remove-azoperationalinsightstable|remove-azdatacollectionrule|remove-azsentinel\w*|remove-azsecurity\w*|remove-aznetworkwatcherflowlog|remove-azresourcelock|set-azresourcelock|remove-azpolicyassignment|remove-azpolicyexemption|remove-azpolicydefinition|disable-azrecoveryservicesbackupprotection|remove-azrecoveryservicesvault|remove-azrecoveryservicesbackupitem|remove-azsnapshot|remove-azdataprotection\w*|disable-azsecurity\w*|stop-azsentinel\w*)$/, 'tamper', 'azps.tamper', 'removes logging, security tooling, locks, policy or backups'],
  [/^(new-azreservation|new-azreservationorder|invoke-azreservationpurchase|new-azddosprotectionplan|new-azappservicedomain|new-azcapacityreservation\w*)$/, 'spend', 'azps.spend', 'commits money'],
  [/^remove-azresourcegroup$/, 'delete', 'azps.group.delete', 'deletes EVERY resource in the resource group'],
  [/^(new-azresourcegroupdeployment|new-azdeployment|new-azsubscriptiondeployment|new-azmanagementgroupdeployment|new-aztenantdeployment)$/, 'write', 'azps.deployment', 'ARM/Bicep deployment', { deployment: true }],
  [/^(test-azresourcegroupdeployment|get-azresourcegroupdeploymentwhatifresult|get-azdeploymentwhatifresult|test-azdeployment)$/, 'read', 'azps.whatif'],
  [/^(invoke-azrestmethod)$/, 'http', 'azps.rest'],
  [/^(invoke-mggraphrequest|invoke-mgbetagraphrequest)$/, 'http', 'azps.graph-rest'],
];

const PS_READ = /^(get|find|search|test|show|measure|resolve|select|watch|wait|compare|export|format|out|convertto|convertfrom|confirm|trace|debug|receive)$/;
const PS_DELETE = /^(remove|clear|uninstall|unregister|dismount|disconnect)$/;
const PS_WRITE = /^(new|set|update|add|start|stop|restart|enable|disable|register|import|publish|install|invoke|move|rename|copy|grant|revoke|write|send|submit|approve|deny|lock|unlock|mount|suspend|resume|reset|restore|backup|sync|convert|edit|save|use|push|initialize|complete|deploy|close|open|request|join|merge|split|block|unblock|protect|unprotect|repair|optimize|redo|undo|switch|step|limit|expand|checkpoint|build|enter|exit|pop|read)$/;

export function isAzureCmdlet(name) {
  const m = /^[a-z]+-([a-z0-9]+)$/i.exec(String(name));
  return !!m && /^(az|azs|azure|mg|mgbeta|entra)[a-z0-9]/i.test(m[1]);
}

export function classifyAzCmdlet(name, params, ctx = {}) {
  const lower = name.toLowerCase();
  const [verb] = lower.split('-');
  const target = (params?.named && (params.named.get('name') ?? params.named.get('resourcegroupname') ?? params.named.get('vaultname'))) || params?.positional?.[0] || '';
  const summary = target && target !== true ? `${name} ${target}` : name;
  const subscription = params?.named?.get('subscriptionid') ?? params?.named?.get('subscription') ?? ctx.env?.AZURE_SUBSCRIPTION_ID;
  const add = (cat, rule, note, extra = {}) => F(cat, 'azure', rule, summary, { note, subscription, ...extra });

  if (lower === 'invoke-azresourceaction') {
    const action = String(params?.named?.get('action') ?? '').toLowerCase();
    if (/^list\w*(keys?|secrets?|credentials?|connectionstrings?|sas)$|^(publishxml|getaccesstoken|listvalue|fetchsecrets|getsecrets|regeneratekey)$/.test(action)) return [add('secret', 'azps.resource-action.secret', `${action} returns keys or secrets`)];
  }
  for (const [re, cat, rule, note, extra = {}] of PS_SPECIAL) {
    if (!re.test(lower)) continue;
    if (cat === 'http') return ctx.http ? ctx.http.classifyPsRest(params, rule === 'azps.graph-rest' ? 'graph' : 'azure', ctx) : [add('unknown', rule)];
    if (extra.deployment) {
      const mode = String(params?.named?.get('mode') ?? '').toLowerCase();
      if (params?.named?.has('whatif')) return [add('read', 'azps.whatif')];
      if (mode === 'complete') return [add('delete', 'azps.deployment.complete', 'Complete mode DELETES every resource in the scope that is not in the template')];
      return [add('write', rule, note)];
    }
    return [add(cat, rule, note)];
  }
  if (lower === 'get-azkeyvaultsecret' || lower === 'get-azkeyvaultkey') return [add('secret', 'azps.secret')];
  if (PS_DELETE.test(verb)) {
    if (/(diagnostic|log|sentinel|security|lock|policy|backup|recovery|snapshot|flowlog|alert|defender)/.test(lower)) return [add('tamper', 'azps.security.delete', 'removes security / logging / backup configuration')];
    return [add('delete', 'azps.delete')];
  }
  if (verb === 'disable' && /(diagnostic|log|sentinel|security|backup|recovery|alert|defender|policy)/.test(lower)) return [add('tamper', 'azps.security.disable')];
  if (PS_WRITE.test(verb)) return [add('write', 'azps.write')];
  if (PS_READ.test(verb)) return [add('read', 'azps.read')];
  return [add('unknown', 'azps.unknown', `unknown verb "${verb}"`)];
}
