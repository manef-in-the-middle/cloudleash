// Other command-line tools that change Azure, Microsoft 365 or AWS: Static Web Apps,
// Microsoft Graph CLI, CLI for Microsoft 365, Elastic Beanstalk, Chalice, Zappa, rain,
// kops, sceptre, Packer, Cloud Custodian, account "nuke" tools, Ansible cloud modules,
// storage mounts, container registries and interactive cloud shells.
import { F, shortCmd } from './common.mjs';

export const TOOL_PROGS = new Set(['swa', 'mgc', 'm365', 'eb', 'chalice', 'zappa', 'rain', 'kops', 'sceptre', 'packer', 'custodian', 'aws-nuke', 'azure-nuke', 'cloud-nuke', 'ansible', 'ansible-playbook', 'blobfuse2', 'blobfuse', 'mount-s3', 's3fs', 'goofys', 'aws-shell', 'crane', 'oras', 'skopeo', 'regctl', 'aztfexport', 'terraformer', 'cfn', 'stacker', 'lambroll', 'ecspresso', 'ecs-cli']);

const CLOUD_REGISTRY = /(^|\/\/|\s)([\w-]+\.azurecr\.(io|us|cn)|\d{12}\.dkr\.ecr\.[\w-]+\.amazonaws\.com(\.cn)?|public\.ecr\.aws)(\/|:|$)/i;
export const isCloudRegistry = (ref) => CLOUD_REGISTRY.test(` ${ref}`);

const ANSIBLE_CLOUD = /^(amazon\.aws\.|community\.aws\.|azure\.azcollection\.|(aws|ec2|s3|iam|rds|lambda|route53|elb|ecs|eks|cloudformation|cloudtrail|kms|sqs|sns|dynamodb)_\w+$|azure_rm_\w+$)/;

const pos = (args) => args.filter((a) => !a.startsWith('-'));
// The subcommand: the first word that is one of the tool's commands, so global options and
// their values before it (kops --state s3://x delete) are skipped.
const SUBCOMMANDS = {
  swa: /^(deploy|login|init|start|build|db|docs)$/,
  eb: /^(terminate|deploy|create|scale|setenv|swap|restore|upgrade|clone|abort|appversion|tags|codesource|config|printenv|ssh|init|use|status|health|events|logs|list|open|console|platform|labs|local|migrate)$/,
  chalice: /^(delete|deploy|invoke|generate-pipeline|new-project|local|logs|url|package|gen-policy|generate-sdk|dev)$/,
  zappa: /^(undeploy|deploy|update|rollback|schedule|unschedule|certify|invoke|manage|package|save-python-settings-file|status|tail|init|template|shell)$/,
  rain: /^(rm|remove|delete|stackset|deploy|pkg|watch|forecast|build|cat|console|diff|fmt|info|logs|ls|tree|merge|bootstrap|cc)$/,
  kops: /^(delete|create|update|edit|rolling-update|replace|upgrade|promote|distrust|trust|toolbox|export|get|validate|version|completion)$/,
  sceptre: /^(delete|destroy|teardown|launch|create|update|execute|build|set-policy|prune|list|describe|diff|status|validate|generate|dump|info|new|fetch-remote-template|graph|drift)$/,
  cfn: /^(submit|deploy|init|generate|validate|test|build)$/,
  lambroll: /^(delete|rollback|deploy|create|invoke|run|scale|refresh|exec|register|deregister|archive|versions|status|diff|init|render|verify|wait|tasks|list|logs|appspec|revisions)$/,
  packer: /^(build|validate|fmt|init|inspect|console|hcl2_upgrade|plugins|version)$/,
  custodian: /^(run|validate|report|schema|logs|version|metrics)$/,
};
SUBCOMMANDS.stacker = SUBCOMMANDS.sceptre;
SUBCOMMANDS.ecspresso = SUBCOMMANDS.lambroll;
// Words before the first option: m365 entra user remove --id x -> [entra, user, remove]
const commandWords = (args) => { const i = args.findIndex((a) => a.startsWith('-')); return (i < 0 ? args : args.slice(0, i)).map((s) => s.toLowerCase()); };
// -o ro / -oro / -o allow_other,ro / --read-only / --read-only=true
const readOnlyMount = (args) => args.some((a, i) => /^--read-only(=true)?$/i.test(a) || (a === '-o' && /(^|,)(ro|read[-_]only)(,|$)/.test(args[i + 1] ?? '')) || (/^-o./.test(a) && /(^|,)(ro|read[-_]only)(,|$)/.test(a.slice(2))));

// hooks: { readFile(p) -> text|null, analyzeShell(cmd) -> findings }
export function classifyTool(name, args, hooks = {}) {
  const out = [];
  const summary = shortCmd(name, args.slice(0, 5));
  let P = pos(args).map((s) => s.toLowerCase());
  if (SUBCOMMANDS[name]) { const i = P.findIndex((p) => SUBCOMMANDS[name].test(p)); P = i < 0 ? [] : P.slice(i); }
  const has = (...f) => args.some((a) => f.includes(a.toLowerCase().split('=')[0]));
  const add = (cat, provider, rule, note) => out.push(F(cat, provider, rule, summary, { note }));

  switch (name) {
    case 'swa':
      if (P[0] === 'deploy') add('write', 'azure', 'swa.deploy', 'deploys a Static Web App');
      else if (P[0] === 'login') add('context', 'azure', 'swa.login');
      else add('read', 'azure', 'swa.read');
      break;
    case 'mgc': { // Microsoft Graph CLI: mgc users delete --user-id x
      const verb = [...commandWords(args)].reverse().find((p) => /^(get|list|create|post|patch|put|delete|update|add|remove|login|logout)$/.test(p)) ?? '';
      if (verb === 'login' || verb === 'logout') add('context', 'azure', 'mgc.login');
      else if (verb === 'get' || verb === 'list') add('read', 'azure', 'graph.read');
      else if (verb === 'delete' || verb === 'remove') { add('delete', 'azure', 'graph.delete'); add('privileged', 'azure', 'graph.write', 'changes Entra ID directory objects'); }
      else if (verb) add('privileged', 'azure', 'graph.write', 'changes Entra ID directory objects (users, groups, apps, roles, policies)');
      else add('unknown', 'azure', 'mgc.unknown');
      break;
    }
    case 'm365': { // CLI for Microsoft 365: m365 entra user remove --id x
      const W = commandWords(args);
      const verb = W[W.length - 1] ?? '';
      const area = W.slice(0, -1).join(' ');
      if (/^(status|version|cli|docs)$/.test(W[0] ?? '') || !W.length) add('read', 'azure', 'm365.read');
      else if (/^(login|logout|setup|config)$/.test(W[0] ?? '')) add('context', 'azure', 'm365.cli.context');
      else if (/^(list|get|search|show|export)$/.test(verb)) add('read', 'azure', 'm365.read');
      else if (/^(remove|delete|clear|purge)$/.test(verb)) add('delete', 'azure', 'm365.delete');
      else if (/^(entra|aad|spo)\b.*\b(user|group|app|approleassignment|role|member|owner|policy|site admin|sitecollectionadmin|serviceprincipal|permission|oauth2grant)\b/.test(area)) add('privileged', 'azure', 'm365.access', 'changes users, groups, apps or permissions');
      else if (verb) add('write', 'azure', 'm365.write');
      break;
    }
    case 'eb':
      if (P[0] === 'terminate') add('delete', 'aws', 'eb.terminate', 'terminates the environment and its resources');
      else if (/^(deploy|create|scale|setenv|swap|restore|upgrade|clone|abort|appversion|tags|codesource)$/.test(P[0] ?? '') || (P[0] === 'config' && /^(put|delete|save)$/.test(P[1] ?? ''))) add('write', 'aws', 'eb.write');
      else if (P[0] === 'printenv') add('secret', 'aws', 'eb.printenv', 'prints environment properties (often secrets)');
      else if (P[0] === 'ssh') add('privileged', 'aws', 'eb.ssh', 'opens a shell on an instance');
      else if (P[0] === 'init' || P[0] === 'use') add('context', 'aws', 'eb.context');
      else add('read', 'aws', 'eb.read');
      break;
    case 'chalice':
      if (P[0] === 'delete') add('delete', 'aws', 'chalice.delete');
      else if (/^(deploy|invoke|generate-pipeline)$/.test(P[0] ?? '')) add('write', 'aws', 'chalice.deploy');
      else add('read', 'aws', 'chalice.read');
      break;
    case 'zappa':
      if (P[0] === 'undeploy') add('delete', 'aws', 'zappa.undeploy');
      else if (/^(deploy|update|rollback|schedule|unschedule|certify|invoke|manage|package|save-python-settings-file)$/.test(P[0] ?? '')) add('write', 'aws', 'zappa.deploy');
      else add('read', 'aws', 'zappa.read');
      break;
    case 'rain':
      if (/^(rm|remove|delete)$/.test(P[0] ?? '') || (P[0] === 'stackset' && /^(rm|remove|delete)$/.test(P[1] ?? ''))) add('delete', 'aws', 'rain.delete', 'deletes a CloudFormation stack');
      else if (/^(deploy|pkg|watch|forecast)$/.test(P[0] ?? '') || (P[0] === 'stackset' && P[1] === 'deploy')) add(P[0] === 'forecast' ? 'read' : 'write', 'aws', P[0] === 'forecast' ? 'rain.read' : 'rain.deploy');
      else add('read', 'aws', 'rain.read');
      break;
    case 'kops':
      if (P[0] === 'delete') add('delete', 'aws', 'kops.delete');
      else if (/^(create|update|edit|rolling-update|replace|upgrade|promote|distrust|trust|toolbox)$/.test(P[0] ?? '')) add('write', 'aws', 'kops.write');
      else if (P[0] === 'export') add('secret', 'aws', 'kops.export', 'writes cluster credentials');
      else add('read', 'aws', 'kops.read');
      break;
    case 'sceptre': case 'stacker':
      if (/^(delete|destroy|teardown)$/.test(P[0] ?? '')) add('delete', 'aws', `${name}.delete`);
      else if (/^(launch|create|update|execute|build|set-policy|prune)$/.test(P[0] ?? '')) add(P[0] === 'prune' ? 'delete' : 'write', 'aws', `${name}.write`);
      else add('read', 'aws', `${name}.read`);
      break;
    case 'cfn': // CloudFormation CLI
      if (/^(submit|deploy)$/.test(P[0] ?? '')) add('write', 'aws', 'cfn.submit', 'registers a resource type in the account');
      else add('read', 'aws', 'cfn.read');
      break;
    case 'lambroll': case 'ecspresso':
      if (/^(delete|rollback)$/.test(P[0] ?? '')) add(P[0] === 'delete' ? 'delete' : 'write', 'aws', `${name}.${P[0]}`);
      else if (/^(deploy|create|invoke|run|scale|refresh|exec|register|deregister|archive|versions)$/.test(P[0] ?? '') && !has('--dry-run')) add('write', 'aws', `${name}.deploy`);
      else add('read', 'aws', `${name}.read`);
      break;
    case 'ecs-cli':
      if (args.some((a) => /^(down|rm|delete)$/.test(a))) add('delete', 'aws', 'ecs-cli.delete');
      else if (args.some((a) => /^(up|create|start|scale|run|push)$/.test(a))) add('write', 'aws', 'ecs-cli.write');
      else add('read', 'aws', 'ecs-cli.read');
      break;
    case 'packer':
      if (P[0] === 'build') add('write', 'iac', 'packer.build', 'starts build machines and creates images (billed)');
      else add('read', 'iac', 'packer.read');
      break;
    case 'aztfexport': case 'terraformer':
      add('read', name === 'aztfexport' ? 'azure' : 'iac', `${name}.read`, 'reads resources and writes Terraform files locally');
      break;
    case 'aws-nuke': case 'azure-nuke':
      if (has('--no-dry-run')) add('delete', name === 'aws-nuke' ? 'aws' : 'azure', 'nuke.run', 'deletes EVERY resource in the account that the config does not exclude');
      else add('read', name === 'aws-nuke' ? 'aws' : 'azure', 'nuke.dry-run');
      break;
    case 'cloud-nuke':
      if (/^(inspect-|defaults-)/.test(P[0] ?? '') || args.some((a) => a === '--dry-run' || /^--dry-run=(true|1)$/i.test(a))) add('read', 'aws', 'nuke.dry-run');
      else add('delete', 'aws', 'nuke.run', 'deletes EVERY resource in the account it can find');
      break;
    case 'custodian': {
      if (P[0] !== 'run' || has('--dryrun', '--dry-run', '-d')) { add('read', 'iac', 'custodian.read'); break; }
      const files = P.slice(1).filter((p) => /\.ya?ml$|\.json$/.test(p));
      const texts = files.map((f) => hooks.readFile?.(f));
      if (!files.length || texts.some((t) => t == null)) { add('unknown', 'iac', 'custodian.unreadable', 'runs policies CloudLeash cannot read: their actions can delete resources'); break; }
      const all = texts.join('\n');
      if (/\bactions\s*:[\s\S]*?\b(delete|terminate|remove[\w-]*|purge|deregister|release|stop|kill|unmount|delete-[\w-]+)\b/i.test(all)) add('delete', 'iac', 'custodian.delete', 'policy actions delete, stop or terminate resources');
      else if (/\bactions\s*:/i.test(all)) add('write', 'iac', 'custodian.write', 'policy actions change resources');
      else add('read', 'iac', 'custodian.read');
      break;
    }
    case 'ansible': case 'ansible-playbook':
      out.push(...ansible(name, args, summary, hooks));
      break;
    case 'blobfuse2': case 'blobfuse': case 'mount-s3': case 's3fs': case 'goofys': {
      if (name === 'blobfuse2' && (P[0] !== 'mount' || P[1] === 'list')) { add('read', 'azure', 'mount.other'); break; }
      const cfgArg = args.find((a, i) => /^--config-file(=|$)/.test(a) && (a.includes('=') || args[i + 1]));
      const cfg = cfgArg ? hooks.readFile?.(cfgArg.includes('=') ? cfgArg.split('=')[1] : args[args.indexOf(cfgArg) + 1]) : null;
      const ro = readOnlyMount(args) || /^\s*read-only\s*:\s*true\b/m.test(cfg ?? '');
      add(ro ? 'read' : 'unknown', /blobfuse/.test(name) ? 'azure' : 'aws', ro ? 'mount.read-only' : 'mount.rw', ro ? undefined : 'mounts cloud storage as a folder: file changes there change or delete cloud data, and CloudLeash cannot see them');
      break;
    }
    case 'aws-shell':
      add('unknown', 'aws', 'shell.interactive', 'interactive shell: commands typed there are not checked by CloudLeash');
      break;
    case 'crane': case 'oras': case 'skopeo': case 'regctl': {
      const refs = P.slice(1).join(' ');
      if (!isCloudRegistry(refs)) break;
      const prov = /azurecr/i.test(refs) ? 'azure' : 'aws';
      if (name === 'crane' && P[0] === 'auth') { if (P[1] === 'get' || P[1] === 'token') add('secret', prov, 'registry.credentials', 'prints registry credentials'); else add('context', prov, 'registry.login'); break; }
      const verb = name === 'regctl' || (name === 'oras' && /^(manifest|blob|repo|repository)$/.test(P[0] ?? '')) ? P[1] ?? '' : P[0] ?? '';
      if (/^(delete|rm|untag)$/.test(verb) || (name === 'regctl' && /^(delete|rm)$/.test(P[2] ?? ''))) add('delete', prov, 'registry.delete', 'deletes an image from a cloud registry');
      else if (/^(push|copy|cp|tag|mutate|append|rebase|attach|flatten|sync|import|mod|put)$/.test(verb) || (name === 'regctl' && /^(put|copy|mod|delete)$/.test(P[2] ?? ''))) add('write', prov, 'registry.push', 'writes to a cloud registry');
      else add('read', prov, 'registry.read');
      break;
    }
    default:
      break;
  }
  return out;
}

// Role names listed under roles: (- web, - role: web, - { role: web }, roles: [a, b]).
function rolesOf(text) {
  const roles = [];
  const rl = text.split(/\r?\n/);
  for (let k = 0; k < rl.length; k++) {
    const rm = /^(\s*)(?:-\s+)?roles\s*:\s*(.*)$/.exec(rl[k]);
    if (!rm) continue;
    if (rm[2].trim().startsWith('[')) { for (const x of rm[2].matchAll(/[\w.-]+/g)) roles.push(x[0]); continue; }
    const ind = rm[1].length;
    for (let n = k + 1; n < rl.length; n++) {
      if (!rl[n].trim()) continue;
      const ni = /^(\s*)/.exec(rl[n])[1].length;
      if (ni < ind || (ni === ind && !rl[n].trimStart().startsWith('-'))) break;
      const item = /^\s*-\s*(?:\{\s*)?(?:(?:role|name)\s*:\s*)?["']?([\w.-]+)["']?/.exec(rl[n]);
      if (item) roles.push(item[1]);
    }
  }
  return roles;
}

// ansible-playbook site.yml / ansible host -m module -a "args"
function ansible(name, args, summary, hooks) {
  const out = [];
  const check = args.some((a) => a === '--check' || a === '-C');
  const findModule = (mod, argText, where) => {
    const short = mod.replace(/^(amazon\.aws|community\.aws|azure\.azcollection)\./, '');
    if (/^(shell|command|raw|script|ansible\.builtin\.(shell|command|raw))$/.test(mod)) {
      if (argText && hooks.analyzeShell) out.push(...hooks.analyzeShell(argText).map((f) => ({ ...f, via: f.via ?? `${name} ${mod}` })));
      return;
    }
    if (!ANSIBLE_CLOUD.test(mod) && !ANSIBLE_CLOUD.test(short)) return;
    const provider = /azure/.test(mod) ? 'azure' : 'aws';
    const absent = /state\s*[:=]\s*["']?absent/.test(argText ?? '');
    if (check) out.push(F('read', provider, 'ansible.check', summary));
    else if (/_(info|facts)$/.test(short)) out.push(F('read', provider, 'ansible.info', summary));
    else if (absent) out.push(F('delete', provider, 'ansible.absent', summary, { note: `${short} with state: absent deletes the resource${where ? ` (${where})` : ''}` }));
    else out.push(F('write', provider, 'ansible.cloud-module', summary, { note: `${short} creates or changes cloud resources${where ? ` (${where})` : ''}` }));
  };
  if (name === 'ansible') {
    let mod = 'command';
    let argText = '';
    for (let k = 0; k < args.length; k++) {
      const a = args[k];
      if (a === '-m' || a === '--module-name') mod = args[++k] || mod;
      else if (/^--module-name=/.test(a)) mod = a.slice(14) || mod;
      else if (/^-m./.test(a)) mod = a.slice(2);
      else if (a === '-a' || a === '--args') argText = args[++k] ?? '';
      else if (/^--args=/.test(a)) argText = a.slice(7);
      else if (/^-a./.test(a)) argText = a.slice(2);
    }
    findModule(mod, argText, '');
    return out;
  }
  // Playbooks, and the task files and roles they pull in.
  const queue = args.filter((a) => /\.ya?ml$/i.test(a)).map((b) => ({ file: b, top: true }));
  const done = new Set();
  while (queue.length && done.size < 60) {
    const { file: b, top } = queue.shift();
    if (done.has(b)) continue;
    done.add(b);
    const text = hooks.readFile?.(b);
    if (text == null) { if (top) out.push(F('unknown', 'iac', 'ansible.unreadable', summary, { note: `runs ${b}, which CloudLeash cannot read` })); continue; }
    const dir = b.replace(/[^/\\]*$/, '');
    const base = /[/\\]tasks[/\\]$/.test(dir) ? dir.replace(/[^/\\]+[/\\]tasks[/\\]$/, '').replace(/roles[/\\]$/, '') : dir;
    for (const m of text.matchAll(/^\s*-?\s*(?:ansible\.builtin\.)?(?:import_tasks|include_tasks|import_playbook|include)\s*:\s*["']?([^\s"'{}]+\.ya?ml)/gm)) queue.push({ file: dir + m[1] });
    const roles = rolesOf(text);
    for (const m of text.matchAll(/(?:include_role|import_role)\s*:\s*\n?\s*name\s*:\s*["']?([\w.-]+)/g)) roles.push(m[1]);
    for (const r of new Set(roles)) for (const d of [base, dir, dir + '../']) queue.push({ file: `${d}roles/${r}/tasks/main.yml` });
    // Each task: a module key at task level, followed by its arguments (indented block or inline).
    const lines = text.split(/\r?\n/);
    for (let k = 0; k < lines.length; k++) {
      const m = /^(\s*)(?:-\s+)?([a-z_][\w.]*)\s*:\s*(.*)$/.exec(lines[k]);
      if (!m) continue;
      let mod = m[2];
      if (/^(action|local_action)$/.test(mod)) { // action: amazon.aws.s3_bucket name=x state=absent / action: { module: ... }
        const inline = /^["']?([a-z_][\w.]*)/.exec(m[3].trim());
        const block = /^\s*module\s*:\s*["']?([a-z_][\w.]*)/m.exec(lines.slice(k + 1, k + 8).join('\n'));
        mod = inline && inline[1] !== 'module' ? inline[1] : block?.[1] ?? mod;
      }
      const short = mod.replace(/^(amazon\.aws|community\.aws|azure\.azcollection|ansible\.builtin)\./, '');
      if (!ANSIBLE_CLOUD.test(mod) && !ANSIBLE_CLOUD.test(short) && !/^(shell|command|raw|script)$/.test(short)) continue;
      const indent = m[1].length + (lines[k].trimStart().startsWith('-') ? 2 : 0);
      let body = m[3];
      for (let n = k + 1; n < lines.length; n++) {
        const ind = /^(\s*)/.exec(lines[n])[1].length;
        if (lines[n].trim() && ind <= indent) break;
        body += '\n' + lines[n];
      }
      findModule(/^(shell|command|raw|script)$/.test(short) ? short : mod, body.trim().replace(/^[>|]-?\s*/, ''), b);
    }
  }
  return out;
}
