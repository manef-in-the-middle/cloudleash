// Infrastructure-as-code and cluster tools: terraform/tofu/terragrunt, pulumi, cdk, sam,
// azd, serverless, copilot, amplify, eksctl, kubectl, helm, Azure Functions Core Tools,
// s5cmd and rclone.
import { F, parseOpts, shortCmd } from './common.mjs';
import { isCloudRegistry } from './tools.mjs';

export const IAC_PROGS = new Set(['terraform', 'tofu', 'terragrunt', 'pulumi', 'cdk', 'cdktf', 'sam', 'azd', 'serverless', 'sls', 'copilot', 'amplify', 'eksctl', 'kubectl', 'helm', 'func', 's5cmd', 'rclone', 'sst', 'bicep', 'oc', 'kubelogin']);

const first = (args) => args.filter((a) => !a.startsWith('-'));

export function classifyIac(prog, args, ctx = {}) {
  const pos = first(args);
  const sub = (pos[0] ?? '').toLowerCase();
  const sub2 = (pos[1] ?? '').toLowerCase();
  const has = (...f) => args.some((a) => f.includes(a.toLowerCase().split('=')[0]));
  const summary = shortCmd(prog, args.slice(0, 4));
  const P = prog === 'tofu' ? 'terraform' : prog === 'sls' ? 'serverless' : prog === 'cdktf' ? 'cdk' : prog === 'oc' ? 'kubectl' : prog;
  const out = [];
  const add = (cat, rule, note, extra = {}) => out.push(F(cat, P === 'kubectl' || P === 'helm' ? 'k8s' : 'iac', rule, summary, { note, ...extra }));

  switch (P) {
    case 'terraform':
    case 'terragrunt': {
      let s = sub; let s2 = sub2;
      let scope = '';
      if (P === 'terragrunt' && (s === 'run-all' || (s === 'run' && has('--all')))) { scope = ' across ALL modules'; s = s === 'run-all' ? s2 : first(args.slice(1))[0]?.toLowerCase() ?? ''; s2 = ''; }
      if (P === 'terragrunt' && s === 'run') { s = s2; s2 = ''; }
      if (s === 'destroy' || (s === 'apply' && has('-destroy', '--destroy'))) add('delete', 'iac.terraform.destroy', `destroys every resource in the state${scope}. Check which state/workspace is selected first`);
      else if (s === 'apply') add('write', 'iac.terraform.apply', `creates, changes or REPLACES resources${scope}; review the plan (destroy count) first`, { minDecision: 'ask' });
      else if (s === 'import' || s === 'refresh' || s === 'taint' || s === 'untaint') add('write', 'iac.terraform.state', s === 'taint' ? 'forces the resource to be destroyed and re-created on next apply' : 'changes Terraform state');
      else if (s === 'state') {
        if (/^(rm|mv|push|replace-provider)$/.test(s2)) add('write', 'iac.terraform.state-edit', `terraform state ${s2} rewrites state: a wrong edit can make the next apply destroy or duplicate resources`, { minDecision: 'ask' });
        else if (/^(pull|show)$/.test(s2)) add('secret', 'iac.terraform.state-read', 'state holds secrets in clear text');
        else add('read', 'iac.read');
      } else if (s === 'force-unlock') add('write', 'iac.terraform.unlock', 'removes a state lock someone else may hold', { minDecision: 'ask' });
      else if (s === 'output') add(has('-json', '-raw') ? 'secret' : 'read', 'iac.terraform.output', 'outputs can include sensitive values');
      else if (s === 'workspace') {
        if (s2 === 'delete') add('delete', 'iac.terraform.workspace-delete');
        else if (s2 === 'select' || s2 === 'new') add('context', 'iac.terraform.workspace', 'switches the target environment');
        else add('read', 'iac.read');
      } else if (s === 'login' || s === 'logout') add('context', 'iac.login');
      else add('read', 'iac.read');
      break;
    }
    case 'pulumi':
      if (sub === 'destroy' || (sub === 'up' && has('--destroy'))) add('delete', 'iac.pulumi.destroy', 'destroys every resource in the stack');
      else if (sub === 'up' || sub === 'update' || sub === 'watch') add('write', 'iac.pulumi.up', 'creates, changes or replaces resources', { minDecision: 'ask' });
      else if (sub === 'refresh' || sub === 'import' || sub === 'cancel') add('write', 'iac.pulumi.state');
      else if (sub === 'stack' && /^(rm|remove)$/.test(sub2)) add('delete', 'iac.pulumi.stack-rm');
      else if (sub === 'stack' && (sub2 === 'select' || sub2 === 'init')) add('context', 'iac.pulumi.stack-select');
      else if (sub === 'state' && /^(delete|unprotect|edit|move|rename)$/.test(sub2)) add('write', 'iac.pulumi.state-edit', undefined, { minDecision: 'ask' });
      else if (has('--show-secrets')) add('secret', 'iac.pulumi.secrets', 'prints decrypted secrets');
      else if (sub === 'login' || sub === 'logout') add('context', 'iac.login');
      else add('read', 'iac.read');
      break;
    case 'cdk':
      if (sub === 'destroy') add('delete', 'iac.cdk.destroy', 'deletes the CloudFormation stack(s)');
      else if (/^(deploy|watch|bootstrap|import|rollback|migrate|gc)$/.test(sub)) add('write', 'iac.cdk.deploy', 'deploys CloudFormation changes (can replace resources)', { minDecision: sub === 'deploy' ? 'ask' : undefined });
      else add('read', 'iac.read');
      break;
    case 'sam':
      if (sub === 'delete') add('delete', 'iac.sam.delete');
      else if (sub === 'deploy' || sub === 'sync') add('write', 'iac.sam.deploy', undefined, { minDecision: 'ask' });
      else if (sub === 'remote' && sub2 === 'invoke') add('write', 'iac.sam.invoke');
      else add('read', 'iac.read');
      break;
    case 'azd':
      if (sub === 'down') add('delete', 'iac.azd.down', has('--purge') ? 'deletes the resource group and PURGES soft-deleted resources' : 'deletes the environment\'s Azure resources');
      else if (/^(up|provision|deploy|hooks)$/.test(sub)) add('write', 'iac.azd.up', undefined, { minDecision: 'ask' });
      else if (sub === 'auth' || (sub === 'env' && /^(select|new|set)$/.test(sub2))) add('context', 'iac.azd.context');
      else add('read', 'iac.read');
      break;
    case 'serverless':
      if (sub === 'remove') add('delete', 'iac.serverless.remove');
      else if (/^(deploy|invoke|rollback)$/.test(sub)) add('write', 'iac.serverless.deploy');
      else add('read', 'iac.read');
      break;
    case 'sst':
      if (sub === 'remove') add('delete', 'iac.sst.remove');
      else if (/^(deploy|dev|secret)$/.test(sub)) add('write', 'iac.sst.deploy');
      else add('read', 'iac.read');
      break;
    case 'copilot':
      if (args.some((a) => a === 'delete')) add('delete', 'iac.copilot.delete');
      else if (args.some((a) => /^(deploy|init|run|exec)$/.test(a))) add('write', 'iac.copilot.deploy');
      else add('read', 'iac.read');
      break;
    case 'amplify':
      if (sub === 'delete' || sub === 'remove') add('delete', 'iac.amplify.delete');
      else if (/^(push|publish|add|update|import)$/.test(sub)) add('write', 'iac.amplify.push');
      else add('read', 'iac.read');
      break;
    case 'eksctl':
      if (sub === 'delete' || sub === 'drain') add('delete', 'iac.eksctl.delete');
      else if (/^(create|scale|upgrade|update|set|unset|enable|associate|disassociate|utils|register|deregister)$/.test(sub)) add('write', 'iac.eksctl.write');
      else add('read', 'iac.read');
      break;
    case 'kubectl':
      classifyKubectl(args, add);
      break;
    case 'helm':
      if (/^(uninstall|delete|del|un)$/.test(sub)) add('delete', 'k8s.helm.uninstall');
      else if (/^(install|upgrade|rollback)$/.test(sub)) add('write', 'k8s.helm.install');
      else if (sub === 'get' && sub2 === 'values') add('secret', 'k8s.helm.values', 'release values often contain secrets');
      else if (sub === 'repo' && /^(add|remove|rm)$/.test(sub2)) add('context', 'k8s.helm.repo');
      else if (sub === 'push' && isCloudRegistry(args.join(' '))) add('write', 'registry.push', 'pushes a chart to a cloud registry');
      else add('read', 'k8s.read');
      break;
    case 'func':
      if (sub === 'azure' && args.some((a) => a === 'publish')) add('write', 'iac.func.publish');
      else if (sub === 'azure' && args.some((a) => a === 'fetch-app-settings' || a === 'fetch-connection-string')) add('secret', 'iac.func.settings', 'downloads app settings or connection strings (secrets)');
      else if (sub === 'azure' && args.some((a) => /^(logstream|list-functions)$/.test(a))) add('read', 'iac.read');
      else if (sub === 'azure') add('write', 'iac.func.azure');
      else add('read', 'iac.read');
      break;
    case 's5cmd': {
      const s = pos.find((p) => /^(rm|cp|mv|sync|ls|cat|du|mb|rb|select|run|presign|head)$/.test(p)) ?? sub;
      const rest = args.slice(args.indexOf(s) + 1).filter((a) => !a.startsWith('-'));
      if (s === 'rm' || s === 'rb') add('delete', 'aws.s5cmd.delete');
      else if (s === 'run') add('obfuscated', 'aws.s5cmd.run', 's5cmd run executes commands from a file');
      else if (s === 'cat' || s === 'select' || ((s === 'cp' || s === 'sync') && /^s3:/i.test(rest[0] ?? '') && !/^s3:/i.test(rest[1] ?? ''))) add('costly', 'aws.s5cmd.download', 'GET requests + data transfer out');
      else if (s === 'cp' || s === 'mv' || s === 'sync' || s === 'mb') add('write', 'aws.s5cmd.write');
      else if (s === 'presign') add('secret', 'aws.s5cmd.presign');
      else add('read', 'aws.read');
      if (s === 'mv' && /^s3:/i.test(rest[0] ?? '')) add('delete', 'aws.s5cmd.mv');
      if (s === 'sync' && has('--delete')) add('delete', 'aws.s5cmd.sync-delete');
      out.forEach((f) => { f.provider = 'aws'; });
      break;
    }
    case 'rclone': {
      const remotes = pos.slice(1).filter((p) => /^[A-Za-z0-9_-]{2,}:/.test(p));
      if (!remotes.length && sub !== 'config') break; // local only
      if (/^(delete|deletefile|purge|rmdir|rmdirs|cleanup)$/.test(sub)) add('delete', 'rclone.delete');
      else if (sub === 'sync' || sub === 'bisync') { add('write', 'rclone.sync'); add('delete', 'rclone.sync-delete', 'sync deletes destination files that are not in the source'); }
      else if (/^(copy|copyto|move|moveto|mkdir|touch|copyurl|rcat|settier|link)$/.test(sub)) add('write', 'rclone.write');
      else if (/^(cat|copy)$/.test(sub)) add('costly', 'rclone.download');
      else if (sub === 'config') add('context', 'rclone.config');
      else if (/^(mount|nfsmount|serve)$/.test(sub)) add(args.includes('--read-only') ? 'read' : 'unknown', sub === 'serve' ? 'rclone.serve' : 'rclone.mount', args.includes('--read-only') ? undefined : 'mounts or serves cloud storage: changes made through it are not checked by CloudLeash');
      else add('read', 'rclone.read');
      out.forEach((f) => { f.provider = 'storage'; });
      break;
    }
    case 'bicep':
      if (sub === 'publish') add('write', 'iac.bicep.publish');
      else add('read', 'iac.read');
      break;
    case 'kubelogin':
      add('context', 'k8s.kubelogin');
      break;
    default:
      break;
  }
  return out;
}

function classifyKubectl(args, add) {
  const { opts, positional } = parseOpts(args);
  const sub = (positional[0] ?? '').toLowerCase();
  const kind = (positional[1] ?? '').toLowerCase();
  const out = String(opts.get('-o') ?? opts.get('--output') ?? '');
  if (/^(get|describe)$/.test(sub) && /^(secrets?|secret\/.*)$/.test(kind) && (sub === 'describe' || /yaml|json|jsonpath|go-template/.test(out))) return add('secret', 'k8s.secret.read', 'prints Kubernetes secret values');
  if (sub === 'config' && kind === 'view' && (opts.has('--raw') || opts.has('--flatten'))) return add('secret', 'k8s.kubeconfig.raw', 'prints cluster credentials');
  if (sub === 'config' && /^(use-context|set-context|set-cluster|set-credentials|delete-context|rename-context|use)$/.test(kind)) return add('context', 'k8s.context', 'switches cluster / credentials');
  if (sub === 'delete' || (sub === 'drain') || (sub === 'rollout' && kind === 'undo')) return add('delete', 'k8s.delete', sub === 'drain' ? 'evicts every pod from the node' : undefined);
  if (/^(exec|attach|port-forward|debug|proxy|cp)$/.test(sub)) return add('privileged', 'k8s.exec', 'opens a shell / tunnel into the cluster');
  if (sub === 'auth' && kind === 'can-i') return add('read', 'k8s.read');
  if (/^(apply|create|patch|edit|replace|scale|autoscale|rollout|label|annotate|set|expose|run|taint|cordon|uncordon|certificate|kustomize-apply)$/.test(sub)) {
    if (sub === 'apply' && opts.has('--prune')) return add('delete', 'k8s.apply-prune', '--prune deletes resources missing from the manifests');
    if (sub === 'create' && /^(clusterrolebinding|rolebinding|token|serviceaccount|secret)$/.test(kind)) return add('privileged', 'k8s.rbac', 'grants access or mints credentials');
    if (sub === 'certificate') return add('privileged', 'k8s.certificate', 'approves a client certificate');
    return add('write', 'k8s.write');
  }
  if (/^(get|describe|logs|top|explain|api-resources|api-versions|version|cluster-info|diff|events|wait|config|completion|plugin|kustomize|auth)$/.test(sub) || !sub) return add('read', 'k8s.read');
  return add('unknown', 'k8s.unknown');
}
