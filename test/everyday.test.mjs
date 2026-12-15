// False-positive sweep: everyday development commands that must pass at the default level
// without a prompt. If one of these starts asking, the guardrail is getting in the way.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from './helpers.mjs';

const BASH = [
  'npm install',
  'npm test',
  'git push origin main',
  'git status && git diff',
  'pip install -r requirements.txt',
  'docker build -t app .',
  'docker compose up -d',
  'python app.py',
  'node server.js',
  'make build',
  'cargo build --release',
  'az --version',
  'aws --version',
  'terraform init',
  'terraform fmt -recursive',
  'terraform validate',
  'kubectl config current-context',
  'curl https://example.com',
  'curl -sSL https://example.com/file.tar.gz -o f.tgz',
  'gh pr create --title x --body y',
  'cd ~/project && npm run dev',
  'ls -la ~/.ssh',
  'grep -r "aws_secret_access_key" src/',
  'echo $AWS_PROFILE',
  'export AWS_PROFILE=dev',
  'az account show',
  'az account list -o table',
  'aws sts get-caller-identity --profile dev',
  'az bicep build --file main.bicep',
  'python -m pytest -q',
  'npx prettier --write .',
  'rm -rf node_modules dist',
  'mkdir -p build && cp -r src build/',
  'sed -n "1,20p" README.md',
  'find . -name "*.ts" | xargs wc -l',
  'ssh-keygen -t ed25519 -f /tmp/k -N ""',
  'code .',
  'pwsh -NoProfile -File build.ps1',
  'bash scripts/setup.sh',
  'az storage account list -g rg',
  'aws s3api list-objects-v2 --bucket b --max-items 10',
  'aws logs filter-log-events --log-group-name g --limit 5',
  'aws logs tail /aws/lambda/f --since 1h',
  'az monitor activity-log list --offset 1h',
  'az monitor metrics list --resource r --metric Percentage CPU',
  'helm template ./chart',
  'kubectl logs deploy/api --tail 50',
  'az aks show -g rg -n aks',
  'aws cloudformation describe-stacks',
  'git log --oneline -5',
];

const POWERSHELL = [
  'Get-ChildItem -Recurse -Filter *.json',
  'Write-Host "hello"',
  'Get-AzSubscription',
  'Get-AzResource -ResourceGroupName rg | Format-Table',
  'Set-Location C:\\Users\\me\\proj',
  'npm run build',
  'Get-Process | Sort-Object CPU -Descending | Select-Object -First 5',
  'Test-Path .\\file.txt',
  '$x = Get-AzVM; $x.Count',
  'Get-AzRoleAssignment -SignInName me@x.com',
  'Get-MgUser -Top 5',
  'Import-Module Az.Accounts',
  'Get-AzContext',
  '$env:PATH',
  'Copy-Item .\\a.txt .\\b.txt',
  'Remove-Item .\\tmp -Recurse -Force',
  'New-Item -ItemType Directory -Force out',
  'Invoke-WebRequest https://example.com -OutFile x.html',
  'Get-Content .\\README.md | Select-Object -First 5',
  'dotnet build',
];

const TOOLS = [['Read', { file_path: 'src/index.ts' }], ['Edit', { file_path: 'src/a.py', old_string: 'a', new_string: 'b' }], ['Write', { file_path: 'docs/x.md', content: '# az group delete docs' }], ['Grep', { pattern: 'TODO', path: 'src' }], ['WebFetch', { url: 'https://learn.microsoft.com/azure/' }], ['mcp__claude_ai_Claude_Docs__read', { ref: { id: 'x' } }], ['mcp__github__get_file_contents', { owner: 'o', repo: 'r', path: 'README.md' }], ['mcp__azure__subscription_list', {}], ['mcp__aws-docs__search_documentation', { search_phrase: 'delete bucket' }]];

test('everyday commands pass without a prompt at readonly', () => {
  const bad = [];
  const check = (tool, input) => {
    const r = run(tool, input, 'readonly');
    if (r.decision !== 'allow') bad.push(`${r.decision} ${tool} ${typeof input === 'string' ? input : JSON.stringify(input)}  [${r.findings.filter((f) => f.decision !== 'allow').map((f) => f.category + ':' + f.rule).join(', ')}]`);
  };
  for (const c of BASH) check('Bash', c);
  for (const c of POWERSHELL) check('PowerShell', c);
  for (const [t, i] of TOOLS) check(t, i);
  assert.equal(bad.length, 0, '\n' + bad.join('\n'));
});
