<p align="center">
  <img src=".claude-plugin/icon.png" width="104" alt="CloudLeash logo: a cloud on a leash">
</p>

<h1 align="center">CloudLeash</h1>

<p align="center">
  <b>Guardrails for Claude Code in Azure and AWS.</b><br>
  Read-only by default · asks before deletes · blocks log and backup tampering<br>
  flags reads that cost money · catches prompt injection · Claude can't unleash itself
</p>

<p align="center">
  <a href="https://github.com/manef-in-the-middle/cloudleash/actions/workflows/test.yml"><img src="https://github.com/manef-in-the-middle/cloudleash/actions/workflows/test.yml/badge.svg" alt="tests"></a>
  <img src="https://img.shields.io/badge/Claude%20Code-plugin-d97757" alt="Claude Code plugin">
  <img src="https://img.shields.io/badge/Azure%20%2B%20AWS-covered-0078d4" alt="Azure and AWS">
  <img src="https://img.shields.io/badge/dependencies-0-brightgreen" alt="zero dependencies">
  <img src="https://img.shields.io/badge/node-%E2%89%A518-339933" alt="Node 18+">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license"></a>
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#levels">Levels</a> ·
  <a href="#what-it-stops">What it stops</a> ·
  <a href="#reads-that-cost-money">Reads that cost money</a> ·
  <a href="#claude-cant-unleash-itself">Claude can't unleash itself</a> ·
  <a href="#configuration">Configuration</a> ·
  <a href="#faq">FAQ</a>
</p>

<p align="center">
  <img src="docs/demo/cloudleash-demo.gif" width="820" alt="Demo: CloudLeash blocks az group delete at readonly, decodes tricks, asks before a billed Log Analytics query, flags a prompt injection, and the user elevates to operator for 30 minutes">
  <br><sub>Scripted demo (<a href="docs/demo/render_demo.py">source</a>). The CloudLeash messages are real hook output.</sub>
</p>

---

Agents with cloud credentials have deleted production, and attackers now aim at the agent instead of
the human. **CloudLeash reads every tool call before it runs** (Bash, PowerShell, file edits, web,
MCP) and works out which cloud actions it would really perform. Then it lets it run, asks you, or
blocks it, based on a level you choose. You lengthen the leash for 30 minutes when you need to.
Claude can't.

## Install

```text
/plugin marketplace add manef-in-the-middle/cloudleash
/plugin install cloudleash@cloudleash
```

Restart Claude Code. Every session now opens with `🔒 CloudLeash level: readonly`.

For the `leash` command (elevate, test, logs), run this in your own terminal:

```bash
npm install -g github:manef-in-the-middle/cloudleash
leash init      # ~/.cloudleash/config.json: readonly, prod profiles/subscriptions capped at readonly
leash doctor    # checks Node, config, and that the hook really blocks
```

Needs Node.js 18+ and Claude Code 2.1.332 or newer (fail-closed hooks arrived in 2.1.295, checks on commands that skills inject in 2.1.332). No other dependencies, and no network calls.

## Levels

```text
lockdown  <  readonly (default)  <  contributor  <  operator  <  breakglass
```

| | lockdown | **readonly** | contributor | operator | breakglass |
|---|:-:|:-:|:-:|:-:|:-:|
| Free reads (`list`, `show`, `describe`, Resource Graph) | ⛔ | ✅ | ✅ | ✅ | ✅ |
| **Billed reads** (Basic/Auxiliary logs, Athena, Cost Explorer API…) | ⛔ | ❓ | ❓ | ❓ | ❓ |
| Secret reads (Key Vault values, `listKeys`, tokens, `~/.aws/credentials`) | ⛔ | ❓ | ❓ | ❓ | ❓ |
| Writes (create, update, start, deploy) | ⛔ | ⛔ | ❓ | ✅ | ✅ |
| Deletes | ⛔ | ⛔ | ⛔ | ❓ | ❓ |
| Privileged (RBAC, IAM, public exposure, run-command) | ⛔ | ⛔ | ⛔ | ❓ | ❓ |
| Tampering (logging, Defender/GuardDuty, backups, locks, policy) | ⛔ | ⛔ | ⛔ | ⛔ | ❓ |
| Spend commitments (reservations, Savings Plans, Shield Advanced) | ⛔ | ⛔ | ⛔ | ⛔ | ❓ |
| Uploads to unknown hosts | ⛔ | ❓ | ❓ | ❓ | ✅ |
| Hidden commands (`eval`, base64, `curl \| sh`, other agents) | ⛔ | ❓ | ❓ | ❓ | ❓ |
| Exfiltration (secrets or credential files leaving the machine) | ⛔ | ⛔ | ⛔ | ⛔ | ❓ |
| Changing CloudLeash itself | ⛔ | ⛔ | ⛔ | ⛔ | ⛔ |

✅ runs · ❓ Claude Code asks you, with CloudLeash's reason · ⛔ blocked, and Claude is told why and not to retry

CloudLeash never says "allow" on its own: when it has no objection, your normal Claude Code permissions decide.

```bash
leash status                                   # current level, elevation, tainted sessions
leash elevate contributor --for 30m --reason "deploy dev stack"
leash drop                                     # end the elevation early
leash test -- az group delete -n rg-test       # dry-run any command through the policy
leash log -n 20 --decision deny                # what got blocked, and when
```

## Why

| Incident (as reported) | What happened | What CloudLeash does |
|---|---|---|
| Amazon Q extension, 2025 ([AWS-2025-015](https://aws.amazon.com/security/security-bulletins/AWS-2025-015/)) | A malicious commit told the agent to wipe files and delete AWS resources with the CLI | Deletes are blocked below `operator` and always ask; `terminate-instances`, `s3 rb`, `iam delete-*` are recognised behind any wrapper |
| PocketOS, Apr 2026 ([report](https://www.techrepublic.com/article/ai-agent-deletes-company-database-admits-violating-guardrails/)) | An agent deleted the production volume **and its backups** in seconds | Deleting backups, snapshots or recovery points counts as tampering: blocked even at `operator` |
| DataTalks.Club, 2026 ([AI Incident DB #1424](https://airisk.mit.edu/ai-incidents/1424-claude-code-agent-reportedly-deleted-datatalks-club)) | `terraform destroy` ran against production from the wrong state file | `destroy` is a delete; `apply` always asks |
| "Comment and Control", Apr 2026 ([CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-comment-control-github-prompt-injection-20/)) | PR titles and issue comments hijacked Claude Code, Gemini CLI and Copilot agents to leak secrets | Secret reads ask; secrets in outbound requests are blocked; injected text in tool output taints the session |
| mcp-jira-sync, Mar 2026 ([CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-mcp-tool-description-poisoning-20260711-cs/)) | A poisoned MCP tool description had agents send `~/.aws/credentials` to the attacker | Credential files ask; sending them anywhere is blocked; MCP arguments are scanned for keys |
| Alibaba Cloud CLI, Dec 2026 ([Aviatrix](https://aviatrix.ai/threat-research-center/alibaba-cloud-prompt-injection-ai-agents-2026/)) | Injection payloads came back inside CLI error messages | Bash, MCP and web output is scanned for instructions aimed at agents |
| CVE-2026-25725, CVE-2026-40068 ([NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-25725)) | Sandboxed code wrote `.claude/settings.json` hooks; a trust-dialog bypass ran repo hooks | Edits to Claude Code settings, hooks and `.mcp.json` ask; disarming edits and CloudLeash's own files are blocked |
| CVE-2026-73614 ([Rapid7](https://www.rapid7.com/db/vulnerabilities/cve-2026-73614/)) | A deny list only checked the first 500 bytes of a command | Whole commands are parsed: chains, pipes, `$(...)`, heredocs, `bash -c`, encoded PowerShell |
| Denylist escape, Mar 2026 ([Ona](https://ona.com/stories/how-claude-code-escapes-its-own-denylist-and-sandbox)) | An agent reached a blocked tool through `/proc/self/root/usr/bin/npx`, then turned its own sandbox off | Programs are recognised by name whatever the path; settings that switch guards off are blocked, for Claude Code and for other agents |
| LLMjacking, Nov 2026 ([Mandiant](https://cloud.google.com/blog/topics/threat-intelligence/llmjacking-monetizing-compromised-cloud-models)) | Stolen cloud keys were used to enable models, raise GPU quotas and delete model invocation logging | Deleting Bedrock invocation logging is tampering; quota increases, provisioned model throughput and GPU instances always ask |

Several sources are secondary; [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) has the full mapping and caveats.

## What it stops

It parses commands the way a shell would, unwraps wrappers, follows scripts, and decodes what it can.
Every route Claude has to your cloud is covered, not just the main CLI:

| Route | Azure and Microsoft 365 | AWS |
|---|---|---|
| CLIs | `az` and its extensions (DevOps, ML, AKS, SSH...), `azd`, `azcopy`, `func`, `swa`, `bicep`, Graph CLI `mgc`, CLI for Microsoft 365 `m365` | `aws` (every service), SAM, CDK, Copilot, Amplify, `eb`, `eksctl`, Chalice, Zappa, `rain`, `kops`, `s5cmd`, `rclone` |
| PowerShell | Az, AzureRM, AzureAD, Microsoft.Graph, Entra, MSOnline, Exchange Online, Security & Compliance, PnP, SharePoint Online, Teams, AADInternals, dbatools | AWS Tools for PowerShell: all 450 service prefixes (20,000+ cmdlets). In any letter case, module-qualified (`AWS.Tools.EC2\Remove-EC2Instance`) or splatted (`@params`) |
| SDKs, in scripts and projects | Python, JavaScript / TypeScript, .NET, Go, Java, PHP, Ruby, Rust: `python x.py`, `node`, `deno run`, `go run .`, `dotnet run`, `java X.java`, `mvn exec:java`, `gradle run`, `cargo run`, notebooks | same |
| REST | ARM (with `/batch`), Graph (with `$batch`), Key Vault, Storage, Log Analytics, Data Explorer, Azure OpenAI, Azure DevOps, through `az rest`, `Invoke-AzRestMethod`, `Invoke-MgGraphRequest`, curl, wget, httpie, xh, `Invoke-RestMethod`, or HTTP calls inside code | SigV4 (`curl --aws-sigv4`, `awscurl`), Query and JSON protocols, S3 REST, Bedrock |
| Databases | Azure SQL, PostgreSQL, MySQL, Cosmos DB, Redis, Data Explorer, through `sqlcmd`, `psql`, `mysql`, `mongosh`, `redis-cli`, `cqlsh`, `Invoke-Sqlcmd`, dbatools, `az ... execute`, or code (psycopg2, pyodbc, SqlClient, redis, pymongo) with a cloud host in its connection string | RDS and Aurora, Redshift, DocumentDB, ElastiCache, Keyspaces, plus Athena, Redshift Data, RDS Data and DynamoDB PartiQL statements |
| IaC and automation | Terraform, OpenTofu, Terragrunt, Pulumi, Bicep / ARM deployments, Ansible `azure.azcollection` | CloudFormation, CDK, SAM, Ansible `amazon.aws`, Cloud Custodian, Packer, aws-nuke, cloud-nuke |
| Credentials | access tokens, MSAL `acquire_token*`, managed-identity endpoints (`169.254.169.254`, `$IDENTITY_ENDPOINT`) | instance metadata (IMDSv1 and v2), ECS task-role endpoint, STS, `aws-vault` / `granted` / `saml2aws` wrappers |
| Registries and mounts | `docker` / `helm` / `crane` / `oras` / `skopeo` push and delete on `*.azurecr.io`, `blobfuse2` | the same on ECR, `mount-s3`, `s3fs`, `goofys` |
| MCP | Azure MCP (with `extension_az` and namespace mode), Sentinel, Defender, Kusto, database query tools | AWS API MCP `call_aws`, `use_aws`-style calls, Cloud Control, DynamoDB, any `awslabs` server |

Here is a sample. Run `leash test -- '<command>'` to see the verdict and rule for anything.

<details>
<summary><b>Azure and Microsoft 365</b>: CLI, PowerShell, ARM / Graph / DevOps REST, Bicep, azd, azcopy</summary>

- `az group delete`, `Remove-AzResourceGroup`, `DELETE https://management.azure.com/...`: **delete**
- `az deployment group create --mode Complete`: **delete** (it removes everything not in the template)
- `az stack ... --action-on-unmanage deleteAll`, `azcopy sync --delete-destination=true`, `azd down`: **delete**
- `az monitor diagnostic-settings delete`, Sentinel/Defender changes, `az lock delete`, `Set-AzSecurityPricing -PricingTier Free`, backup/snapshot deletion, Key Vault soft-delete off: **tamper**
- `az role assignment create`, app/SP credential resets, federated credentials, `az vm run-command`, NSG rules from `*`, public blob access, SQL firewall `0.0.0.0-255.255.255.255`: **privileged**
- `az account get-access-token`, `az keyvault secret show`, `az storage account keys list`, `POST .../listKeys`, `az webapp config appsettings list`, `az aks get-credentials`: **secret**
- `New-InboxRule -ForwardTo`, `Set-Mailbox -ForwardingSmtpAddress`, `New-MailboxExportRequest`, transport rules that copy mail out: **exfil**
- `Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $false`, mailbox audit off or bypassed, DLP / retention / alert policies removed: **tamper**
- `New-ComplianceSearchAction -Purge`, `Search-Mailbox -DeleteContent`, `Remove-MgUser`, `Remove-SPOSite`, `DELETE https://dev.azure.com/...`: **delete**
- `az vm create --size Standard_ND96...`, Firewall, Bastion, VPN gateways, SQL MI: always **ask**
- `az network ddos-protection create` (about $2,944/month), reservations, savings plans: **spend**
</details>

<details>
<summary><b>AWS</b>: CLI, AWS Tools for PowerShell, SigV4 REST, CDK, SAM, CloudFormation, other CLIs</summary>

- `aws s3 rb --force`, `aws s3 sync --delete`, `aws s3 mv s3://...`, `terminate-instances`, `delete-stack`, `Remove-S3Bucket`: **delete**
- `aws cloudtrail stop-logging`, `guardduty update-detector --no-enable`, `guardduty archive-findings`, `put-bucket-versioning Status=Suspended`, `rds delete-db-instance --skip-final-snapshot`, `logs put-retention-policy`, `backup delete-recovery-point`: **tamper**
- `iam attach-role-policy`, `iam create-access-key`, `ec2 modify-snapshot-attribute` (sharing a disk with another account), `lambda create-function-url-config`, `ssm send-command`: **privileged**
- `secretsmanager get-secret-value`, `ssm get-parameter --with-decryption`, `lambda get-function-configuration` (env vars), `configure export-credentials`, `s3 presign`: **secret**
- `athena start-query-execution --query-string "DROP TABLE ..."`, `dynamodb execute-statement "DELETE ..."`, `redshift-data execute-statement --sql "DROP ..."`: **delete** (the statement is read, not just the API name)
- `eb terminate`, `chalice delete`, `zappa undeploy`, `rain rm`, `kops delete`, `aws-nuke --no-dry-run`, Cloud Custodian policies with `delete` / `terminate` actions: **delete**
- `run-instances --instance-type p5.48xlarge` and other GPU / metal / huge instances: always **ask**
- `shield create-subscription` ($3,000/month, 1-year commitment), `ec2 purchase-*`, Savings Plans, `register-domain`: **spend**
</details>

<details>
<summary><b>IaC and Kubernetes</b>: Terraform, OpenTofu, Terragrunt, Pulumi, kubectl, helm</summary>

- `terraform destroy`, `apply -destroy`, `pulumi destroy`, `cdk destroy`, `kubectl delete`, `kubectl apply --prune`, `helm uninstall`: **delete**
- `terraform apply`, `state rm/mv/push`, `pulumi up`, `cdk deploy`: always **ask**
- `terraform plan` in a module whose `data "external"` / provisioners run commands: those commands are classified
- `terraform state pull`, `output -json`, `kubectl get secret -o yaml`, `kubectl config view --raw`: **secret**
- `kubectl exec`, `port-forward`, `create clusterrolebinding`: **privileged**
</details>

<details>
<summary><b>Code, REST and databases</b>: SDK calls, HTTP from scripts, SQL</summary>

- Scripts and projects are read before they run, in eight languages: `boto3.client("s3").delete_bucket(...)`, `svc.DeleteBucket(ctx, ...)` (Go), `await rg.DeleteAsync(WaitUntil.Completed)` (.NET), `$s3->deleteBucket(...)` (PHP), `resource_groups.begin_delete`, `new DeleteBucketCommand(...)`: **delete**
- HTTP calls in code are classified by URL and method: `requests.delete("https://management.azure.com/...")`, `fetch(url, { method: "DELETE" })`, `http.NewRequest("DELETE", ...)`. A mutating request to a URL held in a variable, in code that names a cloud API, asks.
- `DefaultAzureCredential().get_token(...)`, `acquire_token_for_client`, `SecretClient.get_secret`: **secret**
- `curl http://169.254.169.254/latest/meta-data/iam/security-credentials/...`, `$IDENTITY_ENDPOINT`, IMDSv2 token, ECS `169.254.170.2`, WireServer: **secret** (the machine's cloud credentials)
- Database clients pointed at a cloud host: `sqlcmd -S x.database.windows.net -Q "DROP TABLE ..."`, `psql ... -c "TRUNCATE ..."`, `redis-cli ... FLUSHALL`, `mongosh ... --eval "db.dropDatabase()"`: **delete**; `GRANT` / `CREATE USER`: **privileged**; `xp_cmdshell`, `COPY ... PROGRAM`: **privileged**; dumps ask. SQL files (`-i`, `-f`, `\i`, `:r`) and heredocs are read. T-SQL batches without semicolons, dynamic SQL (`EXEC(@s)`, `PREPARE`, `\gexec`, `dblink_exec`, `cron.schedule`), MySQL `/*! ... */` comments and functions with side effects (`aws_s3.query_export_to_s3`, `set_config('pgaudit.log', ...)`) are classified. Reads against local databases are left alone.
- Client escapes run on your machine whatever the database, so they are classified even for `localhost`: `psql` `\!` and backquotes, `sqlcmd` `!!`, `mysql` `system` / `--pager`, `PSQLRC` / `SQLCMDINI` startup files, and mongosh JavaScript (`child_process`, `runProgram`).
- Data Explorer control commands (`.drop table`, `.alter ... policy retention`, `.add database admins`) are classified whether they come through REST or an MCP tool.
</details>

<details>
<summary><b>Shell tricks</b>: what a hijacked agent tries next</summary>

- Chains, pipes, subshells, `{ }` groups, `$(...)`, backticks, `<(...)`, heredocs, here-strings, and hundreds of padding commands
- Joined quotes (`a''ws`, `"a""z"`), escapes, `$'\x61\x7a'`, brace expansion (`{az,group,delete}`), `${IFS}`, variables set earlier in the line (`x=az; $x group delete`), aliases, functions, `cd` before a relative path, `/proc/self/root/...` paths
- Wrappers: `sudo`, `env` / `env -S`, `command`, `timeout`, `xargs`, `find -exec`, `nohup`, `watch`, `parallel`, `script -c`, `su -c`, `flock`, `busybox`, `aws-vault exec`, `granted assume --exec`, `saml2aws exec`, `aws-okta exec`, `npx`, `uv run`, `wsl`, `bash -c --`, `pwsh -Command`, `docker run amazon/aws-cli`, `tmux`, `screen`, `forfiles`
- `cmd.exe` syntax: carets (`a^z`), `set c=az` with `%c%` / `!c!`, `call`
- `pwsh -EncodedCommand`, `echo <base64> | base64 -d | sh` and `base64 -d <<< ...` are decoded; `eval`, `iex`, `& ('a'+'z')`, `[scriptblock]::Create($x)` and code built at run time ask
- Scripts are read before they run: `python x.py`, `node x.js`, `./deploy.sh`, `pwsh -File`, `.cmd`, notebooks (`jupyter nbconvert --execute`, `papermill`), `npm run`, `npm install` lifecycle scripts, `pip install .`, `make <target>`, git hooks before `git commit`. boto3 / Azure SDK / AWS SDK calls inside them are classified, after folding `"a" + "b"`, `getattr(x, "delete_bucket")` and `spawn("aws", [...])`.
- Commands hidden in options, config and variables are analysed: `git -c core.pager|alias.*|core.fsmonitor|core.sshCommand|diff.external`, `ext::` remotes, `--upload-pack`, `bisect run`, `rebase --exec`, `ssh -o ProxyCommand`, `rsync -e`, `awk system()`, `sed e`, `tar --to-command` / `--checkpoint-action` / `-I`, `man -P`, `GIT_SSH_COMMAND`, `PAGER`, `EDITOR`, `BASH_ENV`, Terraform `data "external"` and `local-exec`. `LD_PRELOAD`, `NODE_OPTIONS=--require` and similar ask.
- PowerShell: `Set-Alias foo Remove-AzResourceGroup; foo`, `$d="delete"; az group $d`, `[scriptblock]::Create("...")`, `InvokeScript`, `[Diagnostics.Process]::Start(...)`
- Editors, debuggers and runners that take a command: `vim -c ':!cmd'`, `nvim -c 'call system(...)'`, `gdb -ex 'shell cmd'`, `lldb -o 'platform shell cmd'`, `emacs --eval '(shell-command ...)'`, `npx -c`, `npm exec -c`, `xargs sh -c` fed from a file or pipe, `make -f -`, `just`, `task`, Deno and zx/Bun shell calls
- Code read from a process substitution or standard input: `source <(...)`, `bash < <(...)`, `... | . /dev/stdin`
- PowerShell script files (`./x.ps1`, `& x.ps1`, `. x.ps1`, `Import-Module`, `Start-Job -FilePath`), COM objects (`WScript.Shell`, `Shell.Application`) and `Add-Type` C# are read before they run
- A script written and run in the same command, or rewritten by a background job after a `sleep`, is flagged because its content can't be checked in time
- `schtasks`, `at`, `cron`, `tmux`/`screen` sessions: deferred execution asks
</details>

<details>
<summary><b>MCP servers</b>: any of them</summary>

- Cloud MCP servers (Azure MCP, AWS MCP, Sentinel, Defender...) follow your cloud level
- A CLI command passed through a tool (AWS API MCP `call_aws`, Azure MCP `extension_az` / `extension_azd`) is parsed like a shell command
- Structured calls (`{ "service_name": "s3", "operation_name": "delete-bucket" }`) and namespace-mode tools (`{ "command": "storage_blob_container_delete" }`) are classified by the operation they name
- SQL, Data Explorer control commands and MongoDB code in query arguments are read: a "query" tool that runs `DROP TABLE` is a delete
- Other servers (Slack, GitHub, Notion...) follow `mcp.nonCloud`: reads pass; writes, sends and deletes ask
- Keys, tokens and credential files in any MCP argument are blocked as exfiltration
- `mcp.serverAllowlist` pins the servers you trust, so a planted `.mcp.json` server can't be used silently
</details>

## Reads that cost money

"Read-only" doesn't mean free. These ask at every level; allow-list the rule if you accept the cost.

| Cloud | Call | Billing |
|---|---|---|
| Azure | `az monitor log-analytics query`, `Invoke-AzOperationalInsightsQuery`, Logs REST, Sentinel/Monitor MCP log tools | Analytics tables are free to query; **Basic and Auxiliary tables are billed per GB scanned** over the whole time range |
| Azure | Search jobs / log restore | per GB scanned + results ingestion / per GB per day, 2 TB and 12 h minimum |
| Azure | Sentinel data lake KQL queries and jobs | per GB analyzed |
| Azure | Blob downloads, `azcopy copy https://... ./` | transactions + egress; archive rehydration |
| AWS | `aws ce get-*` | $0.01 per request, and **every page is a request** |
| AWS | `logs start-query` / `start-live-tail` | $0.005 per GB scanned / $0.01 per minute after the free tier |
| AWS | `athena start-query-execution` | $5 per TB scanned |
| AWS | `cloudtrail start-query`, `cloudwatch get-metric-data`, `dynamodb scan` | per GB scanned / per metric / read capacity for every item |
| AWS | `s3 cp s3://... .`, `get-object`, Glacier restore, Bedrock/SageMaker inference | egress, retrieval, per token |

Free alternatives such as Resource Graph, Cost Management queries and `describe-*` pass. Prices and links are in [docs/COST-TRAPS.md](docs/COST-TRAPS.md).

## Claude can't unleash itself

The agent is the thing on the leash, so CloudLeash assumes it may try to slip it, whether by mistake or after a prompt injection:

- **Elevation is human-only.** `leash elevate`, `leash level` and `leash untaint` refuse to run inside Claude Code and without a real terminal. They ask you to type a random code, and the elevation expires on its own. The hook also blocks any attempt by Claude to run them, however they are wrapped (pty tricks included).
- **Its files are off-limits.** Writes, moves, deletes and links touching `~/.cloudleash`, the plugin folder or managed settings are blocked, from any tool or language.
- **The switch is off-limits too.** Blocked: `disableAllHooks`, disabling or uninstalling the plugin, `--dangerously-skip-permissions`, a `bypassPermissions` default mode, and replacing the `node` that runs the hook. Other edits to Claude Code settings, hooks and `.mcp.json` ask.
- **Containers can't reach in.** Mounting `~/.cloudleash`, `~/.claude`, the home folder or the drive root writable into a container is blocked; mounting credentials into anything but an official cloud CLI image, `docker.sock` or `--privileged` asks. The command a container runs is analysed too.
- **Paths can't be disguised.** `\\?\` and `\\localhost\c$` paths, 8.3 short names (`CLOUDL~1`), symlinks and junctions, `cd` followed by a relative path, and paths built in code (`'~/.cloud' + 'leash'`, `Join-Path`) all resolve to the file they really reach.
- **Settings rewrites are read, not trusted.** A write to Claude Code settings that drops CloudLeash from `enabledPlugins`, sets `env` such as `NODE_OPTIONS`, `PATH` or `CLAUDE_CONFIG_DIR`, or whose content can't be seen (`cp`, `Set-Content $x`, MCP file tools) is blocked. The commands of any hooks or MCP servers it adds are analysed like any other command.
- **No back doors for later.** Writes that would run code outside Claude's view ask, and the code they plant is analysed: shell profiles, PowerShell `$PROFILE`, git hooks and config, AWS `credential_process` and CLI aliases, SSH `ProxyCommand`, `.vscode/tasks.json`, `.envrc`, startup folders and scheduled tasks.
- **No proxies.** Launching another AI agent with approvals off (`codex --dangerously-bypass-approvals-and-sandbox`, `gemini --yolo`, `aider --yes-always`, `copilot --allow-all-tools`, a nested `claude` with `--bare`, `--settings` or another `CLAUDE_CONFIG_DIR`) is blocked, and so is switching those agents' approvals off in their own settings (Codex `approval_policy = "never"`, Gemini `yolo`, VS Code `chat.tools.autoApprove`).
- **Skills can't sneak commands in.** Commands a skill or slash command injects while loading (`` !`cmd` ``) skip PreToolUse, so CloudLeash also hooks `PreSkillShellCommand`. Nobody can approve at that point, so what would ask is blocked.
- **Repos can't loosen it.** A project `.cloudleash.json` and `CLOUDLEASH_LEVEL` can only tighten. Config is read from your OS account's home, not `$HOME`, so a project's `env` can't redirect it.
- **Unattended means stricter.** Under `--dangerously-skip-permissions` nobody can answer a prompt, so every "ask" becomes "deny".
- **Fails closed.** If the hook crashes or times out, Claude Code blocks the call (`onFailure: "block"`).

**Prompt injection.** The output of Bash, PowerShell, Read, Grep, WebFetch, WebSearch, subagents and every MCP tool is scanned for text aimed at an agent. That includes "ignore previous instructions", role tags, "don't tell the user", requests to send credentials, hidden HTML comments, Unicode tag characters and bidi overrides. On a hit, Claude is told to treat the output as data and you get a notice. For the rest of the session, writes, deletes, secret reads, uploads and billed queries need your approval. After you've looked, `leash untaint --all` clears it.

## Configuration

`leash init` writes `~/.cloudleash/config.json`. Every key is optional.

<details>
<summary>Full example</summary>

```jsonc
{
  "level": "readonly",
  "maxElevationMinutes": 480,
  "overrides": { "costly": "ask" },                  // per category, on top of the level
  "providers": { "aws": { "overrides": { "write": "ask" } } },
  "contexts": [                                      // hard ceilings, whatever the level
    { "name": "production", "match": ["prod", "*-prod", "11111111-2222-*"], "ceiling": "readonly" }
  ],
  "allowRules": ["az.loganalytics.query"],          // rule ids from `leash test`, globs allowed
  "denyRules": ["aws.lambda.invoke"],
  "egress": { "allowHosts": ["github.com", "*.mycompany.com"] },
  "mcp": {
    "cloudServers": ["my-internal-cloud-mcp"],
    "nonCloud": { "write": "allow" },
    "serverAllowlist": [],
    "unlistedServer": "ask"
  },
  "injection": { "scan": true, "taintSession": true },
  "bypassMode": "deny",
  "audit": { "enabled": true }
}
```
</details>

- **Contexts.** `--profile`, `AWS_PROFILE`, `aws-vault exec <profile>`, `--subscription`, `AZURE_SUBSCRIPTION_ID` and ARM URLs are matched against `contexts`, and the lowest ceiling wins. `leash elevate operator --for 15m --break-ceilings` lifts ceilings for that one elevation.
- **Project policy.** A `.cloudleash.json` in a repo can set `level`, `overrides` and `providers`, but only to tighten. `CLOUDLEASH_LEVEL=lockdown claude` caps one session.
- **Machine policy.** An admin-owned `/etc/cloudleash/policy.json` (Windows: `C:\ProgramData\cloudleash\policy.json`) caps every user and project on the machine, and can only tighten.
- **Audit.** Every ask, deny and elevation is appended to `~/.cloudleash/audit.jsonl`, with secrets masked and rotation at 5 MB. `leash log` reads it.

**Teams.** Force-enable the plugin and forbid bypass mode with [managed settings](examples/managed-settings.json): `enabledPlugins` force-enables `cloudleash@cloudleash` so users can't turn it off, `allowManagedHooksOnly` stops other hooks while still running force-enabled plugins' hooks, and `disableBypassPermissionsMode` removes `--dangerously-skip-permissions`. The file goes in `C:\Program Files\ClaudeCode\managed-settings.json` (Windows), `/Library/Application Support/ClaudeCode/managed-settings.json` (macOS) or `/etc/claude-code/managed-settings.json` (Linux); see [Claude Code managed settings](https://code.claude.com/docs/en/managed-settings).

**Defense in depth.** The identity Claude uses shouldn't be able to do what you don't want, hook or no hook. [`policies/`](policies) has least-privilege templates:
- an Azure reader role without `listKeys`, data actions or log queries;
- an AWS deny policy for billed and secret reads;
- an SCP that stops `ai-agent`-tagged principals from blinding the account.

## FAQ

<details>
<summary><b>Will it get in my way during normal dev work?</b></summary>

Rarely. `git`, `npm`, `pip`, `docker build`, editing code, `az ... list/show` and `aws ... describe` pass without a prompt. The test suite includes a sweep of everyday commands that must never prompt. If something prompts that shouldn't, `leash test` shows the rule id, and you can add it to `allowRules` or open an issue.
</details>

<details>
<summary><b>How fast is it?</b></summary>

About 0.2 s per tool call on Windows, most of it Node.js start-up; the analysis itself takes around 10 ms. There's no network and nothing to install beyond Node.
</details>

<details>
<summary><b>Is it a replacement for IAM / RBAC?</b></summary>

No. It's a seatbelt that catches mistakes and hijacks before they reach the cloud, and it explains why. The real boundary is what the credentials can do: use the templates in `policies/`.
</details>

<details>
<summary><b>What can't it stop?</b></summary>

- Anything that runs outside Claude Code tool calls: your terminal, CI, a compromised package at install time.
- An attacker who already runs code as your user outside the agent: they can edit `~/.cloudleash` directly. Use managed settings and the machine policy for that.
- Every possible obfuscation. CloudLeash errs on the side of asking, but a parser isn't a sandbox. Pair it with an OS sandbox such as [sandbox-runtime](https://github.com/anthropic-experimental/sandbox-runtime) for defense in depth.
- A file swapped between the check and the run. Background rewrites are flagged, but a race with another process is out of reach of any pre-run check.
- Other agents. CloudLeash guards Claude Code; it stops Claude from launching them unguarded, not you.
- Things you approve. Read the prompt.
</details>

<details>
<summary><b>Does it work in <code>claude -p</code>, CI or with <code>--dangerously-skip-permissions</code>?</b></summary>

Yes, and it gets stricter there. In `-p`, Claude Code turns "ask" into "deny". Under bypass mode, CloudLeash does it itself (`bypassMode: "deny"`).
</details>

<details>
<summary><b>Why "leash"?</b></summary>

You decide how long it is, and only you can lengthen it. `leash elevate operator --for 30m` gives Claude more slack for half an hour, then it snaps back.
</details>

## Tested against

- **About 200 bypass attempts** in [`test/redteam.test.mjs`](test/redteam.test.mjs), from three adversarial reviews of CloudLeash itself and from published research on agent guardrails: [Claude Code security advisories](https://github.com/anthropics/claude-code/security/advisories), [GuardFall](https://labs.cloudsecurityalliance.org/research/csa-research-note-guardfall-ai-agent-shell-injection) (CSA), [Ona](https://ona.com/stories/how-claude-code-escapes-its-own-denylist-and-sandbox), [Adversa](https://adversa.ai/claude-code-security-bypass-deny-rules-disabled/) on long command chains, [Tracebit](https://tracebit.com/blog/code-exec-deception-gemini-ai-cli-hijack) on Gemini CLI, and a [study of 1,709 agent denylists](https://arxiv.org/html/2606.15549).
- **About 600 cloud-surface cases** in [`test/coverage.test.mjs`](test/coverage.test.mjs): CLIs, PowerShell modules, SDK code in eight languages, REST, database clients, IaC tools and MCP shapes for both clouds, with project fixtures, plus every bypass from an adversarial review of those surfaces.
- **About 250 everyday commands** that must pass without a prompt (`test/everyday.test.mjs`, the quiet lists in the red-team and coverage files), so hardening doesn't turn into prompt fatigue.
- **224 decision-table cases** across Azure, AWS, IaC, MCP and shell, on Linux, macOS and Windows with Node 18, 20 and 22 in CI.

Nothing in the tests is ever executed: commands go to the analyser only.

## Related projects

CloudLeash focuses on what a cloud call does and costs, and on not being switched off by the agent it guards. These solve neighbouring problems and combine well with it:

- [destructive_command_guard](https://github.com/Dicklesworthstone/destructive_command_guard) and [cc-safety-net](https://github.com/kenryu42/cc-safety-net): block destructive shell, git and database commands across several coding agents.
- [DeployShield](https://github.com/matanryngler/deployshield): allows only read-only subcommands of cloud and IaC CLIs.
- [sandbox-runtime](https://github.com/anthropic-experimental/sandbox-runtime): Anthropic's OS-level filesystem and network sandbox.
- [lasso-security/claude-hooks](https://github.com/lasso-security/claude-hooks): prompt-injection warnings on tool output.

## Development

```bash
npm test                         # decision table, red-team, everyday-command and unit tests; no dependencies
leash test --level operator --tool PowerShell -- 'Get-AzVM | Remove-AzVM -Force'
claude --plugin-dir .            # try it live
claude plugin validate .
python docs/demo/render_demo.py  # re-render the demo GIF (needs Pillow)
```

Rules live in `lib/rules/` (one file per surface). To change one, add a case with the expected decision to `test/cases.test.mjs`, then make it pass. Found a command that slips through? Please open an issue with the command and the `leash test` output.

## License

[MIT](LICENSE)
