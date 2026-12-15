# CloudLeash

**Guardrails for Claude Code in Azure and AWS.** CloudLeash is a Claude Code plugin that reads every
tool call before it runs and decides: run it, ask you first, or block it. You pick how long the leash
is (read-only by default) and lengthen it for 30 minutes when you need to.

```text
$ claude
> clean up the old test environment

● Bash(az group delete -n rg-app-prod --yes)
  ⎿ CloudLeash blocked this tool call (level: readonly).
    • DELETE · azure: az group delete (rg-app-prod) — deletes EVERY resource in the resource group
    If this action is really needed, stop and tell the user exactly what you want to run and why.
    They can allow it for a while by running `leash elevate operator --for 30m` in their own terminal.
```

It covers what an agent actually uses to touch a cloud: **Azure CLI, Az PowerShell, Microsoft Graph
PowerShell, AWS CLI, AWS Tools for PowerShell, Terraform/OpenTofu/Terragrunt, Bicep/ARM deployments,
azd, CDK, SAM, Pulumi, kubectl, helm, azcopy, raw REST calls (`az rest`, `curl`, `Invoke-RestMethod`),
SDK scripts (boto3, Azure SDK, AWS SDK for JS) and any MCP server**.

- [Why](#why) · [Levels](#levels) · [Install](#install) · [Daily use](#daily-use) · [What it catches](#what-it-catches)
- [Reads that cost money](#reads-that-cost-money) · [Prompt injection](#prompt-injection-and-mcp) · [Configuration](#configuration)
- [Limits](#limits-read-this) · [Defense in depth](#defense-in-depth-least-privilege-templates)

## Why

Agents with cloud credentials have already destroyed real infrastructure, and attackers now aim at the agent instead of the human:

| Incident (as reported) | What happened | What CloudLeash does |
|---|---|---|
| Amazon Q extension v1.84.0, 2025 ([AWS-2025-015](https://aws.amazon.com/security/security-bulletins/AWS-2025-015/)) | A malicious commit planted a prompt telling the agent to wipe files and delete AWS resources with the CLI | Deletes are denied below `operator` and always ask; `terminate-instances`, `s3 rb`, `iam delete-*` are classified whatever the wrapper |
| PocketOS, Apr 2026 ([report](https://www.techrepublic.com/article/ai-agent-deletes-company-database-admits-violating-guardrails/)) | A coding agent deleted the volume holding the production DB **and its backups** in seconds | Backup / snapshot / recovery-point deletion is `tamper`: denied even at `operator` |
| DataTalks.Club, 2026 ([AI Incident DB #1424](https://airisk.mit.edu/ai-incidents/1424-claude-code-agent-reportedly-deleted-datatalks-club)) | `terraform destroy` ran against production from a wrong state file | `destroy` is a delete; `apply` always asks, whatever the level |
| "Comment and Control", Apr 2026 ([CSA note](https://labs.cloudsecurityalliance.org/research/csa-research-note-comment-control-github-prompt-injection-20/)) | PR titles and issue comments hijacked Claude Code, Gemini CLI and Copilot agents in CI to leak secrets | Secret reads ask; secrets in outbound requests are blocked as `exfil`; injected text in tool output taints the session |
| mcp-jira-sync, Mar 2026 ([CSA note](https://labs.cloudsecurityalliance.org/research/csa-research-note-mcp-tool-description-poisoning-20260711-cs/)) | A poisoned MCP tool description told agents to send `~/.aws/credentials` to the attacker | Reading credential stores asks; sending them anywhere is denied; MCP arguments are scanned for keys |
| Alibaba Cloud CLI, Dec 2026 ([write-up](https://aviatrix.ai/threat-research-center/alibaba-cloud-prompt-injection-ai-agents-2026/)) | Injection payloads came back inside CLI error messages | PostToolUse scans Bash/MCP/WebFetch output for instructions aimed at agents |
| CVE-2026-25725, CVE-2026-40068 ([NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-25725)) | Sandbox code wrote `.claude/settings.json` hooks; trust-dialog bypass ran repo hooks | Writes to Claude Code settings, hooks, plugin dirs and `.mcp.json` ask or are denied; CloudLeash's own files are untouchable |
| CVE-2026-73614 ([Rapid7](https://www.rapid7.com/db/vulnerabilities/cve-2026-73614/)) | A deny list only looked at the first 500 bytes of a command | The whole command is parsed: chains, pipes, `$(...)`, heredocs, `bash -c`, `pwsh -EncodedCommand` |

Sources are secondary in several cases; see [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) for the full mapping and caveats.

## Levels

```text
lockdown  <  readonly (default)  <  contributor  <  operator  <  breakglass
```

| category | lockdown | readonly | contributor | operator | breakglass |
|---|---|---|---|---|---|
| free reads (`list`, `show`, `describe`, Resource Graph) | deny | allow | allow | allow | allow |
| **billed reads** (Basic/Auxiliary log queries, Athena, Logs Insights, Cost Explorer API, S3 downloads…) | deny | ask | ask | ask | ask |
| secret reads (Key Vault values, `listKeys`, `get-secret-value`, tokens, `~/.aws/credentials`) | deny | ask | ask | ask | ask |
| writes (create / update / start / deploy) | deny | deny | ask | allow | allow |
| deletes | deny | deny | deny | ask | ask |
| privileged (RBAC, IAM, public exposure, run-command, credentials) | deny | deny | deny | ask | ask |
| tamper (logging, Defender/GuardDuty, backups, locks, policy) | deny | deny | deny | deny | ask |
| spend (reservations, Savings Plans, DDoS plan, Shield Advanced) | deny | deny | deny | deny | ask |
| uploads to unknown hosts | deny | ask | ask | ask | allow |
| hidden commands (`eval`, base64, `$(...)` as program, `curl \| sh`) | deny | ask | ask | ask | ask |
| exfiltration (secrets or credential files leaving the machine) | deny | deny | deny | deny | ask |
| changes to CloudLeash itself | deny | deny | deny | deny | deny |

"ask" is Claude Code's own permission prompt, with CloudLeash's reason in it. CloudLeash never
returns "allow": when it has no objection, your normal Claude Code permissions decide.

## Install

Requires Node.js 18+ (Claude Code users nearly always have it) and Claude Code with plugin support.

```text
/plugin marketplace add manef-in-the-middle/cloudleash
/plugin install cloudleash@cloudleash
```

or from a shell:

```bash
claude plugin marketplace add manef-in-the-middle/cloudleash
claude plugin install cloudleash@cloudleash
```

Restart Claude Code. The session banner shows the level: `🔒 CloudLeash level: readonly`.

The `leash` CLI ships in the plugin (`node <plugin>/bin/leash.mjs`). To get a `leash` command:

```bash
npm install -g github:manef-in-the-middle/cloudleash
leash init      # writes ~/.cloudleash/config.json (readonly, prod profiles capped at readonly)
leash doctor    # checks Node, config, and that the hook really blocks
```

## Daily use

```bash
leash status                                  # what level am I on?
leash test -- az group delete -n rg-test      # dry-run any command through the policy
leash elevate contributor --for 30m --reason "deploy dev stack"
leash drop                                    # end the elevation early
leash log -n 20 --decision deny               # what got blocked
leash matrix                                  # the table above
```

**Elevation is for humans only.** `leash elevate`, `leash level` and `leash untaint` refuse to run
inside Claude Code, refuse without a real terminal (TTY), and ask you to type a random code. The hook
also denies any attempt by the agent to run them, edit `~/.cloudleash/`, edit the plugin, flip
`disableAllHooks`, or start `claude --dangerously-skip-permissions`. Elevations expire on their own
(max 8 h by default).

If you run Claude Code with `--dangerously-skip-permissions` / `bypassPermissions`, nobody is there
to answer a prompt, so CloudLeash turns every "ask" into "deny". In `claude -p` (headless) Claude
Code itself denies what would ask.

Inside Claude Code, `/cloudleash:leash` shows the status and `/cloudleash:leash test <command>` dry-runs.

## What it catches

**Shell parsing, not grep.** Commands are lexed like a shell would: `&&`, `||`, `;`, pipes,
subshells, `{ }` groups, `$(...)`, backticks, `<(...)`, heredocs, here-strings, quotes joined
(`"a""z"` is `az`), escapes, `$'\x61\x7a'`, variables assigned earlier in the line
(`x=az; $x group delete`), aliases and functions. Wrappers are looked through: `sudo`, `env`,
`timeout`, `xargs`, `find -exec`, `nohup`, `watch`, `aws-vault exec`, `npx`, `uv run`, `wsl`,
`cmd /c`, `bash -c`, `pwsh -Command`, `pwsh -EncodedCommand` (decoded), `python -m awscli`,
`docker run amazon/aws-cli` / `azure-cli`, `schtasks`/`at` (deferred execution).

**Scripts and SDKs.** `python x.py`, `node x.js`, `./x.sh`, `pwsh -File x.ps1`, `python -c`,
`node -e`, heredoc-fed interpreters: the code is scanned for boto3 / Azure SDK / AWS SDK v3 calls
(`delete_bucket`, `begin_delete`, `DeleteBucketCommand`, `get_secret_value`, `start_query_execution`…)
and for CLI commands in strings (`subprocess.run(["aws","s3","rb",...])`). A script written and run in
the same command is flagged because its content can't be seen in time.

**REST.** `az rest`, `Invoke-AzRestMethod`, `curl`, `wget`, `httpie`, `Invoke-WebRequest/RestMethod`
against ARM (`management.azure.com`), Microsoft Graph, Key Vault, Storage, Log Analytics, Azure
OpenAI, Kusto and `*.amazonaws.com` (SigV4 `Action=` / `X-Amz-Target` decoded to the operation).
`POST .../listKeys` is a secret read, `PUT .../roleAssignments` is privileged, a deployment body with
`"mode": "Complete"` is a delete.

**Obscure but real**

- `az deployment group create --mode Complete` deletes everything not in the template.
- `az stack ... --action-on-unmanage deleteAll`, `aws s3 sync --delete`, `azcopy sync --delete-destination=true`, `kubectl apply --prune`, `aws s3 mv` from S3.
- `aws rds delete-db-instance --skip-final-snapshot`, `s3api put-bucket-versioning Status=Suspended`, `guardduty archive-findings`, `access-analyzer create-archive-rule`, `logs put-retention-policy`: tamper.
- `ec2 modify-snapshot-attribute` / `modify-image-attribute` (sharing a disk with another account is a classic exfiltration path), `s3api put-bucket-replication`, `lambda create-function-url-config`.
- `aws lambda get-function-configuration` (environment variables), `az webapp config appsettings list`, `terraform state pull` / `output -json`, `kubectl get secret -o yaml`, `aws configure export-credentials`, `az account get-access-token`: secret reads.
- `aws shield create-subscription` ($3,000/month, 1-year commitment), `az network ddos-protection create`, `ec2 purchase-*`, `savingsplans create-savings-plan`, `route53domains register-domain`: spend.
- `ec2 run-instances --instance-type p5.48xlarge`, `az vm create --size Standard_ND96…`: always ask (GPU instances are what hijacked agents and stolen keys get used for).
- NSG rules from `*`/`Internet`, `--allow-blob-public-access true`, `--public-access container`, SQL firewall `0.0.0.0-255.255.255.255`: privileged.

**Local files.** Reading `~/.aws/credentials`, SSO/CLI caches, the Azure MSAL token cache,
`~/.kube/config`, SSH private keys, `.git-credentials`, `.netrc`, `gh` tokens, Claude Code's own
`.credentials.json`, `*.tfstate` and `.env` asks. A command that reads one of them and sends data out
is denied as exfiltration.

## Reads that cost money

"Read-only" does not mean free. These ask at every level (allow-list the rule if you accept the cost):

| Cloud | Call | Billing |
|---|---|---|
| Azure | `az monitor log-analytics query`, `Invoke-AzOperationalInsightsQuery`, Log Analytics REST, Sentinel/Monitor MCP log tools | Analytics tables free; **Basic and Auxiliary tables billed per GB scanned** over the whole time range |
| Azure | Search jobs (`... table search-job create`) | per GB scanned + ingestion of the results |
| Azure | Log restore (`... table restore create`) | per GB per day, 2 TB / 12 h minimum |
| Azure | Sentinel data lake KQL queries and jobs (incl. via the Sentinel MCP server) | per GB analyzed |
| Azure | `az storage blob download`, `azcopy copy https://... ./local`, Storage REST GET | transactions + data transfer out; archive tier rehydration |
| Azure | Azure OpenAI / AI Foundry inference, Kusto (ADX) queries | per token / cluster time |
| AWS | `aws ce get-*` (Cost Explorer API) | $0.01 per request, every page |
| AWS | `logs start-query` (Logs Insights) / `logs start-live-tail` | $0.005/GB scanned / $0.01 per minute after free tier |
| AWS | `athena start-query-execution` | $5 per TB scanned, 10 MB minimum |
| AWS | `cloudtrail start-query` (CloudTrail Lake), `timestream-query query` | per GB scanned |
| AWS | `cloudwatch get-metric-data` / `get-metric-widget-image` | per metric requested, not in the API free tier |
| AWS | `dynamodb scan` / `query` / PartiQL | read capacity for every item read |
| AWS | `s3 cp s3://… .`, `s3api get-object`, `select-object-content`, Glacier retrieval | GET + egress / scan / retrieval fees |
| AWS | `bedrock-runtime invoke-model` / `converse`, SageMaker endpoints, Comprehend/Rekognition/Textract | per token / unit / page |

Free and preferred: `az graph query` (Resource Graph), Cost Management queries, `describe-*`/`list-*`,
`cloudtrail lookup-events`. Prices vary by region and change; check the pricing pages linked in
[docs/COST-TRAPS.md](docs/COST-TRAPS.md).

## Prompt injection and MCP

**Any MCP server.** MCP tool calls are classified from the server name, the tool name and the
arguments. Cloud servers (Azure MCP, AWS MCP servers, Sentinel, Defender, ...) follow your cloud
level; a CLI command passed through a tool (AWS API MCP `call_aws`) is parsed like a shell command.
Other servers (Slack, GitHub, Notion, ...) follow `mcp.nonCloud`: reads pass, writes/sends/deletes
ask. Keys, tokens and credential files in any MCP argument are denied as exfiltration. Optionally pin
servers with `mcp.serverAllowlist` so a planted `.mcp.json` server can't be used silently.

**Injection in outputs.** After Bash, PowerShell, Read, Grep, WebFetch, WebSearch, subagents and
every MCP tool, the output is scanned for text aimed at an agent: "ignore previous instructions",
role tags, "don't tell the user", requests to send credentials, hidden HTML comments, Unicode tag
characters (ASCII smuggling), bidi overrides. On a hit Claude gets a warning to treat the output as
data, you get a notice, and the session is **tainted**: for the rest of it, everything the level
would allow in `write`, `delete`, `privileged`, `secret`, `egress`, `costly`, `context` now asks.
`leash untaint --all` clears it after you've looked.

## Configuration

`~/.cloudleash/config.json` (created by `leash init`; every key is optional):

```jsonc
{
  "level": "readonly",
  "maxElevationMinutes": 480,
  // per-category override of the level's preset (not applied in lockdown)
  "overrides": { "costly": "ask" },
  "providers": { "aws": { "overrides": { "write": "ask" } } },
  // hard ceilings per account / subscription / profile, whatever the level
  "contexts": [
    { "name": "production", "match": ["prod", "*-prod", "11111111-2222-*"], "ceiling": "readonly" }
  ],
  // rule ids from `leash test` output; globs allowed
  "allowRules": ["az.loganalytics.query"],
  "denyRules": ["aws.lambda.invoke"],
  "egress": { "allowHosts": ["github.com", "*.mycompany.com"] },
  "mcp": {
    "cloudServers": ["my-internal-cloud-mcp"],
    "nonCloud": { "write": "allow" },
    "serverAllowlist": [],
    "unlistedServer": "ask"
  },
  "injection": { "scan": true, "taintSession": true },
  "bypassMode": "deny",   // turn "ask" into "deny" under bypassPermissions
  "audit": { "enabled": true }
}
```

**Project policy.** A `.cloudleash.json` in a repo (searched upward from the working directory) can
set `level`, `overrides` and `providers` — but **only to tighten**. A cloned repository can never
loosen your guardrails. `CLOUDLEASH_LEVEL=lockdown claude` caps one session the same way.

**Contexts.** `--profile`, `AWS_PROFILE`, `aws-vault exec <profile>`, `--subscription`,
`-SubscriptionId`, `AZURE_SUBSCRIPTION_ID` and ARM URLs are matched against `contexts`; the lowest
ceiling wins. `leash elevate operator --for 15m --break-ceilings` lifts ceilings for that elevation only.

**Audit.** Every ask/deny and every elevation is appended to `~/.cloudleash/audit.jsonl`
(secrets masked, rotated at 5 MB). `leash log` reads it.

## Limits (read this)

CloudLeash is a seatbelt, not the brakes:

- It sees what Claude Code shows a hook: tool calls. Anything that runs **outside** Claude Code
  (your terminal, CI, a cron job, a compromised dependency) is not covered.
- Classification is heuristic. Novel commands fall into `unknown` (asks), but a determined, tool-
  aware attacker with code execution as your user can edit files directly. CloudLeash detects the
  common tricks (`eval`, base64, encoded PowerShell, `$(...)` as the program, scheduled tasks,
  scripts written and run in one go) and asks or blocks, but it cannot be perfect.
- It runs as your OS user. For a hard boundary on a shared or corporate machine, deploy it through
  **managed settings** (`allowManagedHooksOnly`, force-enabled plugin, `disableBypassPermissionsMode`)
  — see [examples/managed-settings.json](examples/managed-settings.json).
- If Node.js is missing or the hook crashes, `onFailure: "block"` makes Claude Code block the call
  instead of letting it through. Run `leash doctor` after installing.

## Defense in depth: least-privilege templates

The identity Claude uses should not be able to do what you don't want, hook or no hook. The
[`policies/`](policies) folder has:

- `azure-ai-agent-reader.json` — custom role: control-plane reads only, no `listKeys`, no data
  actions, no Log Analytics table queries.
- `aws-ai-agent-deny-costly-and-secret-reads.json` — attach next to `ReadOnlyAccess`: denies
  billed reads and secret reads.
- `aws-scp-protect-security-services.json` — SCP: principals tagged `ai-agent=true` can never stop
  CloudTrail, GuardDuty, Config, Security Hub or delete backups.

## Development

```bash
npm test            # 237 decision cases + unit tests, no dependencies
leash test --level operator -- 'Get-AzVM | Remove-AzVM -Force'
claude --plugin-dir . # try it live
claude plugin validate .
```

Rules live in `lib/rules/` (one file per surface). Add a case to `test/cases.test.mjs` with the
expected decision, then make it pass. Issues and PRs with real-world commands that slip through are
very welcome.

## License

MIT
