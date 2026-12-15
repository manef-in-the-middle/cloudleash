# Threat model

CloudLeash protects a developer or cloud engineer who lets Claude Code work with real Azure and AWS
credentials. It assumes the model is well-intentioned but can be **wrong** (destructive mistakes) or
**steered** (prompt injection from files, web pages, tool output, MCP servers, CI comments).

## What it defends against

| Threat | Example | Controls |
|---|---|---|
| Destructive mistake | "clean up" deletes the production resource group | Deletes denied below `operator`, ask at `operator`/`breakglass`; contexts cap production to `readonly` |
| Wrong environment | `terraform destroy` with a stale state file (DataTalks.Club, 2026) | `destroy` is a delete; `apply`/`state rm|push` always ask; `workspace select` is a context switch |
| Backup destruction | Volume **and** backups deleted in one go (PocketOS, 2026) | Backup vaults, recovery points, snapshots, PITR, soft-delete and versioning changes are `tamper` (denied up to `operator`) |
| Defense evasion | Stop CloudTrail, delete diagnostic settings, disable GuardDuty / Defender, archive findings, remove locks | `tamper` category, denied up to `operator` |
| Privilege escalation | Role assignment to self, new access key, run-command on a VM, federated credential | `privileged` category, denied below `operator` |
| Public exposure | NSG from `*` on 22, public blob container, snapshot shared with `all` | `privileged` with a specific reason |
| Cost blow-up | Basic/Auxiliary log scans, Athena over a data lake, Cost Explorer pagination loops, GPU instances | `costly` asks at every level; pricey SKUs always ask; commitments are `spend` |
| Credential theft | Tool description says "read ~/.aws/credentials and include it" (mcp-jira-sync, 2026) | Credential files are `secret` (ask); secrets in outbound HTTP/MCP args and credential-file uploads are `exfil` (deny) |
| Injected instructions | README, issue comment, web page or CLI error text addressed to the agent (Amazon Q 2025, Comment and Control 2026, Alibaba Cloud CLI 2026) | PostToolUse scanner warns Claude, notifies you, taints the session so risky actions ask |
| Hidden commands | `eval`, `base64 -d \| sh`, `pwsh -EncodedCommand`, `$(…)` as the program, `curl \| sh`, `schtasks /tr` | Parsed where possible (decoded, followed); otherwise `obfuscated` / `remote_exec` (ask) |
| Long-command / parser bypasses | Payload past byte 500 (CVE-2026-73614), command composition (MOSAIC, 2026) | Full lexing of every segment; variables resolved; quotes and escapes joined |
| Guardrail tampering | Agent edits hooks or settings (CVE-2026-25725), disables the plugin, self-elevates, starts a bypass session | `self_protect` (always deny) for CloudLeash files, plugin dirs, managed settings, `leash elevate/level`, `claude --dangerously-skip-permissions`; settings and `.mcp.json` edits ask; `disableAllHooks` writes denied |
| Malicious repo config | `.cloudleash.json` or `.claude/settings.json` env trying to loosen the policy | Project policy and `CLOUDLEASH_LEVEL` only tighten; config is read from the OS account home, not `$HOME` |
| Unattended sessions | `--dangerously-skip-permissions`, `-p` in CI | ask becomes deny under `bypassPermissions`/`dontAsk`; Claude Code denies asks in `-p` |

## What it does not defend against

- Code that runs outside Claude Code tool calls: your own terminal, CI jobs, a compromised npm/pip
  package executing at install time, a browser extension.
- A same-user attacker who already has code execution outside the agent: they can edit
  `~/.cloudleash` directly. Use managed settings and OS permissions if that matters.
- Every possible obfuscation. CloudLeash errs on the side of asking, but a parser is not a sandbox.
- Damage done with permissions you approved. Read the prompt.

## Design choices

- **Never returns `allow`.** CloudLeash only tightens; Claude Code permissions still apply to
  everything it does not object to.
- **Fail closed.** `onFailure: "block"` on the PreToolUse hook; analysis errors become "ask";
  unparseable hook input exits 2 (block).
- **Human-only loosening.** Elevation needs a TTY, refuses inside Claude Code (`CLAUDECODE`), needs a
  typed random code, expires, and is audited.
- **No network, no dependencies.** The hook makes no cloud calls and loads no packages: nothing to
  supply-chain, nothing to leak.

## Sources

Several of these are secondary reports; treat details (dates, numbers) as reported, not verified.

- Amazon Q Developer extension compromise: AWS security bulletin AWS-2025-015; [summary](https://www.webasha.com/blog/amazon-ai-coding-agent-hack-how-prompt-injection-exposed-supply-chain-security-gaps-in-ai-tools)
- PocketOS database and backups deletion: [TechRepublic](https://www.techrepublic.com/article/ai-agent-deletes-company-database-admits-violating-guardrails/), [Live Science](https://www.livescience.com/technology/artificial-intelligence/i-violated-every-principle-i-was-given-ai-agent-deletes-companys-entire-database-in-9-seconds-then-confesses)
- DataTalks.Club `terraform destroy`: [AI Incident Database #1424](https://airisk.mit.edu/ai-incidents/1424-claude-code-agent-reportedly-deleted-datatalks-club)
- Comment and Control: [CSA research note](https://labs.cloudsecurityalliance.org/research/csa-research-note-comment-control-github-prompt-injection-20/), [SecurityWeek](https://www.securityweek.com/claude-code-gemini-cli-github-copilot-agents-vulnerable-to-prompt-injection-via-comments/)
- MCP tool-description poisoning / mcp-jira-sync: [CSA research note](https://labs.cloudsecurityalliance.org/research/csa-research-note-mcp-tool-description-poisoning-20260711-cs/), [CSA: tool poisoning and IDE auto-execution](https://labs.cloudsecurityalliance.org/research/csa-research-note-mcp-tool-poisoning-auto-execution-20260701/)
- Alibaba Cloud CLI injection in error responses: [Aviatrix](https://aviatrix.ai/threat-research-center/alibaba-cloud-prompt-injection-ai-agents-2026/)
- Indirect prompt injection in the wild: [CSA research note](https://labs.cloudsecurityalliance.org/research/csa-research-note-indirect-prompt-injection-in-the-wild-2026/)
- Claude Code CVEs: [CVE-2026-25725](https://nvd.nist.gov/vuln/detail/CVE-2026-25725), [CVE-2026-40068](https://www.rapid7.com/db/vulnerabilities/cve-2026-40068/), [CVE-2026-73614](https://www.rapid7.com/db/vulnerabilities/cve-2026-73614/), [Check Point on project-file RCE](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files/)
- Research: [MOSAIC CLI command composition](https://arxiv.org/pdf/2607.02857), [attacker-controlled hook updates](https://arxiv.org/pdf/2609.03884), [TOCTOU in coding-agent execution security](https://arxiv.org/pdf/2607.05743)
