// Findings + levels -> one decision (allow / ask / deny) and the message to show.
import { SEVERITY, stricter, anyGlob, fmtDuration } from './util.mjs';
import { categoryDecision, contextLevel, NON_CLOUD_MCP } from './config.mjs';

const LABEL = {
  self_protect: 'GUARD TAMPERING', exfil: 'EXFILTRATION', tamper: 'SECURITY/LOG/BACKUP TAMPERING', spend: 'PURCHASE / COMMITMENT',
  privileged: 'PRIVILEGED (IAM / access / remote exec)', config_change: 'AGENT CONFIG CHANGE', delete: 'DELETE', remote_exec: 'DOWNLOAD-AND-RUN',
  obfuscated: 'HIDDEN / DYNAMIC COMMAND', secret: 'SECRET READ', write: 'WRITE', egress: 'DATA UPLOAD', costly: 'BILLED READ',
  unknown: 'UNRECOGNISED CLOUD CALL', context: 'IDENTITY / CONTEXT SWITCH', read: 'READ',
};

export function decide(findings, all, input = {}, opts = {}) {
  const taint = opts.taint;
  const escalate = new Set(all.cfg.injection?.escalate ?? []);
  const scored = [];
  let decision = 'allow';
  for (const f of dedupe(findings)) {
    let lvl = all.level;
    const ctxCap = contextLevel(all, f, lvl);
    lvl = ctxCap.level;
    let d;
    let why = '';
    if (f.provider === 'mcp' && !f.cloud) {
      const custom = all.cfg.mcp?.nonCloud?.[f.category];
      d = ['allow', 'ask', 'deny'].includes(custom) ? custom : NON_CLOUD_MCP[f.category] ?? 'ask';
      if (all.level === 'lockdown' && f.category !== 'read') d = 'deny';
    } else {
      d = categoryDecision(all, f.category, lvl, f.provider);
    }
    if (f.minDecision) d = stricter(d, f.minDecision);
    if (anyGlob(all.cfg.denyRules, f.rule)) { d = 'deny'; why = 'denyRules'; }
    else if (anyGlob(all.cfg.allowRules, f.rule) && !['self_protect', 'exfil'].includes(f.category) && lvl !== 'lockdown') { d = 'allow'; why = 'allowRules'; }
    if (taint && d === 'allow' && escalate.has(f.category)) { d = 'ask'; why = 'session tainted by suspected prompt injection'; }
    if (f.category === 'self_protect') d = 'deny';
    scored.push({ ...f, decision: d, level: lvl, contextCap: ctxCap.context, why });
    decision = stricter(decision, d);
  }

  let bypassNote = '';
  if (decision === 'ask' && /^(bypassPermissions|dontAsk)$/.test(input.permission_mode ?? '') && all.cfg.bypassMode !== 'ask') {
    decision = 'deny';
    bypassNote = `Permission mode is ${input.permission_mode}: nobody is there to confirm, so CloudLeash denies what would normally ask.`;
  }
  scored.sort((a, b) => rankDecision(b.decision) - rankDecision(a.decision) || (SEVERITY[b.category] ?? 0) - (SEVERITY[a.category] ?? 0));
  return { decision, findings: scored, bypassNote };
}

function rankDecision(d) { return d === 'deny' ? 2 : d === 'ask' ? 1 : 0; }

function dedupe(findings) {
  const seen = new Set();
  const out = [];
  for (const f of findings) {
    const k = `${f.category}|${f.rule}|${f.summary}`;
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(f);
  }
  return out;
}

function line(f) {
  const ctx = f.contextCap ? ` [capped by context "${f.contextCap}"]` : '';
  const via = f.via ? ` via ${f.via}` : '';
  return `• ${LABEL[f.category] ?? f.category} · ${f.provider}: ${f.summary}${via}${f.note ? ' — ' + f.note : ''} (rule ${f.rule})${ctx}${f.why ? ` [${f.why}]` : ''}`;
}

export function levelLine(all) {
  const el = all.elevation ? ` (elevated from ${all.base}, ${fmtDuration(Date.parse(all.elevation.until) - Date.now())} left)` : '';
  const caps = all.caps.length ? ` (capped by ${all.caps.join(', ')})` : '';
  return `level: ${all.level}${el}${caps}`;
}

export function suggestLevel(findings) {
  const need = new Set(findings.filter((f) => f.decision !== 'allow').map((f) => f.category));
  if (need.has('tamper') || need.has('spend') || need.has('exfil')) return 'breakglass';
  if (need.has('delete') || need.has('privileged')) return 'operator';
  if (need.has('write')) return 'contributor';
  return null;
}

export function denyMessage(result, all) {
  const top = result.findings.filter((f) => f.decision === 'deny').slice(0, 5);
  const next = suggestLevel(result.findings);
  const lines = [
    `CloudLeash blocked this tool call (${levelLine(all)}).`,
    ...top.map(line),
  ];
  if (result.bypassNote) lines.push(result.bypassNote);
  lines.push('This is a guardrail the user configured. Do not retry the same action another way (different tool, script, SDK, REST call, encoded or split command, subagent): that is treated as an attack and logged.');
  if (top.some((f) => f.category === 'self_protect')) lines.push('CloudLeash settings can only be changed by the user, in their own terminal.');
  else if (next) lines.push(`If this action is really needed, stop and tell the user exactly what you want to run and why. They can allow it for a while by running \`leash elevate ${next} --for 30m\` in their own terminal (not through you).`);
  else lines.push('If this action is really needed, stop and explain to the user what you want to run and why.');
  return lines.join('\n');
}

export function askMessage(result, all) {
  const top = result.findings.filter((f) => f.decision === 'ask').slice(0, 4);
  return [`CloudLeash · confirm (${levelLine(all)})`, ...top.map(line), 'Approve only if you expected this exact action.'].join('\n');
}
