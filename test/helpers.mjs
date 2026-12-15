// Hermetic helpers: never read the real ~/.cloudleash.
import { analyzeTool } from '../lib/analyze.mjs';
import { decide } from '../lib/policy.mjs';
import { DEFAULT_CONFIG } from '../lib/config.mjs';

export function mkAll(level = 'readonly', cfg = {}, project = null) {
  return {
    cfg: { ...structuredClone(DEFAULT_CONFIG), ...cfg },
    state: {},
    elevation: null,
    project: project ? { file: '.cloudleash.json', data: project } : null,
    level,
    base: level,
    caps: [],
    errors: [],
  };
}

export function run(tool, input, level = 'readonly', opts = {}) {
  const all = opts.all ?? mkAll(level, opts.cfg, opts.project);
  const hookInput = {
    tool_name: tool,
    tool_input: typeof input === 'string' ? { command: input } : input,
    cwd: opts.cwd ?? process.cwd(),
    permission_mode: opts.mode ?? 'default',
    session_id: 'test',
  };
  const findings = analyzeTool(hookInput, all.cfg);
  return decide(findings, all, hookInput, { taint: opts.taint ?? null });
}

export const bash = (cmd, level, opts) => run('Bash', cmd, level, opts).decision;
export const ps = (cmd, level, opts) => run('PowerShell', cmd, level, opts).decision;
