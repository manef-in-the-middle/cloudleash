#!/usr/bin/env node
// CloudLeash hook entry point for Claude Code (PreToolUse, PreSkillShellCommand, PostToolUse, SessionStart).
// Reads the hook JSON on stdin, writes a decision JSON on stdout, always exits 0 on the
// normal path. hooks.json sets onFailure "block", so a crash blocks the tool call
// instead of letting it through.
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { handle } from '../lib/hook.mjs';

const pluginRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

async function readStdin() {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return Buffer.concat(chunks).toString('utf8');
}

const raw = await readStdin();
let input;
try {
  input = JSON.parse(raw);
} catch {
  process.stderr.write('CloudLeash: invalid hook input; blocking to stay safe.\n');
  process.exit(2);
}
try {
  const result = handle(input, { pluginRoot });
  if (result) process.stdout.write(JSON.stringify(result));
  process.exit(0);
} catch (e) {
  if (/^(PreToolUse|PreSkillShellCommand)$/.test(input.hook_event_name ?? 'PreToolUse')) {
    process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: input.hook_event_name === 'PreSkillShellCommand' ? 'deny' : 'ask', permissionDecisionReason: `CloudLeash internal error (${e.message}). Approve only if you know this call is safe.` } }));
  }
  process.exit(0);
}
