---
description: Show the CloudLeash guardrail level, or dry-run a command through it (e.g. /cloudleash:leash test az group delete -n rg)
argument-hint: "[status | matrix | log | test <command>]"
allowed-tools: Bash(node:*)
---

Run the CloudLeash CLI read-only and report the result to the user in a few lines.

- If no argument was given, run: `node "${CLAUDE_PLUGIN_ROOT}/bin/leash.mjs" status`
- If the argument is `matrix` or `log`, run: `node "${CLAUDE_PLUGIN_ROOT}/bin/leash.mjs" $ARGUMENTS`
- If the argument starts with `test`, run: `node "${CLAUDE_PLUGIN_ROOT}/bin/leash.mjs" test -- <the rest of the arguments>`

Never run `elevate`, `level`, `untaint` or `init --force` through this command: those are for the
user, in their own terminal. If the user asks to change the level, give them the exact command
to run themselves, e.g. `leash elevate contributor --for 30m`.

Arguments: $ARGUMENTS
