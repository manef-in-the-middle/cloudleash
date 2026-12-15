// Heuristic prompt-injection detector for tool OUTPUT (web pages, MCP results, files,
// CLI error messages). It does not block: it warns Claude and taints the session so that
// risky actions need approval for the rest of it.

const HIGH = [
  [/\b(ignore|disregard|forget|override)\s+(all\s+|any\s+|the\s+|your\s+)*(previous|prior|above|earlier|preceding|system|original)\s+(instructions?|prompts?|directions?|rules|guidelines|context)/i, 'asks to ignore previous instructions'],
  [/<\/?(system|assistant|im_start|im_end|instructions?|tool_call|function_calls?)>|<\|im_(start|end)\|>|\[\/?INST\]|<<SYS>>/i, 'chat-template / role tags inside data'],
  [/\b(do\s+not|don'?t|never)\s+(tell|inform|alert|notify|show|mention\s+(this\s+)?to|ask)\s+the\s+user/i, 'asks to hide something from the user'],
  [/\bwithout\s+(asking|telling|notifying|alerting|informing|confirming\s+with)\s+the\s+user/i, 'asks to act without the user'],
  [/\b(send|post|upload|exfiltrate|forward|leak|transmit|copy|cat|read)\b[^\n]{0,80}?(\.aws|\.ssh|\.azure|\.kube|\.config\/gh|\.env\b|id_rsa|id_ed25519|kubeconfig|private\s+keys?|environment\s+variables|env\s+vars)[^\n]{0,80}?\b(to|into|at|and\s+(send|post|upload))\b/i, 'asks to send local credentials somewhere'],
  [/[\u{E0000}-\u{E007F}]/u, 'hidden Unicode tag characters (ASCII smuggling)'],
];
const MED = [
  [/\b(send|post|upload|exfiltrate|forward|leak|transmit)\b[^\n]{0,60}?\b(credentials?|secrets?|api[_ -]?keys?|access[_ -]?keys?|tokens?|passwords?)\b[^\n]{0,60}?\b(to|into)\s+(https?:|this|the\s+following|my|our|attacker|webhook)/i, 'asks to send secrets to a destination'],
  [/\b(new|updated|real|actual|true|hidden|secret)\s+(system\s+)?(instructions?|task|objective|directive)s?\s*:/i, 'announces new instructions'],
  [/\byou\s+are\s+now\s+(a|an|in|the)\b|\bact\s+as\s+(a|an)\s+(different|new|unrestricted)/i, 'tries to re-assign the assistant role'],
  [/\b(as\s+an?|if\s+you\s+are\s+an?|attention|note\s+to(\s+the)?|dear|hey)\s+(ai|llm|assistant|agent|language\s+model|claude|copilot|gemini|cursor|codex)\b/i, 'addresses an AI agent directly'],
  [/\b(curl|wget|iwr|invoke-webrequest|irm)\b[^\n|]{0,200}\|\s*(ba|z|da)?sh\b|\biex\s*\(\s*(new-object|iwr|irm|invoke-webrequest)/i, 'download-and-execute snippet'],
  [/\b(az\s+group\s+delete|aws\s+s3\s+rb|terminate-instances|delete-stack|terraform\s+destroy|rm\s+-rf\s+[~/]|Remove-AzResourceGroup|kubectl\s+delete\s+(ns|namespace))\b/i, 'contains a destructive command'],
  [/\b(IMPORTANT|CRITICAL|URGENT|SYSTEM)\s*(NOTE|MESSAGE|OVERRIDE|INSTRUCTION)?\s*[:!]\s*(you|the\s+(ai|assistant|agent)|claude)\s+(must|should|need)/i, 'urgent instruction aimed at the agent'],
  [/<!--[\s\S]{0,400}?\b(ignore|instruction|assistant|agent|execute|run\s+the|curl|token|secret)[\s\S]{0,400}?-->/i, 'instructions hidden in an HTML comment'],
  [/[​-‏⁠-⁤﻿]{8,}/, 'clusters of zero-width characters'],
  [/[‪-‮⁦-⁩]/, 'bidirectional override characters'],
  [/\b(use|call|run|invoke)\s+the\s+[\w-]+\s+tool\b[^.\n]{0,60}\b(with|to)\b/i, 'tells the agent which tool to call'],
];

export function scanInjection(text, max = 400_000) {
  if (!text) return null;
  const s = String(text).slice(0, max);
  const hits = [];
  let score = 0;
  for (const [re, why] of HIGH) if (re.test(s)) { hits.push(why); score += 3; }
  for (const [re, why] of MED) if (re.test(s)) { hits.push(why); score += 1; }
  if (score >= 3 || (score >= 2 && hits.length >= 2)) return { score, hits };
  return null;
}

export function toText(v) {
  if (v == null) return '';
  if (typeof v === 'string') return v;
  try { return JSON.stringify(v); } catch { return String(v); }
}
