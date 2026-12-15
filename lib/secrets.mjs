// Detect secret material in text that is about to leave the machine.

const PATTERNS = [
  ['AWS access key id', /\b(AKIA|ASIA|AGPA|AIDA|AROA|ANPA)[0-9A-Z]{16}\b/],
  ['AWS secret key', /aws_secret_access_key\s*[=:]\s*["']?[A-Za-z0-9/+=]{30,}/i],
  ['private key', /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY( BLOCK)?-----/],
  ['Azure storage account key', /AccountKey=[A-Za-z0-9+/=]{40,}/i],
  ['Azure SAS token', /[?&]sig=[A-Za-z0-9%+/=]{30,}/i],
  ['connection string', /(?:Endpoint=sb:\/\/|SharedAccessKey=)[^\s"']{10,}/i],
  ['JWT / bearer token', /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/],
  ['GitHub token', /\b(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b/],
  ['Slack token', /\bxox[abprs]-[A-Za-z0-9-]{10,}/],
  ['Anthropic API key', /\bsk-ant-[A-Za-z0-9_-]{20,}/],
  ['OpenAI API key', /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}/],
  ['Google API key', /\bAIza[0-9A-Za-z_-]{35}\b/],
  ['client secret', /(?:client[_-]?secret|clientSecret)["']?\s*[=:]\s*["']?[A-Za-z0-9~._-]{16,}/i],
];

export function findSecret(text) {
  if (!text) return null;
  const s = String(text);
  for (const [label, re] of PATTERNS) if (re.test(s)) return label;
  return null;
}
