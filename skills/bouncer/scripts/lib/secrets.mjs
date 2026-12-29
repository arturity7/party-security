// Credential patterns, shared by the door scan (to find them) and the report
// (to make sure a real key never ends up printed in a report). A lead is "high"
// unless the pattern says otherwise.

export const SECRET_PATTERNS = [
  { id: 'aws-access-key', label: 'AWS access key ID', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: 'github-token', label: 'GitHub token', re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})/g },
  { id: 'anthropic-key', label: 'Anthropic API key', re: /\bsk-ant-[A-Za-z0-9_-]{20,}/g },
  { id: 'openai-key', label: 'OpenAI API key', re: /\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}/g },
  { id: 'stripe-live-key', label: 'Stripe live key', re: /\b[sr]k_live_[A-Za-z0-9]{16,}/g },
  { id: 'stripe-test-key', label: 'Stripe test key', severity: 'low', re: /\b[sr]k_test_[A-Za-z0-9]{16,}/g },
  { id: 'google-api-key', label: 'Google API key', re: /\bAIza[0-9A-Za-z_-]{35}/g },
  { id: 'slack-token', label: 'Slack token', re: /\bxox[abeoprs]-[A-Za-z0-9-]{10,}/g },
  { id: 'sendgrid-key', label: 'SendGrid API key', re: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/g },
  { id: 'huggingface-token', label: 'Hugging Face token', re: /\bhf_[A-Za-z0-9]{30,}/g },
  { id: 'azure-account-key', label: 'Azure storage key', re: /\bAccountKey=[A-Za-z0-9+/]{40,}={0,2}/g },
  { id: 'npm-token', label: 'npm token', re: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { id: 'supabase-secret', label: 'Supabase secret key', re: /\bsb_secret_[A-Za-z0-9_-]{20,}/g },
  { id: 'private-key', label: 'Private key', re: /-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----/g },
  { id: 'jwt', label: 'JSON Web Token', re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g },
  { id: 'bearer-token', label: 'Bearer token', severity: 'medium', re: /\bBearer\s+(?=[A-Za-z._~+/-]{0,200}\d)[A-Za-z0-9._~+/-]{16,}=*/g },
  {
    id: 'url-credentials',
    label: 'Password inside a connection string',
    // The ${...} and <...> exclusions skip placeholders such as ${DB_PASS}.
    re: /\b[a-z][a-z0-9+]{2,20}:\/\/[^\s:/@"'`]{0,64}:(?![$<{%])[^\s@/"'`]{3,128}@/gi,
  },
];

// key = "literal" assignments. Kept separate because it needs a placeholder check.
export const ASSIGNMENT_RE =
  /\b([A-Za-z0-9_.-]{0,40}(?:password|passwd|secret|api_?key|auth_?token|access_?token|private_?key))["']?\s*(?::|=(?!=)|=>)\s*["'`]([^"'`\s]{6,200})["'`]/gi;

const PLACEHOLDER_RE =
  /^(?:(?:your|my|the|some|insert|replace|change|example|sample|dummy|fake|test|todo|changeme|placeholder)(?![a-z0-9])|your(?:password|secret|key|token)|x{3}|\*+|\.{3}|<|\$\{|\{\{|%|process\.|import\.|os\.)|example\.com|placeholder|_here$/i;

export const isPlaceholder = (value) => PLACEHOLDER_RE.test(value) || /^(.)\1+$/.test(value);

/** Keep enough to recognise the value, never enough to use it. */
export function mask(value) {
  const text = String(value);
  const keep = text.length >= 16 ? 4 : text.length >= 8 ? 2 : 0;
  return `${text.slice(0, keep)}…[masked, ${text.length} chars]`;
}

/** Supabase ships two JWTs: "anon" is public by design, "service_role" bypasses RLS. */
export function jwtRole(token) {
  try {
    return JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8')).role ?? null;
  } catch {
    return null;
  }
}

// The rules below only hide text, they never create a lead. So they may be greedy:
// hiding a harmless word is better than printing a password.
const NAME = String.raw`(?:password|passwd|passphrase|secret|token|api_?key|private_?key|access_?key|account_?key|credentials?)`;
const QUOTED_RE = new RegExp(String.raw`\b([\w.-]{0,40}${NAME}\w{0,40}["']?\s{0,5}(?:[:=]|=>|\|\||\?\?)\s{0,5})(["'${'`'}])([^\s,"'${'`'}][^"'${'`'}\n]{0,499})\2`, 'gi');
const UNQUOTED_RE = new RegExp(String.raw`(^|[^\w.-])([\w.-]{0,40}${NAME}\w{0,40})(["']?[ \t]{0,5}(?::(?![:/])|=(?![=>]))[ \t]{0,5})([^\s"'${'`'}]{1,500})`, 'gim');

/** Points to a secret kept elsewhere: ${DB_PASS}, $DB_PASS, %DB_PASS%, {{ pass }}, <your password>, process.env.X */
const isReference = (value) => /^(?:\$\{|\$\(|\{\{|<|\$[A-Z_][A-Z0-9_]*\b|%\w+%|process\.env\b|import\.meta\b|os\.(?:environ|getenv)\b)/.test(value);
/** SQL parameters ($2), package versions (^9.0.2) and punctuation (...) hold no secret. */
const isHarmless = (value) => isReference(value) || /^(?:\$\d+\W*|[\^~]?\d+\.\d+\.\d+|[^A-Za-z0-9]+)$/.test(value);
const isMasked = (value) => value.includes('…[masked');
const TYPES = /^(?:string|str|text|varchar|number|int|boolean|bool|any|unknown|null|none|nil|undefined|true|false)\b/i;

function maskUnquoted(match, before, key, separator, rest, offset, text) {
  // DB_PASSWORD=... is an environment file; ";Password=...;" is a connection string.
  const environment = /^[A-Z0-9_]+$/.test(key) && separator === '=';
  const connection = before === ';' && separator === '=';
  const value = environment ? rest : rest.split(/[;,&]/)[0];
  if (!value || isHarmless(value) || isMasked(rest)) return match;
  if (!environment && !connection) {
    if (TYPES.test(value)) return match;
    const end = offset + match.length;
    const window = Math.max(0, offset - 200); // only look nearby, or a huge line takes forever
    const lead = `${window ? '' : '\n'}${text.slice(window, offset)}${before}`;
    const ownLine = /\n[ \t-]*["']?$/.test(lead) && /^[ \t]*(?:#|\r?\n|$)/.test(text.slice(end, end + 200));
    // Anywhere else a plain word or a call is code or a sentence: "password: the user's", "token = read(x)".
    const code = /^[A-Za-z_$][\w$]*(?:\?\.|[.([])/.test(value) || /^[^\d]*[({[]/.test(value);
    const word = /^\W*[A-Za-z_-]*\W*$/.test(value) && !/[!@#$%^*+~]/.test(value);
    if (code || (word && !(ownLine && value === rest))) return match;
  }
  return `${before}${key}${separator}${mask(value)}${rest.slice(value.length)}`;
}

/** Mask every credential found in free text. */
export function redact(text) {
  let out = String(text);
  for (const { id, re } of SECRET_PATTERNS) {
    if (id === 'private-key') {
      out = out.replace(/(-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----)[\s\S]*?(?:-----END (?:[A-Z]+ )*PRIVATE KEY-----|$)/g, '$1 [masked]');
    } else {
      out = out.replace(re, (match) => mask(match));
    }
  }
  return out
    .replace(QUOTED_RE, (match, start, quote, value) => (isHarmless(value) || isMasked(value) ? match : `${start}${quote}${mask(value)}${quote}`))
    .replace(UNQUOTED_RE, maskUnquoted);
}
