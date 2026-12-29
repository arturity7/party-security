// Credential patterns, shared by the door scan (to find them) and the report
// (to make sure a real key never ends up printed in a report).

export const SECRET_PATTERNS = [
  { id: 'aws-access-key', label: 'AWS access key ID', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: 'github-token', label: 'GitHub token', re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})/g },
  { id: 'anthropic-key', label: 'Anthropic API key', re: /\bsk-ant-[A-Za-z0-9_-]{20,}/g },
  { id: 'openai-key', label: 'OpenAI API key', re: /\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}/g },
  { id: 'stripe-live-key', label: 'Stripe live key', re: /\b[sr]k_live_[A-Za-z0-9]{16,}/g },
  { id: 'google-api-key', label: 'Google API key', re: /\bAIza[0-9A-Za-z_-]{35}/g },
  { id: 'slack-token', label: 'Slack token', re: /\bxox[abeoprs]-[A-Za-z0-9-]{10,}/g },
  { id: 'sendgrid-key', label: 'SendGrid API key', re: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/g },
  { id: 'npm-token', label: 'npm token', re: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { id: 'supabase-secret', label: 'Supabase secret key', re: /\bsb_secret_[A-Za-z0-9_-]{20,}/g },
  { id: 'private-key', label: 'Private key', re: /-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----/g },
  { id: 'jwt', label: 'JSON Web Token', re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g },
  {
    id: 'url-credentials',
    label: 'Password inside a connection string',
    // The ${...} and <...> exclusions skip placeholders such as ${DB_PASS}.
    re: /\b[a-z][a-z0-9+]{2,20}:\/\/[^\s:/@"'`]{1,64}:(?![$<{%])[^\s@/"'`]{3,128}@/gi,
  },
];

// key = "literal" assignments. Kept separate because it needs a placeholder check.
export const ASSIGNMENT_RE =
  /\b([A-Za-z0-9_.-]{0,40}(?:password|passwd|secret|api_?key|auth_?token|access_?token|private_?key))["']?\s*(?::|=(?!=)|=>)\s*["'`]([^"'`\s]{6,200})["'`]/gi;

const PLACEHOLDER_RE =
  /^(?:your|my|the|some|insert|replace|change|example|sample|dummy|fake|test|todo|xxx|placeholder|\*+|\.{3}|<|\$\{|\{\{|%|process\.|import\.|os\.)|example\.com|placeholder|changeme-|_here$/i;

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
  return out.replace(ASSIGNMENT_RE, (match, _key, value) =>
    isPlaceholder(value) || value.includes('[masked') ? match : match.replace(value, mask(value)),
  );
}
