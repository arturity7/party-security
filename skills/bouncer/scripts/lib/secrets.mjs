// Credential patterns, shared by the door scan (to find them) and the report
// (to make sure a real key never ends up printed in a report). A lead is "high"
// unless the pattern says otherwise. They run on whole lines, and a hostile line
// can have 1.5 million characters: a pattern must not start again inside its own match.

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
  { id: 'private-key', label: 'Private key', re: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/g },
  { id: 'jwt', label: 'JSON Web Token', re: /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g },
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

// More ways to write a secret. The name has to end in one of these words, so
// tokenUrl or passwordField do not count.
const SECRET_NAME_END = /(?:password|passwd|passphrase|pwd|secret|token|credentials?|(?:api|access|private|signing|encryption|master|client|jwt|session|cookie|storage|account)[_.-]?key)$/i;
const CONFIG_FILE = /\.(?:ya?ml|properties|ini|conf|cfg|toml|tfvars)$|(?:^|\/)\.env[\w.-]*$/i;
const CONFIG_LINE_RE = /^\s{0,200}(?:-\s{1,20})?(?:export\s{1,5})?["']?([\w.-]{1,100})["']?\s{0,20}[:=]\s{0,20}["']?([^\s"'#]{6,300})["']?\s{0,50}(?:[#;].{0,1000})?$/;
const QUOTED_VALUE_RE = /(?<![\w.-])([\w.-]{1,60})["']?\s{0,5}(?::|=(?![=>]))\s{0,5}(["'`])([^"'`\s]{8,200})\2/g;
const NPM_LOGIN_RE = /(?:^|:)(_authToken|_auth|_password)\s{0,5}=\s{0,5}["']?([^\s"']{6,2000})/;

/** Secrets that are written as "name = value" on this line: { name, value, login }. */
export function assignedSecrets(line, file) {
  const found = [...line.matchAll(ASSIGNMENT_RE)].map(([, name, value]) => ({ name, value }));
  if (line.length <= 2_000) {
    if (/(?:^|\/)\.npmrc$/.test(file)) {
      const [, name, value] = NPM_LOGIN_RE.exec(line) ?? [];
      if (name) found.push({ name, value, login: true });
    } else if (CONFIG_FILE.test(file)) {
      const [, name, value] = CONFIG_LINE_RE.exec(line) ?? [];
      // A value of letters only is a word: "password: string", or a translation.
      if (name && SECRET_NAME_END.test(name) && !/^\p{L}+$/u.test(value) && !/^[/.!&*|>@{[]|^https?:\/\/[^@]*$|\$\{|\{\{|\(/.test(value)) found.push({ name, value });
    }
    // In code a name is often next to another name ("token: 'auth_token'"), so ask for letters and digits.
    for (const [, name, , value] of line.matchAll(QUOTED_VALUE_RE)) {
      if (SECRET_NAME_END.test(name) && /\d/.test(value) && /[a-z]/i.test(value) && !/^[/.]|:\/\//.test(value)) found.push({ name, value });
    }
  }
  const seen = new Set();
  return found.filter(({ value }) => !isPlaceholder(value) && !isHarmless(value) && !seen.has(value) && seen.add(value));
}

const PLACEHOLDER_RE =
  /^(?:(?:your|my|the|some|insert|replace|change|example|sample|dummy|fake|test|todo|changeme|placeholder)(?![a-z0-9])|your(?:password|secret|key|token)|x{3}|\*+|\.{3}|<|\$\{|\{\{|%|process\.|import\.|os\.)|example\.com|placeholder|_here$/i;

export const isPlaceholder = (value) => PLACEHOLDER_RE.test(value) || /^(.)\1+$/.test(value);

const size = (n) => (n < 8 ? 'under 8' : n < 16 ? '8-15' : n < 32 ? '16-31' : '32 or more');

/**
 * Says that a value was here and roughly how long it is. "keep" is only for
 * formats that start with a public prefix, such as AKIA or ghp_. The first
 * letters of a password are part of the secret.
 */
export function mask(value, keep = 0) {
  const text = String(value);
  return `${text.slice(0, keep)}…[masked, ${size(text.length)} chars]`;
}
export const maskToken = (value) => mask(value, 4);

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

const SECRET_WORDS = new Set(['pass', 'pwd', 'pw', 'auth', 'passcode', 'passkey', 'credential', 'credentials', 'creds']);
const KEY_OWNERS = new Set(['api', 'auth', 'private', 'access', 'account', 'signing', 'signature', 'encryption', 'encrypt', 'master', 'client', 'service', 'shared', 'app', 'license', 'deploy', 'ssh', 'storage', 'hmac', 'jwt', 'session', 'cookie']);

/** Decides by the words in a name, so dbPass, api-key and ENCRYPTION_KEY count, and author or bypass do not. */
export function isSecretName(name) {
  if (/password|passwd|passphrase|secret|token|apikey|connectionstring/i.test(name)) return true;
  const words = name.replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  const router = /\bauth\.\w/i.test(name); // auth.post("/login") is a route
  const isSecret = (word, i) => {
    if (word === 'key') return KEY_OWNERS.has(words[i - 1]);
    return word === 'auth' ? !router : SECRET_WORDS.has(word);
  };
  return words.some(isSecret) || /^[A-Z0-9_]+_KEY$/.test(name);
}

/** Points to a secret kept elsewhere: ${DB_PASS}, $DB_PASS, %DB_PASS%, {{ pass }}, <your password>, process.env.X */
const isReference = (value) => /^(?:\$\{|\$\(|\{\{|<|\$[A-Z_][A-Z0-9_]*\b|%\w+%|process\.env\b|import\.meta\b|os\.(?:environ|getenv)\b)/.test(value);
/** SQL parameters ($2), package versions (^9.0.2), punctuation (...) and words from examples hold no secret. */
const isHarmless = (value) => isReference(value) || /^(?:true|false|none|null|undefined|string|user|pass|password|value)$/i.test(value) || /^(?:\$\d+\W*|[\^~]?\d+\.\d+\.\d+|[^A-Za-z0-9]+)$/.test(value);
const isMasked = (value) => value.includes('…[masked');
const hide = (value) => (isHarmless(value) || isMasked(value) ? value : mask(value));
const TYPES = /^(?:string|str|text|varchar|number|int|boolean|bool|any|unknown|null|none|nil|undefined|true|false)\b/i;

// A name, something that ties it to a value, and the value in quotes:
// name = "value", "name": "value", get("name", "value"), name || "value", name.equals("value"), setName("value")
// Backticks also mark code in a sentence ("pass `x` to the token `y`"), so they need a real operator.
const CLOSE = String.raw`["'${'`'}]?[\])]{0,3}\s{0,5}`;
const OPERATOR = String.raw`!?[:=]{1,3}|=>|\|\||\?\?|\?:`;
const TIE = String.raw`(?:${OPERATOR}|,(?:\s{0,5}(?:default|fallback|value)\s{0,3}=)?|\b(?:or|is|was)\b|\.(?:equals|compare|eq)\w{0,20}\(|\()?`;
const QUOTED_RE = new RegExp(String.raw`(?<![\w.-])([\w.-]{1,80})(${CLOSE}(?:${TIE}\s{0,5}(?=["'])|(?:${OPERATOR})\s{0,5}(?=${'`'})))(["'${'`'}])([^\s,"'${'`'}][^"'${'`'}\n]{0,499})\3`, 'g');
// name=value, name: value
const UNQUOTED_RE = /(?<![\w.-])([\w.-]{1,80})(["']?[ \t]{0,5}(?::(?![:/])|=(?![=>]))[ \t]{0,5})([^\s"'`]{1,500})/g;

/**
 * Like replace(), but when a name is not a secret the search goes on right after
 * the name. "Error: password=x" would otherwise be read as one harmless pair.
 */
function maskPairs(text, re, maskValue) {
  let out = '';
  let done = 0;
  re.lastIndex = 0;
  for (let m = re.exec(text); m; m = re.exec(text)) {
    const masked = isSecretName(m[1]) ? maskValue(m, text) : null;
    if (masked === null) {
      re.lastIndex = m.index + m[1].length + 1;
      continue;
    }
    out += text.slice(done, m.index) + masked;
    done = re.lastIndex;
  }
  return out + text.slice(done);
}

function maskQuoted([, name, separator, quote, value]) {
  return hide(value) === value ? null : `${name}${separator}${quote}${mask(value)}${quote}`;
}

const CODE_FILE = /\.(?:[cm]?[jt]sx?|json|ya?ml|toml|py|rb|go|java|kt|php|cs|rs|sql|sh|md|html?|css|vue|svelte)$/i;

function maskUnquoted(match, text) {
  const [all, name, separator, rest] = match;
  // DB_PASSWORD=... is an environment file; ";Password=...;" is a connection string.
  const environment = /^[A-Z0-9_]+$/.test(name) && separator === '=';
  const connection = text[match.index - 1] === ';' && separator === '=';
  const value = environment ? rest : rest.split(/[;,&]/)[0];
  if (!value || isHarmless(value) || isMasked(rest)) return null;
  if (separator === ':' && /\.\w{1,6}$/.test(name) && /^\d+\W*$/.test(value)) return null; // src/auth.js:12
  if (separator === ':' && CODE_FILE.test(name) && /^\d{1,5}-\d{1,5}\W*$/.test(value)) return null; // src/secrets.js:12-20
  if (!environment && !connection) {
    if (TYPES.test(value)) return null;
    const end = match.index + all.length;
    const window = Math.max(0, match.index - 200); // only look nearby, or a huge line takes forever
    const before = `${window ? '' : '\n'}${text.slice(window, match.index)}`;
    const ownLine = /\n[ \t-]*["']?$/.test(before) && /^[ \t]*(?:#|\r?\n|$)/.test(text.slice(end, end + 200));
    // Anywhere else a plain word or a call is code or a sentence: "password: the user's", "token = read(x)".
    const code = /^[A-Za-z_$][\w$]*(?:\?\.|[.([])/.test(value) || /^[^\d]*[({[]/.test(value);
    const word = /^\W*[A-Za-z_-]*\W*$/.test(value) && !/[!@#$%^*+~]/.test(value);
    if (code || (word && !(ownLine && value === rest))) return null;
  }
  return `${name}${separator}${mask(value)}${rest.slice(value.length)}`;
}

// The value starts on a line below the name: "password: |" in YAML, or three quotes.
const BLOCK_NAME = /^([ \t]{0,200})(?:-[ \t]{1,20})?["']?([\w.-]{1,80})["']?[ \t]{0,5}:[ \t]{0,5}(?:![\w!/.:-]{0,80}[ \t]{1,5})?([|>][+\d-]{0,2})?[ \t]{0,20}(?:#.{0,500})?\r?$/;
const TRIPLE_RE = /(?<![\w.-])([\w.-]{1,80})(["']?[\])]?\s{0,5}[:=]\s{0,5}[a-z]{0,2})("""|''')([\s\S]*?)(\3|$)/gi;

function maskBlocks(text) {
  const lines = text.split('\n');
  for (let i = 0; i < lines.length - 1; i += 1) {
    const [, margin, name, block] = BLOCK_NAME.exec(lines[i]) ?? [];
    if (!name || !isSecretName(name)) continue;
    for (let next = i + 1; next < lines.length; next += 1) {
      const [, space, value, end] = /^([ \t]*)(.*?)(\r?)$/s.exec(lines[next]);
      if (!value) continue;
      if (space.length <= margin.length) break;
      // Without "|" or ">" this is only a value when it is one word, and not another name or code.
      if (!block && (!/^["']?[^\s"'#]+["']?(?:\s+#.*)?$/.test(value) || /:$|^[A-Za-z_$][\w$]*(?:\?\.|[.([])/.test(value))) break;
      lines[next] = space + hide(value) + end;
      if (!block) break;
    }
  }
  return lines.join('\n').replace(TRIPLE_RE, (match, name, separator, quotes, value, end) => (isSecretName(name) && value.trim() ? `${name}${separator}${quotes}${hide(value)}${end}` : match));
}

// Places where a secret has no "name = value" shape. The last group is the secret.
const NAMED_ELSEWHERE = [
  /()()(\blogin\s+\S{1,100}\s+(?:password|account)\s+)(\S{1,500})/gi, // .netrc
  /()(\b(?:ENV|ARG|SETX?|setenv)\s{1,5}([\w.-]{1,80})\s{1,5})([^\s"'=]{1,500})/g, // Dockerfile, Windows
  /()()(\bidentified\s+by\s+["']?)([^\s"';]{1,500})/gi, // SQL
  /()()(\bauthorization["']?\s{0,5}[:=]\s{0,5}["'`]?(?:basic|bearer|token|digest|apikey)\s{1,5})([^\s"'`]{1,2000})/gi,
  /()(<([\w.:-]{1,80})>\s{0,20})([^<\s][^<]{0,500})(?=<\/)/g, // <password>x</password>
  /()(\b(?:key|name)["']?\s{0,5}[:=]\s{0,5}["']?([\w.:-]{1,80})["']?,?\s{1,40}["']?value["']?\s{0,5}[:=]\s{0,5}["']?)([^\s"'<>]{1,500})/gi, // XML settings, Kubernetes
  /()((?<![\w-])--?([a-z][\w.-]{1,40})(?:\s{1,5}|=)["']?)([^\s"'-][^\s"']{0,500})/gi, // --password x
];
const USER_AND_PASSWORD_RE = /((?<![\w-])(?:-u|--user|--proxy-user)(?:\s{0,5}|=)["']?[^\s:"'`]{0,100}:)([^\s"'`]{1,500})/g; // curl -u
const PLAIN_PASSWORD_RE = /(\b(?:password|passwd|passphrase|pwd|pass)(?:\s{1,5}(?:is|was))?\s{1,5}["'`]?)((?=[^\s"'`]*[A-Za-z!@#$%^&*])(?=[^\s"'`]*\d)[^\s"'`]{6,200})/gi; // password hunter22
const URL_RE = /\b([a-z][a-z0-9+.-]{1,20}:\/\/[^\s:/@"'`]{0,64}:)(?!\d{1,5}\/)([^\s"'`]{1,200})@(?=[\w.[-])/gi; // the password may hold "/" and "@"
const PRIVATE_KEY_RE = /(-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----)[\s\S]*?(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|$)/g;

/** Long random text, such as a key without its name or one line of a key file. Not commit hashes or long function names. */
const RANDOM_RE = /(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{32,}={0,2}/g;
function looksRandom(text) {
  if (!/[a-z]/.test(text) || !/[A-Z]/.test(text) || (text.match(/\d/g) ?? []).length < 3) return false;
  const kind = (c) => (/[a-z]/.test(c) ? 0 : /[A-Z]/.test(c) ? 1 : /\d/.test(c) ? 2 : 3);
  let changes = 0;
  for (let i = 1; i < text.length; i += 1) if (kind(text[i]) !== kind(text[i - 1])) changes += 1;
  return changes / text.length > 0.42;
}

/** Mask every credential found in free text. */
export function redact(text) {
  let out = String(text).replace(PRIVATE_KEY_RE, '$1 [masked]');
  for (const { id, re } of SECRET_PATTERNS) if (id !== 'private-key') out = out.replace(re, maskToken);
  out = out.replace(URL_RE, (match, start, value) => (isHarmless(value) || isMasked(value) ? match : `${start}${mask(value)}@`));
  out = maskPairs(maskPairs(maskBlocks(out), QUOTED_RE, maskQuoted), UNQUOTED_RE, maskUnquoted);
  for (const re of NAMED_ELSEWHERE) {
    out = out.replace(re, (match, _, start, name, value) => {
      if (!start) return `${name}${hide(value)}`;
      return isSecretName(name) ? `${start}${hide(value)}` : match;
    });
  }
  return out
    .replace(USER_AND_PASSWORD_RE, (match, start, value) => (/:$/.test(start) && /^\d+$/.test(value) ? match : `${start}${hide(value)}`))
    .replace(PLAIN_PASSWORD_RE, (match, start, value) => `${start}${hide(value)}`)
    .replace(RANDOM_RE, (match) => (looksRandom(match) ? mask(match) : match));
}
