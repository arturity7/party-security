// Pattern sweep. Everything here is a LEAD: a place to look, not a finding.

import { readFileSync, statSync } from 'node:fs';
import { basename, dirname, join, posix } from 'node:path';
import { importedPaths } from './imports.mjs';
import { ASSIGNS_HTML, assignments, defines, escapers } from './markup.mjs';
import { byFolder, changedFiles, git, listFiles } from './repo.mjs';
import { SECRET_PATTERNS, assignedSecrets, jwtRole, mask, maskToken, redact } from './secrets.mjs';

const MAX_BYTES = 1_500_000;
const MAX_LINE = 1_000; // longer lines are read in pieces, and minified files are left out
const OVERLAP = 300; // so a match on the edge of a piece is still found
const MINIFIED = /\.min\.[cm]?js$|(?:^|\/)(?:dist|build|out)\//i;
const MAX_PER_RULE = 25;
const LOCAL_HOST = /^(?:localhost|127\.0\.0\.1|\[::1\])(?![\w.-])/i; // a development database, not a leak
export const RANK = { critical: 3, high: 2, medium: 1, low: 0 };

const JS = /\.(?:[cm]?[jt]sx?|vue|svelte|astro)$/i;
const HTML = /\.html?$/i;
const PY = /\.py$/i;
const CODE = /\.(?:[cm]?[jt]sx?|vue|svelte|astro|py|rb|php|go|java|kt|cs|rs|ex|exs)$/i;
const BINARY = /\.(?:png|jpe?g|gif|webp|avif|ico|icns|pdf|zip|gz|tgz|br|7z|rar|jar|woff2?|ttf|otf|eot|mp[34]|mov|webm|wav|wasm|exe|dll|so|dylib|bin|class|pyc|lockb)$/i;
// A text file with a zero byte is odd: some editors and tools then treat it as binary and skip it.
const TEXT = /(?:^|\/)\.env[\w.-]*$|\.(?:sql|json|ya?ml|toml|html?|sh|tf|rules)$/i;
const LOCKFILE = /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|uv\.lock|Pipfile\.lock|Cargo\.lock|composer\.lock|Gemfile\.lock|go\.sum)$/;
// Plain names such as "docs" only count at the top: app/docs/page.tsx is a real page.
const NOT_PRODUCTION = /^(?:tests?|specs?|fixtures?|examples?|mocks?|docs?)\/|(?:^|\/)__(?:tests|mocks|fixtures)__\/|\.(?:test|spec)\.\w+$|\.md$/i;

// { id, checkpoint, severity, files, re, hint }
const RULES = [
  // Bag check
  { id: 'public-env-secret', checkpoint: 'bag-check', severity: 'high', files: /./, re: /\b(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|PUBLIC)_\w*(?:SECRET|SERVICE_ROLE|PRIVATE|PASSWORD)\w*/, hint: 'This prefix ships the value to every browser.' },
  { id: 'weak-hash', checkpoint: 'bag-check', severity: 'medium', files: CODE, re: /createHash\(\s*["'](?:md5|sha1)["']|hashlib\.(?:md5|sha1)\(|\bmd5\(|MessageDigest\.getInstance\(\s*"(?:MD5|SHA-?1)"/i, hint: 'Fine for checksums, not for passwords or tokens.' },
  { id: 'predictable-token', checkpoint: 'bag-check', severity: 'medium', files: CODE, re: /(?:token|secret|otp|code|session|password|nonce)\w*\s*[:=][^;\n]{0,80}(?:Math\.random\(|\brandom\.(?:random|randint|choice)\()/i, hint: 'Not a cryptographic random source.' },
  { id: 'secret-fallback', endsInSecret: true, checkpoint: 'bag-check', severity: 'high', files: CODE, re: /(?:SECRET|PASSWORD|PRIVATE_KEY|API_KEY|TOKEN)\w{0,40}["'\])]*\s*(?:\|\||\?\?|,)\s*["'][^"']{3,}["']/, hint: 'If the variable is missing, a value from the source code is used.' },
  { id: 'secret-fallback', endsInSecret: true, checkpoint: 'bag-check', severity: 'high', files: CODE, re: /(?:secret|passw(?:or)?d|passphrase|token|(?:private|api|encryption|signing|jwt|session)_?key)["'\])]{0,3}\s{0,5}(?:(?:=(?![=>])|:)\s{0,5}[\w.$?[\]"'()]{1,100}\s{0,5})?(?:\|\||\?\?)\s{0,5}["'](?!(?:none|null|undefined|unknown|missing|anonymous|guest|bearer|password|token)["'])[^"'\s]{3,}["']/i, hint: 'If the variable is missing, a value from the source code is used.' },
  // ID check
  { id: 'role-from-visitor', checkpoint: 'id-check', severity: 'high', files: JS, re: /\{[^{}]{0,300}\b(?:role|isAdmin|is_admin|permissions)\b[^{}]{0,300}\}\s*=\s*(?:await\s+)?(?:req|request|ctx\.request)\.(?:body|json|query)\b|\breq\.(?:body|query)\.(?:role|isAdmin|is_admin|userId|user_id)\b/, hint: 'Access data taken from the request.' },
  { id: 'default-credentials', endsInSecret: true, checkpoint: 'id-check', severity: 'high', files: CODE, re: /(?:password|passwd|pwd|pass)["']?\s*(?:={1,3}|:)\s*["'](?:admin|administrator|password|passw0rd|root|123456\d*|qwerty|letmein|changeme|secret|default)["']/i, hint: 'Guessable password in code.' },
  { id: 'jwt-not-verified', checkpoint: 'id-check', severity: 'high', files: CODE, re: /["']?verify_signature["']?\s*[:=]\s*False|algorithms?["']?\s*[:=]\s*\[?\s*["']none["']/i, hint: 'Token signature is not checked.' },
  { id: 'jwt-decode', checkpoint: 'id-check', severity: 'medium', files: JS, re: /\bjwt\.decode\(|\bjwtDecode\(|\bjwt_decode\(/, hint: 'Decoding is not verifying. Is it used for an access decision?' },
  { id: 'client-role-check', checkpoint: 'id-check', severity: 'medium', files: JS, re: /localStorage\.getItem\(\s*["'](?:role|is_?admin|admin|user_?role|permissions?)["']/i, hint: 'The visitor controls localStorage.' },
  // Pat-down
  { id: 'sql-string-building', checkpoint: 'pat-down', severity: 'high', files: CODE, re: /(?:["'`]|f["'])\s*(?:SELECT\s.{1,200}\sFROM|INSERT\s+INTO|UPDATE\s+\S+\s+SET|DELETE\s+FROM)\b.{0,300}(?:\$\{|["']\s*(?:\+|\.|%)\s*[\w$(]|\{\w+[\w.[\]]*\})/i, hint: 'SQL built from strings. Tagged templates (sql`...`) are usually safe.' },
  { id: 'raw-query', checkpoint: 'pat-down', severity: 'high', files: CODE, re: /\$(?:queryRawUnsafe|executeRawUnsafe)\(|\bsql\.raw\(/, hint: 'Raw query API with escaping turned off.' },
  { id: 'shell-command', checkpoint: 'pat-down', severity: 'high', files: CODE, re: /\b(?:exec|execSync)\(\s*(?:`[^`]*\$\{|["'][^"']*["']\s*\+)|shell\s*=\s*True|\bos\.system\(|\bshell_exec\(/, hint: 'Command goes through a shell.' },
  { id: 'dynamic-code', checkpoint: 'pat-down', severity: 'high', files: CODE, re: /(?<![\w.])eval\(|new Function\(|\bvm\.runIn\w*Context\(/, hint: 'Runs text as code.' },
  { id: 'raw-html', checkpoint: 'pat-down', severity: 'medium', files: /./, re: /dangerouslySetInnerHTML|\.(?:inner|outer)HTML\s*\+?=(?!=)|\bv-html=|\{@html\b|\|\s*safe\b|\bmark_safe\(|document\.write\(|\{!!/, hint: 'HTML escaping is bypassed.' },
  { id: 'unsafe-deserialization', checkpoint: 'pat-down', severity: 'high', files: CODE, re: /\bpickle\.loads?\(|\byaml\.load\((?![^)]*Safe)|\bunserialize\(|\bMarshal\.load\(|new ObjectInputStream\(/, hint: 'Can run code if the data comes from outside.' },
  { id: 'mass-assignment', checkpoint: 'pat-down', severity: 'medium', files: JS, re: /(?:\.(?:create|update|insert|updateOne|findByIdAndUpdate|findOneAndUpdate|assign)\([^;\n]{0,120}|\.\.\.)(?:req|request|ctx\.request)\.body\b(?!\.)/, hint: 'Whole request body reaches the model. Can the visitor set role or price?' },
  // Perimeter
  { id: 'cors-open', checkpoint: 'perimeter', severity: 'medium', files: /./, re: /Access-Control-Allow-Origin["']?\s*[:,=]\s*["']?\*|\borigin:\s*(?:true|["']\*["'])|allow_origins\s*=\s*\[\s*["']\*["']|CORS_(?:ORIGIN_)?ALLOW_ALL(?:_ORIGINS)?\s*=\s*True/i, hint: 'Any website can call this. Worst when cookies are allowed too.' },
  { id: 'cors-reflected', checkpoint: 'perimeter', severity: 'high', files: CODE, re: /Access-Control-Allow-Origin["'][^;\n]{0,40}\b(?:req|request|ctx)\b[^;\n]*origin/i, hint: 'Echoes any origin back. Serious when credentials are allowed.' },
  { id: 'spf-allow-all', checkpoint: 'perimeter', severity: 'medium', files: /./, re: /v=spf1[^"'\n]*\+all\b/i, hint: 'Every server may send email as this domain.' },
  { id: 'debug-on', checkpoint: 'perimeter', severity: 'medium', files: CODE, re: /^\s*DEBUG\s*=\s*True\b|\.run\([^)]*debug\s*=\s*True/, hint: 'Debug pages leak source and settings.' },
  { id: 'tls-verify-off', checkpoint: 'perimeter', severity: 'high', files: CODE, re: /rejectUnauthorized:\s*false|NODE_TLS_REJECT_UNAUTHORIZED["'\]]*\s*=\s*["']?0|\bverify\s*=\s*False\b|InsecureSkipVerify:\s*true|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)/, hint: 'Certificate checking is off.' },
  { id: 'cookie-flags-off', checkpoint: 'perimeter', severity: 'medium', files: CODE, re: /\bhttpOnly:\s*false|\bhttponly\s*=\s*False/, hint: 'Scripts can read this cookie.' },
  { id: 'open-to-world', checkpoint: 'perimeter', severity: 'medium', files: /\.(?:tf|ya?ml|json|bicep)$/i, re: /0\.0\.0\.0\/0|"?Principal"?\s*[:=]\s*"?\*|public-read(?:-write)?\b/, hint: 'Reachable by everyone. Expected for ports 80/443 only.' },
  { id: 'docker-privileged', checkpoint: 'perimeter', severity: 'high', files: /\.ya?ml$/i, re: /^\s*privileged:\s*true|\/var\/run\/docker\.sock/, hint: 'Container can take over the host.' },
  { id: 'open-rules', checkpoint: 'perimeter', severity: 'high', files: /(?:\.rules|rules\.json)$/i, re: /allow\s+[\w,\s]+:\s*if\s+true|"\.(?:read|write)"\s*:\s*"?true/, hint: 'Firebase rules let anyone in.' },
  { id: 'rls-always-true', checkpoint: 'id-check', severity: 'medium', files: /\.sql$/i, re: /\b(?:using|with\s+check)\s*\(\s*true\s*\)/i, hint: 'Policy lets everyone through. Only right for public data.' },
  // Guest list
  { id: 'gha-pr-target', checkpoint: 'guest-list', severity: 'high', files: /(?:^|\/)\.github\/workflows\/.*\.ya?ml$/, re: /\bpull_request_target\b/, hint: 'Dangerous if it checks out or runs PR code.' },
  { id: 'gha-injection', checkpoint: 'guest-list', severity: 'high', files: /(?:^|\/)\.github\/workflows\/.*\.ya?ml$/, re: /\$\{\{\s*github\.(?:event\.(?:issue|pull_request|comment|review|discussion|head_commit)\.[\w.]*(?:title|body|message|ref|label|name)|head_ref)/, hint: 'Attacker-written text. Unsafe inside a run: block.' },
  { id: 'gha-unpinned', checkpoint: 'guest-list', severity: 'low', files: /(?:^|\/)\.github\/workflows\/.*\.ya?ml$/, re: /\buses:\s*(?!\.\/|docker:|actions\/|github\/)[\w.-]+\/[^@\s]+@(?![0-9a-f]{40}\b)\S+/, hint: 'Third-party action on a tag that can be moved.' },
  { id: 'pipe-to-shell', checkpoint: 'guest-list', severity: 'medium', files: /(?:Dockerfile[^/]*|\.(?:sh|ya?ml))$/i, re: /\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b/, hint: 'Runs whatever the remote server returns.' },
  // Floor patrol
  { id: 'swallowed-error', checkpoint: 'floor-patrol', severity: 'low', files: CODE, re: /catch\s*(?:\([^)]*\))?\s*\{\s*\}|^\s*except(?:\s+Exception)?\s*:\s*pass\b/, hint: 'Error disappears. Dangerous around auth and payments.' },
  { id: 'error-to-client', checkpoint: 'floor-patrol', severity: 'medium', files: JS, re: /\bres\.(?:status\([^)]*\)\.)?(?:send|json)\([^;\n]*\b(?:err|error|e)\.stack\b/, hint: 'Stack trace sent to the visitor.' },
];

const SENSITIVE_FILES = [
  { re: /(?:^|\/)\.env(?:\.(?!example$|sample$|template$|dist$|defaults$)[\w.-]+)?$/, severity: 'high', what: 'Environment file' },
  { re: /(?:^|\/)(?:id_rsa|id_ed25519|id_ecdsa)$|\.(?:p12|pfx|jks|keystore)$/, severity: 'high', what: 'Private key or keystore' },
  { re: /(?:^|\/)(?:service-?account[\w-]*|credentials|client_secret[\w.-]*)\.json$/i, severity: 'high', what: 'Cloud credentials file' },
  { re: /\.(?:sqlite3?|db|dump|bak)$|(?:^|\/)(?:dump|backup)[\w.-]*\.sql$/i, severity: 'medium', what: 'Database or backup file' },
  { re: /(?:^|\/)(?:[._]netrc|\.pgpass|\.htpasswd)$/, severity: 'high', what: 'File with logins' },
  { re: /(?<!example|sample|template)\.tfvars(?:\.json)?$/, severity: 'medium', what: 'Terraform variables (often hold secrets)' },
  { re: /\.tfstate(?:\.backup)?$/, severity: 'high', what: 'Terraform state (often holds secrets)' },
];

const LOCKFILES_FOR = {
  'package.json': ['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'bun.lockb'],
  Pipfile: ['Pipfile.lock'],
  'Cargo.toml': ['Cargo.lock'],
  'composer.json': ['composer.lock'],
  Gemfile: ['Gemfile.lock'],
};

/** A package.json that installs nothing does not need a lockfile. */
function installsNothing(path) {
  if (basename(path) !== 'package.json') return false;
  try {
    const manifest = JSON.parse(readFileSync(path, 'utf8'));
    return ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies', 'workspaces']
      .every((key) => Object.keys(manifest[key] ?? {}).length === 0);
  } catch {
    return false; // cannot tell, so keep the lead
  }
}

// Not used for secrets and committed key files: a leaked key is leaked in any folder.
const context = (file) => (NOT_PRODUCTION.test(file) ? { likely_not_production: true } : {});

/** Two rules know where the secret is, so its value is hidden without relying on redact(). */
function snippet(content, { re, endsInSecret }) {
  const safe = endsInSecret ? content.replace(re, (match) => match.replace(/(["'])([^"']*)\1$/, (_, quote, value) => `${quote}${mask(value)}${quote}`)) : content;
  return redact(safe.trim()).slice(0, 200);
}

// Files that start other files: install scripts, containers, CI and shell scripts.
const STARTS_FILES = /(?:^|\/)(?:package\.json|(?:[\w.-]+\.)?Dockerfile[^/]*|Makefile|Procfile|(?:docker-)?compose[\w.-]*\.ya?ml|\.gitlab-ci\.yml)$|(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$|\.(?:sh|ps1|bat|cmd)$/i;
const TEST_NAME = /test|spec|lint|e2e|coverage/i;
const TEST_CODE = /(?:^|\/)(?:test_[^/]*|conftest)\.py$|_test\.(?:py|go)$|_(?:spec|test)\.rb$/i;
const TEST_FILE = /^(?:tests?|specs?|fixtures?|mocks?)\/|(?:^|\/)__(?:tests|mocks|fixtures)__\/|\.(?:test|spec)\.\w+$/i;

/** Paths that this file starts or ships. Running tests in CI is normal, so that does not count. */
function startedPaths(root, file) {
  let text;
  try {
    if (statSync(join(root, file)).size > MAX_BYTES) return [];
    text = readFileSync(join(root, file), 'utf8');
    if (basename(file) === 'package.json') {
      const { scripts, main, module, bin } = JSON.parse(text);
      text = JSON.stringify([Object.entries(scripts ?? {}).filter(([name]) => !TEST_NAME.test(name)).map(([, command]) => command), main, module, bin]);
    }
  } catch {
    return [];
  }
  const own = basename(file) === 'package.json';
  return (text.match(/[\w@.\\/-]{3,300}/g) ?? [])
    .map((word) => word.replace(/\\+/g, '/'))
    .filter((path) => /[./]/.test(path))
    .flatMap((path) => (/^[a-z_]\w*(?:\.\w+)+$/i.test(path) ? [path, path.replace(/\./g, '/')] : [path])) // "gunicorn examples.app:app"
    .flatMap((path) => [posix.join(posix.dirname(file), path), posix.normalize(path)])
    .filter((path) => NOT_PRODUCTION.test(path) && !/\.md$/i.test(path) && (own || !TEST_FILE.test(path)));
}

/** Files in test, docs and example folders that real code imports or starts, also through each other. */
function usedByApp(root, imports, allFiles) {
  const present = new Set(allFiles);
  const endings = ['', '.js', '.ts', '.jsx', '.tsx', '.mjs', '.cjs', '.mts', '.cts', '.vue', '.svelte', '/index.js', '/index.ts', '/index.jsx', '/index.tsx', '/index.mjs', '.py', '/__init__.py', '/__main__.py', '.rb', '.php'];
  const goFiles = Map.groupBy(allFiles.filter((f) => /(?<!_test)\.go$/.test(f)), (f) => `${posix.dirname(f)}/`);
  const find = (path) => {
    if (path.endsWith('/')) return goFiles.get(path) ?? [];
    const file = endings.map((e) => path + e).find((f) => present.has(f)) ?? endings.map((e) => path.replace(/\.[cm]?jsx?$/, '') + e).find((f) => present.has(f)); // "./a.js" can be a.ts
    return file ? [file] : [];
  };
  const queue = [...imports.keys()].filter((file) => !NOT_PRODUCTION.test(file) && !TEST_CODE.test(file));
  for (const file of allFiles.filter((f) => STARTS_FILES.test(f) && !NOT_PRODUCTION.test(f))) {
    queue.push(...startedPaths(root, file).flatMap(find));
  }
  const seen = new Set(queue);
  for (const file of queue) { // grows while we go through it
    for (const path of imports.get(file) ?? []) {
      for (const target of find(path)) if (!seen.has(target)) { seen.add(target); queue.push(target); }
    }
  }
  return seen;
}

/**
 * Setting innerHTML is normal in a page without a framework, and most of it is
 * escaped. So only the places where a value gets in as it is stay a lead, with the
 * name of the value. The escaping functions that this relied on become one lead.
 */
function htmlLeads(pages, escaping) {
  const rule = RULES.find((r) => r.id === 'raw-html');
  const lead = { rule: rule.id, checkpoint: rule.checkpoint };
  const leads = [];
  const trust = new Map(); // "file name" -> the function and how many places use it
  for (const { file, text, lines } of pages) {
    const known = new Map();
    const owner = (path) => { // the file that has this escaping function, or null
      const name = path.split('.').at(-1);
      if (!known.has(name)) {
        const other = () => (path === name && defines(text, name) ? null : [...escaping].find(([, names]) => names.has(name))?.[0] ?? null);
        known.set(name, escaping.get(file)?.has(name) ? file : other());
      }
      return known.get(name);
    };
    for (const { line, open, used } of assignments(text, (path) => owner(path) !== null)) {
      if (!lines.has(line)) continue;
      if (open?.length) {
        const names = [...new Set(open.map((o) => `${o.code}${o.why ? ` (escaped, but ${o.why})` : ''}`))];
        lines.set(line, `Goes into the page without escaping: ${redact(names.slice(0, 5).join(', '))}${names.length > 5 ? ` and ${names.length - 5} more` : ''}. Can a visitor choose it?`);
      } else if (!open) lines.set(line, lines.get(line) || rule.hint); // could not follow this one
      else if (lines.get(line) === null) lines.set(line, false);
      for (const path of open ? used : []) {
        const name = path.split('.').at(-1);
        const at = owner(path);
        const key = `${at} ${name}`;
        if (!trust.has(key)) trust.set(key, { file: at, line: escaping.get(at).get(name), name, count: 0 });
        trust.get(key).count += 1;
      }
    }
    const content = text.split('\n');
    for (const [line, hint] of lines) if (hint !== false) leads.push({ ...lead, severity: rule.severity, file, line, ...context(file), snippet: snippet(content[line - 1], rule), hint: hint ?? rule.hint });
  }
  for (const { file, line, name, count } of trust.values()) {
    leads.push({ ...lead, rule: 'html-escaping', severity: 'low', file, line, ...context(file), hint: `${count} place(s) that set innerHTML rely on ${name}(), and this list leaves out the values that go through it. Read it: does it replace < > & and both quotes?` });
  }
  return leads;
}

/** Leads that need an answer in the report. */
export const isSerious = (lead) => RANK[lead.severity] >= RANK.high && !lead.likely_not_production;

export function scan(root, { diffBase = null } = {}) {
  const { files: allFiles, leftOut, nested, tracked } = listFiles(root);
  const only = diffBase ? changedFiles(root, diffBase) : null;
  const inScope = (f) => !only || only.has(f) || (f.endsWith('/') && only.has(f.slice(0, -1)));
  const files = allFiles.filter(inScope);

  const byRule = new Map();
  const imports = new Map(); // file -> the project files it names in import or require
  const pages = []; // files that set innerHTML, and on which lines
  const escaping = new Map(); // file -> its functions that escape HTML
  const notScanned = [];
  // Usually copies of other people's code, but a project can keep its own code there.
  for (const [folder, count] of byFolder(leftOut.filter(inScope))) {
    notScanned.push({ file: folder, reason: `folder left out by its name${count ? `, with ${count} file(s) that git does not ignore` : ''}`, ...context(folder) });
  }
  for (const folder of nested.filter(inScope)) {
    notScanned.push({ file: folder, reason: 'a Git repository of its own, such as a submodule', ...context(folder) });
  }
  const add = (lead) => {
    if (!byRule.has(lead.rule)) byRule.set(lead.rule, []);
    byRule.get(lead.rule).push(lead);
  };

  // A demo may reuse a table name of the real app, so the two are kept apart.
  const tableKey = (table, file) => `${NOT_PRODUCTION.test(file) ? 'demo' : 'app'}:${table}`;
  const tables = new Map(); // key -> table name and where it was created
  const protectedTables = new Set();
  let usesSupabase = allFiles.some((f) => /(?:^|\/)supabase\/(?:migrations|config\.toml)/.test(f));

  for (const file of files) {
    const sensitive = SENSITIVE_FILES.find((s) => s.re.test(file));
    if (sensitive && tracked?.has(file)) {
      add({ rule: 'sensitive-file-tracked', checkpoint: 'bag-check', severity: sensitive.severity, file, line: 1, hint: `${sensitive.what} is committed to git.` });
    }
    if (BINARY.test(file)) continue;

    const path = join(root, file);
    const lock = LOCKFILE.test(file);
    let text;
    try {
      if (statSync(path).size > MAX_BYTES) { if (!lock) notScanned.push({ file, reason: 'larger than 1.5 MB', ...context(file) }); continue; }
      text = readFileSync(path, 'utf8');
    } catch {
      notScanned.push({ file, reason: 'unreadable', ...context(file) });
      continue;
    }
    if (text.includes('\0')) {
      if (CODE.test(file) || TEXT.test(file)) notScanned.push({ file, reason: 'has zero bytes, so it is not plain text', ...context(file) });
      continue;
    }
    if (CODE.test(file)) imports.set(file, importedPaths(file, text));
    if (/@supabase\/|\bsupabase\b.{0,300}\bcreateClient\b/.test(text)) usesSupabase = true;

    if (JS.test(file) || HTML.test(file)) {
      const names = escapers(text);
      if (names.size) escaping.set(file, names);
    }
    const htmlLines = new Map(); // line -> null until htmlLeads() has read it
    text.split(/\r?\n/).forEach((content, index) => {
      const at = { file, line: index + 1 };
      if (lock || !content.trim()) return;

      let namedSecret = false;
      for (const { id, label, re, severity: usual = 'high' } of SECRET_PATTERNS) {
        for (const found of content.matchAll(re)) {
          const [match] = found;
          namedSecret = true;
          const role = id === 'jwt' ? jwtRole(match) : null;
          if (role === 'anon') continue; // public by design
          const local = id === 'url-credentials' && LOCAL_HOST.test(content.slice(found.index + match.length));
          const severity = role === 'service_role' ? 'critical' : id === 'jwt' || local ? 'medium' : usual;
          add({ rule: `secret:${id}`, checkpoint: 'bag-check', severity, ...at, snippet: maskToken(match), hint: role === 'service_role' ? 'Supabase service_role key: bypasses every access rule.' : `${label} in a file.` });
        }
      }
      if (!namedSecret) {
        for (const { name, value, login } of assignedSecrets(content, file)) {
          add({ rule: login ? 'secret:npm-login' : 'secret:hardcoded-value', checkpoint: 'bag-check', severity: login ? 'high' : 'medium', ...at, snippet: `${name} = ${mask(value)}`, hint: login ? 'Login for a package registry.' : 'Literal value assigned to a secret-looking name.' });
        }
      }

      if (content.length > MAX_LINE) {
        if (MINIFIED.test(file)) return;
        for (const rule of RULES.filter((r) => r.files.test(file))) {
          for (let start = 0; start < content.length; start += MAX_LINE - OVERLAP) {
            if (!rule.re.test(content.slice(start, start + MAX_LINE))) continue;
            // No snippet: a piece of a line could show half of a secret.
            add({ rule: rule.id, checkpoint: rule.checkpoint, severity: rule.severity, ...at, ...context(file), snippet: `(line of ${content.length} characters, look near column ${start + 1})`, hint: rule.hint });
            break;
          }
        }
        return;
      }
      for (const rule of RULES) {
        if (rule.id === 'raw-html' && content.replace(ASSIGNS_HTML, '') !== content && (JS.test(file) || HTML.test(file)) && !rule.re.test(content.replace(ASSIGNS_HTML, ' '))) {
          htmlLines.set(at.line, null);
          continue;
        }
        const last = byRule.get(rule.id)?.at(-1); // two patterns can share a name
        if (rule.files.test(file) && rule.re.test(content) && !(last?.file === file && last.line === at.line)) {
          add({ rule: rule.id, checkpoint: rule.checkpoint, severity: rule.severity, ...at, ...context(file), snippet: snippet(content, rule), hint: rule.hint });
        }
      }
    });

    if (htmlLines.size) pages.push({ file, text, lines: htmlLines });

    if (/\.sql$/i.test(file)) {
      const sql = text.replace(/--[^\n]*/g, (comment) => ' '.repeat(comment.length));
      let line = 1;
      let seen = 0; // count each line break once: a big file can have many tables
      const lineAt = (index) => {
        for (; seen < index; seen += 1) if (sql[seen] === '\n') line += 1;
        return line;
      };
      const name = (raw) => raw.replace(/"/g, '').toLowerCase().replace(/^public\./, '');
      for (const m of sql.matchAll(/\bcreate\s+table\s+(?:if\s+not\s+exists\s+)?([\w."]+)/gi)) {
        tables.set(tableKey(name(m[1]), file), { table: name(m[1]), file, line: lineAt(m.index) });
      }
      for (const m of sql.matchAll(/\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?([\w."]+)\s+enable\s+row\s+level\s+security/gi)) {
        protectedTables.add(tableKey(name(m[1]), file));
      }
    }
    if (/(?:^|\/)Dockerfile[^/]*$/i.test(file) && !/^[ \t]*USER[ \t]+(?!root\b|0\b)/im.test(text)) {
      add({ rule: 'docker-root', checkpoint: 'perimeter', severity: 'low', file, line: 1, ...context(file), hint: 'No USER line: the container may run as root.' });
    }
  }

  htmlLeads(pages, escaping).forEach(add);

  // Checks that need the whole project; a diff alone would give wrong answers.
  if (!only) {
    if (usesSupabase) {
      for (const [key, { table, ...at }] of tables) {
        if (!table.includes('.') && !protectedTables.has(key)) {
          add({ rule: 'supabase-no-rls', checkpoint: 'id-check', severity: 'high', ...at, ...context(at.file), snippet: `table ${table}`, hint: 'No "enable row level security" found for this table.' });
        }
      }
    }
    const present = new Set(allFiles);
    for (const file of allFiles) {
      const locks = LOCKFILES_FOR[basename(file)];
      if (!locks || installsNothing(join(root, file))) continue;
      let dir = dirname(file);
      let found = false;
      for (;;) { // workspaces keep the lockfile in a parent folder
        found = locks.some((l) => present.has(dir === '.' ? l : `${dir}/${l}`));
        if (found || dir === '.') break;
        dir = dirname(dir);
      }
      if (!found) add({ rule: 'no-lockfile', checkpoint: 'guest-list', severity: 'low', file, line: 1, ...context(file), hint: 'No lockfile: installs are not repeatable.' });
    }
    const history = git(root, ['log', '--all', '--diff-filter=A', '--name-only', '--format=', '-z', '--', '*.env', '*.env.*', '*.pem', '*id_rsa*', '*.p12', '*netrc', '*.pgpass', '*.htpasswd', '*.tfvars']) ?? '';
    for (const file of new Set(history.split('\0').map((f) => f.trim()).filter(Boolean))) {
      const sensitive = SENSITIVE_FILES.find((s) => s.re.test(file)) ?? (/\.pem$/.test(file) && { severity: 'medium', what: 'Key or certificate file' });
      if (sensitive && !tracked?.has(file)) {
        add({ rule: 'sensitive-file-in-history', checkpoint: 'bag-check', severity: sensitive.severity, file, line: null, hint: `${sensitive.what} was committed before and is still in git history.` });
      }
    }
  }

  // Code in examples/ is not a demo when the app imports or starts it.
  const used = usedByApp(root, imports, allFiles);
  const usedFolder = (folder) => folder.endsWith('/') && [...used].some((f) => imports.get(f)?.some((path) => path.startsWith(folder)));
  for (const entry of [...[...byRule.values()].flat(), ...notScanned]) if (used.has(entry.file) || usedFolder(entry.file)) delete entry.likely_not_production;

  // Cut long lists only after sorting, so test files never push out a serious lead.
  const byPlace = (a, b) => RANK[b.severity] - RANK[a.severity] || a.file.localeCompare(b.file) || (a.line ?? 0) - (b.line ?? 0);
  const leads = [];
  const capped = [];
  for (const [rule, all] of byRule) {
    all.sort((a, b) => Boolean(a.likely_not_production) - Boolean(b.likely_not_production) || byPlace(a, b));
    const cut = all.splice(MAX_PER_RULE);
    leads.push(...all);
    if (cut.length) capped.push({ rule, checkpoint: all[0].checkpoint, shown: all.length, total: all.length + cut.length, serious_not_shown: cut.filter(isSerious).length });
  }
  leads.sort(byPlace);
  return { scope: only ? `changes since ${diffBase}` : 'full project', files_scanned: files.length, leads, capped, not_scanned: notScanned };
}
