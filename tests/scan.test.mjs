import assert from 'node:assert/strict';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { scan } from '../skills/bouncer/scripts/lib/scan.mjs';
import { mask, redact } from '../skills/bouncer/scripts/lib/secrets.mjs';
import { cli, fake, project } from './helpers.mjs';

const rules = (result, file) => result.leads.filter((l) => !file || l.file === file).map((l) => l.rule);

test('finds secrets and never shows their value', (t) => {
  const root = project(t, { 'a.js': `const a = "${fake.aws}";\nconst s = "${fake.stripe}";\nconst db = "${fake.url('db.host')}";\n` });
  const result = scan(root);
  assert.deepEqual(rules(result, 'a.js').sort(), ['secret:aws-access-key', 'secret:stripe-live-key', 'secret:url-credentials']);
  const text = JSON.stringify(result);
  for (const value of [fake.aws, fake.stripe, 'hunter22']) assert.ok(!text.includes(value));
});

test('knows a public Supabase key from a dangerous one', (t) => {
  const root = project(t, { 'anon.js': `x("${fake.jwt('anon')}")`, 'service.js': `x("${fake.jwt('service_role')}")` });
  const { leads } = scan(root);
  assert.equal(leads.filter((l) => l.file === 'anon.js').length, 0);
  assert.equal(leads.find((l) => l.file === 'service.js').severity, 'critical');
});

test('ignores placeholders and environment lookups', (t) => {
  const root = project(t, { 'a.js': 'const api_key = "your-api-key-here";\nconst password = process.env.PASSWORD;\nconst u = "postgres://user:${PASS}@host/db";\n' });
  assert.deepEqual(rules(scan(root)), []);
});

test('tables without row level security, across migration files', (t) => {
  const root = project(t, {
    'supabase/migrations/1.sql': 'create table public.safe (id int);\ncreate table if not exists "open" (id int);\n-- alter table open enable row level security;\n',
    'supabase/migrations/2.sql': 'alter table safe enable row level security;',
  });
  assert.deepEqual(scan(root).leads.map((l) => [l.rule, l.snippet, l.line]), [['supabase-no-rls', 'table open', 2]]);
});

test('safe code stays quiet', (t) => {
  const root = project(t, {
    'a.js': [
      "db.query('SELECT * FROM users WHERE id = $1', [id]);",
      'const rows = await sql`SELECT * FROM users`;',
      'const match = /a/.exec(text);',
      'el.textContent = name;',
      "const secret = process.env.SECRET;",
      "if (el.innerHTML === '') return;",
    ].join('\n'),
  });
  assert.deepEqual(rules(scan(root)), []);
});

test('works without git and skips node_modules', (t) => {
  const root = project(t, { 'a.js': 'eval(x)', 'node_modules/b/b.js': 'eval(x)' });
  assert.deepEqual(scan(root).leads.map((l) => l.file), ['a.js']);
});

test('says when a rule was capped or a file was too big', (t) => {
  const root = project(t, { 'a.js': 'eval(x)\n'.repeat(40), 'big.js': ' '.repeat(1_600_000) });
  const result = scan(root);
  assert.deepEqual(result.capped, [{ rule: 'dynamic-code', checkpoint: 'pat-down', shown: 25, total: 40, serious_not_shown: 15 }]);
  assert.equal(result.not_scanned[0].file, 'big.js');
});

test('finishes quickly on a hostile line', (t) => {
  const root = project(t, { 'a.js': `${'SELECT a FROM '.repeat(70)}\n${'password'.repeat(20_000)}\n${'a'.repeat(200_000)}://\n` });
  const start = Date.now();
  scan(root);
  assert.ok(Date.now() - start < 5_000, `took ${Date.now() - start} ms`);
});

test('demo app: the planted holes show up', () => {
  const root = fileURLToPath(new URL('../examples/leaky-lounge/', import.meta.url));
  const found = new Set(rules(scan(root)));
  for (const rule of ['sql-string-building', 'role-from-visitor', 'secret-fallback', 'cors-reflected', 'supabase-no-rls', 'gha-injection', 'spf-allow-all', 'weak-hash']) {
    assert.ok(found.has(rule), rule);
  }
});

test('mask and redact', () => {
  assert.equal(mask('abc'), '…[masked, 3 chars]');
  const text = redact(`key ${fake.aws} and password: "correct-horse"`);
  assert.ok(!text.includes(fake.aws) && !text.includes('correct-horse'));
  assert.equal(redact(text), text, 'redacting twice changes nothing');
});

test('whole-project leads in demo folders are marked like the others', (t) => {
  const app = {
    'supabase/migrations/1.sql': 'create table guests (id int);',
    Dockerfile: 'FROM node:24\n',
    'package.json': '{"dependencies":{"a":"1"}}',
  };
  const demo = Object.fromEntries(Object.entries(app).map(([name, text]) => [`examples/app/${name}`, text]));
  const { leads } = scan(project(t, { ...app, ...demo }));
  for (const rule of ['supabase-no-rls', 'docker-root', 'no-lockfile']) {
    assert.deepEqual(
      leads.filter((l) => l.rule === rule).map((l) => [l.file.startsWith('examples/'), Boolean(l.likely_not_production)]).sort(),
      [[false, false], [true, true]],
      rule,
    );
  }
});

test('a missing lockfile only matters when something gets installed', (t) => {
  const lockLeads = (manifest) => rules(scan(project(t, { 'package.json': manifest }))).length;
  assert.equal(lockLeads('{"name":"a"}'), 0);
  assert.equal(lockLeads('{"dependencies":{}}'), 0);
  assert.equal(lockLeads('{"dependencies":{"a":"1"}}'), 1);
  assert.equal(lockLeads('{"devDependencies":{"a":"1"}}'), 1);
  assert.equal(lockLeads('{"workspaces":["packages/*"]}'), 1);
  assert.equal(lockLeads('not json'), 1);
});

test('a folder called docs or tests deep in the app is still the app', (t) => {
  const code = 'eval(x)';
  const root = project(t, Object.fromEntries(['app/docs/page.js', 'src/api/examples/route.js', 'docs/a.js', 'tests/a.js', 'src/__tests__/a.js', 'src/a.test.js', 'README.md'].map((f) => [f, code])));
  const marked = scan(root).leads.filter((l) => l.likely_not_production).map((l) => l.file);
  assert.deepEqual(scan(root).leads.filter((l) => !l.likely_not_production).map((l) => l.file), ['app/docs/page.js', 'src/api/examples/route.js']);
  assert.ok(marked.includes('docs/a.js') && marked.includes('src/a.test.js'));
});

test('a leaked key counts in any folder', (t) => {
  const root = project(t, { 'docs/deploy.md': `key ${fake.stripe}`, 'tests/db.js': `const u = "${fake.url('localhost:5432')}"; const v = "${fake.url('localhost.example.org')}"` });
  const { leads } = scan(root);
  assert.ok(leads.every((l) => !l.likely_not_production));
  assert.deepEqual(leads.map((l) => [l.file, l.severity]), [['docs/deploy.md', 'high'], ['tests/db.js', 'high'], ['tests/db.js', 'medium']]);
  assert.equal(cli('door-scan.mjs', root, '--fail-on', 'high').code, 1);
});

test('many harmless leads do not push out a serious one', (t) => {
  const root = project(t, { 'a/tests/x.js': `x("${fake.jwt('user')}")\n`.repeat(30), 'src/k.js': `x("${fake.jwt('service_role')}")` });
  const { leads, capped } = scan(root);
  assert.equal(leads[0].file, 'src/k.js');
  assert.equal(capped[0].serious_not_shown, 0);
  const marked = scan(project(t, { 'docs/a.js': 'eval(x)\n'.repeat(30), 'z.js': 'eval(x)' })).leads;
  assert.ok(marked.some((l) => l.file === 'z.js'));
});
